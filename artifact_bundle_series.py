#!/usr/bin/env python3
"""Additive offline self-verified multi-bundle campaign & series trend auditor.

Pure Python standard library (Python 3.9-3.13 compatible). Strictly discovers
and pre-verifies an ordered series of ``2..16`` exported analytical bundle
directories once per bundle (``O(N)``) via unmodified
:mod:`artifact_bundle_diff` discovery and :mod:`artifact_bundle_verify` before
emitting a 100% float-free, canonical, host-path-redacted
``synthetic-aerial-artifact-bundle-series/1`` JSON report.

Supports cryptographic ``--replay`` on bundles exported with
``artifact_bundle_export.py --include-handoffs`` as well as default bundles
exported without co-located handoffs when matching ``synthetic-aerial-handoffs/1``
files are supplied via repeatable ``--handoffs-source PATH`` (indexed strictly
by SHA-256).

Composes unmodified :mod:`artifact_bundle_diff` per-schema diff engines across
all ``N - 1`` adjacent transitions (``B_i -> B_{i+1}``) and the net transition
(``B_0 -> B_{N-1}``) with 100% bit-exact parity against
:func:`artifact_bundle_diff.diff_bundles`, certifies exact integer **Telescoping
Conservation** (both full-series and every contiguous non-null sub-span), exact
**Series-Reversal Antisymmetry**, and exact **Boolean SLA Cell Reconciliation**,
classifies every tracked ledger metric trajectory, and explicitly surfaces
intermediate **non-monotonic / Graham-oscillation** step reversals (including
``net_delta == 0`` hidden round-trip churn).

Leaves all 83 frozen files (82 immutable files + ``strict_inputs.py``), the
65/65 JSON inventory, ``docs/index.html``, and all existing analytical,
verifier, exporter, diff, and hygiene modules byte-identical.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.

Usage:
    python3 -B artifact_bundle_series.py analyze --bundle s0=/tmp/b0 --bundle s1=/tmp/b1 --bundle s2=/tmp/b2 --replay --check-generator-sha256
    python3 -B artifact_bundle_series.py analyze /tmp/b0 /tmp/b1 --handoffs-source handoffs.json --handoffs-source handoffs-with-dependencies.json --replay
    python3 -B artifact_bundle_series.py analyze /tmp/b0 /tmp/b1 /tmp/b2 --fail-on-step-regression
    python3 -B artifact_bundle_series.py check
    python3 -B artifact_bundle_series.py check --json --out /tmp/artifact-bundle-series-check.json
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tempfile
from typing import Any, Sequence

import artifact_bundle_diff
import artifact_bundle_export
import artifact_bundle_verify
import audit
import cli_hygiene
import review_triage
import safe_outputs
import staffing_envelope
import strict_inputs

SCHEMA_SERIES = "synthetic-aerial-artifact-bundle-series/1"
SCHEMA_CHECK = "synthetic-aerial-artifact-bundle-series-check/1"
GENERATOR_NAME = "artifact_bundle_series.py"
GENERATOR_VERSION = "1"
REPO_ROOT = Path(__file__).resolve().parent

SCHEMA_STRICT_AUDIT = artifact_bundle_verify.SCHEMA_STRICT_AUDIT
SCHEMA_QUEUE_LIFECYCLE = artifact_bundle_verify.SCHEMA_QUEUE_LIFECYCLE
SCHEMA_REVIEW_DECISION = artifact_bundle_verify.SCHEMA_REVIEW_DECISION
SCHEMA_REVIEW_TRIAGE = artifact_bundle_verify.SCHEMA_REVIEW_TRIAGE
SCHEMA_LIFECYCLE_COMPARISON = artifact_bundle_verify.SCHEMA_LIFECYCLE_COMPARISON
SCHEMA_STAFFING_ENVELOPE = artifact_bundle_verify.SCHEMA_STAFFING_ENVELOPE
SCHEMA_LOCAL_INSPECTOR_RECEIPT = artifact_bundle_verify.SCHEMA_LOCAL_INSPECTOR_RECEIPT

SUPPORTED_ARTIFACT_SCHEMAS: tuple[str, ...] = artifact_bundle_diff.SUPPORTED_ARTIFACT_SCHEMAS
PINNED_CHECK_FILES: tuple[tuple[str, int, str], ...] = artifact_bundle_verify.PINNED_CHECK_FILES
FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)
UNSAFE_FILE_KINDS: frozenset[str] = artifact_bundle_verify.UNSAFE_FILE_KINDS

MIN_SERIES_BUNDLES = 2
MAX_SERIES_BUNDLES = 16
MAX_HANDOFFS_SOURCES = 32
MAX_SERIES_OUTPUT_BYTES = 4 * 1024 * 1024
HARD_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_CHECK_OUTPUT_BYTES = 262_144

LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
_CANONICAL_MINUTE_KEY_RE = re.compile(r"0|[1-9][0-9]*")
_WIN_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:[/\\]+$")

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"

DIRECTION_LOWER = "lower_is_better"
DIRECTION_TRUE_IS_BETTER = "true_is_better"
KIND_INTEGER = "integer"
KIND_FRONTIER_INTEGER = "frontier_integer"
KIND_BOOLEAN_SLA = "boolean_sla"

SERIES_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "strict_bundle_discovery",
    "all_bundles_verified",
    "series_computed",
)

SELF_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "pinned_inputs",
    "pairwise_parity_telescoping_and_antisymmetry",
    "non_monotonic_and_replay_gate",
    "adversarial_rejections",
    "determinism_and_hygiene",
)

NOTES: tuple[str, ...] = (
    "additive offline multi-bundle campaign and series trend auditor built on unmodified artifact_bundle_verify.py and artifact_bundle_diff.py",
    "discovers and pre-verifies each bundle strictly once (O(N)) before computing adjacent (B_i -> B_{i+1}) and net (B_0 -> B_{N-1}) diffs",
    "guarantees 100% bit-exact pairwise parity with artifact_bundle_diff.diff_bundles(), exact integer telescoping conservation, exact series-reversal antisymmetry, and exact boolean SLA cell reconciliation",
    "explicitly surfaces intermediate non-monotonic / Graham-oscillation step reversals including net_delta == 0 round-trip churn",
    "outputs are 100% float-free deterministic JSON; leaves all 83 frozen files, 65/65 JSON fixtures, and docs/index.html byte-identical",
    "synthetic offline bookkeeping only; BG-001..015 remain UNRESOLVED and human review remains required",
)

# ---------------------------------------------------------------------------
# Compatibility adapter for unmodified artifact_bundle_diff internals.
# Wraps the discovery, verification/TOCTOU, metadata, lineage, generator,
# and --out overlap helpers from artifact_bundle_diff; schema diff evaluators
# (_diff_*), structural guards (_require_*), and _sorted_minute_keys are
# called directly inside the validation, pairwise diff, and extraction stages.
# ---------------------------------------------------------------------------

_EXPECTED_SUPPORTED_SCHEMAS: tuple[str, ...] = (
    SCHEMA_STRICT_AUDIT,
    SCHEMA_QUEUE_LIFECYCLE,
    SCHEMA_REVIEW_DECISION,
    SCHEMA_REVIEW_TRIAGE,
    SCHEMA_LIFECYCLE_COMPARISON,
    SCHEMA_STAFFING_ENVELOPE,
    SCHEMA_LOCAL_INSPECTOR_RECEIPT,
)
if SUPPORTED_ARTIFACT_SCHEMAS != _EXPECTED_SUPPORTED_SCHEMAS:
    raise RuntimeError(
        "internal schema dispatch mismatch with artifact_bundle_diff.SUPPORTED_ARTIFACT_SCHEMAS"
    )


def _abd_discover_bundle_dir(dir_path: Any, *, side: str) -> dict[str, Any]:
    return artifact_bundle_diff._discover_bundle_dir(dir_path, side=side)


def _abd_extract_claimed_lineage(
    schema: str, parsed: dict[str, Any]
) -> tuple[str | None, str | None, str | None]:
    return artifact_bundle_diff._extract_claimed_lineage(schema, parsed)


def _abd_check_verify_toctou(
    side: str, discovered: dict[str, Any], verify_report: dict[str, Any]
) -> str | None:
    return artifact_bundle_diff._check_verify_toctou(side, discovered, verify_report)


def _abd_summarize_bundle_meta(
    discovered: dict[str, Any] | None,
    verify_report: dict[str, Any] | None,
    *,
    unsafe_io: bool,
    toctou_failed: bool,
) -> dict[str, Any]:
    return artifact_bundle_diff._summarize_bundle_meta(
        discovered, verify_report, unsafe_io=unsafe_io, toctou_failed=toctou_failed
    )


def _abd_extract_lineage_roles(
    discovered: dict[str, Any], verify_report: dict[str, Any]
) -> dict[str, tuple[str | None, int | None]]:
    return artifact_bundle_diff._extract_bundle_lineage_roles(discovered, verify_report)


def _abd_normalize_generator(value: Any, label: str) -> dict[str, str] | None:
    return artifact_bundle_diff._normalize_generator(value, label)


def _abd_validate_out_outside_one(coerced_out: Path, raw_target: Path | str) -> None:
    artifact_bundle_diff._validate_out_outside_bundle_dirs(coerced_out, raw_target, "")


def _abd_collect_lexical_and_resolved_paths(raw_path: str) -> list[Path]:
    return artifact_bundle_diff._collect_lexical_and_resolved_paths(raw_path)


def _format_frontier_scope(pol: str, r_delta: int, r_min: int, start_str: str) -> str:
    return f"frontier:{pol}:d{r_delta}:r{r_min}:start{start_str}"


def _format_cell_scope(
    pol: str, r_delta: int, r_min: int, s_start: int, s_dur: int
) -> str:
    return f"cell:{pol}:d{r_delta}:r{r_min}:s{s_start}:dur{s_dur}"


class UsageError(ValueError):
    """Raised when CLI options, labels, bundle counts, or repo-root bounds are invalid."""


class ValidationError(ValueError):
    """Raised when a verified artifact lacks expected structural fields for series analysis."""


class OutputLimitError(ValueError):
    """Raised when serialized JSON output exceeds the configured byte cap."""


def _contains_float(obj: Any) -> bool:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, float):
            return True
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _sanitize_terminal_text(text: str) -> str:
    """Escape C0/DEL/C1 control characters before printing untrusted error lines to stderr."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _prefix_label_once(label: str, message: str) -> str:
    """Prefix an error message with ``label`` without duplicating an existing label prefix."""
    if (
        message.startswith(f"{label}: ")
        or message.startswith(f"{label}/")
        or message.startswith(f"{label} ")
    ):
        return message
    return f"{label}: {message}"


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_host_paths(text, repo_root, REPO_ROOT)


def _resolve_repo_root(value: Path | str | None) -> Path:
    return cli_hygiene.resolve_repo_root(value, default_root=REPO_ROOT, error_cls=UsageError)


def _generator_sha256_with_kind() -> tuple[str | None, str | None]:
    if os.path.isabs(__file__):
        raw_self = Path(__file__)
    else:
        try:
            raw_self = Path(os.getcwd()) / __file__
        except OSError:
            return None, strict_inputs.KIND_READ_ERROR
    return cli_hygiene.generator_sha256_with_kind(raw_self, label=GENERATOR_NAME)


def _validate_max_output_bytes(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= HARD_MAX_OUTPUT_BYTES:
        raise UsageError(
            f"max_output_bytes must be an integer from 1 to {HARD_MAX_OUTPUT_BYTES}"
        )
    return value


def _validate_label(label: Any) -> str:
    if not isinstance(label, str) or not LABEL_RE.fullmatch(label) or label in (".", ".."):
        raise UsageError(
            "bundle label must match ^[A-Za-z0-9._-]{1,48}$ and must not be '.' or '..'"
        )
    return label


def _normalize_series_inputs(
    bundles: Sequence[tuple[str, Path | str]] | Sequence[Path | str],
) -> list[tuple[str, Any]]:
    """Validate and normalize an ordered series of 2..16 bundles into [(label, dir_path), ...]."""
    if isinstance(bundles, (str, bytes, os.PathLike)) or not isinstance(bundles, Sequence):
        raise UsageError("bundles must be an ordered sequence of 2 to 16 bundle directories")
    count = len(bundles)
    if not MIN_SERIES_BUNDLES <= count <= MAX_SERIES_BUNDLES:
        raise UsageError(
            f"series requires between {MIN_SERIES_BUNDLES} and {MAX_SERIES_BUNDLES} bundles, "
            f"got {count}"
        )

    saw_labeled = False
    saw_unlabeled = False
    normalized: list[tuple[str, Any]] = []
    seen_labels: set[str] = set()

    for idx, item in enumerate(bundles):
        if isinstance(item, tuple):
            if len(item) != 2:
                raise UsageError(
                    f"bundle entry at index {idx} tuple must be a (label, dir_path) pair"
                )
            saw_labeled = True
            label = _validate_label(item[0])
            dir_path = item[1]
        else:
            saw_unlabeled = True
            label = f"b{idx:02d}"
            dir_path = item

        if saw_labeled and saw_unlabeled:
            raise UsageError("cannot mix labeled (label, dir) entries with unlabeled dir entries")
        if label in seen_labels:
            raise UsageError(f"duplicate bundle label {label!r}")
        seen_labels.add(label)
        normalized.append((label, dir_path))

    return normalized


def _parse_cli_bundles(
    bundle_specs: Sequence[str],
    positional_dirs: Sequence[str],
) -> list[tuple[str, str]]:
    """Parse mutually exclusive CLI ``--bundle LABEL=DIR`` specs or positional ``DIR`` list."""
    has_named = len(bundle_specs) > 0
    has_pos = len(positional_dirs) > 0
    if has_named and has_pos:
        raise UsageError("cannot mix --bundle LABEL=DIR with positional bundle directories")
    if has_named:
        pairs: list[tuple[str, str]] = []
        for spec in bundle_specs:
            if "=" not in spec:
                raise UsageError("--bundle must have the form LABEL=DIR")
            raw_label, raw_dir = spec.split("=", 1)
            label = _validate_label(raw_label)
            if not raw_dir:
                raise UsageError(f"--bundle {label!r} must specify a non-empty directory path")
            pairs.append((label, raw_dir))
        return _normalize_series_inputs(pairs)
    return _normalize_series_inputs(list(positional_dirs))


# ---------------------------------------------------------------------------
# Fail-closed structural validation of staffing-envelope bounds (replay=False DoS guard)
# ---------------------------------------------------------------------------


def _validate_canonical_minute_key(key: Any, label: str) -> str:
    if not isinstance(key, str) or len(key) > 5 or not _CANONICAL_MINUTE_KEY_RE.fullmatch(key):
        raise ValidationError(
            f"{label} key must be a canonical non-negative ASCII integer minute"
        )
    minute = int(key)
    if not 0 <= minute <= audit.MAX_MINUTE:
        raise ValidationError(f"{label} minute {minute} out of bounds (0..{audit.MAX_MINUTE})")
    return key


def _validate_staffing_envelope_bounds(disc: dict[str, Any], *, label: str) -> None:
    """Enforce strict work caps and canonical field domains on 06-staffing-envelope.json."""
    env_rec = disc["by_schema"].get(SCHEMA_STAFFING_ENVELOPE)
    if env_rec is None:
        return

    req_dict = artifact_bundle_diff._require_dict
    req_list = artifact_bundle_diff._require_list
    req_str = artifact_bundle_diff._require_str
    req_int = artifact_bundle_diff._require_int
    req_nint = artifact_bundle_diff._require_nullable_int
    req_nbool = artifact_bundle_diff._require_nullable_bool

    env_art = req_dict(env_rec["parsed"], f"{label}.staffing-envelope")
    doc = req_dict(env_art.get("document"), f"{label}.staffing-envelope.document")

    frontiers = req_list(doc.get("frontiers"), f"{label}.staffing-envelope.document.frontiers")
    if len(frontiers) > staffing_envelope.MAX_GRID_CELLS:
        raise ValidationError(
            f"{label}: staffing-envelope document.frontiers exceeds cap "
            f"({staffing_envelope.MAX_GRID_CELLS})"
        )

    seen_frontiers: set[tuple[str, int, int]] = set()
    total_zc_entries = 0
    total_sla_entries = 0
    for item in frontiers:
        fd = req_dict(item, f"{label}.staffing-envelope.frontier")
        pol = req_str(fd.get("policy"), f"{label}.frontier.policy")
        if pol not in review_triage.POLICIES:
            raise ValidationError(f"{label}: staffing-envelope frontier has unknown policy")
        r_delta = req_int(fd.get("receipt_delta"), f"{label}.frontier.receipt_delta")
        if not 0 <= r_delta <= audit.MAX_MINUTE:
            raise ValidationError(
                f"{label}: staffing-envelope frontier receipt_delta out of bounds"
            )
        r_min = req_int(
            fd.get("review_minutes_per_item"), f"{label}.frontier.review_minutes_per_item"
        )
        if not (
            staffing_envelope.MIN_REVIEW_MINUTES <= r_min <= staffing_envelope.MAX_REVIEW_MINUTES
        ):
            raise ValidationError(
                f"{label}: staffing-envelope frontier review_minutes_per_item out of bounds"
            )
        fkey = (pol, r_delta, r_min)
        if fkey in seen_frontiers:
            raise ValidationError(
                f"{label}: duplicate frontier key {fkey!r} in staffing-envelope"
            )
        seen_frontiers.add(fkey)

        zc = req_dict(
            fd.get("min_shift_duration_for_zero_carryover_by_start"),
            f"{label}.min_shift_duration_for_zero_carryover_by_start",
        )
        if len(zc) > staffing_envelope.MAX_GRID_CELLS:
            raise ValidationError(
                f"{label}: min_shift_duration_for_zero_carryover_by_start exceeds cap "
                f"({staffing_envelope.MAX_GRID_CELLS})"
            )
        total_zc_entries += len(zc)
        if total_zc_entries > staffing_envelope.MAX_GRID_CELLS:
            raise ValidationError(
                f"{label}: cumulative min_shift_duration_for_zero_carryover_by_start entries "
                f"exceed cap ({staffing_envelope.MAX_GRID_CELLS})"
            )
        for k, v in zc.items():
            _validate_canonical_minute_key(
                k, f"{label}.min_shift_duration_for_zero_carryover_by_start"
            )
            zv = req_nint(v, f"{label}.zc_min_dur")
            if zv is not None and not 1 <= zv <= audit.MAX_MINUTE:
                raise ValidationError(
                    f"{label}: staffing-envelope frontier zc_min_dur out of bounds"
                )

        sla_raw = fd.get("min_shift_duration_for_sla_by_start")
        if sla_raw is not None:
            sla_d = req_dict(sla_raw, f"{label}.min_shift_duration_for_sla_by_start")
            if len(sla_d) > staffing_envelope.MAX_GRID_CELLS:
                raise ValidationError(
                    f"{label}: min_shift_duration_for_sla_by_start exceeds cap "
                    f"({staffing_envelope.MAX_GRID_CELLS})"
                )
            total_sla_entries += len(sla_d)
            if total_sla_entries > staffing_envelope.MAX_GRID_CELLS:
                raise ValidationError(
                    f"{label}: cumulative min_shift_duration_for_sla_by_start entries "
                    f"exceed cap ({staffing_envelope.MAX_GRID_CELLS})"
                )
            for k, v in sla_d.items():
                _validate_canonical_minute_key(
                    k, f"{label}.min_shift_duration_for_sla_by_start"
                )
                sv = req_nint(v, f"{label}.sla_min_dur")
                if sv is not None and not 1 <= sv <= audit.MAX_MINUTE:
                    raise ValidationError(
                        f"{label}: staffing-envelope frontier sla_min_dur out of bounds"
                    )

    cells = req_list(doc.get("cells"), f"{label}.staffing-envelope.document.cells")
    if len(cells) > staffing_envelope.MAX_GRID_CELLS:
        raise ValidationError(
            f"{label}: staffing-envelope document.cells exceeds cap "
            f"({staffing_envelope.MAX_GRID_CELLS})"
        )
    seen_cells: set[tuple[int, int, int, int, str]] = set()
    for c_item in cells:
        cd = req_dict(c_item, f"{label}.staffing-envelope.cell")
        pol = req_str(cd.get("policy"), f"{label}.cell.policy")
        if pol not in review_triage.POLICIES:
            raise ValidationError(f"{label}: staffing-envelope cell has unknown policy")
        r_delta = req_int(cd.get("receipt_delta"), f"{label}.cell.receipt_delta")
        if not 0 <= r_delta <= audit.MAX_MINUTE:
            raise ValidationError(
                f"{label}: staffing-envelope cell receipt_delta out of bounds"
            )
        r_min = req_int(
            cd.get("review_minutes_per_item"), f"{label}.cell.review_minutes_per_item"
        )
        if not (
            staffing_envelope.MIN_REVIEW_MINUTES <= r_min <= staffing_envelope.MAX_REVIEW_MINUTES
        ):
            raise ValidationError(
                f"{label}: staffing-envelope cell review_minutes_per_item out of bounds"
            )
        s_start = req_int(cd.get("shift_start"), f"{label}.cell.shift_start")
        s_dur = req_int(cd.get("shift_duration"), f"{label}.cell.shift_duration")
        if (
            not 0 <= s_start <= audit.MAX_MINUTE
            or not 1 <= s_dur <= audit.MAX_MINUTE
            or s_start + s_dur > audit.MAX_MINUTE
        ):
            raise ValidationError(
                f"{label}: staffing-envelope cell shift window out of bounds"
            )
        req_nbool(cd.get("sla_satisfied"), f"{label}.cell.sla_satisfied")
        ckey = (r_delta, r_min, s_start, s_dur, pol)
        if ckey in seen_cells:
            raise ValidationError(f"{label}: duplicate cell key {ckey!r} in staffing-envelope")
        seen_cells.add(ckey)


# ---------------------------------------------------------------------------
# Unmodified artifact_bundle_diff pairwise composition
# ---------------------------------------------------------------------------


def _compute_pair_diff(
    disc_before: dict[str, Any],
    ver_before: dict[str, Any],
    disc_after: dict[str, Any],
    ver_after: dict[str, Any],
) -> dict[str, Any]:
    """Compose unmodified artifact_bundle_diff per-schema diff engines on pre-verified bundles.

    Produces bit-exact parity on ``summary``, ``identical``, ``regressions``,
    ``improvements``, ``handoffs_lineage_diff``, ``schema_inventory``, and
    ``generator_drift`` vs :func:`artifact_bundle_diff.diff_bundles`.
    """
    schema_inventory: dict[str, Any] = {}
    generator_drift: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []

    compared_count = 0
    identical_count = 0
    changed_count = 0
    added_count = 0
    removed_count = 0

    for schema in SUPPORTED_ARTIFACT_SCHEMAS:
        b_rec = disc_before["by_schema"].get(schema)
        a_rec = disc_after["by_schema"].get(schema)

        if b_rec is None and a_rec is None:
            schema_inventory[schema] = {
                "after_bytes": None,
                "after_name": None,
                "after_sha256": None,
                "before_bytes": None,
                "before_name": None,
                "before_sha256": None,
                "bytes_delta": None,
                "status": "absent",
            }
            continue

        if b_rec is None and a_rec is not None:
            added_count += 1
            schema_inventory[schema] = {
                "after_bytes": a_rec["bytes"],
                "after_name": a_rec["name"],
                "after_sha256": a_rec["sha256"],
                "before_bytes": None,
                "before_name": None,
                "before_sha256": None,
                "bytes_delta": None,
                "status": "added",
            }
            continue

        if b_rec is not None and a_rec is None:
            removed_count += 1
            schema_inventory[schema] = {
                "after_bytes": None,
                "after_name": None,
                "after_sha256": None,
                "before_bytes": b_rec["bytes"],
                "before_name": b_rec["name"],
                "before_sha256": b_rec["sha256"],
                "bytes_delta": None,
                "status": "removed",
            }
            continue

        assert b_rec is not None and a_rec is not None
        compared_count += 1
        sc_status = "identical" if b_rec["sha256"] == a_rec["sha256"] else "changed"
        if sc_status == "identical":
            identical_count += 1
        else:
            changed_count += 1

        schema_inventory[schema] = {
            "after_bytes": a_rec["bytes"],
            "after_name": a_rec["name"],
            "after_sha256": a_rec["sha256"],
            "before_bytes": b_rec["bytes"],
            "before_name": b_rec["name"],
            "before_sha256": b_rec["sha256"],
            "bytes_delta": a_rec["bytes"] - b_rec["bytes"],
            "status": sc_status,
        }

        b_gen = _abd_normalize_generator(
            b_rec["parsed"].get("generator"), f"before.{schema}.generator"
        )
        a_gen = _abd_normalize_generator(
            a_rec["parsed"].get("generator"), f"after.{schema}.generator"
        )
        if b_gen != a_gen:
            generator_drift.append(
                {
                    "after": a_gen,
                    "before": b_gen,
                    "name_changed": (
                        (b_gen["name"] if b_gen is not None else None)
                        != (a_gen["name"] if a_gen is not None else None)
                    ),
                    "schema": schema,
                    "sha256_changed": (
                        (b_gen["sha256"] if b_gen is not None else None)
                        != (a_gen["sha256"] if a_gen is not None else None)
                    ),
                    "version_changed": (
                        (b_gen["version"] if b_gen is not None else None)
                        != (a_gen["version"] if a_gen is not None else None)
                    ),
                }
            )

        b_art = b_rec["parsed"]
        a_art = a_rec["parsed"]
        # Side-effect-only calls (_diff_strict_audit, _diff_review_decision,
        # _diff_lifecycle_comparison) run intentionally for fail-closed structural
        # validation on replay=False artifacts, matching artifact_bundle_diff.
        if schema == SCHEMA_STRICT_AUDIT:
            artifact_bundle_diff._diff_strict_audit(b_art, a_art, status=sc_status)
        elif schema == SCHEMA_QUEUE_LIFECYCLE:
            artifact_bundle_diff._diff_queue_lifecycle(
                b_art,
                a_art,
                status=sc_status,
                regressions=regressions,
                improvements=improvements,
            )
        elif schema == SCHEMA_REVIEW_DECISION:
            artifact_bundle_diff._diff_review_decision(b_art, a_art, status=sc_status)
        elif schema == SCHEMA_REVIEW_TRIAGE:
            artifact_bundle_diff._diff_review_triage(
                b_art,
                a_art,
                status=sc_status,
                regressions=regressions,
                improvements=improvements,
            )
        elif schema == SCHEMA_LIFECYCLE_COMPARISON:
            artifact_bundle_diff._diff_lifecycle_comparison(b_art, a_art, status=sc_status)
        elif schema == SCHEMA_STAFFING_ENVELOPE:
            artifact_bundle_diff._diff_staffing_envelope(
                b_art,
                a_art,
                status=sc_status,
                regressions=regressions,
                improvements=improvements,
            )
        elif schema == SCHEMA_LOCAL_INSPECTOR_RECEIPT:
            artifact_bundle_diff._diff_local_inspector_receipt(
                b_art,
                a_art,
                status=sc_status,
                regressions=regressions,
                improvements=improvements,
            )
        else:
            raise ValidationError(f"unsupported artifact schema for series diff: {schema!r}")

    b_roles = _abd_extract_lineage_roles(disc_before, ver_before)
    a_roles = _abd_extract_lineage_roles(disc_after, ver_after)
    handoffs_lineage_diff: dict[str, Any] = {}
    for role in ("primary", "baseline", "candidate"):
        b_sha, b_b = b_roles[role]
        a_sha, a_b = a_roles[role]
        handoffs_lineage_diff[role] = {
            "after_bytes": a_b,
            "after_sha256": a_sha,
            "before_bytes": b_b,
            "before_sha256": b_sha,
            "bytes_delta": (a_b - b_b) if (b_b is not None and a_b is not None) else None,
            "changed": b_sha != a_sha or b_b != a_b,
        }

    regressions.sort(key=lambda e: (e["schema"], e["scope"], e["metric"]))
    improvements.sort(key=lambda e: (e["schema"], e["scope"], e["metric"]))
    generator_drift.sort(key=lambda e: e["schema"])

    bundles_identical = (
        changed_count == 0
        and added_count == 0
        and removed_count == 0
        and len(generator_drift) == 0
        and not any(v["changed"] for v in handoffs_lineage_diff.values())
        and len(regressions) == 0
        and len(improvements) == 0
    )

    summary = {
        "added_schema_count": added_count,
        "changed_schema_count": changed_count,
        "compared_schema_count": compared_count,
        "generator_drift_count": len(generator_drift),
        "identical": bundles_identical,
        "identical_schema_count": identical_count,
        "improvement_count": len(improvements),
        "regression_count": len(regressions),
        "removed_schema_count": removed_count,
    }

    return {
        "generator_drift": generator_drift,
        "handoffs_lineage_diff": handoffs_lineage_diff,
        "identical": bundles_identical,
        "improvements": improvements,
        "regressions": regressions,
        "schema_inventory": schema_inventory,
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# Metric series extraction, telescoping conservation, boolean SLA & classifier
# ---------------------------------------------------------------------------


def _extract_bundle_ledger_metrics(
    disc: dict[str, Any],
) -> tuple[
    dict[tuple[str, str, str], tuple[str, int | None]],
    dict[str, bool | None],
]:
    """Extract all ledger-scored numeric/frontier metrics AND boolean SLA cells from one bundle.

    Numeric/frontier map: ``(schema, scope, metric) -> (kind, value)`` (all
    scored ``lower_is_better`` matching :mod:`artifact_bundle_diff` verbatim).
    Boolean SLA cell map: ``cell_scope -> bool | None`` from
    ``06-staffing-envelope.json`` ``document.cells``.
    """
    req_dict = artifact_bundle_diff._require_dict
    req_list = artifact_bundle_diff._require_list
    req_str = artifact_bundle_diff._require_str
    req_int = artifact_bundle_diff._require_int
    req_nint = artifact_bundle_diff._require_nullable_int
    req_nbool = artifact_bundle_diff._require_nullable_bool
    sorted_mins = artifact_bundle_diff._sorted_minute_keys

    metrics: dict[tuple[str, str, str], tuple[str, int | None]] = {}
    sla_cells: dict[str, bool | None] = {}
    by_schema = disc["by_schema"]

    ql_rec = by_schema.get(SCHEMA_QUEUE_LIFECYCLE)
    if ql_rec is not None:
        ds = req_dict(ql_rec["parsed"].get("document_summary"), "queue-lifecycle.document_summary")
        for out_metric, src_key in (
            ("total_queue_job_minutes", "total_queue_job_minutes"),
            ("persistent_queued_job_count_at_horizon", "persistent_queued_job_count_at_horizon"),
            ("irreversible_order_violation_job_count", "irreversible_order_violation_job_count"),
            ("max_scenario_peak_queue_depth", "peak_review_queue_depth_max"),
        ):
            val = req_int(ds.get(src_key), f"queue-lifecycle.document_summary.{src_key}")
            metrics[(SCHEMA_QUEUE_LIFECYCLE, "document", out_metric)] = (KIND_INTEGER, val)

    rt_rec = by_schema.get(SCHEMA_REVIEW_TRIAGE)
    if rt_rec is not None:
        sm = req_dict(rt_rec["parsed"].get("summary"), "review-triage.summary")
        for metric_name in (
            "untriaged_persistent_count",
            "triaged_transient_churn_count",
            "irreversible_untriaged_count",
            "peak_active_untriaged_depth",
        ):
            val = req_int(sm.get(metric_name), f"review-triage.summary.{metric_name}")
            metrics[(SCHEMA_REVIEW_TRIAGE, "document", metric_name)] = (KIND_INTEGER, val)

    env_rec = by_schema.get(SCHEMA_STAFFING_ENVELOPE)
    if env_rec is not None:
        env_art = env_rec["parsed"]
        sm = req_dict(env_art.get("summary"), "staffing-envelope.summary")
        for scope, metric_name in (
            ("document", "document_graham_anomaly_count"),
            ("scenarios", "scenario_graham_anomaly_count"),
            ("document", "document_review_rate_graham_anomaly_count"),
            ("scenarios", "scenario_review_rate_graham_anomaly_count"),
        ):
            val = req_int(sm.get(metric_name), f"staffing-envelope.summary.{metric_name}")
            metrics[(SCHEMA_STAFFING_ENVELOPE, scope, metric_name)] = (KIND_INTEGER, val)

        doc = req_dict(env_art.get("document"), "staffing-envelope.document")
        seen_frontiers: set[tuple[str, int, int]] = set()
        for item in req_list(doc.get("frontiers"), "staffing-envelope.document.frontiers"):
            fd = req_dict(item, "staffing-envelope.frontier")
            pol = req_str(fd.get("policy"), "frontier.policy")
            r_delta = req_int(fd.get("receipt_delta"), "frontier.receipt_delta")
            r_min = req_int(
                fd.get("review_minutes_per_item"), "frontier.review_minutes_per_item"
            )
            fkey = (pol, r_delta, r_min)
            if fkey in seen_frontiers:
                raise ValidationError(f"duplicate frontier key {fkey!r} in staffing-envelope")
            seen_frontiers.add(fkey)

            zc = req_dict(
                fd.get("min_shift_duration_for_zero_carryover_by_start"),
                "min_shift_duration_for_zero_carryover_by_start",
            )
            for start_str in sorted_mins(
                zc.keys(), "min_shift_duration_for_zero_carryover_by_start"
            ):
                scope = _format_frontier_scope(pol, r_delta, r_min, start_str)
                val_n = req_nint(zc[start_str], "zc_min_dur")
                metrics[
                    (SCHEMA_STAFFING_ENVELOPE, scope, "min_shift_duration_for_zero_carryover")
                ] = (KIND_FRONTIER_INTEGER, val_n)

            sla_raw = fd.get("min_shift_duration_for_sla_by_start")
            if sla_raw is not None:
                sla_d = req_dict(sla_raw, "min_shift_duration_for_sla_by_start")
                for start_str in sorted_mins(sla_d.keys(), "min_shift_duration_for_sla_by_start"):
                    scope = _format_frontier_scope(pol, r_delta, r_min, start_str)
                    val_n = req_nint(sla_d[start_str], "sla_min_dur")
                    metrics[(SCHEMA_STAFFING_ENVELOPE, scope, "min_shift_duration_for_sla")] = (
                        KIND_FRONTIER_INTEGER,
                        val_n,
                    )

        for c_item in req_list(doc.get("cells"), "staffing-envelope.document.cells"):
            cd = req_dict(c_item, "staffing-envelope.cell")
            pol = req_str(cd.get("policy"), "cell.policy")
            r_delta = req_int(cd.get("receipt_delta"), "cell.receipt_delta")
            r_min = req_int(cd.get("review_minutes_per_item"), "cell.review_minutes_per_item")
            s_start = req_int(cd.get("shift_start"), "cell.shift_start")
            s_dur = req_int(cd.get("shift_duration"), "cell.shift_duration")
            c_scope = _format_cell_scope(pol, r_delta, r_min, s_start, s_dur)
            sla_cells[c_scope] = req_nbool(cd.get("sla_satisfied"), "cell.sla_satisfied")

    rcpt_rec = by_schema.get(SCHEMA_LOCAL_INSPECTOR_RECEIPT)
    if rcpt_rec is not None:
        r_art = rcpt_rec["parsed"]
        for metric_name in ("total_queue_job_minutes", "max_queue_depth"):
            val = req_int(r_art.get(metric_name), f"local-inspector-receipt.{metric_name}")
            metrics[(SCHEMA_LOCAL_INSPECTOR_RECEIPT, "receipt", metric_name)] = (
                KIND_INTEGER,
                val,
            )

    return metrics, sla_cells


def _classify_metric_series(
    *,
    schema: str,
    scope: str,
    metric: str,
    kind: str,
    present: list[bool],
    values: list[int | None],
    labels: list[str],
) -> tuple[dict[str, Any], int]:
    """Compute step deltas, telescoping conservation, and lower-is-better trajectory for one metric."""
    n = len(values)
    if n < MIN_SERIES_BUNDLES or len(present) != n or len(labels) != n:
        raise ValidationError("metric series inputs have mismatched lengths")
    if kind not in (KIND_INTEGER, KIND_FRONTIER_INTEGER):
        raise ValidationError(f"unsupported metric kind {kind!r}")
    for idx, (p, v) in enumerate(zip(present, values)):
        if type(p) is not bool:
            raise ValidationError(f"metric series present[{idx}] must be a boolean")
        if v is not None and type(v) is not int:
            raise ValidationError(f"metric series values[{idx}] must be an integer or null")
        if not p and v is not None:
            raise ValidationError(
                f"metric series values[{idx}] must be null when present[{idx}] is False"
            )
        if kind == KIND_INTEGER and p and v is None:
            raise ValidationError(
                f"integer metric series values[{idx}] must not be null when present[{idx}] is True"
            )

    n_steps = n - 1
    step_deltas: list[int | None] = []
    feasibility_transitions: list[dict[str, Any]] = []
    improving_steps = 0
    regressing_steps = 0
    unchanged_steps = 0
    null_transition_steps = 0

    for i in range(n_steps):
        p0, p1 = present[i], present[i + 1]
        v0, v1 = values[i], values[i + 1]

        if not p0 or not p1:
            step_deltas.append(None)
            if p0 != p1:
                null_transition_steps += 1
            else:
                unchanged_steps += 1
            continue

        if v0 is not None and v1 is not None:
            delta = v1 - v0
            step_deltas.append(delta)
            if delta == 0:
                unchanged_steps += 1
            elif delta < 0:
                improving_steps += 1
            else:
                regressing_steps += 1
        elif v0 is None and v1 is None:
            step_deltas.append(None)
            unchanged_steps += 1
        elif v0 is None and v1 is not None:
            step_deltas.append(None)
            null_transition_steps += 1
            if kind == KIND_FRONTIER_INTEGER:
                improving_steps += 1
                feasibility_transitions.append(
                    {
                        "after": v1,
                        "before": None,
                        "from_label": labels[i],
                        "step_index": i,
                        "to_label": labels[i + 1],
                        "transition": "infeasible -> feasible",
                    }
                )
        else:
            step_deltas.append(None)
            null_transition_steps += 1
            if kind == KIND_FRONTIER_INTEGER:
                regressing_steps += 1
                feasibility_transitions.append(
                    {
                        "after": None,
                        "before": v0,
                        "from_label": labels[i],
                        "step_index": i,
                        "to_label": labels[i + 1],
                        "transition": "feasible -> infeasible",
                    }
                )

    # Verify exact telescoping on EVERY maximal contiguous defined sub-span [a..b] (b > a).
    checked_subspans = 0
    span_start: int | None = None
    for idx in range(n + 1):
        is_defined = idx < n and present[idx] and values[idx] is not None
        if is_defined and span_start is None:
            span_start = idx
        elif not is_defined and span_start is not None:
            span_end = idx - 1
            if span_end > span_start:
                sub_deltas = step_deltas[span_start:span_end]
                if any(d is None for d in sub_deltas):
                    raise RuntimeError(
                        f"internal telescoping error: missing step delta on contiguous span "
                        f"for ({schema}, {scope}, {metric})"
                    )
                sub_sum = sum(d for d in sub_deltas if d is not None)
                v_start = values[span_start]
                v_end = values[span_end]
                assert v_start is not None and v_end is not None
                if sub_sum != v_end - v_start:
                    raise RuntimeError(
                        f"internal telescoping conservation mismatch on span [{span_start}..{span_end}] "
                        f"for ({schema}, {scope}, {metric}): sum={sub_sum} != net={v_end - v_start}"
                    )
                checked_subspans += 1
            span_start = None

    all_defined = all(present[k] and values[k] is not None for k in range(n))
    if present[0] and present[-1] and values[0] is not None and values[-1] is not None:
        net_delta: int | None = values[-1] - values[0]
    else:
        net_delta = None

    if all_defined:
        step_delta_sum: int | None = sum(d for d in step_deltas if d is not None)
        telescoping_exact: bool | None = step_delta_sum == net_delta
        if not telescoping_exact:
            raise RuntimeError(
                f"internal telescoping conservation mismatch for ({schema}, {scope}, {metric}): "
                f"step_delta_sum={step_delta_sum} != net_delta={net_delta}"
            )
    else:
        step_delta_sum = None
        telescoping_exact = None

    all_comparable = all(present) if kind == KIND_FRONTIER_INTEGER else all_defined

    # Exhaustive, mutually-exclusive, reversal-antisymmetric 7-way trajectory classification.
    if improving_steps > 0 and regressing_steps > 0:
        trajectory = "non_monotonic"
    elif not all_comparable:
        trajectory = "partial_presence"
    elif improving_steps == 0 and regressing_steps == 0:
        trajectory = "constant"
    elif improving_steps == n_steps:
        trajectory = "strictly_improving"
    elif improving_steps > 0:
        trajectory = "monotonically_non_worsening"
    elif regressing_steps == n_steps:
        trajectory = "strictly_regressing"
    else:
        trajectory = "monotonically_non_improving"

    entry: dict[str, Any] = {
        "direction": DIRECTION_LOWER,
        "feasibility_transitions": feasibility_transitions,
        "improving_steps": improving_steps,
        "kind": kind,
        "metric": metric,
        "net_delta": net_delta,
        "null_transition_steps": null_transition_steps,
        "present": present,
        "regressing_steps": regressing_steps,
        "schema": schema,
        "scope": scope,
        "step_delta_sum": step_delta_sum,
        "step_deltas": step_deltas,
        "telescoping_exact": telescoping_exact,
        "trajectory": trajectory,
        "unchanged_steps": unchanged_steps,
        "values": values,
    }
    return entry, checked_subspans


def _build_metric_series_and_telescoping(
    per_bundle: Sequence[dict[tuple[str, str, str], tuple[str, int | None]]],
    labels: list[str],
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    key_kind: dict[tuple[str, str, str], str] = {}
    for bm in per_bundle:
        for key, (kind, _val) in bm.items():
            prev = key_kind.get(key)
            if prev is not None and prev != kind:
                raise ValidationError(
                    f"inconsistent metric kind for {key!r}: {prev!r} vs {kind!r}"
                )
            key_kind[key] = kind

    metric_series: list[dict[str, Any]] = []
    non_monotonic_metrics: list[dict[str, Any]] = []
    checked_metric_count = 0
    checked_subspan_count = 0

    for key in sorted(key_kind.keys()):
        schema, scope, metric = key
        kind = key_kind[key]
        present: list[bool] = []
        values: list[int | None] = []
        for bm in per_bundle:
            if key in bm:
                present.append(True)
                values.append(bm[key][1])
            else:
                present.append(False)
                values.append(None)

        entry, sub_cnt = _classify_metric_series(
            schema=schema,
            scope=scope,
            metric=metric,
            kind=kind,
            present=present,
            values=values,
            labels=labels,
        )
        checked_subspan_count += sub_cnt
        if entry["telescoping_exact"] is True:
            checked_metric_count += 1

        metric_series.append(entry)
        if entry["trajectory"] == "non_monotonic":
            round_trip_zero_net = bool(present[0] and present[-1] and values[0] == values[-1])
            non_monotonic_metrics.append(
                {
                    "direction": entry["direction"],
                    "improving_steps": entry["improving_steps"],
                    "kind": entry["kind"],
                    "metric": entry["metric"],
                    "net_delta": entry["net_delta"],
                    "null_transition_steps": entry["null_transition_steps"],
                    "present": list(present),
                    "regressing_steps": entry["regressing_steps"],
                    "round_trip_zero_net": round_trip_zero_net,
                    "schema": entry["schema"],
                    "scope": entry["scope"],
                    "step_deltas": list(entry["step_deltas"]),
                    "values": list(entry["values"]),
                }
            )

    telescoping_audit = {
        "all_exact": True,
        "checked_metric_count": checked_metric_count,
        "checked_subspan_count": checked_subspan_count,
        "mismatch_count": 0,
    }
    return metric_series, telescoping_audit, non_monotonic_metrics


def _build_boolean_cell_summary(
    per_bundle_sla_cells: Sequence[dict[str, bool | None]],
    steps_out: Sequence[dict[str, Any]],
    net_out: dict[str, Any],
) -> dict[str, Any]:
    """Reconcile staffing-envelope cell ``sla_satisfied`` flips and surface non-monotonic cells."""
    all_scopes: set[str] = set()
    for cmap in per_bundle_sla_cells:
        all_scopes.update(cmap.keys())

    n = len(per_bundle_sla_cells)
    n_steps = n - 1
    step_reg = 0
    step_imp = 0
    net_reg = 0
    net_imp = 0
    non_monotonic_boolean: list[dict[str, Any]] = []

    for scope in sorted(all_scopes):
        present = [scope in cmap for cmap in per_bundle_sla_cells]
        values: list[bool | None] = [
            per_bundle_sla_cells[k][scope] if present[k] else None for k in range(n)
        ]

        imp_cnt = 0
        reg_cnt = 0
        unch_cnt = 0
        null_cnt = 0
        for i in range(n_steps):
            p0, p1 = present[i], present[i + 1]
            v0, v1 = values[i], values[i + 1]
            if not p0 or not p1:
                if p0 != p1:
                    null_cnt += 1
                else:
                    unch_cnt += 1
                continue
            if v0 is True and v1 is False:
                reg_cnt += 1
            elif v0 is False and v1 is True:
                imp_cnt += 1
            elif v0 == v1:
                unch_cnt += 1
            else:
                null_cnt += 1

        step_reg += reg_cnt
        step_imp += imp_cnt

        if present[0] and present[-1]:
            if values[0] is True and values[-1] is False:
                net_reg += 1
            elif values[0] is False and values[-1] is True:
                net_imp += 1

        if imp_cnt > 0 and reg_cnt > 0:
            non_monotonic_boolean.append(
                {
                    "direction": DIRECTION_TRUE_IS_BETTER,
                    "improving_steps": imp_cnt,
                    "kind": KIND_BOOLEAN_SLA,
                    "metric": "sla_satisfied",
                    "null_transition_steps": null_cnt,
                    "present": present,
                    "regressing_steps": reg_cnt,
                    "round_trip_zero_net": bool(
                        present[0] and present[-1] and values[0] == values[-1]
                    ),
                    "schema": SCHEMA_STAFFING_ENVELOPE,
                    "scope": scope,
                    "unchanged_steps": unch_cnt,
                    "values": values,
                }
            )

    # Certify exact reconciliation against step & net sla_satisfied ledger counts.
    ledger_step_reg = sum(
        1
        for st in steps_out
        for e in st["regressions"]
        if e["schema"] == SCHEMA_STAFFING_ENVELOPE and e["metric"] == "sla_satisfied"
    )
    ledger_step_imp = sum(
        1
        for st in steps_out
        for e in st["improvements"]
        if e["schema"] == SCHEMA_STAFFING_ENVELOPE and e["metric"] == "sla_satisfied"
    )
    ledger_net_reg = sum(
        1
        for e in net_out["regressions"]
        if e["schema"] == SCHEMA_STAFFING_ENVELOPE and e["metric"] == "sla_satisfied"
    )
    ledger_net_imp = sum(
        1
        for e in net_out["improvements"]
        if e["schema"] == SCHEMA_STAFFING_ENVELOPE and e["metric"] == "sla_satisfied"
    )
    if (
        step_reg != ledger_step_reg
        or step_imp != ledger_step_imp
        or net_reg != ledger_net_reg
        or net_imp != ledger_net_imp
    ):
        raise RuntimeError(
            "internal error: boolean SLA cell reconciliation mismatch with step/net ledgers"
        )

    return {
        "net_improvement_count": net_imp,
        "net_regression_count": net_reg,
        "non_monotonic_boolean_metric_count": len(non_monotonic_boolean),
        "non_monotonic_boolean_metrics": non_monotonic_boolean,
        "step_improvement_count": step_imp,
        "step_regression_count": step_reg,
        "tracked_cell_count": len(all_scopes),
    }


# ---------------------------------------------------------------------------
# External --handoffs-source loader & SHA-256 auto-matcher
# ---------------------------------------------------------------------------


def _load_handoffs_sources(
    handoffs_sources: Sequence[Path | str],
    *,
    resolved_root: Path,
) -> tuple[dict[str, Path], list[str], bool, bool, bool, bool]:
    """Strictly read, validate, and SHA-256 index external synthetic-aerial-handoffs/1 files.

    Returns ``(by_sha, errors, discovery_failed, saw_unsafe_file_io,
    saw_symlink_parent, saw_unsafe_discovery)``.
    """
    by_sha: dict[str, Path] = {}
    errors: list[str] = []
    discovery_failed = False
    saw_unsafe_file_io = False
    saw_symlink_parent = False
    saw_unsafe_discovery = False

    for idx, raw_src in enumerate(handoffs_sources):
        src_label = f"handoffs-source[{idx}]"
        if not isinstance(raw_src, (str, os.PathLike)):
            discovery_failed = True
            saw_unsafe_file_io = True
            errors.append(f"{src_label}: path must be a string or Path")
            continue
        try:
            raw_s = os.fspath(raw_src)
        except TypeError:
            discovery_failed = True
            saw_unsafe_file_io = True
            errors.append(f"{src_label}: path must be a string or Path")
            continue
        if isinstance(raw_s, bytes) or not raw_s or "\x00" in raw_s:
            discovery_failed = True
            saw_unsafe_file_io = True
            errors.append(f"{src_label}: path is invalid")
            continue

        normalized_sep = raw_s.replace("\\", "/") if os.sep == "\\" else raw_s
        stripped = normalized_sep.rstrip("/")
        if (
            normalized_sep.endswith("/")
            or stripped in ("", ".", "..")
            or stripped.endswith("/.")
            or stripped.endswith("/..")
        ):
            discovery_failed = True
            saw_unsafe_file_io = True
            errors.append(f"{src_label}: path must be a regular non-symlink file")
            continue

        # Preserve uncollapsed '..' ancestors so sym/.. is caught by strict_inputs os.lstat.
        if os.path.isabs(raw_s):
            src_path = Path(raw_s)
        else:
            try:
                src_path = Path(os.getcwd()) / raw_s
            except OSError as exc:
                discovery_failed = True
                saw_unsafe_file_io = True
                errors.append(
                    _prefix_label_once(
                        src_label,
                        _redact_host_paths(
                            f"cannot resolve current working directory: {exc}", resolved_root
                        ),
                    )
                )
                continue
        if src_path.name in ("", ".", ".."):
            discovery_failed = True
            saw_unsafe_file_io = True
            errors.append(f"{src_label}: path must be a regular non-symlink file")
            continue
        try:
            parsed, _raw_bytes, digest = strict_inputs.load_strict_json(
                src_path,
                max_bytes=artifact_bundle_verify.MAX_HANDOFFS_BYTES,
                label=src_label,
            )
        except strict_inputs.StrictInputError as exc:
            discovery_failed = True
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_FILE_KINDS:
                saw_unsafe_file_io = True
            elif exc.kind not in (strict_inputs.KIND_MALFORMED, strict_inputs.KIND_UTF8):
                saw_unsafe_discovery = True
            errors.append(
                _prefix_label_once(src_label, _redact_host_paths(exc.reason, resolved_root))
            )
            continue

        if not isinstance(parsed, dict) or parsed.get("schema") != audit.SCHEMA_ID:
            discovery_failed = True
            errors.append(f"{src_label}: expected schema {audit.SCHEMA_ID!r}")
            continue
        try:
            audit.validate_document(parsed)
        except (KeyError, TypeError, ValueError) as exc:
            discovery_failed = True
            errors.append(
                f"{src_label}: invalid handoffs document: "
                f"{_redact_host_paths(str(exc), resolved_root)}"
            )
            continue

        by_sha.setdefault(digest, src_path)

    return (
        by_sha,
        errors,
        discovery_failed,
        saw_unsafe_file_io,
        saw_symlink_parent,
        saw_unsafe_discovery,
    )


def _bind_external_handoffs_for_bundle(
    disc: dict[str, Any],
    *,
    label: str,
    by_sha: dict[str, Path],
) -> list[str]:
    """Bind missing primary/baseline/candidate handoffs from SHA-256-indexed external sources."""
    single_shas: set[str] = set()
    compare_base_sha: str | None = None
    compare_cand_sha: str | None = None
    for art in disc["analytical"]:
        s_sha, b_sha, c_sha = _abd_extract_claimed_lineage(art["schema"], art["parsed"])
        if s_sha is not None:
            single_shas.add(s_sha)
        if b_sha is not None:
            compare_base_sha = b_sha
        if c_sha is not None:
            compare_cand_sha = c_sha

    bind_errors: list[str] = []
    if disc["handoffs_path"] is None and len(single_shas) == 1:
        p_sha = next(iter(single_shas))
        if p_sha in by_sha:
            disc["handoffs_path"] = by_sha[p_sha]
        else:
            bind_errors.append(
                f"{label}: no --handoffs-source matched primary handoffs SHA-256 {p_sha[:12]}"
            )
    elif disc["handoffs_path"] is None and len(single_shas) > 1:
        bind_errors.append(
            f"{label}: ambiguous primary handoffs SHA-256 across analytical artifacts; cannot auto-bind --handoffs-source"
        )

    if disc["baseline_path"] is None and compare_base_sha is not None:
        if compare_base_sha in by_sha:
            disc["baseline_path"] = by_sha[compare_base_sha]
        else:
            bind_errors.append(
                f"{label}: no --handoffs-source matched baseline handoffs SHA-256 {compare_base_sha[:12]}"
            )

    if disc["candidate_path"] is None and compare_cand_sha is not None:
        if compare_cand_sha in by_sha:
            disc["candidate_path"] = by_sha[compare_cand_sha]
        else:
            bind_errors.append(
                f"{label}: no --handoffs-source matched candidate handoffs SHA-256 {compare_cand_sha[:12]}"
            )

    return bind_errors


# ---------------------------------------------------------------------------
# Top-level multi-bundle series orchestrator
# ---------------------------------------------------------------------------


def analyze_series(
    bundles: Sequence[tuple[str, Path | str]] | Sequence[Path | str],
    *,
    handoffs_sources: Sequence[Path | str] | None = None,
    replay: bool = False,
    check_generator_sha256: bool = False,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Strictly discover, verify once per bundle (O(N)), and analyze a 2..16 bundle series.

    Args:
        bundles: Ordered sequence of ``2..16`` bundle directories (either all
            ``(label, dir_path)`` tuples or all ``Path | str`` paths auto-labeled
            ``b00``, ``b01``, ...).
        handoffs_sources: Optional sequence (up to 32) of external
            ``synthetic-aerial-handoffs/1`` files indexed by SHA-256 to supply
            missing primary/baseline/candidate handoffs for bundles exported
            without ``--include-handoffs``.
        replay: Re-run unmodified Python analytical engines once per bundle.
        check_generator_sha256: Verify allowlisted ``generator.sha256`` values.
        repo_root: Optional repository root directory.

    Returns:
        A 100% float-free ``synthetic-aerial-artifact-bundle-series/1`` dict.

    Raises:
        UsageError: If arguments, bundle counts, labels, or ``repo_root`` are invalid.
    """
    resolved_root = _resolve_repo_root(repo_root)
    if type(replay) is not bool:
        raise UsageError("replay must be a boolean")
    if type(check_generator_sha256) is not bool:
        raise UsageError("check_generator_sha256 must be a boolean")

    sources_list: list[Path | str] = []
    if handoffs_sources is not None:
        if isinstance(handoffs_sources, (str, bytes, os.PathLike)) or not isinstance(
            handoffs_sources, Sequence
        ):
            raise UsageError("handoffs_sources must be a sequence of file paths")
        if len(handoffs_sources) > MAX_HANDOFFS_SOURCES:
            raise UsageError(
                f"handoffs_sources exceeds maximum count ({MAX_HANDOFFS_SOURCES})"
            )
        sources_list = list(handoffs_sources)

    normalized = _normalize_series_inputs(bundles)
    n = len(normalized)
    labels = [lbl for lbl, _ in normalized]

    checks: dict[str, str] = {k: CHECK_NOT_EVALUATED for k in SERIES_CHECK_KEYS}
    errors: list[str] = []

    saw_unsafe_file_io = False
    saw_symlink_parent = False
    saw_unsafe_discovery = False
    upstream_errors_truncated = False
    evaluated_any_read = False
    discovery_failed = False

    discovered: list[dict[str, Any] | None] = [None] * n
    verified: list[dict[str, Any] | None] = [None] * n
    bundle_unsafe_io: list[bool] = [False] * n
    bundle_toctou_failed: list[bool] = [False] * n

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    evaluated_any_read = True
    if gen_sha is None:
        saw_unsafe_file_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 0. Strictly load optional external --handoffs-source files by SHA-256.
    handoffs_source_by_sha: dict[str, Path] = {}
    if sources_list:
        (
            handoffs_source_by_sha,
            src_errs,
            src_disc_failed,
            src_unsafe_file,
            src_sym_parent,
            src_unsafe_disc,
        ) = _load_handoffs_sources(sources_list, resolved_root=resolved_root)
        errors.extend(src_errs)
        if src_disc_failed:
            discovery_failed = True
        if src_unsafe_file:
            saw_unsafe_file_io = True
        if src_sym_parent:
            saw_symlink_parent = True
        if src_unsafe_disc:
            saw_unsafe_discovery = True

    # 1. Strict once-per-bundle discovery via unmodified artifact_bundle_diff._discover_bundle_dir().
    for idx, (label, d_path) in enumerate(normalized):
        try:
            disc = _abd_discover_bundle_dir(d_path, side=label)
        except artifact_bundle_diff.UnsafeIOError as exc:
            discovery_failed = True
            bundle_unsafe_io[idx] = True
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_FILE_KINDS:
                saw_unsafe_file_io = True
            else:
                saw_unsafe_discovery = True
            errors.append(_prefix_label_once(label, _redact_host_paths(str(exc), resolved_root)))
        except artifact_bundle_diff.DiscoveryValidationError as exc:
            discovery_failed = True
            errors.append(_prefix_label_once(label, _redact_host_paths(str(exc), resolved_root)))
        else:
            if sources_list and not discovery_failed:
                bind_errs = _bind_external_handoffs_for_bundle(
                    disc, label=label, by_sha=handoffs_source_by_sha
                )
                if bind_errs:
                    discovery_failed = True
                    errors.extend(bind_errs)
            discovered[idx] = disc

    checks["strict_bundle_discovery"] = CHECK_FAIL if discovery_failed else CHECK_PASS

    # 2. Strict once-per-bundle pre-verification (O(N)) via unmodified artifact_bundle_verify.
    verify_failed = False
    if not discovery_failed and all(d is not None for d in discovered):
        for idx, (label, _d_path) in enumerate(normalized):
            disc = discovered[idx]
            assert disc is not None
            try:
                v_rep = artifact_bundle_verify.verify_bundle(
                    artifact_paths=[rec["path"] for rec in disc["analytical"]],
                    handoffs_path=disc["handoffs_path"],
                    baseline_path=disc["baseline_path"],
                    candidate_path=disc["candidate_path"],
                    replay=replay,
                    check_generator_sha256=check_generator_sha256,
                    repo_root=resolved_root,
                )
            except artifact_bundle_verify.UsageError as exc:
                verify_failed = True
                errors.append(
                    f"{label}: verify usage error: {_redact_host_paths(str(exc), resolved_root)}"
                )
                continue

            verified[idx] = v_rep
            if v_rep.get("errors_truncated") is True:
                upstream_errors_truncated = True
            v_checks = v_rep.get("checks", {})
            if v_checks.get("no_symlink_parent") == CHECK_FAIL:
                saw_symlink_parent = True
            if v_checks.get("strict_regular_file") == CHECK_FAIL:
                saw_unsafe_file_io = True
            elif v_rep.get("unsafe_io") is True:
                saw_unsafe_discovery = True
            if v_rep.get("unsafe_io") is True:
                bundle_unsafe_io[idx] = True

            if not v_rep.get("valid"):
                verify_failed = True
                saw_missing_replay_handoffs = False
                for err in v_rep.get("errors", []):
                    err_str = str(err)
                    if replay and (
                        "requires --handoffs" in err_str
                        or "requires both --baseline and --candidate" in err_str
                    ):
                        saw_missing_replay_handoffs = True
                        err_str = err_str.replace(
                            "requires --handoffs",
                            "requires co-located raw handoffs or --handoffs-source PATH",
                        ).replace(
                            "requires both --baseline and --candidate",
                            "requires co-located baseline/candidate raw handoffs or --handoffs-source PATH",
                        )
                    errors.append(
                        _prefix_label_once(label, _redact_host_paths(err_str, resolved_root))
                    )
                if saw_missing_replay_handoffs:
                    errors.append(
                        f"{label}: bundle lacks co-located raw handoffs for --replay; re-export "
                        f"with artifact_bundle_export.py --include-handoffs or supply matching "
                        f"file(s) via --handoffs-source PATH"
                    )
            else:
                toctou_err = _abd_check_verify_toctou(label, disc, v_rep)
                if toctou_err is not None:
                    verify_failed = True
                    saw_unsafe_file_io = True
                    bundle_unsafe_io[idx] = True
                    bundle_toctou_failed[idx] = True
                    errors.append(_redact_host_paths(toctou_err, resolved_root))

        checks["all_bundles_verified"] = CHECK_FAIL if verify_failed else CHECK_PASS

    bundles_meta: list[dict[str, Any]] = []
    for idx, label in enumerate(labels):
        meta = _abd_summarize_bundle_meta(
            discovered[idx],
            verified[idx],
            unsafe_io=bundle_unsafe_io[idx],
            toctou_failed=bundle_toctou_failed[idx],
        )
        meta["index"] = idx
        meta["label"] = label
        bundles_meta.append(meta)

    # 3. Validate bounds, extract lightweight metrics with sliding memory window,
    #    compute adjacent steps + net diff, telescoping audit, and boolean SLA reconciliation.
    series_section: dict[str, Any] | None = None
    summary: dict[str, Any] = {
        "all_identical": None,
        "boolean_net_improvement_count": 0,
        "boolean_net_regression_count": 0,
        "boolean_step_improvement_count": 0,
        "boolean_step_regression_count": 0,
        "bundle_count": n,
        "generator_drift_step_count": 0,
        "net_improvement_count": 0,
        "net_regression_count": 0,
        "non_monotonic_boolean_metric_count": 0,
        "non_monotonic_metric_count": 0,
        "step_count": n - 1,
        "steps_with_regressions": 0,
        "telescoping_exact": None,
        "total_step_improvements": 0,
        "total_step_regressions": 0,
        "tracked_metric_count": 0,
    }

    if (
        not discovery_failed
        and not verify_failed
        and not saw_unsafe_file_io
        and not saw_symlink_parent
        and not saw_unsafe_discovery
        and all(d is not None for d in discovered)
        and all(v is not None for v in verified)
    ):
        disc_ready: list[dict[str, Any]] = [d for d in discovered if d is not None]
        ver_ready: list[dict[str, Any]] = [v for v in verified if v is not None]
        phase_ctx = "initialization"
        try:
            per_bundle_metrics: list[dict[tuple[str, str, str], tuple[str, int | None]]] = []
            per_bundle_sla_cells: list[dict[str, bool | None]] = []

            phase_ctx = f"bundle {labels[0]!r} validation"
            _validate_staffing_envelope_bounds(disc_ready[0], label=labels[0])
            phase_ctx = f"bundle {labels[0]!r} metrics"
            m0, c0 = _extract_bundle_ledger_metrics(disc_ready[0])
            per_bundle_metrics.append(m0)
            per_bundle_sla_cells.append(c0)

            steps_out: list[dict[str, Any]] = []
            for i in range(n - 1):
                phase_ctx = f"bundle {labels[i + 1]!r} validation"
                _validate_staffing_envelope_bounds(disc_ready[i + 1], label=labels[i + 1])
                phase_ctx = f"bundle {labels[i + 1]!r} metrics"
                mi, ci = _extract_bundle_ledger_metrics(disc_ready[i + 1])
                per_bundle_metrics.append(mi)
                per_bundle_sla_cells.append(ci)

                phase_ctx = f"step {i} ({labels[i]} -> {labels[i + 1]})"
                pair = _compute_pair_diff(
                    disc_ready[i], ver_ready[i], disc_ready[i + 1], ver_ready[i + 1]
                )
                steps_out.append(
                    {
                        "from_index": i,
                        "from_label": labels[i],
                        "generator_drift": pair["generator_drift"],
                        "handoffs_lineage_diff": pair["handoffs_lineage_diff"],
                        "identical": pair["identical"],
                        "improvements": pair["improvements"],
                        "regressions": pair["regressions"],
                        "schema_inventory": pair["schema_inventory"],
                        "step_index": i,
                        "summary": pair["summary"],
                        "to_index": i + 1,
                        "to_label": labels[i + 1],
                    }
                )
                # Drop interior parsed JSON payloads immediately after step i completes
                # (net diff needs only bundle 0 and bundle N - 1).
                if i > 0:
                    for rec in disc_ready[i]["analytical"]:
                        rec["parsed"] = None

            phase_ctx = f"net ({labels[0]} -> {labels[-1]})"
            net_pair = _compute_pair_diff(
                disc_ready[0], ver_ready[0], disc_ready[-1], ver_ready[-1]
            )
            for rec in disc_ready[0]["analytical"]:
                rec["parsed"] = None
            for rec in disc_ready[-1]["analytical"]:
                rec["parsed"] = None

            net_out: dict[str, Any] = {
                "from_index": 0,
                "from_label": labels[0],
                "generator_drift": net_pair["generator_drift"],
                "handoffs_lineage_diff": net_pair["handoffs_lineage_diff"],
                "identical": net_pair["identical"],
                "improvements": net_pair["improvements"],
                "regressions": net_pair["regressions"],
                "schema_inventory": net_pair["schema_inventory"],
                "summary": net_pair["summary"],
                "to_index": n - 1,
                "to_label": labels[-1],
            }

            phase_ctx = "metric series classification"
            metric_series, telescoping_audit, non_monotonic_metrics = (
                _build_metric_series_and_telescoping(per_bundle_metrics, labels)
            )
            boolean_cell_summary = _build_boolean_cell_summary(
                per_bundle_sla_cells, steps_out, net_out
            )

            total_step_regressions = sum(
                st["summary"]["regression_count"] for st in steps_out
            )
            total_step_improvements = sum(
                st["summary"]["improvement_count"] for st in steps_out
            )
            if (
                sum(m["regressing_steps"] for m in metric_series)
                + boolean_cell_summary["step_regression_count"]
                != total_step_regressions
                or sum(m["improving_steps"] for m in metric_series)
                + boolean_cell_summary["step_improvement_count"]
                != total_step_improvements
            ):
                raise RuntimeError(
                    "internal error: metric_series + boolean_cell_summary did not reconcile "
                    "with step regression/improvement ledger totals"
                )

            lineage_change_steps = [
                st["step_index"]
                for st in steps_out
                if any(v["changed"] for v in st["handoffs_lineage_diff"].values())
            ]
            schema_churn_steps = [
                st["step_index"]
                for st in steps_out
                if st["summary"]["added_schema_count"] > 0
                or st["summary"]["removed_schema_count"] > 0
            ]
            generator_drift_steps = [
                st["step_index"] for st in steps_out if len(st["generator_drift"]) > 0
            ]
            all_identical = all(st["identical"] for st in steps_out) and bool(net_out["identical"])

            campaign_drift = {
                "all_bundles_identical": all_identical,
                "generator_drift_steps": generator_drift_steps,
                "lineage_change_steps": lineage_change_steps,
                "schema_churn_steps": schema_churn_steps,
            }

            series_section = {
                "boolean_cell_summary": boolean_cell_summary,
                "campaign_drift": campaign_drift,
                "metric_series": metric_series,
                "net": net_out,
                "non_monotonic_metrics": non_monotonic_metrics,
                "steps": steps_out,
                "telescoping_audit": telescoping_audit,
            }

            summary = {
                "all_identical": all_identical,
                "boolean_net_improvement_count": boolean_cell_summary["net_improvement_count"],
                "boolean_net_regression_count": boolean_cell_summary["net_regression_count"],
                "boolean_step_improvement_count": boolean_cell_summary["step_improvement_count"],
                "boolean_step_regression_count": boolean_cell_summary["step_regression_count"],
                "bundle_count": n,
                "generator_drift_step_count": len(generator_drift_steps),
                "net_improvement_count": net_out["summary"]["improvement_count"],
                "net_regression_count": net_out["summary"]["regression_count"],
                "non_monotonic_boolean_metric_count": boolean_cell_summary[
                    "non_monotonic_boolean_metric_count"
                ],
                "non_monotonic_metric_count": len(non_monotonic_metrics),
                "step_count": n - 1,
                "steps_with_regressions": sum(
                    1 for st in steps_out if st["summary"]["regression_count"] > 0
                ),
                "telescoping_exact": telescoping_audit["all_exact"],
                "total_step_improvements": total_step_improvements,
                "total_step_regressions": total_step_regressions,
                "tracked_metric_count": len(metric_series),
            }
            checks["series_computed"] = CHECK_PASS
        except (
            artifact_bundle_diff.ValidationError,
            ValidationError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            series_section = None
            checks["series_computed"] = CHECK_FAIL
            errors.append(
                f"series computation failed during {phase_ctx}: "
                f"{_redact_host_paths(str(exc), resolved_root)}"
            )

    checks["no_symlink_parent"] = (
        CHECK_FAIL
        if saw_symlink_parent
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )
    checks["strict_regular_file"] = (
        CHECK_FAIL
        if saw_unsafe_file_io
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )

    unsafe_io = bool(saw_unsafe_file_io or saw_symlink_parent or saw_unsafe_discovery)
    redacted_errors = [_redact_host_paths(msg, resolved_root) for msg in errors]
    bounded_errors, truncated = cli_hygiene.dedupe_and_bound_errors_with_flag(redacted_errors)
    errors_truncated = bool(truncated or upstream_errors_truncated)
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[k] == CHECK_PASS for k in SERIES_CHECK_KEYS)
        and series_section is not None
    )

    report: dict[str, Any] = {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "bundles": bundles_meta,
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": errors_truncated,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "notes": list(NOTES),
        "options": {
            "check_generator_sha256": check_generator_sha256,
            "handoffs_source_count": len(sources_list),
            "replay": replay,
        },
        "repo_root": {
            "anchored": resolved_root == REPO_ROOT.resolve(),
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_SERIES,
        "series": series_section,
        "summary": summary,
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }
    if _contains_float(report):
        raise RuntimeError("internal error: series report contained a float value")
    return report


# ---------------------------------------------------------------------------
# Self-verification gate (`check`)
# ---------------------------------------------------------------------------


def _check_series_reversal_pair(
    fwd: dict[str, Any], rev: dict[str, Any], label: str
) -> list[str]:
    errs: list[str] = []
    if not fwd.get("valid") or not rev.get("valid"):
        return [f"{label}: series pair was not valid"]
    n_steps = fwd["summary"]["step_count"]
    if rev["summary"]["step_count"] != n_steps:
        return [f"{label}: step count mismatch"]

    fs, rs = fwd["summary"], rev["summary"]
    if fs["all_identical"] != rs["all_identical"]:
        errs.append(f"{label}: all_identical mismatch")
    if (
        fs["total_step_regressions"] != rs["total_step_improvements"]
        or fs["total_step_improvements"] != rs["total_step_regressions"]
    ):
        errs.append(f"{label}: total step regression/improvement counts did not swap")
    if (
        fs["net_regression_count"] != rs["net_improvement_count"]
        or fs["net_improvement_count"] != rs["net_regression_count"]
    ):
        errs.append(f"{label}: net regression/improvement counts did not swap")
    if (
        fs["boolean_step_regression_count"] != rs["boolean_step_improvement_count"]
        or fs["boolean_step_improvement_count"] != rs["boolean_step_regression_count"]
    ):
        errs.append(f"{label}: boolean step regression/improvement counts did not swap")
    if (
        fs["boolean_net_regression_count"] != rs["boolean_net_improvement_count"]
        or fs["boolean_net_improvement_count"] != rs["boolean_net_regression_count"]
    ):
        errs.append(f"{label}: boolean net regression/improvement counts did not swap")
    if fs["non_monotonic_metric_count"] != rs["non_monotonic_metric_count"]:
        errs.append(f"{label}: non_monotonic_metric_count mismatch")
    if fs["non_monotonic_boolean_metric_count"] != rs["non_monotonic_boolean_metric_count"]:
        errs.append(f"{label}: non_monotonic_boolean_metric_count mismatch")

    fser, rser = fwd["series"], rev["series"]
    traj_swap = {
        "constant": "constant",
        "strictly_improving": "strictly_regressing",
        "strictly_regressing": "strictly_improving",
        "monotonically_non_worsening": "monotonically_non_improving",
        "monotonically_non_improving": "monotonically_non_worsening",
        "non_monotonic": "non_monotonic",
        "partial_presence": "partial_presence",
    }
    ft_swap = {
        "feasible -> infeasible": "infeasible -> feasible",
        "infeasible -> feasible": "feasible -> infeasible",
    }

    if len(fser["metric_series"]) != len(rser["metric_series"]):
        errs.append(f"{label}: metric_series length mismatch")
    else:
        for fm, rm in zip(fser["metric_series"], rser["metric_series"]):
            if (fm["schema"], fm["scope"], fm["metric"]) != (
                rm["schema"],
                rm["scope"],
                rm["metric"],
            ):
                errs.append(f"{label}: metric_series key ordering mismatch")
                break
            if fm["present"] != list(reversed(rm["present"])):
                errs.append(f"{label}: present reversal failed for {fm['metric']}")
            if fm["values"] != list(reversed(rm["values"])):
                errs.append(f"{label}: values reversal failed for {fm['metric']}")
            if fm["step_deltas"] != [
                (-d if d is not None else None) for d in reversed(rm["step_deltas"])
            ]:
                errs.append(f"{label}: step_deltas negation failed for {fm['metric']}")
            if (fm["net_delta"] is None) != (rm["net_delta"] is None) or (
                fm["net_delta"] is not None and fm["net_delta"] != -rm["net_delta"]
            ):
                errs.append(f"{label}: net_delta negation failed for {fm['metric']}")
            if (
                fm["improving_steps"] != rm["regressing_steps"]
                or fm["regressing_steps"] != rm["improving_steps"]
            ):
                errs.append(f"{label}: improving/regressing step swap failed for {fm['metric']}")
            if fm["trajectory"] != traj_swap.get(rm["trajectory"]):
                errs.append(
                    f"{label}: trajectory swap failed for {fm['metric']} "
                    f"({fm['trajectory']} vs {rm['trajectory']})"
                )
            f_fts = fm["feasibility_transitions"]
            r_fts = rm["feasibility_transitions"]
            if len(f_fts) != len(r_fts):
                errs.append(f"{label}: feasibility_transitions length mismatch for {fm['metric']}")
            else:
                for fx, rx in zip(f_fts, reversed(r_fts)):
                    if (
                        fx["step_index"] != n_steps - 1 - rx["step_index"]
                        or fx["from_label"] != rx["to_label"]
                        or fx["to_label"] != rx["from_label"]
                        or fx["before"] != rx["after"]
                        or fx["after"] != rx["before"]
                        or fx["transition"] != ft_swap.get(rx["transition"])
                    ):
                        errs.append(
                            f"{label}: feasibility_transitions reversal failed for {fm['metric']}"
                        )
                        break

    f_nm = fser["non_monotonic_metrics"]
    r_nm = rser["non_monotonic_metrics"]
    if len(f_nm) != len(r_nm):
        errs.append(f"{label}: non_monotonic_metrics length mismatch")
    else:
        for fx, rx in zip(f_nm, r_nm):
            if (fx["schema"], fx["scope"], fx["metric"]) != (
                rx["schema"],
                rx["scope"],
                rx["metric"],
            ):
                errs.append(f"{label}: non_monotonic_metrics key ordering mismatch")
                break
            if (
                fx["kind"] != rx["kind"]
                or fx["direction"] != rx["direction"]
                or fx["present"] != list(reversed(rx["present"]))
                or fx["values"] != list(reversed(rx["values"]))
                or fx["step_deltas"]
                != [(-d if d is not None else None) for d in reversed(rx["step_deltas"])]
                or (fx["net_delta"] is None) != (rx["net_delta"] is None)
                or (fx["net_delta"] is not None and fx["net_delta"] != -rx["net_delta"])
                or fx["improving_steps"] != rx["regressing_steps"]
                or fx["regressing_steps"] != rx["improving_steps"]
                or fx["null_transition_steps"] != rx["null_transition_steps"]
                or fx["round_trip_zero_net"] != rx["round_trip_zero_net"]
            ):
                errs.append(
                    f"{label}: non_monotonic_metrics reversal failed for {fx['metric']}"
                )
                break

    f_bcs = fser["boolean_cell_summary"]
    r_bcs = rser["boolean_cell_summary"]
    if (
        f_bcs["tracked_cell_count"] != r_bcs["tracked_cell_count"]
        or f_bcs["step_regression_count"] != r_bcs["step_improvement_count"]
        or f_bcs["step_improvement_count"] != r_bcs["step_regression_count"]
        or f_bcs["net_regression_count"] != r_bcs["net_improvement_count"]
        or f_bcs["net_improvement_count"] != r_bcs["net_regression_count"]
    ):
        errs.append(f"{label}: boolean_cell_summary counts reversal mismatch")

    f_bnm = f_bcs["non_monotonic_boolean_metrics"]
    r_bnm = r_bcs["non_monotonic_boolean_metrics"]
    if len(f_bnm) != len(r_bnm):
        errs.append(f"{label}: non_monotonic_boolean_metrics length mismatch")
    else:
        for fx, rx in zip(f_bnm, r_bnm):
            if (
                (fx["schema"], fx["scope"], fx["metric"])
                != (rx["schema"], rx["scope"], rx["metric"])
                or fx["kind"] != rx["kind"]
                or fx["direction"] != rx["direction"]
                or fx["present"] != list(reversed(rx["present"]))
                or fx["values"] != list(reversed(rx["values"]))
                or fx["improving_steps"] != rx["regressing_steps"]
                or fx["regressing_steps"] != rx["improving_steps"]
                or fx["unchanged_steps"] != rx["unchanged_steps"]
                or fx["null_transition_steps"] != rx["null_transition_steps"]
                or fx["round_trip_zero_net"] != rx["round_trip_zero_net"]
            ):
                errs.append(f"{label}: non_monotonic_boolean_metrics reversal failed")
                break

    for drift_key in ("lineage_change_steps", "schema_churn_steps", "generator_drift_steps"):
        expected_rev = sorted((n_steps - 1 - i) for i in fser["campaign_drift"][drift_key])
        if rser["campaign_drift"][drift_key] != expected_rev:
            errs.append(f"{label}: campaign_drift.{drift_key} reversal mismatch")

    return errs


def _check_pair_parity_vs_diff(
    pair_entry: dict[str, Any],
    before_dir: Path,
    after_dir: Path,
    *,
    replay: bool,
    check_generator_sha256: bool,
    repo_root: Path,
    label: str,
) -> list[str]:
    direct = artifact_bundle_diff.diff_bundles(
        before_dir=before_dir,
        after_dir=after_dir,
        replay=replay,
        check_generator_sha256=check_generator_sha256,
        repo_root=repo_root,
    )
    if not direct.get("valid") or direct.get("diff") is None:
        return [f"{label}: reference artifact_bundle_diff failed"]
    dd = direct["diff"]
    errs: list[str] = []
    if pair_entry["summary"] != direct["summary"]:
        errs.append(f"{label}: summary parity mismatch vs artifact_bundle_diff")
    for field in (
        "identical",
        "regressions",
        "improvements",
        "handoffs_lineage_diff",
        "schema_inventory",
        "generator_drift",
    ):
        if pair_entry[field] != dd[field]:
            errs.append(f"{label}: {field} parity mismatch vs artifact_bundle_diff")
    return errs


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run deterministic self-verification across pins, parity, telescoping, antisymmetry, and adversarial cases."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {k: CHECK_NOT_EVALUATED for k in SELF_CHECK_KEYS}
    errors: list[str] = []

    saw_unsafe_file_io = False
    saw_symlink_parent = False
    evaluated_any_read = False

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    evaluated_any_read = True
    if gen_sha is None:
        saw_unsafe_file_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Verify all 7 pinned files via strict_inputs.
    pins_verified = 0
    pin_failures = 0
    loaded_shas: dict[str, str] = {}
    for rel_path, expected_bytes, expected_sha in PINNED_CHECK_FILES:
        evaluated_any_read = True
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            pin_failures += 1
            errors.append(
                f"pinned file {rel_path}: {_redact_host_paths(exc.reason, resolved_root)}"
            )
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_FILE_KINDS:
                saw_unsafe_file_io = True
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if len(raw) != expected_bytes or actual_sha != expected_sha:
            pin_failures += 1
            errors.append(
                f"pinned file drift in {rel_path}: expected {expected_bytes}B ({expected_sha[:12]}), "
                f"got {len(raw)}B ({actual_sha[:12]})"
            )
            continue
        if rel_path.endswith(".json"):
            try:
                parsed = strict_inputs.parse_strict_json(
                    raw, rel_path, max_bytes=audit.MAX_LOG_BYTES
                )
                audit.validate_document(parsed)
            except (strict_inputs.StrictInputError, KeyError, TypeError, ValueError) as exc:
                pin_failures += 1
                errors.append(f"pinned fixture {rel_path}: {exc}")
                continue
        loaded_shas[rel_path] = actual_sha
        pins_verified += 1

    checks["pinned_inputs"] = CHECK_PASS if pin_failures == 0 else CHECK_FAIL

    parity_telescoping_ok = False
    non_monotonic_replay_ok = False
    determinism_hygiene_ok = False
    adversarial_passed = 0
    adversarial_total = 4

    needed = ("handoffs.json", "handoffs-with-dependencies.json")
    if pin_failures == 0 and all(k in loaded_shas for k in needed):
        base_path = resolved_root / "handoffs.json"
        dep_path = resolved_root / "handoffs-with-dependencies.json"

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b_base = tmp / "b-base"
            b_g0 = tmp / "b-g0"
            b_g1 = tmp / "b-g1"
            b_g2 = tmp / "b-g2"
            b_g3 = tmp / "b-g3"

            export_ok = True
            try:
                artifact_bundle_export.export_bundle(
                    handoffs_path=base_path,
                    out_dir=b_base,
                    as_of=55,
                    compare_from=46,
                    shifts=[("shift-01", 55, 75)],
                    triage_policy=review_triage.POLICY_ROOT_CAUSE_FIRST,
                    triage_review_minutes=10,
                    envelope_shift_starts=[55],
                    envelope_shift_durations=[20, 30],
                    envelope_review_minutes=[10],
                    envelope_sla_max_wait=20,
                    include_handoffs=True,
                    repo_root=resolved_root,
                )
                for bdir, shifts, env_starts, env_durs in (
                    (b_g0, [("shift-01", 40, 50)], [40], [10, 15]),
                    (b_g1, [("shift-01", 40, 60)], [40], [10, 20]),
                    (b_g2, [("shift-01", 55, 75)], [55], [20, 30]),
                    (b_g3, [("shift-01", 55, 85)], [55], [20, 30]),
                ):
                    artifact_bundle_export.export_bundle(
                        handoffs_path=dep_path,
                        out_dir=bdir,
                        baseline_path=base_path,
                        as_of=55,
                        compare_from=46,
                        shifts=shifts,
                        triage_policy=review_triage.POLICY_ROOT_CAUSE_FIRST,
                        triage_review_minutes=10,
                        envelope_shift_starts=env_starts,
                        envelope_shift_durations=env_durs,
                        envelope_review_minutes=[10],
                        envelope_sla_max_wait=20,
                        decision_job_id="bw-016-restoration-photos",
                        decision="acknowledged_in_simulation",
                        decision_as_of=55,
                        include_handoffs=True,
                        repo_root=resolved_root,
                    )
            except (
                artifact_bundle_export.UnsafeIOError,
                artifact_bundle_export.UsageError,
                artifact_bundle_export.ValidationError,
                artifact_bundle_export.OutputLimitError,
            ) as exc:
                export_ok = False
                if isinstance(exc, artifact_bundle_export.UnsafeIOError):
                    saw_unsafe_file_io = True
                    if exc.kind in (
                        strict_inputs.KIND_SYMLINK_PARENT,
                        safe_outputs.KIND_SYMLINK_PARENT,
                    ):
                        saw_symlink_parent = True
                errors.append(
                    f"canonical bundle export failed: {_redact_host_paths(str(exc), resolved_root)}"
                )

            if export_ok:
                # 2. Identical 3-bundle + 4-bundle campaign: pairwise parity, telescoping & reversal antisymmetry.
                pt_errs: list[str] = []
                r_ident = analyze_series(
                    [b_g2, b_g2, b_g2],
                    replay=False,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                if not r_ident["valid"] or r_ident["series"] is None:
                    pt_errs.append("identical 3-bundle series failed verification")
                elif (
                    r_ident["summary"]["all_identical"] is not True
                    or r_ident["summary"]["total_step_regressions"] != 0
                    or r_ident["summary"]["total_step_improvements"] != 0
                    or r_ident["summary"]["non_monotonic_metric_count"] != 0
                    or r_ident["summary"]["telescoping_exact"] is not True
                    or any(
                        m["trajectory"] != "constant"
                        for m in r_ident["series"]["metric_series"]
                    )
                ):
                    pt_errs.append("identical 3-bundle series did not report constant zero-delta state")

                graham_entries = [("g0", b_g0), ("g1", b_g1), ("g2", b_g2), ("g3", b_g3)]
                r_graham_fwd = analyze_series(
                    graham_entries,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                r_graham_rev = analyze_series(
                    list(reversed(graham_entries)),
                    replay=False,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                if not r_graham_fwd["valid"] or r_graham_fwd["series"] is None:
                    pt_errs.append("4-bundle campaign series failed verification")
                else:
                    for i in range(len(graham_entries) - 1):
                        pt_errs.extend(
                            _check_pair_parity_vs_diff(
                                r_graham_fwd["series"]["steps"][i],
                                graham_entries[i][1],
                                graham_entries[i + 1][1],
                                replay=False,
                                check_generator_sha256=False,
                                repo_root=resolved_root,
                                label=f"campaign-step-{i}",
                            )
                        )
                    pt_errs.extend(
                        _check_pair_parity_vs_diff(
                            r_graham_fwd["series"]["net"],
                            graham_entries[0][1],
                            graham_entries[-1][1],
                            replay=False,
                            check_generator_sha256=False,
                            repo_root=resolved_root,
                            label="campaign-net",
                        )
                    )
                    ta = r_graham_fwd["series"]["telescoping_audit"]
                    if not ta["all_exact"] or ta["mismatch_count"] != 0 or ta["checked_metric_count"] <= 0:
                        pt_errs.append("4-bundle campaign telescoping audit failed")
                pt_errs.extend(_check_series_reversal_pair(r_graham_fwd, r_graham_rev, "campaign-4"))

                # Cross-handoffs frontier & boolean SLA oscillation reversal check
                cross_entries = [("base0", b_base), ("dep1", b_g2), ("base2", b_base)]
                r_cross_fwd = analyze_series(cross_entries, repo_root=resolved_root)
                r_cross_rev = analyze_series(list(reversed(cross_entries)), repo_root=resolved_root)
                pt_errs.extend(_check_series_reversal_pair(r_cross_fwd, r_cross_rev, "cross-3"))

                if pt_errs:
                    errors.extend(pt_errs)
                    checks["pairwise_parity_telescoping_and_antisymmetry"] = CHECK_FAIL
                else:
                    parity_telescoping_ok = True
                    checks["pairwise_parity_telescoping_and_antisymmetry"] = CHECK_PASS

                # 3. Non-monotonic / Graham-oscillation detection + replay + exit-code gate discrimination.
                nm_errs: list[str] = []
                if not r_graham_fwd["valid"] or r_graham_fwd["series"] is None:
                    nm_errs.append("Graham-oscillation campaign failed replay/provenance verification")
                else:
                    for bm in r_graham_fwd["bundles"]:
                        if (
                            bm["checks"]["deterministic_replay"] != CHECK_PASS
                            or bm["checks"]["generator_provenance"] != CHECK_PASS
                        ):
                            nm_errs.append(
                                f"replay/generator provenance did not pass on bundle {bm['label']}"
                            )
                    if r_graham_fwd["summary"]["non_monotonic_metric_count"] <= 0:
                        nm_errs.append("Graham-oscillation campaign reported 0 non-monotonic metrics")

                # Regression-then-recovery round-trip exit code discrimination:
                # --fail-on-step-regression -> 1, --fail-on-net-regression -> 0, both off -> 0
                r_rt = analyze_series(
                    [("start", b_g3), ("dip", b_g2), ("recovered", b_g3)],
                    repo_root=resolved_root,
                )
                if not r_rt["valid"] or r_rt["series"] is None:
                    nm_errs.append("round-trip series failed verification")
                else:
                    rc_step = _compute_series_exit_code(
                        r_rt, fail_on_step_regression=True, fail_on_net_regression=False
                    )
                    rc_net = _compute_series_exit_code(
                        r_rt, fail_on_step_regression=False, fail_on_net_regression=True
                    )
                    rc_off = _compute_series_exit_code(
                        r_rt, fail_on_step_regression=False, fail_on_net_regression=False
                    )
                    if rc_step != 1 or rc_net != 0 or rc_off != 0:
                        nm_errs.append(
                            f"round-trip regression gate exit codes unexpected "
                            f"(step={rc_step}, net={rc_net}, off={rc_off})"
                        )

                if nm_errs:
                    errors.extend(nm_errs)
                    checks["non_monotonic_and_replay_gate"] = CHECK_FAIL
                else:
                    non_monotonic_replay_ok = True
                    checks["non_monotonic_and_replay_gate"] = CHECK_PASS

                # 4. Four built-in adversarial rejections (exit 1, 2, 2, 2).
                adv_errs: list[str] = []

                # Adv 1: tampered mid-series bundle -> exit 1
                adv_tamper = tmp / "adv-tamper"
                shutil.copytree(b_g2, adv_tamper)
                rt_p = adv_tamper / "04-review-triage.json"
                rt_obj = json.loads(rt_p.read_text(encoding="utf-8"))
                rt_obj["summary"]["untriaged_persistent_count"] += 1
                rt_p.write_bytes(cli_hygiene.canonical_json_bytes(rt_obj))
                r_adv1 = analyze_series([b_g2, adv_tamper, b_g3], repo_root=resolved_root)
                if (
                    not r_adv1["valid"]
                    and not r_adv1["unsafe_io"]
                    and r_adv1["series"] is None
                    and _compute_series_exit_code(
                        r_adv1, fail_on_step_regression=False, fail_on_net_regression=False
                    )
                    == 1
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 1 failed: tampered mid-series bundle was not rejected with exit 1")

                # Adv 2: symlinked bundle dir -> exit 2
                adv_sym = tmp / "adv-sym-dir"
                os.symlink(b_g2, adv_sym, target_is_directory=True)
                r_adv2 = analyze_series([b_g2, adv_sym], repo_root=resolved_root)
                if (
                    not r_adv2["valid"]
                    and r_adv2["unsafe_io"]
                    and r_adv2["series"] is None
                    and _compute_series_exit_code(
                        r_adv2, fail_on_step_regression=False, fail_on_net_regression=False
                    )
                    == 2
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 2 failed: symlinked bundle dir was not rejected with exit 2")

                # Adv 3: --out overlapping an input bundle dir -> CLI exit 2 before reading inputs
                out_buf3 = io.StringIO()
                err_buf3 = io.StringIO()
                overlap_target = b_g3 / "series-overlap.json"
                with contextlib.redirect_stdout(out_buf3), contextlib.redirect_stderr(err_buf3):
                    rc_adv3 = main(
                        [
                            "analyze",
                            str(b_g2),
                            str(b_g3),
                            "--out",
                            str(overlap_target),
                            "--repo-root",
                            str(resolved_root),
                        ]
                    )
                if (
                    rc_adv3 == 2
                    and "REPORT_WRITE_FAILED" in err_buf3.getvalue()
                    and out_buf3.getvalue() == ""
                    and not overlap_target.exists()
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append(
                        f"adversarial 3 failed: overlapping --out rejection unexpected (rc={rc_adv3})"
                    )

                # Adv 4: duplicate labels & out-of-range bundle counts (<2, >16) -> exit 2
                out_buf4a, err_buf4a = io.StringIO(), io.StringIO()
                out_buf4b, err_buf4b = io.StringIO(), io.StringIO()
                out_buf4c, err_buf4c = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_buf4a), contextlib.redirect_stderr(err_buf4a):
                    rc_4a = main(
                        [
                            "analyze",
                            "--bundle",
                            f"dup={b_g2}",
                            "--bundle",
                            f"dup={b_g3}",
                            "--repo-root",
                            str(resolved_root),
                        ]
                    )
                with contextlib.redirect_stdout(out_buf4b), contextlib.redirect_stderr(err_buf4b):
                    rc_4b = main(["analyze", str(b_g2), "--repo-root", str(resolved_root)])
                with contextlib.redirect_stdout(out_buf4c), contextlib.redirect_stderr(err_buf4c):
                    rc_4c = main(
                        ["analyze"]
                        + [str(b_g2)] * (MAX_SERIES_BUNDLES + 1)
                        + ["--repo-root", str(resolved_root)]
                    )
                if (
                    rc_4a == 2
                    and rc_4b == 2
                    and rc_4c == 2
                    and out_buf4a.getvalue() == ""
                    and out_buf4b.getvalue() == ""
                    and out_buf4c.getvalue() == ""
                    and "USAGE_ERROR" in err_buf4a.getvalue()
                    and "USAGE_ERROR" in err_buf4b.getvalue()
                    and "USAGE_ERROR" in err_buf4c.getvalue()
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append(
                        f"adversarial 4 failed: usage bounds rejection unexpected "
                        f"(dup={rc_4a}, lt2={rc_4b}, gt16={rc_4c})"
                    )

                if adv_errs:
                    errors.extend(adv_errs)
                    checks["adversarial_rejections"] = CHECK_FAIL
                else:
                    checks["adversarial_rejections"] = CHECK_PASS

                # 5. Determinism, float-free, host-path & privacy hygiene, and fail-closed flags.
                dh_errs: list[str] = []
                r_det_1 = analyze_series(
                    [("g2", b_g2), ("g3", b_g3)],
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                r_det_2 = analyze_series(
                    [("g2", b_g2), ("g3", b_g3)],
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                for non_adv_rep in (
                    r_ident,
                    r_graham_fwd,
                    r_graham_rev,
                    r_cross_fwd,
                    r_cross_rev,
                    r_rt,
                    r_det_1,
                    r_det_2,
                ):
                    if non_adv_rep.get("unsafe_io") is True:
                        saw_unsafe_file_io = True
                    if non_adv_rep.get("checks", {}).get("no_symlink_parent") == CHECK_FAIL:
                        saw_symlink_parent = True

                if cli_hygiene.canonical_json_bytes(r_det_1) != cli_hygiene.canonical_json_bytes(
                    r_det_2
                ):
                    dh_errs.append("analyze_series output is non-deterministic across identical runs")

                for tag, rep in (
                    ("identical", r_ident),
                    ("campaign", r_graham_fwd),
                    ("cross", r_cross_fwd),
                ):
                    if _contains_float(rep):
                        dh_errs.append(f"{tag} series report contains a float")
                    raw_txt = cli_hygiene.canonical_json_bytes(rep).decode("utf-8")
                    leak = cli_hygiene.find_host_path_leak(raw_txt)
                    if leak is not None:
                        dh_errs.append(f"{tag} series report leaked {leak}")
                    priv = cli_hygiene.find_forbidden_privacy_keys(rep)
                    if priv:
                        dh_errs.append(f"{tag} series report contained privacy key {priv[0]}")
                    for flag, expected in FAIL_CLOSED_FLAGS.items():
                        if rep.get(flag) is not expected:
                            dh_errs.append(f"{tag} series report violated fail-closed flag {flag!r}")
                    if (
                        rep.get("authorizes") != []
                        or rep.get("bg_gates_status") != "BG-001..015 UNRESOLVED"
                    ):
                        dh_errs.append(f"{tag} series report violated non-authorization boundary")

                if dh_errs:
                    errors.extend(dh_errs)
                    checks["determinism_and_hygiene"] = CHECK_FAIL
                else:
                    determinism_hygiene_ok = True
                    checks["determinism_and_hygiene"] = CHECK_PASS
            else:
                checks["pairwise_parity_telescoping_and_antisymmetry"] = CHECK_FAIL
                checks["non_monotonic_and_replay_gate"] = CHECK_FAIL
                checks["adversarial_rejections"] = CHECK_FAIL
                checks["determinism_and_hygiene"] = CHECK_FAIL

    checks["no_symlink_parent"] = (
        CHECK_FAIL
        if saw_symlink_parent
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )
    checks["strict_regular_file"] = (
        CHECK_FAIL
        if saw_unsafe_file_io
        else (CHECK_PASS if evaluated_any_read else CHECK_NOT_EVALUATED)
    )

    unsafe_io = bool(saw_unsafe_file_io or saw_symlink_parent)
    redacted_errors = [_redact_host_paths(msg, resolved_root) for msg in errors]
    bounded_errors, truncated = cli_hygiene.dedupe_and_bound_errors_with_flag(redacted_errors)
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[k] == CHECK_PASS for k in SELF_CHECK_KEYS)
    )

    report = {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": truncated,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "notes": list(NOTES),
        "python_version": platform.python_version(),
        "repo_root": {
            "anchored": anchored,
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_CHECK,
        "summary": {
            "adversarial_passed_count": adversarial_passed,
            "adversarial_total_count": adversarial_total,
            "determinism_and_hygiene_ok": determinism_hygiene_ok,
            "max_series_bundles": MAX_SERIES_BUNDLES,
            "min_series_bundles": MIN_SERIES_BUNDLES,
            "non_monotonic_and_replay_gate_ok": non_monotonic_replay_ok,
            "pairwise_parity_telescoping_and_antisymmetry_ok": parity_telescoping_ok,
            "pin_count": len(PINNED_CHECK_FILES),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
            "supported_schema_count": len(SUPPORTED_ARTIFACT_SCHEMAS),
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }
    if _contains_float(report):
        raise RuntimeError("internal error: check report contained a float value")
    return report


# ---------------------------------------------------------------------------
# CLI presentation, --out overlap preflight & entrypoints
# ---------------------------------------------------------------------------


def _compute_series_exit_code(
    report: dict[str, Any],
    *,
    fail_on_step_regression: bool,
    fail_on_net_regression: bool,
) -> int:
    if report["unsafe_io"]:
        return 2
    if not report["valid"]:
        return 1
    if fail_on_step_regression and report["summary"]["total_step_regressions"] > 0:
        return 1
    if fail_on_net_regression and report["summary"]["net_regression_count"] > 0:
        return 1
    return 0


def _emit_series_summary(
    report: dict[str, Any],
    *,
    fail_on_step_regression: bool,
    fail_on_net_regression: bool,
) -> None:
    rc = _compute_series_exit_code(
        report,
        fail_on_step_regression=fail_on_step_regression,
        fail_on_net_regression=fail_on_net_regression,
    )
    if report["unsafe_io"]:
        status = "UNSAFE_IO"
    elif not report["valid"]:
        status = "FAIL"
    elif rc == 1:
        status = "REGRESSION"
    else:
        status = "OK"
    stream = sys.stdout if rc == 0 else sys.stderr
    s = report["summary"]
    reg_suffix = ""
    if status == "REGRESSION" and report.get("series") is not None:
        reg_pairs = [
            f"{st['from_label']}->{st['to_label']}"
            for st in report["series"]["steps"]
            if st["summary"]["regression_count"] > 0
        ]
        if reg_pairs:
            reg_suffix = f" | regressing_steps={','.join(reg_pairs)}"
    print(
        f"{status}: artifact-bundle-series | bundles={s['bundle_count']} "
        f"| steps={s['step_count']} | all_identical={s['all_identical']} "
        f"| step_regressions={s['total_step_regressions']} "
        f"| step_improvements={s['total_step_improvements']} "
        f"| net_regressions={s['net_regression_count']} "
        f"| net_improvements={s['net_improvement_count']} "
        f"| non_monotonic={s['non_monotonic_metric_count']} "
        f"| non_monotonic_bool={s['non_monotonic_boolean_metric_count']} "
        f"| telescoping_exact={s['telescoping_exact']}{reg_suffix}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {_sanitize_terminal_text(str(err))}", file=sys.stderr)


def _emit_check_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    stream = sys.stdout if report["valid"] else sys.stderr
    s = report["summary"]
    c = report["checks"]
    print(
        f"{status}: artifact-bundle-series check | pins={s['pin_verified_count']}/{s['pin_count']} "
        f"| parity_telescoping_antisym={c['pairwise_parity_telescoping_and_antisymmetry']} "
        f"| non_monotonic_replay={c['non_monotonic_and_replay_gate']} "
        f"| adversarial={s['adversarial_passed_count']}/{s['adversarial_total_count']} "
        f"| determinism_hygiene={c['determinism_and_hygiene']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {_sanitize_terminal_text(str(err))}", file=sys.stderr)


def _validate_out_outside_inputs(
    coerced_out: Path,
    bundle_entries: Sequence[tuple[str, Path | str]],
    handoffs_sources: Sequence[Path | str] = (),
) -> None:
    """Refuse --out paths overlapping ANY input bundle directory or --handoffs-source file."""
    targets: list[tuple[str, Path | str]] = [
        (f"bundle {label!r}", raw_dir) for label, raw_dir in bundle_entries
    ]
    for idx, raw_src in enumerate(handoffs_sources):
        targets.append((f"--handoffs-source[{idx}]", raw_src))

    for target_desc, raw_target in targets:
        if isinstance(raw_target, (str, os.PathLike)):
            try:
                raw_s = os.fspath(raw_target)
            except TypeError:
                raw_s = ""
            # Preserve Windows drive-root trailing slash (e.g., C:/) so rstrip('/') cannot turn it into relative C:.
            if os.sep == "\\" and isinstance(raw_s, str) and _WIN_DRIVE_ROOT_RE.fullmatch(raw_s):
                drive_root = Path(raw_s[:2] + "/")
                out_candidates = _abd_collect_lexical_and_resolved_paths(os.fspath(coerced_out))
                if not out_candidates:
                    raise safe_outputs.SafeOutputError(
                        coerced_out,
                        "artifact bundle series report --out path could not be resolved",
                        safe_outputs.KIND_INVALID_PATH,
                    )
                for cand_out in out_candidates:
                    if cand_out.drive.lower() == drive_root.drive.lower():
                        raise safe_outputs.SafeOutputError(
                            coerced_out,
                            f"artifact bundle series report --out must lie strictly outside {target_desc} "
                            f"so read-only inputs are never modified",
                            safe_outputs.KIND_INVALID_PATH,
                        )
                continue
        try:
            _abd_validate_out_outside_one(coerced_out, raw_target)
        except safe_outputs.SafeOutputError as exc:
            raise safe_outputs.SafeOutputError(
                coerced_out,
                f"artifact bundle series report --out must lie strictly outside {target_desc} "
                f"so read-only inputs are never modified",
                exc.kind,
            ) from exc


def _cmd_analyze(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        max_out_bytes = _validate_max_output_bytes(args.max_output_bytes)
        bundle_entries = _parse_cli_bundles(args.bundle or [], args.bundle_dirs or [])
        handoffs_sources = list(args.handoffs_source or [])
        if len(handoffs_sources) > MAX_HANDOFFS_SOURCES:
            raise UsageError(
                f"--handoffs-source exceeds maximum count ({MAX_HANDOFFS_SOURCES})"
            )
    except UsageError as exc:
        print(
            f"USAGE_ERROR: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            coerced_out = safe_outputs.preflight_exclusive_target(
                args.out, label="artifact bundle series report"
            )
            _validate_out_outside_inputs(coerced_out, bundle_entries, handoffs_sources)
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
                file=sys.stderr,
            )
            return 2

    try:
        report = analyze_series(
            bundle_entries,
            handoffs_sources=handoffs_sources if handoffs_sources else None,
            replay=bool(args.replay),
            check_generator_sha256=bool(args.check_generator_sha256),
            repo_root=repo_root,
        )
    except UsageError as exc:
        print(
            f"USAGE_ERROR: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
            file=sys.stderr,
        )
        return 2

    payload = cli_hygiene.canonical_json_bytes(report)
    try:
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=max_out_bytes,
            label="artifact bundle series report",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                payload,
                max_bytes=max_out_bytes,
                label="artifact bundle series report",
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
                file=sys.stderr,
            )
            return 2

    fail_step = bool(args.fail_on_step_regression)
    fail_net = bool(args.fail_on_net_regression)
    if args.json:
        sys.stdout.write(payload.decode("utf-8"))
    else:
        _emit_series_summary(
            report,
            fail_on_step_regression=fail_step,
            fail_on_net_regression=fail_net,
        )

    return _compute_series_exit_code(
        report,
        fail_on_step_regression=fail_step,
        fail_on_net_regression=fail_net,
    )


def _cmd_check(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
    except UsageError as exc:
        print(
            f"USAGE_ERROR: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.preflight_atomic_target(
                args.out,
                label="artifact bundle series check report",
                create_parents=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
                file=sys.stderr,
            )
            return 2

    try:
        report = evaluate_check(repo_root)
    except UsageError as exc:
        print(
            f"USAGE_ERROR: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
            file=sys.stderr,
        )
        return 2

    payload = cli_hygiene.canonical_json_bytes(report)
    try:
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=MAX_CHECK_OUTPUT_BYTES,
            label="artifact bundle series check report",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_CHECK_OUTPUT_BYTES,
                label="artifact bundle series check report",
                create_parents=True,
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_sanitize_terminal_text(_redact_host_paths(str(exc), repo_root))}",
                file=sys.stderr,
            )
            return 2

    if args.json:
        sys.stdout.write(payload.decode("utf-8"))
    else:
        _emit_check_summary(report)

    if report["valid"]:
        return 0
    return 2 if report["unsafe_io"] else 1


class _RedactingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass redacting host paths from CLI usage errors."""

    def error(self, message: str) -> None:  # type: ignore[override]
        super().error(_sanitize_terminal_text(_redact_host_paths(message, REPO_ROOT)))


def build_parser() -> argparse.ArgumentParser:
    parser = _RedactingArgumentParser(description=__doc__)
    sub = parser.add_subparsers(
        dest="command", required=True, parser_class=_RedactingArgumentParser
    )

    p_ana = sub.add_parser(
        "analyze",
        help="Strictly verify once per bundle (O(N)) and analyze a 2..16 bundle campaign series.",
    )
    p_ana.add_argument(
        "--bundle",
        action="append",
        default=[],
        metavar="LABEL=DIR",
        help=(
            "Repeatable labeled bundle directory (2..16 total; unique label matching "
            "^[A-Za-z0-9._-]{1,48}$, excluding '.' and '..'). Mutually exclusive with "
            "positional DIR arguments."
        ),
    )
    p_ana.add_argument(
        "bundle_dirs",
        nargs="*",
        metavar="DIR",
        help=(
            "Ordered positional bundle directories (2..16 total; auto-labeled b00, b01, ...). "
            "Mutually exclusive with --bundle."
        ),
    )
    p_ana.add_argument(
        "--handoffs-source",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Repeatable external synthetic-aerial-handoffs/1 regular JSON file (indexed by "
            "SHA-256) supplying primary/baseline/candidate handoffs for bundles exported "
            "without --include-handoffs."
        ),
    )
    p_ana.add_argument(
        "--replay",
        action="store_true",
        help=(
            "Re-run unmodified Python analytical engines once per bundle before series analysis "
            "(requires bundles exported with --include-handoffs or matching --handoffs-source PATH)."
        ),
    )
    p_ana.add_argument(
        "--check-generator-sha256",
        action="store_true",
        help="Verify generator.sha256 against allowlisted scripts under --repo-root for every bundle.",
    )
    p_ana.add_argument(
        "--fail-on-step-regression",
        action="store_true",
        help="Exit 1 when any adjacent step records bookkeeping regressions (total_step_regressions > 0).",
    )
    p_ana.add_argument(
        "--fail-on-net-regression",
        action="store_true",
        help="Exit 1 when the net B_0 -> B_{N-1} transition records regressions (net_regression_count > 0).",
    )
    p_ana.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (default: directory containing artifact_bundle_series.py).",
    )
    p_ana.add_argument(
        "--max-output-bytes",
        type=int,
        default=MAX_SERIES_OUTPUT_BYTES,
        help=(
            f"Maximum serialized JSON output size in bytes (1..{HARD_MAX_OUTPUT_BYTES}; "
            f"default: {MAX_SERIES_OUTPUT_BYTES})."
        ),
    )
    p_ana.add_argument(
        "--out",
        default=None,
        help="Optional brand-new regular file path to write canonical JSON series report (refuses existing files/symlinks).",
    )
    p_ana.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON series report to stdout instead of concise text summary.",
    )
    p_ana.set_defaults(func=_cmd_analyze)

    p_chk = sub.add_parser(
        "check",
        help="Run self-verification across 7 pins, pairwise parity, telescoping, reversal antisymmetry, non-monotonic/replay gate, and adversarial rejections.",
    )
    p_chk.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (default: directory containing artifact_bundle_series.py).",
    )
    p_chk.add_argument(
        "--out",
        default=None,
        help="Optional path to atomically write deterministic JSON check report.",
    )
    p_chk.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON check report to stdout instead of concise text summary.",
    )
    p_chk.set_defaults(func=_cmd_check)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
