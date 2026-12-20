#!/usr/bin/env python3
"""Additive offline self-verifying multi-artifact bundle exporter.

Pure Python standard library (Python 3.9-3.13 compatible). Exports a complete,
lineage-consistent bundle of synthetic analytical JSON reports produced by
unmodified repository engines into a verified empty or brand-new regular output
directory, and automatically self-verifies the written bundle via unmodified
:mod:`artifact_bundle_verify` (``--replay --check-generator-sha256``) before
succeeding:

1. ``01-strict-audit.json`` (``synthetic-aerial-strict-audit/1``)
2. ``02-queue-lifecycle.json`` (``synthetic-aerial-queue-lifecycle/1``)
3. ``03-review-decision.json`` (``synthetic-aerial-review-decision/1``, optional)
4. ``04-review-triage.json`` (``synthetic-aerial-review-triage/1``)
5. ``05-lifecycle-comparison.json`` (``synthetic-aerial-lifecycle-comparison/1``, optional)
6. ``06-staffing-envelope.json`` (``synthetic-aerial-staffing-envelope/1``)
7. Optional exact raw ``synthetic-aerial-handoffs/1`` copies (``--include-handoffs``)

Zero-edit drop-in contract: this module NEVER writes its
``synthetic-aerial-artifact-bundle-export/1`` summary receipt inside
``--out-dir`` (emitting it only to stdout ``--json`` and/or a separate
``--receipt-out`` path verified strictly outside ``--out-dir``). All files
written into ``--out-dir`` (analytical reports plus any optional
``--include-handoffs`` copies) drop directly into unmodified Explorer v6
Section 10 (``docs/index.html``) with ``VALID`` and 5-of-5 checks ``PASS``,
while unmodified ``artifact_bundle_verify.py verify`` takes the ``0*.json``
analytical reports as positional arguments together with any copied handoff
JSON via ``--handoffs`` / ``--baseline`` / ``--candidate``.

Leaves all 83 frozen files (82 immutable files + ``strict_inputs.py``), the
65/65 JSON inventory, ``docs/index.html``, and all existing analytical and
verifier modules byte-identical.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.

Usage:
    python3 -B artifact_bundle_export.py export handoffs-with-dependencies.json --out-dir /tmp/bundle --include-handoffs
    python3 -B artifact_bundle_export.py check
    python3 -B artifact_bundle_export.py check --json --out /tmp/artifact-bundle-export-check.json
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import stat
import sys
import tempfile
from typing import Any, Sequence

import artifact_bundle_verify
import audit
import cli_hygiene
import queue_lifecycle
import review_decision
import review_triage
import safe_outputs
import staffing_envelope
import strict_inputs

SCHEMA_EXPORT = "synthetic-aerial-artifact-bundle-export/1"
SCHEMA_CHECK = "synthetic-aerial-artifact-bundle-export-check/1"
GENERATOR_NAME = "artifact_bundle_export.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

MAX_ARTIFACT_BYTES = artifact_bundle_verify.MAX_ARTIFACT_BYTES
MAX_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_EXPORT_RECEIPT_BYTES = 262_144
MAX_CHECK_OUTPUT_BYTES = 262_144
MAX_FILENAME_UTF8_BYTES = 255

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"

SELF_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "pinned_inputs",
    "canonical_bundle_export_and_verify",
    "adversarial_unsafe_output_rejection",
    "determinism",
    "fail_closed_and_hygiene",
)

FILE_STRICT_AUDIT = "01-strict-audit.json"
FILE_QUEUE_LIFECYCLE = "02-queue-lifecycle.json"
FILE_REVIEW_DECISION = "03-review-decision.json"
FILE_REVIEW_TRIAGE = "04-review-triage.json"
FILE_LIFECYCLE_COMPARISON = "05-lifecycle-comparison.json"
FILE_STAFFING_ENVELOPE = "06-staffing-envelope.json"

RESERVED_REPORT_FILENAMES: frozenset[str] = frozenset(
    {
        FILE_STRICT_AUDIT,
        FILE_QUEUE_LIFECYCLE,
        FILE_REVIEW_DECISION,
        FILE_REVIEW_TRIAGE,
        FILE_LIFECYCLE_COMPARISON,
        FILE_STAFFING_ENVELOPE,
    }
)
RESERVED_REPORT_FILENAMES_LOWER: frozenset[str] = frozenset(
    name.lower() for name in RESERVED_REPORT_FILENAMES
)

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)
PINNED_CHECK_FILES: tuple[tuple[str, int, str], ...] = artifact_bundle_verify.PINNED_CHECK_FILES
UNSAFE_FILE_KINDS: frozenset[str] = artifact_bundle_verify.UNSAFE_FILE_KINDS

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UINT_TOKEN_RE = re.compile(r"^(?:0|[1-9][0-9]{0,8})$")

NOTES: tuple[str, ...] = (
    "additive offline self-verifying multi-artifact bundle exporter built on unmodified repository engines",
    "never writes the export summary receipt inside --out-dir; all files in --out-dir drop directly into Explorer v6 Section 10, while artifact_bundle_verify.py takes analytical 0*.json reports positionally plus copied handoffs via --handoffs/--baseline/--candidate",
    "preflights --out-dir and optional --receipt-out before reading inputs and self-verifies every exported bundle with --replay --check-generator-sha256",
    "outputs are 100% float-free deterministic JSON; leaves all 83 frozen files, 65/65 JSON fixtures, and docs/index.html byte-identical",
    "synthetic offline bookkeeping only; BG-001..015 remain UNRESOLVED and human review remains required",
)


class UsageError(ValueError):
    """Raised when CLI options, flag pairings, bounds, or receipt paths are invalid."""


class UnsafeIOError(ValueError):
    """Raised when input or output filesystem I/O fails safety checks."""

    def __init__(self, reason: str, kind: str = strict_inputs.KIND_READ_ERROR) -> None:
        self.kind = kind
        super().__init__(reason)


class ValidationError(ValueError):
    """Raised when input content, SHA-256 pins, analytical invariants, or self-verification fail."""


class OutputLimitError(ValueError):
    """Raised when serialized bundle or receipt bytes exceed configured caps."""


def _is_int(value: Any) -> bool:
    return type(value) is int


def _validate_minute(value: Any, name: str) -> int:
    if not _is_int(value) or not 0 <= value <= audit.MAX_MINUTE:
        raise UsageError(f"{name} must be an integer minute from 0 to {audit.MAX_MINUTE}")
    return value


def _validate_int_range(value: Any, name: str, *, minimum: int, maximum: int) -> int:
    if not _is_int(value) or not minimum <= value <= maximum:
        raise UsageError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def _validate_sha256_hex(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise UsageError(f"{name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def _validate_unique_int_list(
    values: Any,
    name: str,
    *,
    minimum: int,
    maximum: int,
) -> list[int]:
    if isinstance(values, (str, bytes, bytearray, dict)) or not isinstance(values, Sequence):
        raise UsageError(f"{name} must be a non-empty sequence of integers")
    if not values:
        raise UsageError(f"{name} must contain at least one integer")
    cleaned: list[int] = []
    for item in values:
        cleaned.append(_validate_int_range(item, name, minimum=minimum, maximum=maximum))
    if len(set(cleaned)) != len(cleaned):
        raise UsageError(f"{name} must not contain duplicate values")
    return sorted(cleaned)


def _validate_policy_list(values: Any, name: str) -> list[str]:
    if isinstance(values, (str, bytes, bytearray, dict)) or not isinstance(values, Sequence):
        raise UsageError(f"{name} must be a non-empty sequence of policy names")
    if not values:
        raise UsageError(f"{name} must contain at least one policy")
    seen: set[str] = set()
    for item in values:
        if not isinstance(item, str) or item not in review_triage.POLICIES:
            raise UsageError(
                f"{name} contains unsupported policy {item!r}; "
                f"allowed: {', '.join(review_triage.POLICIES)}"
            )
        if item in seen:
            raise UsageError(f"{name} must not contain duplicate policy {item!r}")
        seen.add(item)
    return [p for p in review_triage.POLICIES if p in seen]


def _parse_csv_uints(raw: str, name: str, *, minimum: int, maximum: int) -> list[int]:
    if not isinstance(raw, str) or not raw.strip():
        raise UsageError(f"{name} must be a non-empty comma-separated list of integers")
    tokens = raw.split(",")
    parsed: list[int] = []
    for tok in tokens:
        stripped = tok.strip()
        if not _UINT_TOKEN_RE.fullmatch(stripped):
            raise UsageError(f"{name} contains invalid integer token {tok!r}")
        val = int(stripped)
        if not minimum <= val <= maximum:
            raise UsageError(f"{name} value {val} is outside {minimum}..{maximum}")
        parsed.append(val)
    if len(set(parsed)) != len(parsed):
        raise UsageError(f"{name} must not contain duplicate values")
    return sorted(parsed)


def _parse_csv_policies(raw: str, name: str) -> list[str]:
    if not isinstance(raw, str) or not raw.strip():
        raise UsageError(f"{name} must be a non-empty comma-separated list of policies")
    tokens = [tok.strip() for tok in raw.split(",")]
    return _validate_policy_list(tokens, name)


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_host_paths(text, repo_root, REPO_ROOT)


def _resolve_repo_root(value: Path | str | None) -> Path:
    return cli_hygiene.resolve_repo_root(value, default_root=REPO_ROOT, error_cls=UsageError)


def _generator_sha256_with_kind() -> tuple[str | None, str | None]:
    return cli_hygiene.generator_sha256_with_kind(MODULE_DIR / GENERATOR_NAME, label=GENERATOR_NAME)


def _contains_float(obj: Any) -> bool:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, float):
            return True
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return False


def _is_same_or_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _is_same_or_within_casefold(child: Path, parent: Path) -> bool:
    c_parts = tuple(p.lower() for p in child.parts)
    p_parts = tuple(p.lower() for p in parent.parts)
    return len(c_parts) >= len(p_parts) and c_parts[: len(p_parts)] == p_parts


def _same_existing_dir(left: Path, right: Path) -> bool:
    try:
        if left.resolve() == right.resolve():
            return True
    except OSError:
        pass
    try:
        return os.path.samestat(os.lstat(left), os.lstat(right))
    except OSError:
        return False


def _validate_receipt_outside_out_dir(
    receipt_out: Path | str,
    out_dir: Path | str,
    *,
    create_parents: bool = False,
) -> tuple[Path, Path]:
    """Preflight --out-dir and --receipt-out and verify strict non-overlap before any I/O."""
    try:
        coerced_out = safe_outputs.preflight_empty_or_new_dir(
            out_dir, label="bundle output directory", create_parents=create_parents
        )
    except safe_outputs.SafeOutputError as exc:
        raise UnsafeIOError(exc.reason, exc.kind) from exc

    try:
        coerced_receipt = safe_outputs.preflight_exclusive_target(
            receipt_out, label="artifact bundle export receipt"
        )
    except safe_outputs.SafeOutputError as exc:
        raise UnsafeIOError(exc.reason, exc.kind) from exc

    res_out = Path(os.path.abspath(os.fspath(coerced_out))).resolve()
    res_receipt = Path(os.path.abspath(os.fspath(coerced_receipt))).resolve()
    overlap_msg = (
        "--receipt-out must lie strictly outside --out-dir so exported bundle directories "
        "remain directly compatible with artifact_bundle_verify.py and Explorer v6 Section 10"
    )
    if _is_same_or_within(res_receipt, res_out) or _is_same_or_within_casefold(
        res_receipt, res_out
    ):
        raise UsageError(overlap_msg)
    if _is_same_or_within(res_out, res_receipt) or _is_same_or_within_casefold(
        res_out, res_receipt
    ):
        raise UsageError("--out-dir must not lie beneath --receipt-out")

    # Device/inode check catches bind mounts where distinct lexical paths share the same directory.
    try:
        out_stat: os.stat_result | None = os.lstat(res_out)
    except OSError:
        out_stat = None
    if out_stat is not None:
        for candidate in (res_receipt, *res_receipt.parents):
            try:
                anc_stat = os.lstat(candidate)
            except OSError:
                continue
            if os.path.samestat(out_stat, anc_stat):
                raise UsageError(overlap_msg)

    # Case-insensitive component match under same/bind-mounted parent when targets do not exist yet.
    out_name_lower = res_out.name.lower()
    for anc in (res_receipt, *res_receipt.parents):
        if anc.name and anc.name.lower() == out_name_lower and _same_existing_dir(
            anc.parent, res_out.parent
        ):
            raise UsageError(overlap_msg)

    rcpt_name_lower = res_receipt.name.lower()
    for anc in (res_out, *res_out.parents):
        if anc.name and anc.name.lower() == rcpt_name_lower and _same_existing_dir(
            anc.parent, res_receipt.parent
        ):
            raise UsageError("--out-dir must not lie beneath --receipt-out")

    return coerced_out, coerced_receipt


def _validate_single_filename(name: str, *, field: str) -> str:
    clean = cli_hygiene.validate_input_name(name, field=field, error_cls=UsageError)
    if "/" in clean or "\\" in clean or clean in (".", ".."):
        raise UsageError(f"{field} must be a single clean filename without path separators")
    if len(clean.encode("utf-8")) > MAX_FILENAME_UTF8_BYTES:
        raise UsageError(
            f"{field} exceeds {MAX_FILENAME_UTF8_BYTES}-byte filename limit"
        )
    return clean


def _plan_handoff_copy_names(
    handoffs_name: str,
    baseline_name: str | None,
    *,
    same_content: bool,
) -> tuple[str, str | None]:
    """Plan case-insensitively non-colliding filenames for --include-handoffs copies inside --out-dir."""
    primary_candidate = handoffs_name
    if primary_candidate.lower() in RESERVED_REPORT_FILENAMES_LOWER:
        primary_candidate = f"handoffs-{handoffs_name}"
    if primary_candidate.lower() in RESERVED_REPORT_FILENAMES_LOWER:
        raise UsageError(
            f"cannot disambiguate handoffs filename {handoffs_name!r} without colliding with report names"
        )
    primary_copy = _validate_single_filename(primary_candidate, field="handoffs copy filename")
    primary_lower = primary_copy.lower()

    if baseline_name is None or same_content:
        return primary_copy, None

    baseline_candidates = (
        baseline_name,
        f"baseline-{baseline_name}",
        f"source-baseline-{baseline_name}",
    )
    chosen_baseline: str | None = None
    for cand in baseline_candidates:
        cand_lower = cand.lower()
        if cand_lower in RESERVED_REPORT_FILENAMES_LOWER or cand_lower == primary_lower:
            continue
        chosen_baseline = _validate_single_filename(cand, field="baseline copy filename")
        break
    if chosen_baseline is None:
        raise UsageError(
            f"cannot disambiguate baseline handoffs filename {baseline_name!r} without collision"
        )
    return primary_copy, chosen_baseline


def _list_missing_dirs(target_dir: Path, *, create_parents: bool) -> list[Path]:
    """Return missing directory components (top-down) that will be created for ``target_dir``."""
    parents_top_down = list(reversed(target_dir.parents))
    for idx, parent in enumerate(parents_top_down):
        try:
            st = os.lstat(parent)
        except FileNotFoundError:
            if not create_parents:
                return []
            if any(rem.name == ".." for rem in (*parents_top_down[idx:], target_dir)):
                return []
            return [*parents_top_down[idx:], target_dir]
        except OSError:
            return []
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return []
    if target_dir.name == "..":
        return []
    try:
        os.lstat(target_dir)
    except FileNotFoundError:
        return [target_dir]
    except OSError:
        return []
    return []


def _abs_lexical_path(path: Path) -> Path:
    """Return an absolute lexical path without following symlinks at or below ``path``."""
    return Path(os.path.abspath(os.fspath(path)))


def _ancestors_are_real_dirs(path: Path) -> bool:
    """Verify every ancestor component above ``path`` is a real non-symlink directory."""
    try:
        abs_path = _abs_lexical_path(path)
    except OSError:
        return False
    chains = (path.parents, abs_path.parents) if abs_path != path else (abs_path.parents,)
    for chain in chains:
        for parent in reversed(chain):
            try:
                st = os.lstat(parent)
            except OSError:
                return False
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return False
    return True


def _cleanup_written_bundle(
    written_paths: Sequence[Path],
    created_dirs: Sequence[Path],
) -> None:
    """Best-effort symlink-safe cleanup of newly written files and newly created directories."""
    for path in reversed(written_paths):
        if not _ancestors_are_real_dirs(path):
            continue
        try:
            abs_file = _abs_lexical_path(path)
        except OSError:
            continue
        try:
            st = os.lstat(abs_file)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        try:
            os.unlink(abs_file)
        except OSError:
            pass

    if not created_dirs:
        return
    safe_dirs: list[Path] = []
    for directory in created_dirs:
        if not _ancestors_are_real_dirs(directory):
            break
        try:
            abs_dir = _abs_lexical_path(directory)
        except OSError:
            break
        try:
            st = os.lstat(abs_dir)
        except OSError:
            break
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            break
        safe_dirs.append(abs_dir)
    for directory in reversed(safe_dirs):
        try:
            os.rmdir(directory)
        except OSError:
            pass


def _max_confirmed_receipt_minute(doc: dict[str, Any]) -> int:
    max_receipt = 0
    for sc in doc["scenarios"]:
        for rec in sc["handoffs"]:
            if rec.get("evidence_recorded"):
                ev = rec.get("evidence_minute", rec["completed_minute"])
                if _is_int(ev) and ev > max_receipt:
                    max_receipt = ev
    return max_receipt


def export_bundle(
    *,
    handoffs_path: Path | str,
    out_dir: Path | str,
    baseline_path: Path | str | None = None,
    expect_handoffs_sha256: str | None = None,
    expect_baseline_sha256: str | None = None,
    as_of: int | None = None,
    compare_from: int | None = None,
    horizon: int | None = None,
    shifts: Sequence[dict[str, Any] | tuple[str, int, int] | tuple[int, int]] | None = None,
    triage_policy: str = review_triage.POLICY_AUDIT_QUEUE_ORDER,
    triage_review_minutes: int = review_triage.DEFAULT_REVIEW_MINUTES_PER_ITEM,
    envelope_shift_starts: Sequence[int] | None = None,
    envelope_shift_durations: Sequence[int] | None = None,
    envelope_review_minutes: Sequence[int] | None = None,
    envelope_receipt_deltas: Sequence[int] | None = None,
    envelope_receipt_scope: str = queue_lifecycle.LATENCY_SCOPE_ALL_RECORDED,
    envelope_sla_max_wait: int | None = None,
    envelope_policies: Sequence[str] | None = None,
    decision_job_id: str | None = None,
    decision: str | None = None,
    decision_as_of: int | None = None,
    include_handoffs: bool = False,
    create_parents: bool = False,
    receipt_out: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Export a deterministic, self-verified analytical bundle into an empty/new directory."""
    resolved_root = _resolve_repo_root(repo_root)

    if type(include_handoffs) is not bool:
        raise UsageError("include_handoffs must be a boolean")
    if type(create_parents) is not bool:
        raise UsageError("create_parents must be a boolean")

    if expect_handoffs_sha256 is not None:
        expect_handoffs_sha256 = _validate_sha256_hex(
            expect_handoffs_sha256, "--expect-handoffs-sha256"
        )
    if expect_baseline_sha256 is not None:
        if baseline_path is None:
            raise UsageError("--expect-baseline-sha256 requires --baseline")
        expect_baseline_sha256 = _validate_sha256_hex(
            expect_baseline_sha256, "--expect-baseline-sha256"
        )

    if compare_from is not None:
        if as_of is None:
            raise UsageError("--compare-from requires --as-of")
        compare_from = _validate_minute(compare_from, "--compare-from")
    if as_of is not None:
        as_of = _validate_minute(as_of, "--as-of")
    if compare_from is not None and as_of is not None and compare_from > as_of:
        raise UsageError("--compare-from must be at or before --as-of")

    if horizon is not None:
        horizon = _validate_int_range(
            horizon, "--horizon", minimum=1, maximum=audit.MAX_MINUTE
        )

    if not isinstance(triage_policy, str) or triage_policy not in review_triage.POLICIES:
        raise UsageError(
            f"--triage-policy must be one of: {', '.join(review_triage.POLICIES)}"
        )
    triage_review_minutes = _validate_int_range(
        triage_review_minutes,
        "--triage-review-minutes",
        minimum=1,
        maximum=review_triage.MAX_REVIEW_MINUTES_PER_ITEM,
    )

    if (
        not isinstance(envelope_receipt_scope, str)
        or envelope_receipt_scope not in queue_lifecycle.LATENCY_SCOPES
    ):
        raise UsageError(
            f"--envelope-receipt-scope must be one of: {', '.join(queue_lifecycle.LATENCY_SCOPES)}"
        )
    if envelope_sla_max_wait is not None:
        envelope_sla_max_wait = _validate_minute(envelope_sla_max_wait, "--envelope-sla-max-wait")

    clean_env_starts = (
        _validate_unique_int_list(
            envelope_shift_starts,
            "--envelope-shift-starts",
            minimum=0,
            maximum=audit.MAX_MINUTE,
        )
        if envelope_shift_starts is not None
        else None
    )
    clean_env_durs = (
        _validate_unique_int_list(
            envelope_shift_durations,
            "--envelope-shift-durations",
            minimum=1,
            maximum=audit.MAX_MINUTE,
        )
        if envelope_shift_durations is not None
        else None
    )
    clean_env_rates = (
        _validate_unique_int_list(
            envelope_review_minutes,
            "--envelope-review-minutes",
            minimum=staffing_envelope.MIN_REVIEW_MINUTES,
            maximum=staffing_envelope.MAX_REVIEW_MINUTES,
        )
        if envelope_review_minutes is not None
        else None
    )
    clean_env_deltas = (
        _validate_unique_int_list(
            envelope_receipt_deltas,
            "--envelope-receipt-deltas",
            minimum=0,
            maximum=audit.MAX_MINUTE,
        )
        if envelope_receipt_deltas is not None
        else None
    )
    clean_env_policies = (
        _validate_policy_list(envelope_policies, "--envelope-policies")
        if envelope_policies is not None
        else None
    )

    # Validate --decision-job / --decision / --decision-as-of pairings fail-closed.
    include_decision = False
    clean_decision_job: str | None = None
    clean_decision: str | None = None
    clean_decision_as_of: int | None = None
    if decision_job_id is not None or decision is not None or decision_as_of is not None:
        if decision_job_id is None:
            if decision is not None:
                raise UsageError("--decision requires --decision-job")
            raise UsageError("--decision-as-of requires both --decision-job and --decision")
        if decision is None:
            raise UsageError("--decision-job requires --decision")
        if not isinstance(decision, str) or decision not in review_decision.DECISIONS:
            raise UsageError(
                f"--decision must be one of: {', '.join(review_decision.DECISIONS)}"
            )
        try:
            clean_decision_job = audit.identifier(decision_job_id, "decision_job_id")
        except (TypeError, ValueError) as exc:
            raise UsageError(f"--decision-job is invalid: {exc}") from exc
        if decision_as_of is not None:
            clean_decision_as_of = _validate_minute(decision_as_of, "--decision-as-of")
        clean_decision = decision
        include_decision = True

    # Upfront horizon vs explicit envelope shift-start / duration bounds check before any disk I/O.
    max_window_end = horizon if horizon is not None else audit.MAX_MINUTE
    if clean_env_starts is not None:
        avail_dur = max_window_end - max(clean_env_starts)
        if avail_dur < 1:
            raise UsageError(
                f"max --envelope-shift-starts ({max(clean_env_starts)}) leaves no positive "
                f"shift duration within horizon {max_window_end}"
            )
        if clean_env_durs is not None and max(clean_env_starts) + max(clean_env_durs) > max_window_end:
            raise UsageError(
                f"shift window [{max(clean_env_starts)}, {max(clean_env_starts) + max(clean_env_durs)}) "
                f"exceeds horizon {max_window_end}"
            )
    elif clean_env_durs is not None and max(clean_env_durs) > max_window_end:
        raise UsageError(
            f"max --envelope-shift-durations ({max(clean_env_durs)}) exceeds horizon {max_window_end}"
        )

    # 1. Preflight --out-dir (and optional --receipt-out) BEFORE reading any input file or running engines.
    coerced_receipt_out: Path | None = None
    if receipt_out is not None:
        coerced_out_dir, coerced_receipt_out = _validate_receipt_outside_out_dir(
            receipt_out, out_dir, create_parents=create_parents
        )
    else:
        try:
            coerced_out_dir = safe_outputs.preflight_empty_or_new_dir(
                out_dir, label="bundle output directory", create_parents=create_parents
            )
        except safe_outputs.SafeOutputError as exc:
            raise UnsafeIOError(exc.reason, exc.kind) from exc

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    if gen_sha is None:
        raise UnsafeIOError(
            f"generator {GENERATOR_NAME}: unable to strictly read and hash self",
            gen_err_kind or strict_inputs.KIND_READ_ERROR,
        )

    # 2. Strictly read primary handoffs (and optional baseline handoffs).
    try:
        doc, raw_handoffs, handoffs_sha = queue_lifecycle.read_handoffs_file(
            handoffs_path,
            expected_sha256=expect_handoffs_sha256,
            label="handoffs",
        )
    except queue_lifecycle.UnsafeIOError as exc:
        raise UnsafeIOError(str(exc), exc.kind) from exc
    except queue_lifecycle.UsageError as exc:
        raise UsageError(str(exc)) from exc
    except queue_lifecycle.ValidationError as exc:
        raise ValidationError(str(exc)) from exc

    handoffs_name = _validate_single_filename(
        Path(os.fspath(handoffs_path)).name, field="handoffs filename"
    )

    base_doc: dict[str, Any] | None = None
    raw_baseline: bytes | None = None
    baseline_sha: str | None = None
    baseline_name: str | None = None
    if baseline_path is not None:
        try:
            base_doc, raw_baseline, baseline_sha = queue_lifecycle.read_handoffs_file(
                baseline_path,
                expected_sha256=expect_baseline_sha256,
                label="baseline handoffs",
            )
        except queue_lifecycle.UnsafeIOError as exc:
            raise UnsafeIOError(str(exc), exc.kind) from exc
        except queue_lifecycle.UsageError as exc:
            raise UsageError(str(exc)) from exc
        except queue_lifecycle.ValidationError as exc:
            raise ValidationError(str(exc)) from exc
        baseline_name = _validate_single_filename(
            Path(os.fspath(baseline_path)).name, field="baseline filename"
        )

    # 3. Compute safe clamped defaults derived from doc_steady.
    doc_steady = queue_lifecycle.compute_steady_state_minute(doc)
    max_confirmed = _max_confirmed_receipt_minute(doc)
    ql_deltas = tuple(
        d for d in queue_lifecycle.DEFAULT_LATENCY_DELTAS if max_confirmed + d <= audit.MAX_MINUTE
    )
    if not ql_deltas:
        ql_deltas = (0,)

    if shifts is None:
        default_dur = min(30, max_window_end)
        default_start = min(doc_steady, max_window_end - default_dur)
        resolved_shifts: Sequence[Any] = [("shift-01", default_start, default_start + default_dur)]
    else:
        resolved_shifts = shifts

    if clean_env_durs is None:
        avail_dur = (
            max_window_end - max(clean_env_starts)
            if clean_env_starts is not None
            else max_window_end
        )
        if avail_dur >= 30:
            resolved_env_durs = [20, 30]
        elif avail_dur > 20:
            resolved_env_durs = [20, avail_dur]
        else:
            resolved_env_durs = [avail_dur]
    else:
        resolved_env_durs = clean_env_durs

    if clean_env_starts is None:
        max_dur = max(resolved_env_durs)
        clamped_start = min(doc_steady, max(0, max_window_end - max_dur))
        resolved_env_starts = [clamped_start]
    else:
        resolved_env_starts = clean_env_starts

    resolved_env_rates = clean_env_rates if clean_env_rates is not None else [10]
    resolved_env_deltas = clean_env_deltas if clean_env_deltas is not None else [0]
    resolved_env_policies = (
        clean_env_policies if clean_env_policies is not None else list(review_triage.POLICIES)
    )

    resolved_decision_as_of: int | None = None
    if include_decision:
        if clean_decision_as_of is not None:
            resolved_decision_as_of = clean_decision_as_of
        elif as_of is not None:
            resolved_decision_as_of = as_of
        else:
            resolved_decision_as_of = doc_steady

    # 4. Run unmodified analytical engines strictly in memory before creating any files.
    planned_reports: list[tuple[str, str, dict[str, Any]]] = []
    try:
        sa_rep = queue_lifecycle.run_strict_audit_file(
            handoffs_path,
            as_of=as_of,
            compare_from=compare_from,
            expected_sha256=handoffs_sha,
        )
        planned_reports.append((FILE_STRICT_AUDIT, artifact_bundle_verify.SCHEMA_STRICT_AUDIT, sa_rep))

        ql_rep = queue_lifecycle.analyze_document(
            doc,
            input_name=handoffs_name,
            input_sha256=handoffs_sha,
            input_bytes=len(raw_handoffs),
            horizon=horizon,
            include_latency_sweep=True,
            latency_deltas=ql_deltas,
            max_output_bytes=MAX_ARTIFACT_BYTES,
        )
        planned_reports.append(
            (FILE_QUEUE_LIFECYCLE, artifact_bundle_verify.SCHEMA_QUEUE_LIFECYCLE, ql_rep)
        )

        if include_decision:
            assert clean_decision_job is not None and clean_decision is not None
            assert resolved_decision_as_of is not None
            rd_rep = review_decision.build_review_decision(
                doc,
                queue_sha256=handoffs_sha,
                job_id=clean_decision_job,
                decision=clean_decision,
                as_of=resolved_decision_as_of,
            )
            planned_reports.append(
                (FILE_REVIEW_DECISION, artifact_bundle_verify.SCHEMA_REVIEW_DECISION, rd_rep)
            )

        rt_rep = review_triage.simulate_review_triage(
            doc,
            shifts=resolved_shifts,
            review_minutes_per_item=triage_review_minutes,
            policy=triage_policy,
            horizon=horizon,
            include_policy_comparison=True,
            input_name=handoffs_name,
            input_sha256=handoffs_sha,
            input_bytes=len(raw_handoffs),
            max_output_bytes=MAX_ARTIFACT_BYTES,
        )
        planned_reports.append(
            (FILE_REVIEW_TRIAGE, artifact_bundle_verify.SCHEMA_REVIEW_TRIAGE, rt_rep)
        )

        if base_doc is not None and raw_baseline is not None and baseline_sha is not None:
            assert baseline_name is not None
            cmp_rep = review_triage.compare_handoff_documents(
                base_doc,
                doc,
                horizon=horizon,
                baseline_name=baseline_name,
                candidate_name=handoffs_name,
                baseline_sha256=baseline_sha,
                candidate_sha256=handoffs_sha,
                baseline_bytes=len(raw_baseline),
                candidate_bytes=len(raw_handoffs),
                max_output_bytes=MAX_ARTIFACT_BYTES,
            )
            planned_reports.append(
                (
                    FILE_LIFECYCLE_COMPARISON,
                    artifact_bundle_verify.SCHEMA_LIFECYCLE_COMPARISON,
                    cmp_rep,
                )
            )

        env_rep = staffing_envelope.sweep_document(
            doc,
            shift_starts=resolved_env_starts,
            shift_durations=resolved_env_durs,
            review_minutes=resolved_env_rates,
            receipt_deltas=resolved_env_deltas,
            sla_max_wait=envelope_sla_max_wait,
            policies=resolved_env_policies,
            horizon=horizon,
            receipt_scope=envelope_receipt_scope,
            input_name=handoffs_name,
            input_sha256=handoffs_sha,
            input_bytes=len(raw_handoffs),
            max_output_bytes=MAX_ARTIFACT_BYTES,
        )
        planned_reports.append(
            (FILE_STAFFING_ENVELOPE, artifact_bundle_verify.SCHEMA_STAFFING_ENVELOPE, env_rep)
        )
    except (
        queue_lifecycle.UnsafeIOError,
        review_triage.UnsafeIOError,
        staffing_envelope.UnsafeIOError,
    ) as exc:
        raise UnsafeIOError(str(exc), exc.kind) from exc
    except (
        queue_lifecycle.UsageError,
        review_triage.UsageError,
        staffing_envelope.UsageError,
    ) as exc:
        raise UsageError(str(exc)) from exc
    except (
        queue_lifecycle.OutputLimitError,
        review_triage.OutputLimitError,
        staffing_envelope.OutputLimitError,
    ) as exc:
        raise OutputLimitError(str(exc)) from exc
    except (
        queue_lifecycle.ValidationError,
        review_triage.ValidationError,
        staffing_envelope.ValidationError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        raise ValidationError(str(exc)) from exc

    # 5. Plan serialized files (reports + optional handoff copies) and enforce byte caps BEFORE disk I/O.
    planned_files: list[tuple[str, str, str, bytes]] = []
    seen_names_lower: set[str] = set()
    for fname, schema_id, obj in planned_reports:
        payload = cli_hygiene.canonical_json_bytes(obj)
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=MAX_ARTIFACT_BYTES,
            label=f"bundle artifact {fname}",
            error_cls=OutputLimitError,
        )
        if fname.lower() in seen_names_lower:
            raise UsageError(f"duplicate planned bundle filename: {fname}")
        seen_names_lower.add(fname.lower())
        planned_files.append((fname, "report", schema_id, payload))

    handoffs_copy_name: str | None = None
    baseline_copy_name: str | None = None
    same_baseline_content = baseline_sha is not None and baseline_sha == handoffs_sha
    if include_handoffs:
        handoffs_copy_name, baseline_copy_name = _plan_handoff_copy_names(
            handoffs_name,
            baseline_name,
            same_content=same_baseline_content,
        )
        cli_hygiene.check_output_byte_limit(
            raw_handoffs,
            max_bytes=MAX_ARTIFACT_BYTES,
            label=f"bundle handoffs copy {handoffs_copy_name}",
            error_cls=OutputLimitError,
        )
        if handoffs_copy_name.lower() in seen_names_lower:
            raise UsageError(f"handoffs copy filename collides with report: {handoffs_copy_name}")
        seen_names_lower.add(handoffs_copy_name.lower())
        planned_files.append(
            (handoffs_copy_name, "handoffs", audit.SCHEMA_ID, raw_handoffs)
        )

        if baseline_copy_name is not None and raw_baseline is not None:
            cli_hygiene.check_output_byte_limit(
                raw_baseline,
                max_bytes=MAX_ARTIFACT_BYTES,
                label=f"bundle baseline copy {baseline_copy_name}",
                error_cls=OutputLimitError,
            )
            if baseline_copy_name.lower() in seen_names_lower:
                raise UsageError(
                    f"baseline copy filename collides with bundle file: {baseline_copy_name}"
                )
            seen_names_lower.add(baseline_copy_name.lower())
            planned_files.append(
                (baseline_copy_name, "baseline_handoffs", audit.SCHEMA_ID, raw_baseline)
            )

    total_bundle_bytes = sum(len(payload) for _, _, _, payload in planned_files)
    if total_bundle_bytes > MAX_BUNDLE_BYTES:
        raise OutputLimitError(
            f"total exported bundle exceeds the {MAX_BUNDLE_BYTES}-byte limit "
            f"({total_bundle_bytes} bytes)"
        )

    # 6. Record exact directories to be created, create/verify empty --out-dir, and write exclusively.
    created_dirs = _list_missing_dirs(coerced_out_dir, create_parents=create_parents)
    try:
        verified_out_dir = safe_outputs.ensure_empty_regular_dir(
            coerced_out_dir, label="bundle output directory", create_parents=create_parents
        )
    except safe_outputs.SafeOutputError as exc:
        _cleanup_written_bundle([], created_dirs)
        raise UnsafeIOError(exc.reason, exc.kind) from exc
    except BaseException:
        _cleanup_written_bundle([], created_dirs)
        raise

    written_paths: list[Path] = []
    written_by_name: dict[str, Path] = {}
    file_records: list[dict[str, Any]] = []
    try:
        for fname, role, schema_id, payload in planned_files:
            target = verified_out_dir / fname
            safe_outputs.write_exclusive_new_bytes(
                target,
                payload,
                max_bytes=MAX_ARTIFACT_BYTES,
                label=f"bundle file {fname}",
                fsync=True,
            )
            written_paths.append(target)
            written_by_name[fname] = target
            file_records.append(
                {
                    "bytes": len(payload),
                    "name": fname,
                    "role": role,
                    "schema": schema_id,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
            )
    except safe_outputs.SafeOutputError as exc:
        _cleanup_written_bundle(written_paths, created_dirs)
        raise UnsafeIOError(exc.reason, exc.kind) from exc
    except BaseException:
        _cleanup_written_bundle(written_paths, created_dirs)
        raise

    # 7. Immediately self-verify the written analytical bundle with unmodified verifier.
    report_paths = [written_by_name[fname] for fname, _, _ in planned_reports]
    if include_handoffs and handoffs_copy_name is not None:
        verify_handoffs_path: Path | str = written_by_name[handoffs_copy_name]
        if baseline_path is not None:
            if baseline_copy_name is not None:
                verify_baseline_path: Path | str | None = written_by_name[baseline_copy_name]
            else:
                verify_baseline_path = written_by_name[handoffs_copy_name]
            verify_candidate_path: Path | str | None = written_by_name[handoffs_copy_name]
        else:
            verify_baseline_path = None
            verify_candidate_path = None
    else:
        verify_handoffs_path = handoffs_path
        verify_baseline_path = baseline_path
        verify_candidate_path = handoffs_path if baseline_path is not None else None

    try:
        verify_report = artifact_bundle_verify.verify_bundle(
            artifact_paths=report_paths,
            handoffs_path=verify_handoffs_path,
            baseline_path=verify_baseline_path,
            candidate_path=verify_candidate_path,
            expect_handoffs_sha256=handoffs_sha,
            replay=True,
            check_generator_sha256=True,
            repo_root=resolved_root,
        )
    except artifact_bundle_verify.UsageError as exc:
        _cleanup_written_bundle(written_paths, created_dirs)
        raise UsageError(str(exc)) from exc
    except BaseException:
        _cleanup_written_bundle(written_paths, created_dirs)
        raise

    checks_map = verify_report.get("checks", {})
    verify_lineage = verify_report.get("lineage", {})
    verify_summary = verify_report.get("summary", {})
    self_verify_ok = (
        verify_report.get("valid") is True
        and verify_report.get("unsafe_io") is False
        and checks_map.get("deterministic_replay") == CHECK_PASS
        and checks_map.get("generator_provenance") == CHECK_PASS
        and (
            baseline_sha is None
            or verify_lineage.get("baseline_sha256") == baseline_sha
        )
    )
    if not self_verify_ok:
        _cleanup_written_bundle(written_paths, created_dirs)
        raw_errs = verify_report.get("errors", [])
        detail = "; ".join(str(e) for e in raw_errs[:5]) if raw_errs else "unknown verification error"
        if verify_report.get("unsafe_io") is True:
            if checks_map.get("no_symlink_parent") == CHECK_FAIL:
                io_kind = strict_inputs.KIND_SYMLINK_PARENT
            elif "symlink" in detail.lower():
                io_kind = strict_inputs.KIND_SYMLINK
            else:
                io_kind = strict_inputs.KIND_READ_ERROR
            raise UnsafeIOError(
                f"self-verification failed due to unsafe I/O: {detail}",
                io_kind,
            )
        raise ValidationError(f"exported bundle failed self-verification: {detail}")

    # 8. Build deterministic receipt, enforce receipt byte limit, and write optional --receipt-out
    #    (rolling back --out-dir on byte-cap or receipt write failure so exit 2 leaves disk clean).
    report_records = [rec for rec in file_records if rec["role"] == "report"]
    handoff_records = [rec for rec in file_records if rec["role"] != "report"]

    receipt: dict[str, Any] = {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "bundle": {
            "files": file_records,
            "handoff_file_count": len(handoff_records),
            "include_handoffs": include_handoffs,
            "receipt_excluded_from_out_dir": True,
            "report_file_count": len(report_records),
            "total_bytes": total_bundle_bytes,
            "total_file_count": len(file_records),
        },
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "inputs": {
            "baseline": (
                {
                    "bytes": len(raw_baseline),
                    "copied_as": (
                        baseline_copy_name
                        if baseline_copy_name is not None
                        else (handoffs_copy_name if include_handoffs and same_baseline_content else None)
                    ),
                    "name": baseline_name,
                    "sha256": baseline_sha,
                    "shares_primary_bytes": same_baseline_content,
                }
                if baseline_sha is not None and raw_baseline is not None and baseline_name is not None
                else None
            ),
            "handoffs": {
                "bytes": len(raw_handoffs),
                "copied_as": handoffs_copy_name,
                "name": handoffs_name,
                "sha256": handoffs_sha,
            },
        },
        "notes": list(NOTES),
        "options": {
            "as_of_minute": as_of,
            "compare_from_minute": compare_from,
            "decision": clean_decision,
            "decision_as_of_minute": resolved_decision_as_of,
            "decision_job_id": clean_decision_job,
            "doc_steady_state_minute": doc_steady,
            "envelope_policies": list(resolved_env_policies),
            "envelope_receipt_deltas": list(resolved_env_deltas),
            "envelope_receipt_scope": envelope_receipt_scope,
            "envelope_review_minutes": list(resolved_env_rates),
            "envelope_shift_durations": list(resolved_env_durs),
            "envelope_shift_starts": list(resolved_env_starts),
            "envelope_sla_max_wait": envelope_sla_max_wait,
            "horizon_minute": horizon,
            "include_handoffs": include_handoffs,
            "queue_lifecycle_latency_deltas": list(ql_deltas),
            "triage_policy": triage_policy,
            "triage_review_minutes": triage_review_minutes,
            "triage_shifts": list(rt_rep["parameters"]["shifts"]),
        },
        "repo_root": {
            "anchored": resolved_root == REPO_ROOT.resolve(),
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_EXPORT,
        "self_verification": {
            "artifact_count": int(verify_summary.get("artifact_count", len(report_paths))),
            "checks": dict(checks_map),
            "error_count": int(verify_report.get("error_count", 0)),
            "lineage": dict(verify_lineage),
            "replayed_artifact_count": int(
                verify_summary.get("replayed_artifact_count", len(report_paths))
            ),
            "unsafe_io": False,
            "valid": True,
            "verified_artifact_count": int(
                verify_summary.get("verified_artifact_count", len(report_paths))
            ),
            "verifier_generator": dict(verify_report.get("generator", {})),
        },
        **FAIL_CLOSED_FLAGS,
    }

    try:
        receipt_payload = cli_hygiene.canonical_json_bytes(receipt)
        cli_hygiene.check_output_byte_limit(
            receipt_payload,
            max_bytes=MAX_EXPORT_RECEIPT_BYTES,
            label="artifact bundle export receipt",
            error_cls=OutputLimitError,
        )
    except BaseException:
        _cleanup_written_bundle(written_paths, created_dirs)
        raise

    if coerced_receipt_out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                coerced_receipt_out,
                receipt_payload,
                max_bytes=MAX_EXPORT_RECEIPT_BYTES,
                label="artifact bundle export receipt",
                fsync=True,
            )
        except safe_outputs.SafeOutputError as exc:
            _cleanup_written_bundle(written_paths, created_dirs)
            if exc.kind == safe_outputs.KIND_TOO_LARGE:
                raise OutputLimitError(exc.reason) from exc
            raise UnsafeIOError(exc.reason, exc.kind) from exc
        except OSError as exc:
            _cleanup_written_bundle(written_paths, created_dirs)
            raise UnsafeIOError(
                f"artifact bundle export receipt write failed: {exc.strerror or exc}",
                safe_outputs.KIND_WRITE_ERROR,
            ) from exc
        except BaseException:
            _cleanup_written_bundle(written_paths, created_dirs)
            raise

    return receipt


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run deterministic self-check across 7 pins, canonical export+replay, determinism, and adversarial rejection."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in SELF_CHECK_KEYS}
    errors: list[str] = []

    saw_unsafe_file_io = False
    saw_symlink_parent = False
    evaluated_any_read = False

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    if gen_sha is None:
        saw_unsafe_file_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Verify 7 pinned files via strict_inputs.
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
            errors.append(f"pinned file {rel_path}: {_redact_host_paths(exc.reason, resolved_root)}")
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

    canonical_ok = False
    determinism_ok = False
    hygiene_ok = False
    adversarial_passed = 0
    adversarial_total = 4

    needed = (
        "handoffs.json",
        "handoffs-with-dependencies.json",
        "handoffs-with-delayed-evidence.json",
    )
    if pin_failures == 0 and all(k in loaded_shas for k in needed):
        dep_path = resolved_root / "handoffs-with-dependencies.json"
        base_path = resolved_root / "handoffs.json"
        del_path = resolved_root / "handoffs-with-delayed-evidence.json"
        dep_sha = loaded_shas["handoffs-with-dependencies.json"]
        base_sha = loaded_shas["handoffs.json"]

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            out1 = tmp / "canonical-1"
            out2 = tmp / "canonical-2"
            out_def = tmp / "canonical-default"

            export_errs: list[str] = []
            rec1: dict[str, Any] | None = None
            rec2: dict[str, Any] | None = None
            rec_def: dict[str, Any] | None = None

            full_kwargs: dict[str, Any] = {
                "handoffs_path": dep_path,
                "baseline_path": base_path,
                "expect_handoffs_sha256": dep_sha,
                "expect_baseline_sha256": base_sha,
                "as_of": 55,
                "compare_from": 46,
                "shifts": [("shift-01", 55, 75)],
                "triage_policy": review_triage.POLICY_ROOT_CAUSE_FIRST,
                "triage_review_minutes": 10,
                "envelope_shift_starts": [55],
                "envelope_shift_durations": [20, 30],
                "envelope_review_minutes": [10],
                "envelope_sla_max_wait": 20,
                "decision_job_id": "bw-016-restoration-photos",
                "decision": "acknowledged_in_simulation",
                "decision_as_of": 55,
                "include_handoffs": True,
                "repo_root": resolved_root,
            }
            try:
                rec1 = export_bundle(out_dir=out1, **full_kwargs)
                rec2 = export_bundle(out_dir=out2, **full_kwargs)
                rec_def = export_bundle(
                    handoffs_path=del_path,
                    out_dir=out_def,
                    repo_root=resolved_root,
                )
            except UnsafeIOError as exc:
                saw_unsafe_file_io = True
                if exc.kind in (
                    strict_inputs.KIND_SYMLINK_PARENT,
                    safe_outputs.KIND_SYMLINK_PARENT,
                ):
                    saw_symlink_parent = True
                export_errs.append(
                    f"canonical export unsafe I/O: {_redact_host_paths(str(exc), resolved_root)}"
                )
            except (UsageError, ValidationError, OutputLimitError) as exc:
                export_errs.append(f"canonical export failed: {_redact_host_paths(str(exc), resolved_root)}")

            if rec1 is not None and rec2 is not None and rec_def is not None:
                expected_full = {
                    FILE_STRICT_AUDIT,
                    FILE_QUEUE_LIFECYCLE,
                    FILE_REVIEW_DECISION,
                    FILE_REVIEW_TRIAGE,
                    FILE_LIFECYCLE_COMPARISON,
                    FILE_STAFFING_ENVELOPE,
                    "handoffs-with-dependencies.json",
                    "handoffs.json",
                }
                actual_1 = {p.name for p in out1.iterdir()}
                actual_2 = {p.name for p in out2.iterdir()}
                if actual_1 != expected_full:
                    export_errs.append(
                        f"canonical bundle file set mismatch: got {sorted(actual_1)}"
                    )
                if not rec1["self_verification"]["valid"] or not rec_def["self_verification"]["valid"]:
                    export_errs.append("canonical bundle self-verification was not valid")

                if export_errs:
                    errors.extend(export_errs)
                    checks["canonical_bundle_export_and_verify"] = CHECK_FAIL
                else:
                    canonical_ok = True
                    checks["canonical_bundle_export_and_verify"] = CHECK_PASS

                # Determinism check across out1 vs out2 and rec1 vs rec2.
                det_errs: list[str] = []
                if actual_1 != actual_2:
                    det_errs.append("exported file lists differ across identical runs")
                else:
                    for fname in sorted(actual_1):
                        if (out1 / fname).read_bytes() != (out2 / fname).read_bytes():
                            det_errs.append(f"non-deterministic exported file bytes: {fname}")
                b1 = cli_hygiene.canonical_json_bytes(rec1)
                b2 = cli_hygiene.canonical_json_bytes(rec2)
                if b1 != b2:
                    det_errs.append("export receipt JSON is non-deterministic")
                if det_errs:
                    errors.extend(det_errs)
                    checks["determinism"] = CHECK_FAIL
                else:
                    determinism_ok = True
                    checks["determinism"] = CHECK_PASS

                # Fail-closed flags, float-free, host-path & privacy-key hygiene.
                fh_errs: list[str] = []
                for tag, rcpt in (("full", rec1), ("default", rec_def)):
                    if _contains_float(rcpt):
                        fh_errs.append(f"{tag} export receipt contains a float")
                    rcpt_text = cli_hygiene.canonical_json_bytes(rcpt).decode("utf-8")
                    leak = cli_hygiene.find_host_path_leak(rcpt_text)
                    if leak is not None:
                        fh_errs.append(f"{tag} export receipt leaked {leak}")
                    priv = cli_hygiene.find_forbidden_privacy_keys(rcpt)
                    if priv:
                        fh_errs.append(f"{tag} export receipt contained privacy keys: {priv[0]}")
                    for flag, expected in FAIL_CLOSED_FLAGS.items():
                        if rcpt.get(flag) is not expected:
                            fh_errs.append(f"{tag} export receipt violated flag {flag!r}")
                    if (
                        rcpt.get("authorizes") != []
                        or rcpt.get("bg_gates_status") != "BG-001..015 UNRESOLVED"
                    ):
                        fh_errs.append(f"{tag} export receipt violated non-authorization boundary")
                if fh_errs:
                    errors.extend(fh_errs)
                    checks["fail_closed_and_hygiene"] = CHECK_FAIL
                else:
                    hygiene_ok = True
                    checks["fail_closed_and_hygiene"] = CHECK_PASS
            else:
                errors.extend(export_errs)
                checks["canonical_bundle_export_and_verify"] = CHECK_FAIL
                checks["determinism"] = CHECK_FAIL
                checks["fail_closed_and_hygiene"] = CHECK_FAIL

            # Adversarial unsafe-output & SHA-256 rejection checks (all 4 must fail closed).
            adv_errs: list[str] = []

            # Adv 1: non-empty --out-dir rejected before mutating existing file.
            non_empty = tmp / "adv-non-empty"
            non_empty.mkdir()
            marker = non_empty / "existing.txt"
            marker.write_text("keep", encoding="utf-8")
            try:
                export_bundle(handoffs_path=dep_path, out_dir=non_empty, repo_root=resolved_root)
            except UnsafeIOError as exc:
                if exc.kind == safe_outputs.KIND_DIR_NOT_EMPTY and marker.read_text(encoding="utf-8") == "keep":
                    adversarial_passed += 1
                else:
                    adv_errs.append(f"adversarial 1 unexpected error kind: {exc.kind}")
            else:
                adv_errs.append("adversarial 1 failed: non-empty --out-dir was not rejected")

            # Adv 2: symlinked --out-dir rejected.
            sym_real = tmp / "adv-sym-real"
            sym_real.mkdir()
            sym_dir = tmp / "adv-sym-dir"
            os.symlink(sym_real, sym_dir)
            try:
                export_bundle(handoffs_path=dep_path, out_dir=sym_dir, repo_root=resolved_root)
            except UnsafeIOError as exc:
                if exc.kind == safe_outputs.KIND_SYMLINK and not list(sym_real.iterdir()):
                    adversarial_passed += 1
                else:
                    adv_errs.append(f"adversarial 2 unexpected error kind: {exc.kind}")
            else:
                adv_errs.append("adversarial 2 failed: symlinked --out-dir was not rejected")

            # Adv 3: --receipt-out inside --out-dir rejected fail-closed.
            empty_out = tmp / "adv-empty"
            empty_out.mkdir()
            try:
                _validate_receipt_outside_out_dir(empty_out / "receipt.json", empty_out)
            except UsageError:
                adversarial_passed += 1
            else:
                adv_errs.append("adversarial 3 failed: --receipt-out inside --out-dir was not rejected")

            # Adv 4: wrong expected SHA-256 rejected before creating --out-dir.
            bad_sha_out = tmp / "adv-bad-sha-out"
            try:
                export_bundle(
                    handoffs_path=dep_path,
                    out_dir=bad_sha_out,
                    expect_handoffs_sha256="0" * 64,
                    repo_root=resolved_root,
                )
            except ValidationError:
                if not bad_sha_out.exists():
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 4 created --out-dir despite bad SHA-256")
            else:
                adv_errs.append("adversarial 4 failed: mismatched SHA-256 was not rejected")

            if adv_errs:
                errors.extend(adv_errs)
                checks["adversarial_unsafe_output_rejection"] = CHECK_FAIL
            else:
                checks["adversarial_unsafe_output_rejection"] = CHECK_PASS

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

    return {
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
            "canonical_bundle_verified": canonical_ok,
            "determinism_ok": determinism_ok,
            "fail_closed_and_hygiene_ok": hygiene_ok,
            "pin_count": len(PINNED_CHECK_FILES),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }


def _emit_export_summary(receipt: dict[str, Any]) -> None:
    b = receipt["bundle"]
    sv = receipt["self_verification"]
    c = sv["checks"]
    print(
        f"OK: artifact-bundle-export | reports={b['report_file_count']} "
        f"| handoffs={b['handoff_file_count']} | total_bytes={b['total_bytes']} "
        f"| verified={sv['verified_artifact_count']}/{sv['artifact_count']} "
        f"| replay={c.get('deterministic_replay', CHECK_NOT_EVALUATED)} "
        f"| generator={c.get('generator_provenance', CHECK_NOT_EVALUATED)}"
    )


def _emit_check_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    stream = sys.stdout if report["valid"] else sys.stderr
    s = report["summary"]
    c = report["checks"]
    print(
        f"{status}: artifact-bundle-export check | pins={s['pin_verified_count']}/{s['pin_count']} "
        f"| bundle_export={c['canonical_bundle_export_and_verify']} "
        f"| adversarial={s['adversarial_passed_count']}/{s['adversarial_total_count']} "
        f"| determinism={c['determinism']} | hygiene={c['fail_closed_and_hygiene']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {err}", file=sys.stderr)


def _cmd_export(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        if args.receipt_out is not None:
            _validate_receipt_outside_out_dir(
                args.receipt_out,
                args.out_dir,
                create_parents=bool(args.create_parents),
            )
        else:
            try:
                safe_outputs.preflight_empty_or_new_dir(
                    args.out_dir,
                    label="bundle output directory",
                    create_parents=bool(args.create_parents),
                )
            except safe_outputs.SafeOutputError as exc:
                raise UnsafeIOError(exc.reason, exc.kind) from exc

        parsed_shifts: list[tuple[str, int, int]] | None = None
        if args.shift:
            parsed_shifts = []
            for idx, spec in enumerate(args.shift, start=1):
                try:
                    parsed_shifts.append(review_triage.parse_shift_spec(spec, default_index=idx))
                except review_triage.UsageError as exc:
                    raise UsageError(str(exc)) from exc

        env_starts = (
            _parse_csv_uints(
                args.envelope_shift_starts,
                "--envelope-shift-starts",
                minimum=0,
                maximum=audit.MAX_MINUTE,
            )
            if args.envelope_shift_starts is not None
            else None
        )
        env_durs = (
            _parse_csv_uints(
                args.envelope_shift_durations,
                "--envelope-shift-durations",
                minimum=1,
                maximum=audit.MAX_MINUTE,
            )
            if args.envelope_shift_durations is not None
            else None
        )
        env_rates = (
            _parse_csv_uints(
                args.envelope_review_minutes,
                "--envelope-review-minutes",
                minimum=staffing_envelope.MIN_REVIEW_MINUTES,
                maximum=staffing_envelope.MAX_REVIEW_MINUTES,
            )
            if args.envelope_review_minutes is not None
            else None
        )
        env_deltas = (
            _parse_csv_uints(
                args.envelope_receipt_deltas,
                "--envelope-receipt-deltas",
                minimum=0,
                maximum=audit.MAX_MINUTE,
            )
            if args.envelope_receipt_deltas is not None
            else None
        )
        env_policies = (
            _parse_csv_policies(args.envelope_policies, "--envelope-policies")
            if args.envelope_policies is not None
            else None
        )

        receipt = export_bundle(
            handoffs_path=args.handoffs,
            out_dir=args.out_dir,
            baseline_path=args.baseline,
            expect_handoffs_sha256=args.expect_handoffs_sha256,
            expect_baseline_sha256=args.expect_baseline_sha256,
            as_of=args.as_of,
            compare_from=args.compare_from,
            horizon=args.horizon,
            shifts=parsed_shifts,
            triage_policy=args.triage_policy,
            triage_review_minutes=args.triage_review_minutes,
            envelope_shift_starts=env_starts,
            envelope_shift_durations=env_durs,
            envelope_review_minutes=env_rates,
            envelope_receipt_deltas=env_deltas,
            envelope_receipt_scope=args.envelope_receipt_scope,
            envelope_sla_max_wait=args.envelope_sla_max_wait,
            envelope_policies=env_policies,
            decision_job_id=args.decision_job,
            decision=args.decision,
            decision_as_of=args.decision_as_of,
            include_handoffs=bool(args.include_handoffs),
            create_parents=bool(args.create_parents),
            receipt_out=args.receipt_out,
            repo_root=repo_root,
        )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2
    except UnsafeIOError as exc:
        print(f"UNSAFE_IO: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"VALIDATION_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 1

    payload = cli_hygiene.canonical_json_bytes(receipt)
    try:
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=MAX_EXPORT_RECEIPT_BYTES,
            label="artifact bundle export receipt",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.json:
        sys.stdout.write(payload.decode("utf-8"))
    else:
        _emit_export_summary(receipt)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            safe_outputs.preflight_atomic_target(
                args.out,
                label="artifact bundle export check report",
                create_parents=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    try:
        report = evaluate_check(repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = cli_hygiene.canonical_json_bytes(report)
    try:
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=MAX_CHECK_OUTPUT_BYTES,
            label="artifact bundle export check report",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_CHECK_OUTPUT_BYTES,
                label="artifact bundle export check report",
                create_parents=True,
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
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
        super().error(_redact_host_paths(message, REPO_ROOT))


def build_parser() -> argparse.ArgumentParser:
    parser = _RedactingArgumentParser(description=__doc__)
    sub = parser.add_subparsers(
        dest="command", required=True, parser_class=_RedactingArgumentParser
    )

    p_exp = sub.add_parser(
        "export",
        help="Export a complete, self-verified analytical bundle into an empty or new directory.",
    )
    p_exp.add_argument(
        "handoffs",
        help="Primary synthetic-aerial-handoffs/1 JSON file.",
    )
    p_exp.add_argument(
        "--out-dir",
        required=True,
        help="Empty or brand-new regular directory for exported bundle JSON files (never holds the export receipt).",
    )
    p_exp.add_argument(
        "--baseline",
        default=None,
        help="Optional baseline synthetic-aerial-handoffs/1 JSON file (enables 05-lifecycle-comparison.json).",
    )
    p_exp.add_argument(
        "--expect-handoffs-sha256",
        default=None,
        help="Optional expected 64-char lowercase hex SHA-256 digest of the primary handoffs input.",
    )
    p_exp.add_argument(
        "--expect-baseline-sha256",
        default=None,
        help="Optional expected 64-char lowercase hex SHA-256 digest of --baseline (requires --baseline).",
    )
    p_exp.add_argument(
        "--as-of",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Optional relative minute (0..10080) for 01-strict-audit.json snapshot.",
    )
    p_exp.add_argument(
        "--compare-from",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Optional earlier minute (0..10080, <= --as-of; requires --as-of) for 01-strict-audit.json diff.",
    )
    p_exp.add_argument(
        "--horizon",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Optional explicit common horizon minute (1..10080) for lifecycle/triage/compare/envelope reports.",
    )
    p_exp.add_argument(
        "--shift",
        action="append",
        default=None,
        metavar="SPEC",
        help="Repeatable triage shift window START:END or LABEL=START:END (default: clamped [doc_steady, doc_steady+30)).",
    )
    p_exp.add_argument(
        "--triage-policy",
        choices=review_triage.POLICIES,
        default=review_triage.POLICY_AUDIT_QUEUE_ORDER,
        help="Causal triage policy for 04-review-triage.json (default: audit_queue_order).",
    )
    p_exp.add_argument(
        "--triage-review-minutes",
        type=int,
        default=review_triage.DEFAULT_REVIEW_MINUTES_PER_ITEM,
        metavar="MIN",
        help="Review minutes per triaged item for 04-review-triage.json (1..1440; default: 10).",
    )
    p_exp.add_argument(
        "--envelope-shift-starts",
        default=None,
        help="Optional comma-separated unique shift starts in 0..10080 for 06-staffing-envelope.json.",
    )
    p_exp.add_argument(
        "--envelope-shift-durations",
        default=None,
        help="Optional comma-separated unique shift durations in 1..10080 for 06-staffing-envelope.json (default: 20,30).",
    )
    p_exp.add_argument(
        "--envelope-review-minutes",
        default=None,
        help="Optional comma-separated unique review minutes in 1..120 for 06-staffing-envelope.json (default: 10).",
    )
    p_exp.add_argument(
        "--envelope-receipt-deltas",
        default=None,
        help="Optional comma-separated unique receipt-latency deltas in 0..10080 for 06-staffing-envelope.json (default: 0).",
    )
    p_exp.add_argument(
        "--envelope-receipt-scope",
        choices=queue_lifecycle.LATENCY_SCOPES,
        default=queue_lifecycle.LATENCY_SCOPE_ALL_RECORDED,
        help="Receipt-latency shifting scope for 06-staffing-envelope.json (default: all_recorded).",
    )
    p_exp.add_argument(
        "--envelope-sla-max-wait",
        type=int,
        default=None,
        metavar="MIN",
        help="Optional SLA max wait in minutes (0..10080) for 06-staffing-envelope.json.",
    )
    p_exp.add_argument(
        "--envelope-policies",
        default=None,
        help=f"Optional comma-separated policies for 06-staffing-envelope.json (default: {','.join(review_triage.POLICIES)}).",
    )
    p_exp.add_argument(
        "--decision-job",
        default=None,
        help="Optional anonymous job ID for 03-review-decision.json (requires --decision).",
    )
    p_exp.add_argument(
        "--decision",
        choices=review_decision.DECISIONS,
        default=None,
        help="Optional simulated review decision for 03-review-decision.json (requires --decision-job).",
    )
    p_exp.add_argument(
        "--decision-as-of",
        type=int,
        default=None,
        metavar="MINUTE",
        help="Optional minute (0..10080) for 03-review-decision.json (requires --decision-job and --decision).",
    )
    p_exp.add_argument(
        "--include-handoffs",
        action="store_true",
        help="Also copy exact raw handoffs JSON(s) into --out-dir for one-step drop into Explorer v6 Section 10.",
    )
    p_exp.add_argument(
        "--create-parents",
        action="store_true",
        help="Safely create missing non-symlink parent directories for --out-dir.",
    )
    p_exp.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory for generator SHA-256 self-verification (default: directory containing artifact_bundle_export.py).",
    )
    p_exp.add_argument(
        "--receipt-out",
        default=None,
        help="Optional exclusive create-new regular file path STRICTLY OUTSIDE --out-dir to write the export receipt JSON.",
    )
    p_exp.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON export receipt to stdout instead of concise text summary.",
    )
    p_exp.set_defaults(func=_cmd_export)

    p_chk = sub.add_parser(
        "check",
        help="Run deterministic self-verification across 7 pins, canonical export+replay, determinism, and unsafe-output rejection.",
    )
    p_chk.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (default: directory containing artifact_bundle_export.py).",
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
