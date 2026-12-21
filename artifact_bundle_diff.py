#!/usr/bin/env python3
"""Additive offline self-verified multi-artifact bundle diff and regression auditor.

Pure Python standard library (Python 3.9-3.13 compatible). Strictly discovers
and pre-verifies two exported analytical bundle directories (``--before-dir``
and ``--after-dir``) via unmodified :mod:`artifact_bundle_verify` before
emitting a 100% float-free, canonical, host-path-redacted
``synthetic-aerial-artifact-bundle-diff/1`` JSON report covering provenance,
handoff SHA-256 lineage, generator drift, all 7 analytical schemas, and a
deterministic bookkeeping regressions/improvements ledger.

Guarantees exact mathematical **Identity** (``diff(A, A)`` has ``identical: true``,
zero deltas, zero regressions/improvements) and **Antisymmetry** (``diff(A, B)``
vs ``diff(B, A)`` negates every numeric delta and swaps every ``before``/``after``,
``added``/``removed``, ``entered``/``exited``, ``feasible -> infeasible``/
``infeasible -> feasible``, ``true -> false``/``false -> true``, and
``regressions``/``improvements`` pair cleanly).

Leaves all 83 frozen files (82 immutable files + ``strict_inputs.py``), the
65/65 JSON inventory, ``docs/index.html``, and all existing analytical,
verifier, exporter, and hygiene modules byte-identical.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.

Usage:
    python3 -B artifact_bundle_diff.py diff --before-dir /tmp/b1 --after-dir /tmp/b2 --replay --check-generator-sha256
    python3 -B artifact_bundle_diff.py check
    python3 -B artifact_bundle_diff.py check --json --out /tmp/artifact-bundle-diff-check.json
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import sys
import tempfile
from typing import Any, Iterable, Sequence

import artifact_bundle_export
import artifact_bundle_verify
import audit
import cli_hygiene
import queue_lifecycle
import review_triage
import safe_outputs
import strict_inputs

SCHEMA_DIFF = "synthetic-aerial-artifact-bundle-diff/1"
SCHEMA_CHECK = "synthetic-aerial-artifact-bundle-diff-check/1"
GENERATOR_NAME = "artifact_bundle_diff.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

SCHEMA_STRICT_AUDIT = artifact_bundle_verify.SCHEMA_STRICT_AUDIT
SCHEMA_QUEUE_LIFECYCLE = artifact_bundle_verify.SCHEMA_QUEUE_LIFECYCLE
SCHEMA_REVIEW_DECISION = artifact_bundle_verify.SCHEMA_REVIEW_DECISION
SCHEMA_REVIEW_TRIAGE = artifact_bundle_verify.SCHEMA_REVIEW_TRIAGE
SCHEMA_LIFECYCLE_COMPARISON = artifact_bundle_verify.SCHEMA_LIFECYCLE_COMPARISON
SCHEMA_STAFFING_ENVELOPE = artifact_bundle_verify.SCHEMA_STAFFING_ENVELOPE
SCHEMA_LOCAL_INSPECTOR_RECEIPT = artifact_bundle_verify.SCHEMA_LOCAL_INSPECTOR_RECEIPT
SCHEMA_HANDOFFS = audit.SCHEMA_ID

SUPPORTED_ARTIFACT_SCHEMAS: tuple[str, ...] = artifact_bundle_verify.SUPPORTED_ARTIFACT_SCHEMAS
PINNED_CHECK_FILES: tuple[tuple[str, int, str], ...] = artifact_bundle_verify.PINNED_CHECK_FILES
FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)
UNSAFE_FILE_KINDS: frozenset[str] = artifact_bundle_verify.UNSAFE_FILE_KINDS
UNSAFE_JSON_KINDS: frozenset[str] = artifact_bundle_verify.UNSAFE_JSON_KINDS

MAX_ARTIFACTS = artifact_bundle_verify.MAX_ARTIFACTS
MAX_DIR_ENTRIES = MAX_ARTIFACTS + 8
MAX_ARTIFACT_BYTES = artifact_bundle_verify.MAX_ARTIFACT_BYTES
MAX_HANDOFFS_BYTES = artifact_bundle_verify.MAX_HANDOFFS_BYTES
MAX_DIFF_OUTPUT_BYTES = 2 * 1024 * 1024
HARD_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_CHECK_OUTPUT_BYTES = 262_144

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"

DIFF_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "strict_bundle_discovery",
    "both_bundles_verified",
    "diff_computed",
)

SELF_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "pinned_inputs",
    "canonical_diff_identity_and_antisymmetry",
    "replay_and_regression_gate",
    "adversarial_rejections",
    "determinism_and_hygiene",
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SCANDIR_SUPPORTS_FD = os.scandir in getattr(os, "supports_fd", ())

NOTES: tuple[str, ...] = (
    "additive offline self-verified multi-artifact bundle diff and regression auditor built on unmodified artifact_bundle_verify.py",
    "pre-verifies both before and after bundles via unmodified artifact_bundle_verify.verify_bundle() before emitting any metric deltas",
    "strictly inspects bundle directories via POSIX O_RDONLY|O_DIRECTORY|O_NOFOLLOW + os.scandir(fd) and dual ancestor os.lstat checks",
    "guarantees exact identity diff(A, A) == 0 and exact antisymmetry diff(A, B) == -diff(B, A) across provenance and all 7 schemas",
    "outputs are 100% float-free deterministic JSON; leaves all 83 frozen files, 65/65 JSON fixtures, and docs/index.html byte-identical",
    "synthetic offline bookkeeping only; BG-001..015 remain UNRESOLVED and human review remains required",
)


class UsageError(ValueError):
    """Raised when CLI options, flags, or repo-root bounds are invalid."""


class UnsafeIOError(ValueError):
    """Raised when directory or file I/O fails strict safety checks."""

    def __init__(self, reason: str, kind: str = strict_inputs.KIND_READ_ERROR) -> None:
        self.kind = kind
        super().__init__(reason)


class DiscoveryValidationError(ValueError):
    """Raised when a bundle directory contains malformed/non-UTF8 JSON on clean file I/O."""


class ValidationError(ValueError):
    """Raised when a verified artifact lacks expected structural fields for diffing."""


class OutputLimitError(ValueError):
    """Raised when serialized JSON output exceeds the configured byte cap."""


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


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


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_host_paths(text, repo_root, REPO_ROOT)


def _resolve_repo_root(value: Path | str | None) -> Path:
    return cli_hygiene.resolve_repo_root(value, default_root=REPO_ROOT, error_cls=UsageError)


def _generator_sha256_with_kind() -> tuple[str | None, str | None]:
    return cli_hygiene.generator_sha256_with_kind(MODULE_DIR / GENERATOR_NAME, label=GENERATOR_NAME)


def _validate_max_output_bytes(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= HARD_MAX_OUTPUT_BYTES:
        raise UsageError(
            f"max_output_bytes must be an integer from 1 to {HARD_MAX_OUTPUT_BYTES}"
        )
    return value


def _require_int(value: Any, label: str) -> int:
    if type(value) is not int:
        raise ValidationError(f"{label} must be an integer")
    return value


def _require_nullable_int(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int:
        raise ValidationError(f"{label} must be an integer or null")
    return value


def _require_dict(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    return value


def _require_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list")
    return value


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        raise ValidationError(f"{label} must be a boolean")
    return value


def _require_nullable_bool(value: Any, label: str) -> bool | None:
    if value is None:
        return None
    if type(value) is not bool:
        raise ValidationError(f"{label} must be a boolean or null")
    return value


def _require_str_list(value: Any, label: str) -> list[str]:
    items = _require_list(value, label)
    out: list[str] = []
    for item in items:
        out.append(_require_str(item, f"{label}[]"))
    return out


def _require_int_list(value: Any, label: str) -> list[int]:
    items = _require_list(value, label)
    out: list[int] = []
    for item in items:
        out.append(_require_int(item, f"{label}[]"))
    return out


def _normalize_generator(value: Any, label: str) -> dict[str, str] | None:
    """Validate and copy a canonical 3-field generator block (rejecting extra keys or floats)."""
    if value is None:
        return None
    gen_d = _require_dict(value, label)
    if set(gen_d.keys()) != {"name", "sha256", "version"}:
        raise ValidationError(
            f"{label} must contain exact keys ('name', 'sha256', 'version')"
        )
    return {
        "name": _require_str(gen_d.get("name"), f"{label}.name"),
        "sha256": _require_str(gen_d.get("sha256"), f"{label}.sha256"),
        "version": _require_str(gen_d.get("version"), f"{label}.version"),
    }


def _sorted_minute_keys(keys: Iterable[Any], label: str) -> list[str]:
    parsed: list[tuple[int, str]] = []
    for raw_k in keys:
        if not isinstance(raw_k, str):
            raise ValidationError(f"{label} key must be a stringified integer")
        try:
            iv = int(raw_k)
        except ValueError as exc:
            raise ValidationError(f"{label} key {raw_k!r} is not an integer") from exc
        parsed.append((iv, raw_k))
    parsed.sort()
    return [raw_k for _, raw_k in parsed]


# ---------------------------------------------------------------------------
# Strict read-only bundle directory discovery
# ---------------------------------------------------------------------------


def _coerce_bundle_dir_raw(dir_path: Path | str, *, side: str) -> tuple[Path, Path]:
    """Validate and coerce a bundle directory path and check BOTH raw and lexical ancestor chains."""
    if not isinstance(dir_path, (str, os.PathLike)):
        raise UnsafeIOError(
            f"{side} bundle directory path must be a string or Path",
            strict_inputs.KIND_PATH,
        )
    try:
        raw = os.fspath(dir_path)
    except TypeError as exc:
        raise UnsafeIOError(
            f"{side} bundle directory path must be a string or Path",
            strict_inputs.KIND_PATH,
        ) from exc
    if isinstance(raw, bytes):
        raise UnsafeIOError(
            f"{side} bundle directory path must be text, not bytes",
            strict_inputs.KIND_PATH,
        )
    if raw == "" or "\x00" in raw:
        raise UnsafeIOError(
            f"{side} bundle directory path is invalid",
            strict_inputs.KIND_PATH,
        )

    norm = raw.replace("\\", "/") if os.sep == "\\" else raw
    stripped = norm.rstrip("/") or "/"
    raw_path = Path(stripped)

    try:
        abs_path = Path(os.path.abspath(stripped))
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise UnsafeIOError(
            f"{side} bundle directory path cannot be resolved ({detail})",
            strict_inputs.KIND_READ_ERROR,
        ) from exc

    # Inspect unnormalized raw_path ancestors FIRST (so 'sym/..' catches 'sym' before collapse),
    # then inspect lexically normalized abs_path ancestors (catching symlinked CWD ancestors too).
    chains: list[list[Path]] = [list(reversed(raw_path.parents))]
    if abs_path != raw_path:
        chains.append(list(reversed(abs_path.parents)))

    for chain in chains:
        for parent in chain:
            try:
                p_st = os.lstat(parent)
            except FileNotFoundError as exc:
                raise UnsafeIOError(
                    f"{side} bundle directory parent does not exist",
                    strict_inputs.KIND_PARENT_MISSING,
                ) from exc
            except ValueError as exc:
                raise UnsafeIOError(
                    f"{side} bundle directory parent path is invalid: {exc}",
                    strict_inputs.KIND_PATH,
                ) from exc
            except OSError as exc:
                raise UnsafeIOError(
                    f"{side} bundle directory parent is not accessible: {exc.strerror or exc}",
                    strict_inputs.KIND_READ_ERROR,
                ) from exc
            if stat.S_ISLNK(p_st.st_mode):
                raise UnsafeIOError(
                    f"{side} bundle directory has a symlinked parent component",
                    strict_inputs.KIND_SYMLINK_PARENT,
                )
            if not stat.S_ISDIR(p_st.st_mode):
                raise UnsafeIOError(
                    f"{side} bundle directory has a non-directory parent component",
                    strict_inputs.KIND_PARENT_NOT_DIR,
                )

    for candidate in (raw_path, abs_path) if abs_path != raw_path else (abs_path,):
        try:
            t_st = os.lstat(candidate)
        except FileNotFoundError as exc:
            raise UnsafeIOError(
                f"{side} bundle directory does not exist",
                strict_inputs.KIND_MISSING,
            ) from exc
        except ValueError as exc:
            raise UnsafeIOError(
                f"{side} bundle directory path is invalid: {exc}",
                strict_inputs.KIND_PATH,
            ) from exc
        except OSError as exc:
            raise UnsafeIOError(
                f"{side} bundle directory is not accessible: {exc.strerror or exc}",
                strict_inputs.KIND_READ_ERROR,
            ) from exc
        if stat.S_ISLNK(t_st.st_mode):
            raise UnsafeIOError(
                f"{side} bundle directory must not be a symlink",
                strict_inputs.KIND_SYMLINK,
            )
        if not stat.S_ISDIR(t_st.st_mode):
            raise UnsafeIOError(
                f"{side} bundle directory is not a regular directory",
                strict_inputs.KIND_NOT_REGULAR,
            )

    return raw_path, abs_path


def _scan_regular_json_names(abs_dir: Path, *, side: str) -> list[str]:
    """Open bundle directory with O_RDONLY|O_DIRECTORY|O_NOFOLLOW and list regular .json entries."""
    try:
        lstat_res = os.lstat(abs_dir)
    except FileNotFoundError as exc:
        raise UnsafeIOError(
            f"{side} bundle directory does not exist", strict_inputs.KIND_MISSING
        ) from exc
    except OSError as exc:
        raise UnsafeIOError(
            f"{side} bundle directory is not accessible: {exc.strerror or exc}",
            strict_inputs.KIND_READ_ERROR,
        ) from exc
    if stat.S_ISLNK(lstat_res.st_mode):
        raise UnsafeIOError(
            f"{side} bundle directory must not be a symlink", strict_inputs.KIND_SYMLINK
        )
    if not stat.S_ISDIR(lstat_res.st_mode):
        raise UnsafeIOError(
            f"{side} bundle directory is not a regular directory",
            strict_inputs.KIND_NOT_REGULAR,
        )

    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    names: list[str] = []

    if o_directory and o_nofollow and _SCANDIR_SUPPORTS_FD:
        flags = os.O_RDONLY | o_directory | o_nofollow
        try:
            descriptor = os.open(abs_dir, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UnsafeIOError(
                    f"{side} bundle directory must not be a symlink",
                    strict_inputs.KIND_SYMLINK,
                ) from exc
            if exc.errno == errno.ENOTDIR:
                # Linux returns ENOTDIR for O_DIRECTORY|O_NOFOLLOW on a symlink.
                try:
                    re_st = os.lstat(abs_dir)
                except OSError:
                    re_st = None
                if re_st is not None and stat.S_ISLNK(re_st.st_mode):
                    raise UnsafeIOError(
                        f"{side} bundle directory must not be a symlink",
                        strict_inputs.KIND_SYMLINK,
                    ) from exc
                raise UnsafeIOError(
                    f"{side} bundle directory is not a regular directory",
                    strict_inputs.KIND_NOT_REGULAR,
                ) from exc
            if exc.errno == errno.ENOENT:
                raise UnsafeIOError(
                    f"{side} bundle directory does not exist",
                    strict_inputs.KIND_MISSING,
                ) from exc
            raise UnsafeIOError(
                f"{side} bundle directory could not be opened: {exc.strerror or exc}",
                strict_inputs.KIND_READ_ERROR,
            ) from exc

        try:
            fd_stat = os.fstat(descriptor)
            if not stat.S_ISDIR(fd_stat.st_mode):
                raise UnsafeIOError(
                    f"{side} bundle directory is not a regular directory",
                    strict_inputs.KIND_NOT_REGULAR,
                )
            if not os.path.samestat(fd_stat, lstat_res):
                raise UnsafeIOError(
                    f"{side} bundle directory changed concurrently during inspection",
                    strict_inputs.KIND_READ_ERROR,
                )
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    if len(names) >= MAX_DIR_ENTRIES:
                        raise UnsafeIOError(
                            f"{side} bundle directory exceeds maximum entry cap ({MAX_DIR_ENTRIES})",
                            strict_inputs.KIND_WORK_CAP,
                        )
                    est = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(est.st_mode):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains symlink: {entry.name}",
                            strict_inputs.KIND_SYMLINK,
                        )
                    if stat.S_ISDIR(est.st_mode):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains subdirectory: {entry.name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if not stat.S_ISREG(est.st_mode):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains non-regular entry: {entry.name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if not entry.name.endswith(".json"):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains non-.json stray file: {entry.name}",
                            strict_inputs.KIND_OTHER,
                        )
                    try:
                        cli_hygiene.validate_input_name(entry.name, field="bundle filename")
                    except ValueError as exc:
                        raise UnsafeIOError(
                            f"{side} bundle directory contains invalid filename: {exc}",
                            strict_inputs.KIND_PATH,
                        ) from exc
                    names.append(entry.name)
        except UnsafeIOError:
            raise
        except OSError as exc:
            raise UnsafeIOError(
                f"{side} bundle directory could not be scanned: {exc.strerror or exc}",
                strict_inputs.KIND_READ_ERROR,
            ) from exc
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
    else:
        try:
            with os.scandir(abs_dir) as entries:
                for entry in entries:
                    if len(names) >= MAX_DIR_ENTRIES:
                        raise UnsafeIOError(
                            f"{side} bundle directory exceeds maximum entry cap ({MAX_DIR_ENTRIES})",
                            strict_inputs.KIND_WORK_CAP,
                        )
                    est = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(est.st_mode):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains symlink: {entry.name}",
                            strict_inputs.KIND_SYMLINK,
                        )
                    if stat.S_ISDIR(est.st_mode):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains subdirectory: {entry.name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if not stat.S_ISREG(est.st_mode):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains non-regular entry: {entry.name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if not entry.name.endswith(".json"):
                        raise UnsafeIOError(
                            f"{side} bundle directory contains non-.json stray file: {entry.name}",
                            strict_inputs.KIND_OTHER,
                        )
                    try:
                        cli_hygiene.validate_input_name(entry.name, field="bundle filename")
                    except ValueError as exc:
                        raise UnsafeIOError(
                            f"{side} bundle directory contains invalid filename: {exc}",
                            strict_inputs.KIND_PATH,
                        ) from exc
                    names.append(entry.name)
        except UnsafeIOError:
            raise
        except OSError as exc:
            raise UnsafeIOError(
                f"{side} bundle directory could not be scanned: {exc.strerror or exc}",
                strict_inputs.KIND_READ_ERROR,
            ) from exc

    names.sort()
    return names


def _extract_claimed_lineage(schema: str, parsed: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """Return (single_sha, compare_baseline_sha, compare_candidate_sha) from an analytical report."""
    if schema == SCHEMA_REVIEW_DECISION:
        sha = parsed.get("queue_sha256")
        return (sha if _is_sha256(sha) else None), None, None
    if schema == SCHEMA_LOCAL_INSPECTOR_RECEIPT:
        sha = parsed.get("input_sha256")
        return (sha if _is_sha256(sha) else None), None, None
    if schema == SCHEMA_LIFECYCLE_COMPARISON:
        b = parsed.get("baseline")
        c = parsed.get("candidate")
        b_sha = b.get("sha256") if isinstance(b, dict) else None
        c_sha = c.get("sha256") if isinstance(c, dict) else None
        return (
            None,
            b_sha if _is_sha256(b_sha) else None,
            c_sha if _is_sha256(c_sha) else None,
        )
    inp = parsed.get("input")
    sha = inp.get("sha256") if isinstance(inp, dict) else None
    return (sha if _is_sha256(sha) else None), None, None


def _discover_bundle_dir(
    dir_path: Path | str,
    *,
    side: str,
    explicit_handoffs: Path | str | None = None,
    explicit_baseline: Path | str | None = None,
    explicit_candidate: Path | str | None = None,
) -> dict[str, Any]:
    """Strictly discover, classify, and auto-bind one read-only bundle directory."""
    _, abs_dir = _coerce_bundle_dir_raw(dir_path, side=side)
    names = _scan_regular_json_names(abs_dir, side=side)

    analytical: list[dict[str, Any]] = []
    by_schema: dict[str, dict[str, Any]] = {}
    colocated_handoffs: list[dict[str, Any]] = []

    for fname in names:
        fpath = abs_dir / fname
        try:
            parsed, raw, digest = strict_inputs.load_strict_json(
                fpath,
                max_bytes=MAX_ARTIFACT_BYTES,
                label=f"{side}/{fname}",
            )
        except strict_inputs.StrictInputError as exc:
            if exc.kind in (strict_inputs.KIND_MALFORMED, strict_inputs.KIND_UTF8):
                raise DiscoveryValidationError(f"{side}/{fname}: {exc.reason}") from exc
            raise UnsafeIOError(f"{side}/{fname}: {exc.reason}", exc.kind) from exc

        if not isinstance(parsed, dict):
            raise UnsafeIOError(
                f"{side}/{fname}: top-level JSON value must be an object",
                strict_inputs.KIND_OTHER,
            )

        schema = parsed.get("schema")
        if isinstance(schema, str) and schema in SUPPORTED_ARTIFACT_SCHEMAS:
            if schema in by_schema:
                raise UnsafeIOError(
                    f"{side}/{fname}: duplicate analytical schema {schema!r} in bundle directory",
                    strict_inputs.KIND_OTHER,
                )
            if len(analytical) >= MAX_ARTIFACTS:
                raise UnsafeIOError(
                    f"{side} bundle directory exceeds MAX_ARTIFACTS ({MAX_ARTIFACTS})",
                    strict_inputs.KIND_WORK_CAP,
                )
            rec = {
                "name": fname,
                "path": fpath,
                "schema": schema,
                "parsed": parsed,
                "bytes": len(raw),
                "sha256": digest,
            }
            analytical.append(rec)
            by_schema[schema] = rec
        elif schema == SCHEMA_HANDOFFS:
            if len(raw) > MAX_HANDOFFS_BYTES:
                raise UnsafeIOError(
                    f"{side}/{fname}: raw handoffs file exceeds {MAX_HANDOFFS_BYTES} bytes",
                    strict_inputs.KIND_TOO_LARGE,
                )
            colocated_handoffs.append(
                {
                    "name": fname,
                    "path": fpath,
                    "bytes": len(raw),
                    "sha256": digest,
                }
            )
        else:
            raise UnsafeIOError(
                f"{side}/{fname}: unsupported schema {schema!r} inside bundle directory",
                strict_inputs.KIND_OTHER,
            )

    if len(analytical) == 0:
        raise UnsafeIOError(
            f"{side} bundle directory contains 0 analytical artifacts",
            strict_inputs.KIND_OTHER,
        )

    # Auto-bind co-located raw handoffs by SHA-256 (matching Explorer v6 Section 10 & export_bundle).
    by_sha: dict[str, dict[str, Any]] = {}
    for h_rec in colocated_handoffs:
        if h_rec["sha256"] in by_sha:
            raise UnsafeIOError(
                f"{side} bundle directory contains duplicate raw handoffs files with identical SHA-256 "
                f"({by_sha[h_rec['sha256']]['name']}, {h_rec['name']})",
                strict_inputs.KIND_OTHER,
            )
        by_sha[h_rec["sha256"]] = h_rec

    single_shas: set[str] = set()
    compare_base_sha: str | None = None
    compare_cand_sha: str | None = None
    for art in analytical:
        s_sha, b_sha, c_sha = _extract_claimed_lineage(art["schema"], art["parsed"])
        if s_sha is not None:
            single_shas.add(s_sha)
        if b_sha is not None:
            compare_base_sha = b_sha
        if c_sha is not None:
            compare_cand_sha = c_sha

    referenced_shas: set[str] = set(single_shas)
    if compare_base_sha is not None:
        referenced_shas.add(compare_base_sha)
    if compare_cand_sha is not None:
        referenced_shas.add(compare_cand_sha)

    unreferenced = [h for h in colocated_handoffs if h["sha256"] not in referenced_shas]
    resolved_handoffs: Path | str | None = explicit_handoffs
    resolved_baseline: Path | str | None = explicit_baseline
    resolved_candidate: Path | str | None = explicit_candidate

    if unreferenced:
        # Allow a single co-located raw handoffs file when no explicit --handoffs override is given
        # and there is a single primary SHA so verify_bundle reports clean lineage_consistency=fail (exit 1).
        if (
            len(unreferenced) == 1
            and len(colocated_handoffs) == 1
            and explicit_handoffs is None
            and len(single_shas) == 1
            and compare_base_sha is None
            and compare_cand_sha is None
        ):
            resolved_handoffs = unreferenced[0]["path"]
        else:
            raise UnsafeIOError(
                f"{side} bundle directory contains ambiguous or extraneous raw handoffs file: "
                f"{unreferenced[0]['name']}",
                strict_inputs.KIND_OTHER,
            )
    else:
        if resolved_handoffs is None and len(single_shas) == 1:
            p_sha = next(iter(single_shas))
            if p_sha in by_sha:
                resolved_handoffs = by_sha[p_sha]["path"]
        if resolved_baseline is None and compare_base_sha is not None and compare_base_sha in by_sha:
            resolved_baseline = by_sha[compare_base_sha]["path"]
        if resolved_candidate is None and compare_cand_sha is not None and compare_cand_sha in by_sha:
            resolved_candidate = by_sha[compare_cand_sha]["path"]

    return {
        "analytical": analytical,
        "by_schema": by_schema,
        "colocated_handoffs": colocated_handoffs,
        "handoffs_path": resolved_handoffs,
        "baseline_path": resolved_baseline,
        "candidate_path": resolved_candidate,
    }


# ---------------------------------------------------------------------------
# Symmetric, 100% float-free diff primitives
# ---------------------------------------------------------------------------


def _int_delta(before: int, after: int) -> dict[str, int]:
    return {"before": before, "after": after, "delta": after - before}


def _nullable_int_delta(before: int | None, after: int | None) -> dict[str, Any]:
    if before is None and after is None:
        return {"before": None, "after": None, "delta": None, "transition": "unchanged"}
    if before is None:
        return {"before": None, "after": after, "delta": None, "transition": "null_to_value"}
    if after is None:
        return {"before": before, "after": None, "delta": None, "transition": "value_to_null"}
    return {
        "before": before,
        "after": after,
        "delta": after - before,
        "transition": "unchanged" if before == after else "changed",
    }


def _feasibility_delta(before: int | None, after: int | None) -> dict[str, Any]:
    if before is None and after is None:
        return {
            "before": None,
            "after": None,
            "delta": None,
            "status": "unchanged_infeasible",
        }
    if before is None:
        return {
            "before": None,
            "after": after,
            "delta": None,
            "status": "infeasible -> feasible",
        }
    if after is None:
        return {
            "before": before,
            "after": None,
            "delta": None,
            "status": "feasible -> infeasible",
        }
    return {
        "before": before,
        "after": after,
        "delta": after - before,
        "status": "unchanged_feasible" if before == after else "changed",
    }


def _value_change(before: Any, after: Any) -> dict[str, Any]:
    return {"before": before, "after": after, "changed": before != after}


def _set_diff_str(before_items: Iterable[Any], after_items: Iterable[Any]) -> dict[str, list[str]]:
    b_set: set[str] = set()
    for item in before_items:
        b_set.add(_require_str(item, "set_diff_str.before"))
    a_set: set[str] = set()
    for item in after_items:
        a_set.add(_require_str(item, "set_diff_str.after"))
    return {
        "added": sorted(a_set - b_set),
        "removed": sorted(b_set - a_set),
    }


def _set_diff_int(before_items: Iterable[Any], after_items: Iterable[Any]) -> dict[str, list[int]]:
    b_set: set[int] = set()
    for item in before_items:
        b_set.add(_require_int(item, "set_diff_int.before"))
    a_set: set[int] = set()
    for item in after_items:
        a_set.add(_require_int(item, "set_diff_int.after"))
    return {
        "added": sorted(a_set - b_set),
        "removed": sorted(b_set - a_set),
    }


def _bool_nullable_transition(before: bool | None, after: bool | None) -> str:
    if before == after:
        return "unchanged"

    def _tok(v: bool | None) -> str:
        if v is None:
            return "null"
        return "true" if v else "false"

    return f"{_tok(before)} -> {_tok(after)}"


def _record_lower_is_better(
    regressions: list[dict[str, Any]],
    improvements: list[dict[str, Any]],
    *,
    schema: str,
    scope: str,
    metric: str,
    before: int,
    after: int,
) -> None:
    if after > before:
        regressions.append(
            {
                "after": after,
                "before": before,
                "delta": after - before,
                "direction": "regressed",
                "metric": metric,
                "schema": schema,
                "scope": scope,
            }
        )
    elif after < before:
        improvements.append(
            {
                "after": after,
                "before": before,
                "delta": after - before,
                "direction": "improved",
                "metric": metric,
                "schema": schema,
                "scope": scope,
            }
        )


def _record_frontier_metric(
    regressions: list[dict[str, Any]],
    improvements: list[dict[str, Any]],
    *,
    schema: str,
    scope: str,
    metric: str,
    before: int | None,
    after: int | None,
) -> None:
    if before == after:
        return
    if before is not None and after is None:
        regressions.append(
            {
                "after": None,
                "before": before,
                "delta": None,
                "direction": "regressed",
                "metric": metric,
                "schema": schema,
                "scope": scope,
            }
        )
    elif before is None and after is not None:
        improvements.append(
            {
                "after": after,
                "before": None,
                "delta": None,
                "direction": "improved",
                "metric": metric,
                "schema": schema,
                "scope": scope,
            }
        )
    elif before is not None and after is not None:
        _record_lower_is_better(
            regressions,
            improvements,
            schema=schema,
            scope=scope,
            metric=metric,
            before=before,
            after=after,
        )


# ---------------------------------------------------------------------------
# Per-schema diff builders (all 7 schemas, 100% float-free)
# ---------------------------------------------------------------------------


def _diff_strict_audit(
    before: dict[str, Any], after: dict[str, Any], *, status: str
) -> dict[str, Any]:
    b_as_of = _require_nullable_int(before.get("as_of_minute"), "strict-audit.as_of_minute")
    a_as_of = _require_nullable_int(after.get("as_of_minute"), "strict-audit.as_of_minute")
    b_cmp = _require_nullable_int(
        before.get("compare_from_minute"), "strict-audit.compare_from_minute"
    )
    a_cmp = _require_nullable_int(
        after.get("compare_from_minute"), "strict-audit.compare_from_minute"
    )

    b_audits = _require_list(before.get("audits"), "strict-audit.audits")
    a_audits = _require_list(after.get("audits"), "strict-audit.audits")
    b_by_sc = {_require_str(_require_dict(r, "audit")["scenario"], "scenario"): r for r in b_audits}
    a_by_sc = {_require_str(_require_dict(r, "audit")["scenario"], "scenario"): r for r in a_audits}

    b_dep_total = sum(
        len(_require_list(r.get("dependency_issues", []), "dependency_issues"))
        for r in b_by_sc.values()
    )
    a_dep_total = sum(
        len(_require_list(r.get("dependency_issues", []), "dependency_issues"))
        for r in a_by_sc.values()
    )
    b_rq_total = (
        sum(len(_require_str_list(r.get("review_queue"), "review_queue")) for r in b_by_sc.values())
        if b_as_of is not None
        else None
    )
    a_rq_total = (
        sum(len(_require_str_list(r.get("review_queue"), "review_queue")) for r in a_by_sc.values())
        if a_as_of is not None
        else None
    )

    scenarios_out: list[dict[str, Any]] = []
    for sc_id in sorted(set(b_by_sc) & set(a_by_sc)):
        b_sc = b_by_sc[sc_id]
        a_sc = a_by_sc[sc_id]
        b_deps = _require_list(b_sc.get("dependency_issues", []), "dependency_issues")
        a_deps = _require_list(a_sc.get("dependency_issues", []), "dependency_issues")
        if b_as_of is not None and a_as_of is not None:
            b_rq = set(_require_str_list(b_sc.get("review_queue"), "before.review_queue"))
            a_rq = set(_require_str_list(a_sc.get("review_queue"), "after.review_queue"))
            rq_diff: dict[str, Any] = {
                "available": True,
                "count_delta": len(a_rq) - len(b_rq),
                "entered": sorted(a_rq - b_rq),
                "exited": sorted(b_rq - a_rq),
            }
        else:
            rq_diff = {
                "after_count": (
                    len(_require_str_list(a_sc.get("review_queue"), "after.review_queue"))
                    if a_as_of is not None
                    else None
                ),
                "available": False,
                "before_count": (
                    len(_require_str_list(b_sc.get("review_queue"), "before.review_queue"))
                    if b_as_of is not None
                    else None
                ),
                "count_delta": None,
                "entered": [],
                "exited": [],
            }

        b_jobs: dict[str, dict[str, Any]] = {}
        for j in _require_list(b_sc.get("jobs"), "jobs"):
            jd = _require_dict(j, "job")
            jid = _require_str(jd.get("job_id"), "job_id")
            if jid in b_jobs:
                raise ValidationError(f"duplicate job_id {jid!r} in before strict-audit")
            b_jobs[jid] = jd
        a_jobs: dict[str, dict[str, Any]] = {}
        for j in _require_list(a_sc.get("jobs"), "jobs"):
            jd = _require_dict(j, "job")
            jid = _require_str(jd.get("job_id"), "job_id")
            if jid in a_jobs:
                raise ValidationError(f"duplicate job_id {jid!r} in after strict-audit")
            a_jobs[jid] = jd
        transitions: list[dict[str, Any]] = []
        for jid in sorted(set(b_jobs) & set(a_jobs)):
            bj = b_jobs[jid]
            aj = a_jobs[jid]
            b_st = _require_str(bj.get("status"), "before.job.status")
            a_st = _require_str(aj.get("status"), "after.job.status")
            b_dl = _require_nullable_int(bj.get("delay_minutes"), "before.job.delay_minutes")
            a_dl = _require_nullable_int(aj.get("delay_minutes"), "after.job.delay_minutes")
            b_ev = _require_nullable_bool(bj.get("evidence_recorded"), "before.job.evidence_recorded")
            a_ev = _require_nullable_bool(aj.get("evidence_recorded"), "after.job.evidence_recorded")
            if b_st != a_st or b_dl != a_dl or b_ev != a_ev:
                transitions.append(
                    {
                        "delay_minutes": _nullable_int_delta(b_dl, a_dl),
                        "evidence_recorded": _value_change(b_ev, a_ev),
                        "job_id": jid,
                        "status": _value_change(b_st, a_st),
                    }
                )

        scenarios_out.append(
            {
                "dependency_issue_count": _int_delta(len(b_deps), len(a_deps)),
                "job_changes": _set_diff_str(b_jobs.keys(), a_jobs.keys()),
                "job_count_delta": _require_int(a_sc["job_count"], "job_count")
                - _require_int(b_sc["job_count"], "job_count"),
                "job_transitions": transitions,
                "review_queue_diff": rq_diff,
                "scenario": sc_id,
            }
        )

    return {
        "as_of_minute": _nullable_int_delta(b_as_of, a_as_of),
        "compare_from_minute": _nullable_int_delta(b_cmp, a_cmp),
        "scenario_changes": _set_diff_str(b_by_sc.keys(), a_by_sc.keys()),
        "scenarios": scenarios_out,
        "status": status,
        "total_dependency_issues": _int_delta(b_dep_total, a_dep_total),
        "total_review_queue_count": _nullable_int_delta(b_rq_total, a_rq_total),
    }


def _sum_ql_dwell_by_reason(ql_art: dict[str, Any]) -> dict[str, int]:
    totals: dict[str, int] = {r: 0 for r in queue_lifecycle.DWELL_REASONS}
    for sc in _require_list(ql_art.get("scenarios"), "queue-lifecycle.scenarios"):
        sc_d = _require_dict(sc, "queue-lifecycle.scenario")
        for jl in _require_list(sc_d.get("job_lifecycles"), "job_lifecycles"):
            jl_d = _require_dict(jl, "job_lifecycle")
            dbr = _require_dict(jl_d.get("dwell_by_reason"), "dwell_by_reason")
            for reason in queue_lifecycle.DWELL_REASONS:
                totals[reason] += _require_int(dbr.get(reason), f"dwell_by_reason.{reason}")
    return totals


def _diff_queue_lifecycle(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    status: str,
    regressions: list[dict[str, Any]],
    improvements: list[dict[str, Any]],
) -> dict[str, Any]:
    b_ds = _require_dict(before.get("document_summary"), "before.document_summary")
    a_ds = _require_dict(after.get("document_summary"), "after.document_summary")

    b_h = _require_int(before.get("horizon_minute"), "horizon_minute")
    a_h = _require_int(after.get("horizon_minute"), "horizon_minute")
    b_ss = _require_int(
        before.get("document_steady_state_minute"), "document_steady_state_minute"
    )
    a_ss = _require_int(
        after.get("document_steady_state_minute"), "document_steady_state_minute"
    )

    ds_key_map: tuple[tuple[str, str], ...] = (
        ("scenario_count", "scenario_count"),
        ("total_jobs", "total_jobs"),
        ("total_queue_job_minutes", "total_queue_job_minutes"),
        ("total_own_cause_queue_minutes", "total_own_cause_queue_minutes"),
        ("total_cascade_only_queue_minutes", "total_cascade_only_queue_minutes"),
        ("max_scenario_peak_queue_depth", "peak_review_queue_depth_max"),
        ("persistent_queued_job_count_at_horizon", "persistent_queued_job_count_at_horizon"),
        ("cascade_only_job_count", "cascade_only_job_count"),
        ("irreversible_order_violation_job_count", "irreversible_order_violation_job_count"),
        ("total_transitions", "total_transitions"),
    )
    ds_deltas: dict[str, dict[str, int]] = {}
    for out_k, src_k in ds_key_map:
        ds_deltas[out_k] = _int_delta(
            _require_int(b_ds.get(src_k), f"before.document_summary.{src_k}"),
            _require_int(a_ds.get(src_k), f"after.document_summary.{src_k}"),
        )

    for metric in (
        "total_queue_job_minutes",
        "persistent_queued_job_count_at_horizon",
        "irreversible_order_violation_job_count",
        "max_scenario_peak_queue_depth",
    ):
        _record_lower_is_better(
            regressions,
            improvements,
            schema=SCHEMA_QUEUE_LIFECYCLE,
            scope="document",
            metric=metric,
            before=ds_deltas[metric]["before"],
            after=ds_deltas[metric]["after"],
        )

    b_dbr = _sum_ql_dwell_by_reason(before)
    a_dbr = _sum_ql_dwell_by_reason(after)
    dwell_deltas = {r: _int_delta(b_dbr[r], a_dbr[r]) for r in queue_lifecycle.DWELL_REASONS}

    b_scs = {
        _require_str(_require_dict(s, "sc")["scenario"], "scenario"): s
        for s in _require_list(before.get("scenarios"), "scenarios")
    }
    a_scs = {
        _require_str(_require_dict(s, "sc")["scenario"], "scenario"): s
        for s in _require_list(after.get("scenarios"), "scenarios")
    }
    scenarios_out: list[dict[str, Any]] = []
    for sc_id in sorted(set(b_scs) & set(a_scs)):
        bs = _require_dict(b_scs[sc_id].get("summary"), "summary")
        as_ = _require_dict(a_scs[sc_id].get("summary"), "summary")
        bca = _require_dict(b_scs[sc_id].get("cascade_analysis"), "cascade_analysis")
        aca = _require_dict(a_scs[sc_id].get("cascade_analysis"), "cascade_analysis")
        b_pers = _require_str_list(bs.get("persistent_queued_jobs_at_horizon"), "persistent")
        a_pers = _require_str_list(as_.get("persistent_queued_jobs_at_horizon"), "persistent")
        b_irr = _require_str_list(bca.get("irreversible_order_violation_jobs"), "irreversible")
        a_irr = _require_str_list(aca.get("irreversible_order_violation_jobs"), "irreversible")
        scenarios_out.append(
            {
                "irreversible_order_violation_job_count_delta": len(a_irr) - len(b_irr),
                "max_delay_minutes": _nullable_int_delta(
                    _require_nullable_int(bs.get("max_delay_minutes"), "max_delay_minutes"),
                    _require_nullable_int(as_.get("max_delay_minutes"), "max_delay_minutes"),
                ),
                "peak_review_queue_depth_delta": _require_int(
                    as_.get("peak_review_queue_depth"), "peak_review_queue_depth"
                )
                - _require_int(bs.get("peak_review_queue_depth"), "peak_review_queue_depth"),
                "persistent_jobs_diff": _set_diff_str(b_pers, a_pers),
                "persistent_queued_job_count_delta": len(a_pers) - len(b_pers),
                "scenario": sc_id,
                "total_cascade_only_queue_minutes_delta": _require_int(
                    as_.get("total_cascade_only_queue_minutes"), "total_cascade_only_queue_minutes"
                )
                - _require_int(
                    bs.get("total_cascade_only_queue_minutes"), "total_cascade_only_queue_minutes"
                ),
                "total_own_cause_queue_minutes_delta": _require_int(
                    as_.get("total_own_cause_queue_minutes"), "total_own_cause_queue_minutes"
                )
                - _require_int(
                    bs.get("total_own_cause_queue_minutes"), "total_own_cause_queue_minutes"
                ),
                "total_queue_job_minutes_delta": _require_int(
                    as_.get("total_queue_job_minutes"), "total_queue_job_minutes"
                )
                - _require_int(bs.get("total_queue_job_minutes"), "total_queue_job_minutes"),
            }
        )

    b_sw = before.get("receipt_latency_sweep")
    a_sw = after.get("receipt_latency_sweep")
    if b_sw is None and a_sw is None:
        sweep_diff: dict[str, Any] = {"status": "absent"}
    elif b_sw is None and isinstance(a_sw, dict):
        sweep_diff = {
            "after_deltas_minutes": _require_int_list(
                a_sw.get("deltas_minutes"), "after.receipt_latency_sweep.deltas_minutes"
            ),
            "before_deltas_minutes": None,
            "status": "added",
        }
    elif isinstance(b_sw, dict) and a_sw is None:
        sweep_diff = {
            "after_deltas_minutes": None,
            "before_deltas_minutes": _require_int_list(
                b_sw.get("deltas_minutes"), "before.receipt_latency_sweep.deltas_minutes"
            ),
            "status": "removed",
        }
    else:
        b_sw_d = _require_dict(b_sw, "before.receipt_latency_sweep")
        a_sw_d = _require_dict(a_sw, "after.receipt_latency_sweep")
        b_rows = {
            _require_int(_require_dict(r, "row")["delta_minutes"], "delta_minutes"): r
            for r in _require_list(b_sw_d.get("rows"), "rows")
        }
        a_rows = {
            _require_int(_require_dict(r, "row")["delta_minutes"], "delta_minutes"): r
            for r in _require_list(a_sw_d.get("rows"), "rows")
        }
        matched_rows: list[dict[str, Any]] = []
        for delta_m in sorted(set(b_rows) & set(a_rows)):
            br = b_rows[delta_m]
            ar = a_rows[delta_m]
            matched_rows.append(
                {
                    "delta_minutes": delta_m,
                    "extra_queue_job_minutes_vs_baseline": _int_delta(
                        _require_int(
                            br.get("extra_queue_job_minutes_vs_baseline"), "extra_queue"
                        ),
                        _require_int(
                            ar.get("extra_queue_job_minutes_vs_baseline"), "extra_queue"
                        ),
                    ),
                    "peak_review_queue_depth_max": _int_delta(
                        _require_int(br.get("peak_review_queue_depth_max"), "peak"),
                        _require_int(ar.get("peak_review_queue_depth_max"), "peak"),
                    ),
                    "persistent_queued_count_at_horizon": _int_delta(
                        _require_int(
                            br.get("persistent_queued_count_at_horizon"), "persistent"
                        ),
                        _require_int(
                            ar.get("persistent_queued_count_at_horizon"), "persistent"
                        ),
                    ),
                    "total_cascade_only_queue_minutes": _int_delta(
                        _require_int(br.get("total_cascade_only_queue_minutes"), "cascade"),
                        _require_int(ar.get("total_cascade_only_queue_minutes"), "cascade"),
                    ),
                    "total_own_cause_queue_minutes": _int_delta(
                        _require_int(br.get("total_own_cause_queue_minutes"), "own"),
                        _require_int(ar.get("total_own_cause_queue_minutes"), "own"),
                    ),
                    "total_queue_job_minutes": _int_delta(
                        _require_int(br.get("total_queue_job_minutes"), "total"),
                        _require_int(ar.get("total_queue_job_minutes"), "total"),
                    ),
                }
            )
        sweep_diff = {
            "deltas_minutes_diff": _set_diff_int(
                b_sw_d["deltas_minutes"], a_sw_d["deltas_minutes"]
            ),
            "matched_rows": matched_rows,
            "scope": _value_change(b_sw_d["scope"], a_sw_d["scope"]),
            "status": "present",
            "sweep_horizon_minute": _int_delta(
                _require_int(b_sw_d.get("sweep_horizon_minute"), "sweep_horizon_minute"),
                _require_int(a_sw_d.get("sweep_horizon_minute"), "sweep_horizon_minute"),
            ),
        }

    return {
        "document_summary_deltas": ds_deltas,
        "dwell_by_reason_deltas": dwell_deltas,
        "horizon_minute": _int_delta(b_h, a_h),
        "receipt_latency_sweep": sweep_diff,
        "scenario_changes": _set_diff_str(b_scs.keys(), a_scs.keys()),
        "scenarios": scenarios_out,
        "status": status,
        "steady_state_minute": _int_delta(b_ss, a_ss),
    }


def _diff_review_decision(
    before: dict[str, Any], after: dict[str, Any], *, status: str
) -> dict[str, Any]:
    return {
        "as_of_minute": _int_delta(
            _require_int(before.get("as_of_minute"), "as_of_minute"),
            _require_int(after.get("as_of_minute"), "as_of_minute"),
        ),
        "decision": _value_change(
            _require_str(before.get("decision"), "before.decision"),
            _require_str(after.get("decision"), "after.decision"),
        ),
        "evidence_recorded": _value_change(
            _require_nullable_bool(before.get("evidence_recorded"), "before.evidence_recorded"),
            _require_nullable_bool(after.get("evidence_recorded"), "after.evidence_recorded"),
        ),
        "in_review_queue": _value_change(
            _require_bool(before.get("in_review_queue"), "before.in_review_queue"),
            _require_bool(after.get("in_review_queue"), "after.in_review_queue"),
        ),
        "job_id": _value_change(
            _require_str(before.get("job_id"), "before.job_id"),
            _require_str(after.get("job_id"), "after.job_id"),
        ),
        "job_status": _value_change(
            _require_str(before.get("status"), "before.status"),
            _require_str(after.get("status"), "after.status"),
        ),
        "queue_sha256": _value_change(
            _require_str(before.get("queue_sha256"), "before.queue_sha256"),
            _require_str(after.get("queue_sha256"), "after.queue_sha256"),
        ),
        "scenario_id": _value_change(
            _require_str(before.get("scenario_id"), "before.scenario_id"),
            _require_str(after.get("scenario_id"), "after.scenario_id"),
        ),
        "status": status,
    }


def _diff_review_triage(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    status: str,
    regressions: list[dict[str, Any]],
    improvements: list[dict[str, Any]],
) -> dict[str, Any]:
    bp = _require_dict(before.get("parameters"), "before.parameters")
    ap = _require_dict(after.get("parameters"), "after.parameters")
    bs = _require_dict(before.get("summary"), "before.summary")
    as_ = _require_dict(after.get("summary"), "after.summary")

    outcome_keys = (
        "triaged_persistent_count",
        "triaged_transient_churn_count",
        "untriaged_persistent_count",
        "organically_cleared_without_triage_count",
        "never_queued_job_count",
    )
    outcome_deltas = {
        k: _int_delta(_require_int(bs.get(k), k), _require_int(as_.get(k), k))
        for k in outcome_keys
    }

    summary_int_keys = (
        "total_jobs",
        "ever_queued_job_count",
        "persistent_at_horizon_count",
        "total_triaged_items",
        "total_shift_capacity_minutes",
        "total_triage_minutes",
        "idle_shift_minutes",
        "peak_active_untriaged_depth",
        "irreversible_triaged_count",
        "irreversible_untriaged_count",
    )
    summary_deltas: dict[str, Any] = {
        k: _int_delta(_require_int(bs.get(k), k), _require_int(as_.get(k), k))
        for k in summary_int_keys
    }
    summary_deltas["max_wait_minutes"] = _nullable_int_delta(
        _require_nullable_int(bs.get("max_wait_minutes"), "max_wait_minutes"),
        _require_nullable_int(as_.get("max_wait_minutes"), "max_wait_minutes"),
    )

    for metric in (
        "untriaged_persistent_count",
        "triaged_transient_churn_count",
        "irreversible_untriaged_count",
        "peak_active_untriaged_depth",
    ):
        _record_lower_is_better(
            regressions,
            improvements,
            schema=SCHEMA_REVIEW_TRIAGE,
            scope="document",
            metric=metric,
            before=_require_int(bs.get(metric), metric),
            after=_require_int(as_.get(metric), metric),
        )

    b_srs: dict[str, dict[str, Any]] = {}
    for sr in _require_list(before.get("shift_reports"), "before.shift_reports"):
        srd = _require_dict(sr, "before.shift_report")
        lbl = _require_str(srd.get("label"), "before.shift.label")
        if lbl in b_srs:
            raise ValidationError(f"duplicate shift_report label {lbl!r} in before review-triage")
        b_srs[lbl] = srd
    a_srs: dict[str, dict[str, Any]] = {}
    for sr in _require_list(after.get("shift_reports"), "after.shift_reports"):
        srd = _require_dict(sr, "after.shift_report")
        lbl = _require_str(srd.get("label"), "after.shift.label")
        if lbl in a_srs:
            raise ValidationError(f"duplicate shift_report label {lbl!r} in after review-triage")
        a_srs[lbl] = srd
    matched_shifts: list[dict[str, Any]] = []
    for label in sorted(set(b_srs) & set(a_srs)):
        bsr = b_srs[label]
        asr = a_srs[label]
        matched_shifts.append(
            {
                "carryover_end_count": _int_delta(
                    _require_int(
                        bsr.get("active_untriaged_at_shift_end"),
                        "active_untriaged_at_shift_end",
                    ),
                    _require_int(
                        asr.get("active_untriaged_at_shift_end"),
                        "active_untriaged_at_shift_end",
                    ),
                ),
                "duration_minutes": _int_delta(
                    _require_int(bsr.get("duration_minutes"), "duration_minutes"),
                    _require_int(asr.get("duration_minutes"), "duration_minutes"),
                ),
                "end_minute": _int_delta(
                    _require_int(bsr.get("end_minute"), "end_minute"),
                    _require_int(asr.get("end_minute"), "end_minute"),
                ),
                "idle_minutes": _int_delta(
                    _require_int(bsr.get("idle_minutes"), "idle_minutes"),
                    _require_int(asr.get("idle_minutes"), "idle_minutes"),
                ),
                "label": label,
                "start_minute": _int_delta(
                    _require_int(bsr.get("start_minute"), "start_minute"),
                    _require_int(asr.get("start_minute"), "start_minute"),
                ),
                "triage_minutes": _int_delta(
                    _require_int(bsr.get("triage_minutes"), "triage_minutes"),
                    _require_int(asr.get("triage_minutes"), "triage_minutes"),
                ),
                "triaged_count": _int_delta(
                    _require_int(bsr.get("triaged_count"), "triaged_count"),
                    _require_int(asr.get("triaged_count"), "triaged_count"),
                ),
            }
        )

    b_jos: dict[tuple[str, str], dict[str, Any]] = {}
    for jo in _require_list(before.get("job_outcomes"), "before.job_outcomes"):
        jod = _require_dict(jo, "before.job_outcome")
        jkey = (
            _require_str(jod.get("scenario_id"), "before.job_outcome.scenario_id"),
            _require_str(jod.get("job_id"), "before.job_outcome.job_id"),
        )
        if jkey in b_jos:
            raise ValidationError(
                f"duplicate job_outcome ({jkey[0]!r}, {jkey[1]!r}) in before review-triage"
            )
        b_jos[jkey] = jod
    a_jos: dict[tuple[str, str], dict[str, Any]] = {}
    for jo in _require_list(after.get("job_outcomes"), "after.job_outcomes"):
        jod = _require_dict(jo, "after.job_outcome")
        jkey = (
            _require_str(jod.get("scenario_id"), "after.job_outcome.scenario_id"),
            _require_str(jod.get("job_id"), "after.job_outcome.job_id"),
        )
        if jkey in a_jos:
            raise ValidationError(
                f"duplicate job_outcome ({jkey[0]!r}, {jkey[1]!r}) in after review-triage"
            )
        a_jos[jkey] = jod
    job_transitions: list[dict[str, Any]] = []
    for key in sorted(set(b_jos) & set(a_jos)):
        bjo = b_jos[key]
        ajo = a_jos[key]
        b_out = _require_str(bjo.get("outcome"), "before.job_outcome.outcome")
        a_out = _require_str(ajo.get("outcome"), "after.job_outcome.outcome")
        bw = _require_nullable_int(bjo.get("wait_minutes"), "before.job_outcome.wait_minutes")
        aw = _require_nullable_int(ajo.get("wait_minutes"), "after.job_outcome.wait_minutes")
        b_rem = _require_bool(
            bjo.get("remains_queued_at_horizon"), "before.job_outcome.remains_queued_at_horizon"
        )
        a_rem = _require_bool(
            ajo.get("remains_queued_at_horizon"), "after.job_outcome.remains_queued_at_horizon"
        )
        if b_out != a_out or bw != aw or b_rem != a_rem:
            job_transitions.append(
                {
                    "job_id": key[1],
                    "outcome": _value_change(b_out, a_out),
                    "remains_queued_at_horizon": _value_change(b_rem, a_rem),
                    "scenario_id": key[0],
                    "wait_minutes": _nullable_int_delta(bw, aw),
                }
            )

    b_pc = before.get("policy_comparison")
    a_pc = after.get("policy_comparison")
    if b_pc is None and a_pc is None:
        pc_diff: dict[str, Any] = {"status": "absent"}
    elif b_pc is None:
        pc_diff = {"status": "added"}
    elif a_pc is None:
        pc_diff = {"status": "removed"}
    else:
        b_pc_d = _require_dict(b_pc, "before.policy_comparison")
        a_pc_d = _require_dict(a_pc, "after.policy_comparison")
        pol_deltas: dict[str, Any] = {}
        pc_int_keys = (
            "triaged_persistent_count",
            "triaged_transient_churn_count",
            "untriaged_persistent_count",
            "organically_cleared_without_triage_count",
            "irreversible_triaged_count",
            "irreversible_untriaged_count",
            "total_triage_minutes",
            "peak_active_untriaged_depth",
        )
        for pol in review_triage.POLICIES:
            bp_pol = _require_dict(b_pc_d.get(pol), f"before.policy_comparison.{pol}")
            ap_pol = _require_dict(a_pc_d.get(pol), f"after.policy_comparison.{pol}")
            entry: dict[str, Any] = {
                k: _int_delta(_require_int(bp_pol.get(k), k), _require_int(ap_pol.get(k), k))
                for k in pc_int_keys
            }
            entry["max_wait_minutes"] = _nullable_int_delta(
                _require_nullable_int(bp_pol.get("max_wait_minutes"), "max_wait_minutes"),
                _require_nullable_int(ap_pol.get("max_wait_minutes"), "max_wait_minutes"),
            )
            entry["triage_order_changed"] = bp_pol.get("triage_order") != ap_pol.get(
                "triage_order"
            )
            pol_deltas[pol] = entry
        pc_diff = {"policies": pol_deltas, "status": "present"}

    return {
        "job_changes": {
            "added": [f"{sc}/{jid}" for sc, jid in sorted(set(a_jos) - set(b_jos))],
            "removed": [f"{sc}/{jid}" for sc, jid in sorted(set(b_jos) - set(a_jos))],
        },
        "job_outcome_transitions": job_transitions,
        "outcome_count_deltas": outcome_deltas,
        "parameters_diff": {
            "horizon_minute": _int_delta(
                _require_int(bp.get("horizon_minute"), "horizon_minute"),
                _require_int(ap.get("horizon_minute"), "horizon_minute"),
            ),
            "policy": _value_change(bp["policy"], ap["policy"]),
            "review_minutes_per_item": _int_delta(
                _require_int(bp.get("review_minutes_per_item"), "review_minutes_per_item"),
                _require_int(ap.get("review_minutes_per_item"), "review_minutes_per_item"),
            ),
            "shift_count": _int_delta(len(bp["shifts"]), len(ap["shifts"])),
            "shifts_changed": bp["shifts"] != ap["shifts"],
            "steady_state_minute": _int_delta(
                _require_int(bp.get("steady_state_minute"), "steady_state_minute"),
                _require_int(ap.get("steady_state_minute"), "steady_state_minute"),
            ),
        },
        "policy_comparison": pc_diff,
        "shift_changes": _set_diff_str(b_srs.keys(), a_srs.keys()),
        "shift_deltas": matched_shifts,
        "status": status,
        "summary_deltas": summary_deltas,
    }


def _diff_lifecycle_comparison(
    before: dict[str, Any], after: dict[str, Any], *, status: str
) -> dict[str, Any]:
    b_dd = _require_dict(_require_dict(before.get("document_deltas"), "dd").get("deltas"), "deltas")
    a_dd = _require_dict(_require_dict(after.get("document_deltas"), "dd").get("deltas"), "deltas")
    b_dbr = _require_dict(b_dd.get("dwell_by_reason"), "dwell_by_reason")
    a_dbr = _require_dict(a_dd.get("dwell_by_reason"), "dwell_by_reason")

    doc_shifts = {
        k: _int_delta(_require_int(b_dd.get(k), k), _require_int(a_dd.get(k), k))
        for k in artifact_bundle_verify._COMPARE_DOC_INT_KEYS
    }
    dwell_shifts = {
        r: _int_delta(_require_int(b_dbr.get(r), r), _require_int(a_dbr.get(r), r))
        for r in queue_lifecycle.DWELL_REASONS
    }

    return {
        "baseline_linkage": {
            "after_sha256": after["baseline"]["sha256"],
            "before_sha256": before["baseline"]["sha256"],
            "changed": before["baseline"]["sha256"] != after["baseline"]["sha256"],
        },
        "candidate_linkage": {
            "after_sha256": after["candidate"]["sha256"],
            "before_sha256": before["candidate"]["sha256"],
            "changed": before["candidate"]["sha256"] != after["candidate"]["sha256"],
        },
        "changed_job_count": _int_delta(
            _require_int(before.get("changed_job_count"), "changed_job_count"),
            _require_int(after.get("changed_job_count"), "changed_job_count"),
        ),
        "common_horizon_minute": _int_delta(
            _require_int(before.get("common_horizon_minute"), "common_horizon_minute"),
            _require_int(after.get("common_horizon_minute"), "common_horizon_minute"),
        ),
        "document_deltas_shift": doc_shifts,
        "dwell_by_reason_deltas_shift": dwell_shifts,
        "status": status,
    }


def _diff_staffing_envelope(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    status: str,
    regressions: list[dict[str, Any]],
    improvements: list[dict[str, Any]],
) -> dict[str, Any]:
    bp = _require_dict(before.get("parameters"), "before.parameters")
    ap = _require_dict(after.get("parameters"), "after.parameters")
    bs = _require_dict(before.get("summary"), "before.summary")
    as_ = _require_dict(after.get("summary"), "after.summary")
    bdoc = _require_dict(before.get("document"), "before.document")
    adoc = _require_dict(after.get("document"), "after.document")

    summary_keys = (
        "scenario_count",
        "grid_cell_count",
        "evaluated_scenario_cell_count",
        "document_policy_divergence_cell_count",
        "scenario_policy_divergence_cell_count",
        "document_graham_anomaly_count",
        "scenario_graham_anomaly_count",
        "document_review_rate_graham_anomaly_count",
        "scenario_review_rate_graham_anomaly_count",
    )
    summary_deltas = {
        k: _int_delta(_require_int(bs.get(k), k), _require_int(as_.get(k), k))
        for k in summary_keys
    }

    for scope, metric in (
        ("document", "document_graham_anomaly_count"),
        ("scenarios", "scenario_graham_anomaly_count"),
        ("document", "document_review_rate_graham_anomaly_count"),
        ("scenarios", "scenario_review_rate_graham_anomaly_count"),
    ):
        _record_lower_is_better(
            regressions,
            improvements,
            schema=SCHEMA_STAFFING_ENVELOPE,
            scope=scope,
            metric=metric,
            before=summary_deltas[metric]["before"],
            after=summary_deltas[metric]["after"],
        )

    # Frontier shifts (matched by (policy, receipt_delta, review_minutes_per_item)).
    def _index_frontiers(frontiers_raw: Any, side_lbl: str) -> dict[tuple[str, int, int], dict[str, Any]]:
        indexed: dict[tuple[str, int, int], dict[str, Any]] = {}
        for item in _require_list(frontiers_raw, f"{side_lbl}.document.frontiers"):
            fd = _require_dict(item, f"{side_lbl}.frontier")
            key = (
                _require_str(fd.get("policy"), f"{side_lbl}.frontier.policy"),
                _require_int(fd.get("receipt_delta"), f"{side_lbl}.frontier.receipt_delta"),
                _require_int(
                    fd.get("review_minutes_per_item"),
                    f"{side_lbl}.frontier.review_minutes_per_item",
                ),
            )
            if key in indexed:
                raise ValidationError(
                    f"duplicate frontier key {key!r} in {side_lbl} staffing-envelope"
                )
            indexed[key] = fd
        return indexed

    b_frontiers = _index_frontiers(bdoc.get("frontiers"), "before")
    a_frontiers = _index_frontiers(adoc.get("frontiers"), "after")
    pol_order = {p: idx for idx, p in enumerate(review_triage.POLICIES)}

    frontier_shifts: list[dict[str, Any]] = []
    for key in sorted(
        set(b_frontiers) & set(a_frontiers),
        key=lambda k: (k[1], k[2], pol_order.get(k[0], 99), k[0]),
    ):
        pol, r_delta, r_min = key
        bf = b_frontiers[key]
        af = a_frontiers[key]
        b_zc = _require_dict(
            bf.get("min_shift_duration_for_zero_carryover_by_start"),
            "min_shift_duration_for_zero_carryover_by_start",
        )
        a_zc = _require_dict(
            af.get("min_shift_duration_for_zero_carryover_by_start"),
            "min_shift_duration_for_zero_carryover_by_start",
        )
        zc_shifts: dict[str, Any] = {}
        for start_str in _sorted_minute_keys(
            set(b_zc) & set(a_zc), "min_shift_duration_for_zero_carryover_by_start"
        ):
            bv = _require_nullable_int(b_zc[start_str], "zc_min_dur")
            av = _require_nullable_int(a_zc[start_str], "zc_min_dur")
            zc_shifts[start_str] = _feasibility_delta(bv, av)
            _record_frontier_metric(
                regressions,
                improvements,
                schema=SCHEMA_STAFFING_ENVELOPE,
                scope=f"frontier:{pol}:d{r_delta}:r{r_min}:start{start_str}",
                metric="min_shift_duration_for_zero_carryover",
                before=bv,
                after=av,
            )

        b_sla = bf.get("min_shift_duration_for_sla_by_start")
        a_sla = af.get("min_shift_duration_for_sla_by_start")
        if b_sla is None and a_sla is None:
            sla_frontier_status = "absent"
            sla_shifts: dict[str, Any] | None = None
        elif b_sla is None and isinstance(a_sla, dict):
            sla_frontier_status = "added"
            sla_shifts = None
        elif isinstance(b_sla, dict) and a_sla is None:
            sla_frontier_status = "removed"
            sla_shifts = None
        else:
            b_sla_d = _require_dict(b_sla, "min_shift_duration_for_sla_by_start")
            a_sla_d = _require_dict(a_sla, "min_shift_duration_for_sla_by_start")
            sla_frontier_status = "present"
            sla_shifts = {}
            for start_str in _sorted_minute_keys(
                set(b_sla_d) & set(a_sla_d), "min_shift_duration_for_sla_by_start"
            ):
                bv = _require_nullable_int(b_sla_d[start_str], "sla_min_dur")
                av = _require_nullable_int(a_sla_d[start_str], "sla_min_dur")
                sla_shifts[start_str] = _feasibility_delta(bv, av)
                _record_frontier_metric(
                    regressions,
                    improvements,
                    schema=SCHEMA_STAFFING_ENVELOPE,
                    scope=f"frontier:{pol}:d{r_delta}:r{r_min}:start{start_str}",
                    metric="min_shift_duration_for_sla",
                    before=bv,
                    after=av,
                )

        frontier_shifts.append(
            {
                "earliest_zero_churn_min_shift_duration": _feasibility_delta(
                    _require_nullable_int(
                        bf.get("earliest_zero_churn_min_shift_duration"),
                        "earliest_zero_churn_min_shift_duration",
                    ),
                    _require_nullable_int(
                        af.get("earliest_zero_churn_min_shift_duration"),
                        "earliest_zero_churn_min_shift_duration",
                    ),
                ),
                "earliest_zero_churn_shift_start": _feasibility_delta(
                    _require_nullable_int(
                        bf.get("earliest_zero_churn_shift_start"),
                        "earliest_zero_churn_shift_start",
                    ),
                    _require_nullable_int(
                        af.get("earliest_zero_churn_shift_start"),
                        "earliest_zero_churn_shift_start",
                    ),
                ),
                "graham_anomaly_count": _int_delta(
                    len(_require_list(bf.get("graham_anomalies"), "graham_anomalies")),
                    len(_require_list(af.get("graham_anomalies"), "graham_anomalies")),
                ),
                "min_shift_duration_for_sla_by_start": sla_shifts,
                "min_shift_duration_for_zero_carryover_by_start": zc_shifts,
                "policy": pol,
                "receipt_delta": r_delta,
                "review_minutes_per_item": r_min,
                "sla_frontier_status": sla_frontier_status,
            }
        )

    # Matched document cell diffs (excluding float shift_utilization_ratio).
    def _index_cells(
        cells_raw: Any, side_lbl: str
    ) -> dict[tuple[int, int, int, int, str], dict[str, Any]]:
        indexed: dict[tuple[int, int, int, int, str], dict[str, Any]] = {}
        for c in _require_list(cells_raw, f"{side_lbl}.document.cells"):
            cd = _require_dict(c, f"{side_lbl}.cell")
            key = (
                _require_int(cd.get("receipt_delta"), f"{side_lbl}.cell.receipt_delta"),
                _require_int(
                    cd.get("review_minutes_per_item"),
                    f"{side_lbl}.cell.review_minutes_per_item",
                ),
                _require_int(cd.get("shift_start"), f"{side_lbl}.cell.shift_start"),
                _require_int(cd.get("shift_duration"), f"{side_lbl}.cell.shift_duration"),
                _require_str(cd.get("policy"), f"{side_lbl}.cell.policy"),
            )
            if key in indexed:
                raise ValidationError(
                    f"duplicate cell key {key!r} in {side_lbl} staffing-envelope"
                )
            indexed[key] = cd
        return indexed

    b_cells = _index_cells(bdoc.get("cells"), "before")
    a_cells = _index_cells(adoc.get("cells"), "after")
    matched_keys = sorted(
        set(b_cells) & set(a_cells),
        key=lambda k: (k[0], k[1], k[2], k[3], pol_order.get(k[4], 99), k[4]),
    )
    changed_cells: list[dict[str, Any]] = []
    sla_t2f = 0
    sla_f2t = 0
    for ckey in matched_keys:
        r_delta, r_min, s_start, s_dur, pol = ckey
        bc = b_cells[ckey]
        ac = a_cells[ckey]
        b_sla_sat = _require_nullable_bool(bc.get("sla_satisfied"), "before.cell.sla_satisfied")
        a_sla_sat = _require_nullable_bool(ac.get("sla_satisfied"), "after.cell.sla_satisfied")
        if b_sla_sat is True and a_sla_sat is False:
            sla_t2f += 1
            regressions.append(
                {
                    "after": False,
                    "before": True,
                    "delta": None,
                    "direction": "regressed",
                    "metric": "sla_satisfied",
                    "schema": SCHEMA_STAFFING_ENVELOPE,
                    "scope": f"cell:{pol}:d{r_delta}:r{r_min}:s{s_start}:dur{s_dur}",
                }
            )
        elif b_sla_sat is False and a_sla_sat is True:
            sla_f2t += 1
            improvements.append(
                {
                    "after": True,
                    "before": False,
                    "delta": None,
                    "direction": "improved",
                    "metric": "sla_satisfied",
                    "schema": SCHEMA_STAFFING_ENVELOPE,
                    "scope": f"cell:{pol}:d{r_delta}:r{r_min}:s{s_start}:dur{s_dur}",
                }
            )

        b_mw = _require_nullable_int(bc.get("max_triage_wait_minutes"), "max_triage_wait_minutes")
        a_mw = _require_nullable_int(ac.get("max_triage_wait_minutes"), "max_triage_wait_minutes")
        differs = (
            bc["untriaged_persistent_count"] != ac["untriaged_persistent_count"]
            or bc["triaged_persistent_count"] != ac["triaged_persistent_count"]
            or bc["triaged_transient_churn_count"] != ac["triaged_transient_churn_count"]
            or bc["total_triage_minutes"] != ac["total_triage_minutes"]
            or b_mw != a_mw
            or b_sla_sat != a_sla_sat
        )
        if differs:
            changed_cells.append(
                {
                    "max_triage_wait_minutes": _nullable_int_delta(b_mw, a_mw),
                    "policy": pol,
                    "receipt_delta": r_delta,
                    "review_minutes_per_item": r_min,
                    "shift_duration": s_dur,
                    "shift_start": s_start,
                    "sla_satisfied": {
                        "after": a_sla_sat,
                        "before": b_sla_sat,
                        "transition": _bool_nullable_transition(b_sla_sat, a_sla_sat),
                    },
                    "total_triage_minutes": _int_delta(
                        _require_int(bc.get("total_triage_minutes"), "total_triage_minutes"),
                        _require_int(ac.get("total_triage_minutes"), "total_triage_minutes"),
                    ),
                    "triaged_persistent_count": _int_delta(
                        _require_int(
                            bc.get("triaged_persistent_count"), "triaged_persistent_count"
                        ),
                        _require_int(
                            ac.get("triaged_persistent_count"), "triaged_persistent_count"
                        ),
                    ),
                    "triaged_transient_churn_count": _int_delta(
                        _require_int(
                            bc.get("triaged_transient_churn_count"),
                            "triaged_transient_churn_count",
                        ),
                        _require_int(
                            ac.get("triaged_transient_churn_count"),
                            "triaged_transient_churn_count",
                        ),
                    ),
                    "untriaged_persistent_count": _int_delta(
                        _require_int(
                            bc.get("untriaged_persistent_count"), "untriaged_persistent_count"
                        ),
                        _require_int(
                            ac.get("untriaged_persistent_count"), "untriaged_persistent_count"
                        ),
                    ),
                }
            )

    return {
        "frontier_shifts": frontier_shifts,
        "matched_cell_diffs": {
            "changed_cell_count": len(changed_cells),
            "changed_cells": changed_cells,
            "matched_cell_count": len(matched_keys),
            "sla_false_to_true_count": sla_f2t,
            "sla_true_to_false_count": sla_t2f,
        },
        "parameters_diff": {
            "grid_cell_count": _int_delta(
                _require_int(bp.get("grid_cell_count"), "grid_cell_count"),
                _require_int(ap.get("grid_cell_count"), "grid_cell_count"),
            ),
            "horizon_minute": _int_delta(
                _require_int(bp.get("horizon_minute"), "horizon_minute"),
                _require_int(ap.get("horizon_minute"), "horizon_minute"),
            ),
            "max_steady_state_minute": _int_delta(
                _require_int(bp.get("max_steady_state_minute"), "max_steady_state_minute"),
                _require_int(ap.get("max_steady_state_minute"), "max_steady_state_minute"),
            ),
            "policies_diff": _set_diff_str(bp["policies"], ap["policies"]),
            "receipt_deltas_diff": _set_diff_int(bp["receipt_deltas"], ap["receipt_deltas"]),
            "receipt_scope": _value_change(bp["receipt_scope"], ap["receipt_scope"]),
            "review_minutes_diff": _set_diff_int(bp["review_minutes"], ap["review_minutes"]),
            "shift_durations_diff": _set_diff_int(bp["shift_durations"], ap["shift_durations"]),
            "shift_starts_diff": _set_diff_int(bp["shift_starts"], ap["shift_starts"]),
            "sla_max_wait": _nullable_int_delta(
                _require_nullable_int(bp.get("sla_max_wait"), "sla_max_wait"),
                _require_nullable_int(ap.get("sla_max_wait"), "sla_max_wait"),
            ),
        },
        "status": status,
        "summary_deltas": summary_deltas,
    }


def _diff_local_inspector_receipt(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    status: str,
    regressions: list[dict[str, Any]],
    improvements: list[dict[str, Any]],
) -> dict[str, Any]:
    b_rq = set(_require_str_list(before.get("review_queue"), "before.review_queue"))
    a_rq = set(_require_str_list(after.get("review_queue"), "after.review_queue"))
    b_max_d = _require_int(before.get("max_queue_depth"), "max_queue_depth")
    a_max_d = _require_int(after.get("max_queue_depth"), "max_queue_depth")
    b_tot_q = _require_int(before.get("total_queue_job_minutes"), "total_queue_job_minutes")
    a_tot_q = _require_int(after.get("total_queue_job_minutes"), "total_queue_job_minutes")

    _record_lower_is_better(
        regressions,
        improvements,
        schema=SCHEMA_LOCAL_INSPECTOR_RECEIPT,
        scope="receipt",
        metric="total_queue_job_minutes",
        before=b_tot_q,
        after=a_tot_q,
    )
    _record_lower_is_better(
        regressions,
        improvements,
        schema=SCHEMA_LOCAL_INSPECTOR_RECEIPT,
        scope="receipt",
        metric="max_queue_depth",
        before=b_max_d,
        after=a_max_d,
    )

    return {
        "as_of_minute": _int_delta(
            _require_int(before.get("as_of_minute"), "as_of_minute"),
            _require_int(after.get("as_of_minute"), "as_of_minute"),
        ),
        "compare_from_minute": _int_delta(
            _require_int(before.get("compare_from_minute"), "compare_from_minute"),
            _require_int(after.get("compare_from_minute"), "compare_from_minute"),
        ),
        "dependency_issue_count": _int_delta(
            len(_require_list(before.get("dependency_issues"), "before.dependency_issues")),
            len(_require_list(after.get("dependency_issues"), "after.dependency_issues")),
        ),
        "max_queue_depth": _int_delta(b_max_d, a_max_d),
        "review_queue_diff": {
            "count_delta": len(a_rq) - len(b_rq),
            "entered": sorted(a_rq - b_rq),
            "exited": sorted(b_rq - a_rq),
        },
        "scenario": _value_change(
            _require_str(before.get("scenario"), "before.scenario"),
            _require_str(after.get("scenario"), "after.scenario"),
        ),
        "source_name": _value_change(
            _require_str(before.get("source_name"), "before.source_name"),
            _require_str(after.get("source_name"), "after.source_name"),
        ),
        "status": status,
        "steady_state_minute": _int_delta(
            _require_int(before.get("steady_state_minute"), "steady_state_minute"),
            _require_int(after.get("steady_state_minute"), "steady_state_minute"),
        ),
        "total_queue_job_minutes": _int_delta(b_tot_q, a_tot_q),
    }


# ---------------------------------------------------------------------------
# Lineage extraction & top-level diff orchestrator
# ---------------------------------------------------------------------------


def _extract_bundle_lineage_roles(
    discovered: dict[str, Any], verify_report: dict[str, Any]
) -> dict[str, tuple[str | None, int | None]]:
    lin = verify_report.get("lineage", {})
    p_sha = lin.get("primary_handoffs_sha256")
    p_bytes = lin.get("primary_handoffs_bytes")

    b_sha: str | None = lin.get("baseline_sha256")
    b_bytes: int | None = None
    c_sha: str | None = lin.get("candidate_sha256")
    c_bytes: int | None = None

    cmp_rec = discovered["by_schema"].get(SCHEMA_LIFECYCLE_COMPARISON)
    if cmp_rec is not None:
        parsed = cmp_rec["parsed"]
        b_blk = parsed.get("baseline")
        c_blk = parsed.get("candidate")
        if isinstance(b_blk, dict):
            if _is_sha256(b_blk.get("sha256")):
                b_sha = b_blk["sha256"]
            if _is_int(b_blk.get("bytes")):
                b_bytes = b_blk["bytes"]
        if isinstance(c_blk, dict):
            if _is_sha256(c_blk.get("sha256")):
                c_sha = c_blk["sha256"]
            if _is_int(c_blk.get("bytes")):
                c_bytes = c_blk["bytes"]

    return {
        "primary": (p_sha if _is_sha256(p_sha) else None, p_bytes if _is_int(p_bytes) else None),
        "baseline": (b_sha if _is_sha256(b_sha) else None, b_bytes if _is_int(b_bytes) else None),
        "candidate": (c_sha if _is_sha256(c_sha) else None, c_bytes if _is_int(c_bytes) else None),
    }


def _summarize_bundle_meta(
    discovered: dict[str, Any] | None,
    verify_report: dict[str, Any] | None,
    *,
    unsafe_io: bool,
    toctou_failed: bool,
) -> dict[str, Any]:
    if discovered is None:
        return {
            "artifact_count": 0,
            "checks": None,
            "handoff_file_count": 0,
            "lineage": None,
            "schemas": [],
            "unsafe_io": bool(unsafe_io),
            "verified": False,
        }
    return {
        "artifact_count": len(discovered["analytical"]),
        "checks": dict(verify_report["checks"]) if verify_report is not None else None,
        "handoff_file_count": len(discovered["colocated_handoffs"]),
        "lineage": dict(verify_report["lineage"]) if verify_report is not None else None,
        "schemas": [rec["schema"] for rec in discovered["analytical"]],
        "unsafe_io": bool(
            unsafe_io or (verify_report is not None and verify_report["unsafe_io"])
        ),
        "verified": bool(
            verify_report is not None and verify_report["valid"] and not toctou_failed
        ),
    }


def _check_verify_toctou(
    side: str, discovered: dict[str, Any], verify_report: dict[str, Any]
) -> str | None:
    v_arts = verify_report.get("artifacts", [])
    if len(v_arts) != len(discovered["analytical"]):
        return f"{side}: artifact count changed between discovery and verification"
    for disc, ver in zip(discovered["analytical"], v_arts):
        if ver.get("sha256") != disc["sha256"] or ver.get("bytes") != disc["bytes"]:
            return f"{side}/{disc['name']}: file bytes changed concurrently during verification"
    return None


def diff_bundles(
    *,
    before_dir: Path | str,
    after_dir: Path | str,
    before_handoffs: Path | str | None = None,
    before_baseline: Path | str | None = None,
    before_candidate: Path | str | None = None,
    after_handoffs: Path | str | None = None,
    after_baseline: Path | str | None = None,
    after_candidate: Path | str | None = None,
    replay: bool = False,
    check_generator_sha256: bool = False,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Strictly discover, pre-verify, and diff two exported synthetic analytical bundle directories."""
    resolved_root = _resolve_repo_root(repo_root)
    if type(replay) is not bool:
        raise UsageError("replay must be a boolean")
    if type(check_generator_sha256) is not bool:
        raise UsageError("check_generator_sha256 must be a boolean")

    checks: dict[str, str] = {k: CHECK_NOT_EVALUATED for k in DIFF_CHECK_KEYS}
    errors: list[str] = []

    saw_unsafe_file_io = False
    saw_symlink_parent = False
    saw_unsafe_discovery = False
    evaluated_any_read = False
    discovery_failed = False
    side_unsafe_io: dict[str, bool] = {"before": False, "after": False}
    side_toctou_failed: dict[str, bool] = {"before": False, "after": False}

    gen_sha, gen_err_kind = _generator_sha256_with_kind()
    evaluated_any_read = True
    if gen_sha is None:
        saw_unsafe_file_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Strict read-only directory discovery on both bundles.
    disc_before: dict[str, Any] | None = None
    disc_after: dict[str, Any] | None = None
    for side, d_path, h_opt, b_opt, c_opt in (
        ("before", before_dir, before_handoffs, before_baseline, before_candidate),
        ("after", after_dir, after_handoffs, after_baseline, after_candidate),
    ):
        try:
            disc = _discover_bundle_dir(
                d_path,
                side=side,
                explicit_handoffs=h_opt,
                explicit_baseline=b_opt,
                explicit_candidate=c_opt,
            )
        except UnsafeIOError as exc:
            discovery_failed = True
            side_unsafe_io[side] = True
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_FILE_KINDS:
                saw_unsafe_file_io = True
            else:
                saw_unsafe_discovery = True
            errors.append(f"{side}: {_redact_host_paths(str(exc), resolved_root)}")
        except DiscoveryValidationError as exc:
            discovery_failed = True
            errors.append(f"{side}: {_redact_host_paths(str(exc), resolved_root)}")
        else:
            if side == "before":
                disc_before = disc
            else:
                disc_after = disc

    checks["strict_bundle_discovery"] = CHECK_FAIL if discovery_failed else CHECK_PASS

    # 2. Fail-closed pre-verification via unmodified artifact_bundle_verify.verify_bundle().
    ver_before: dict[str, Any] | None = None
    ver_after: dict[str, Any] | None = None
    verify_failed = False

    if disc_before is not None and disc_after is not None and not discovery_failed:
        for side, disc in (("before", disc_before), ("after", disc_after)):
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
                errors.append(f"{side}: verify usage error: {_redact_host_paths(str(exc), resolved_root)}")
                continue

            if side == "before":
                ver_before = v_rep
            else:
                ver_after = v_rep

            v_checks = v_rep.get("checks", {})
            if v_checks.get("no_symlink_parent") == CHECK_FAIL:
                saw_symlink_parent = True
            if v_checks.get("strict_regular_file") == CHECK_FAIL:
                saw_unsafe_file_io = True
            elif v_rep.get("unsafe_io") is True:
                saw_unsafe_discovery = True
            if v_rep.get("unsafe_io") is True:
                side_unsafe_io[side] = True
            if not v_rep.get("valid"):
                verify_failed = True
                for err in v_rep.get("errors", []):
                    errors.append(f"{side}: {_redact_host_paths(str(err), resolved_root)}")
            else:
                toctou_err = _check_verify_toctou(side, disc, v_rep)
                if toctou_err is not None:
                    verify_failed = True
                    saw_unsafe_file_io = True
                    side_unsafe_io[side] = True
                    side_toctou_failed[side] = True
                    errors.append(toctou_err)

        checks["both_bundles_verified"] = CHECK_FAIL if verify_failed else CHECK_PASS

    # 3. Compute structured 100% float-free diff ONLY when both bundles passed discovery & verification.
    diff_section: dict[str, Any] | None = None
    summary: dict[str, Any] = {
        "added_schema_count": 0,
        "changed_schema_count": 0,
        "compared_schema_count": 0,
        "generator_drift_count": 0,
        "identical": None,
        "identical_schema_count": 0,
        "improvement_count": 0,
        "regression_count": 0,
        "removed_schema_count": 0,
    }

    if (
        disc_before is not None
        and disc_after is not None
        and ver_before is not None
        and ver_after is not None
        and not discovery_failed
        and not verify_failed
        and not saw_unsafe_file_io
        and not saw_symlink_parent
        and not saw_unsafe_discovery
    ):
        try:
            schema_inventory: dict[str, Any] = {}
            generator_drift: list[dict[str, Any]] = []
            schemas_diff: dict[str, Any] = {}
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
                    schemas_diff[schema] = {"status": "absent"}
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
                    schemas_diff[schema] = {
                        "after_sha256": a_rec["sha256"],
                        "before_sha256": None,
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
                    schemas_diff[schema] = {
                        "after_sha256": None,
                        "before_sha256": b_rec["sha256"],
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

                b_gen = _normalize_generator(
                    b_rec["parsed"].get("generator"), f"before.{schema}.generator"
                )
                a_gen = _normalize_generator(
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
                if schema == SCHEMA_STRICT_AUDIT:
                    schemas_diff[schema] = _diff_strict_audit(b_art, a_art, status=sc_status)
                elif schema == SCHEMA_QUEUE_LIFECYCLE:
                    schemas_diff[schema] = _diff_queue_lifecycle(
                        b_art,
                        a_art,
                        status=sc_status,
                        regressions=regressions,
                        improvements=improvements,
                    )
                elif schema == SCHEMA_REVIEW_DECISION:
                    schemas_diff[schema] = _diff_review_decision(b_art, a_art, status=sc_status)
                elif schema == SCHEMA_REVIEW_TRIAGE:
                    schemas_diff[schema] = _diff_review_triage(
                        b_art,
                        a_art,
                        status=sc_status,
                        regressions=regressions,
                        improvements=improvements,
                    )
                elif schema == SCHEMA_LIFECYCLE_COMPARISON:
                    schemas_diff[schema] = _diff_lifecycle_comparison(
                        b_art, a_art, status=sc_status
                    )
                elif schema == SCHEMA_STAFFING_ENVELOPE:
                    schemas_diff[schema] = _diff_staffing_envelope(
                        b_art,
                        a_art,
                        status=sc_status,
                        regressions=regressions,
                        improvements=improvements,
                    )
                else:
                    schemas_diff[schema] = _diff_local_inspector_receipt(
                        b_art,
                        a_art,
                        status=sc_status,
                        regressions=regressions,
                        improvements=improvements,
                    )

            b_roles = _extract_bundle_lineage_roles(disc_before, ver_before)
            a_roles = _extract_bundle_lineage_roles(disc_after, ver_after)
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

            diff_section = {
                "generator_drift": generator_drift,
                "handoffs_lineage_diff": handoffs_lineage_diff,
                "identical": bundles_identical,
                "improvements": improvements,
                "regressions": regressions,
                "schema_inventory": schema_inventory,
                "schemas": schemas_diff,
            }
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
            checks["diff_computed"] = CHECK_PASS
        except (ValidationError, KeyError, TypeError, ValueError) as exc:
            diff_section = None
            checks["diff_computed"] = CHECK_FAIL
            errors.append(f"diff computation failed: {_redact_host_paths(str(exc), resolved_root)}")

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
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[k] == CHECK_PASS for k in DIFF_CHECK_KEYS)
        and diff_section is not None
    )

    report: dict[str, Any] = {
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "bundles": {
            "after": _summarize_bundle_meta(
                disc_after,
                ver_after,
                unsafe_io=side_unsafe_io["after"],
                toctou_failed=side_toctou_failed["after"],
            ),
            "before": _summarize_bundle_meta(
                disc_before,
                ver_before,
                unsafe_io=side_unsafe_io["before"],
                toctou_failed=side_toctou_failed["before"],
            ),
        },
        "checks": checks,
        "diff": diff_section,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": truncated,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "notes": list(NOTES),
        "options": {
            "check_generator_sha256": check_generator_sha256,
            "replay": replay,
        },
        "repo_root": {
            "anchored": resolved_root == REPO_ROOT.resolve(),
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_DIFF,
        "summary": summary,
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }
    if _contains_float(report):
        raise RuntimeError("internal error: diff report contained a float value")
    return report


# ---------------------------------------------------------------------------
# Self-verification gate (`check`)
# ---------------------------------------------------------------------------


def _check_antisymmetry_pair(ab: dict[str, Any], ba: dict[str, Any], label: str) -> list[str]:
    errs: list[str] = []
    if not ab.get("valid") or not ba.get("valid"):
        return [f"{label}: diff pair was not valid"]
    s_ab = ab["summary"]
    s_ba = ba["summary"]
    if s_ab["identical"] != s_ba["identical"]:
        errs.append(f"{label}: identical mismatch")
    if s_ab["added_schema_count"] != s_ba["removed_schema_count"] or (
        s_ab["removed_schema_count"] != s_ba["added_schema_count"]
    ):
        errs.append(f"{label}: added/removed schema count mismatch")
    if s_ab["regression_count"] != s_ba["improvement_count"] or (
        s_ab["improvement_count"] != s_ba["regression_count"]
    ):
        errs.append(f"{label}: regression/improvement count mismatch")

    def _inv_ledger(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "after": e["before"],
                "before": e["after"],
                "delta": (-e["delta"] if e["delta"] is not None else None),
                "metric": e["metric"],
                "schema": e["schema"],
                "scope": e["scope"],
            }
            for e in entries
        ]

    def _strip(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{k: v for k, v in e.items() if k != "direction"} for e in entries]

    d_ab = ab["diff"]
    d_ba = ba["diff"]
    if _strip(d_ab["regressions"]) != _inv_ledger(d_ba["improvements"]):
        errs.append(f"{label}: regressions != inverted improvements")
    if _strip(d_ab["improvements"]) != _inv_ledger(d_ba["regressions"]):
        errs.append(f"{label}: improvements != inverted regressions")

    for schema in SUPPORTED_ARTIFACT_SCHEMAS:
        x = d_ab["schema_inventory"][schema]
        y = d_ba["schema_inventory"][schema]
        if x["before_sha256"] != y["after_sha256"] or x["after_sha256"] != y["before_sha256"]:
            errs.append(f"{label}: schema_inventory SHA swap failed for {schema}")
        if (x["bytes_delta"] is None) != (y["bytes_delta"] is None):
            errs.append(f"{label}: schema_inventory bytes_delta null mismatch for {schema}")
        elif x["bytes_delta"] is not None and x["bytes_delta"] != -y["bytes_delta"]:
            errs.append(f"{label}: schema_inventory bytes_delta negation failed for {schema}")

    ql_ab = d_ab["schemas"][SCHEMA_QUEUE_LIFECYCLE]
    ql_ba = d_ba["schemas"][SCHEMA_QUEUE_LIFECYCLE]
    if ql_ab["status"] in ("identical", "changed") and ql_ba["status"] in ("identical", "changed"):
        if (
            ql_ab["document_summary_deltas"]["total_queue_job_minutes"]["delta"]
            != -ql_ba["document_summary_deltas"]["total_queue_job_minutes"]["delta"]
        ):
            errs.append(f"{label}: queue-lifecycle total_queue_job_minutes delta did not negate")

    rt_ab = d_ab["schemas"][SCHEMA_REVIEW_TRIAGE]
    rt_ba = d_ba["schemas"][SCHEMA_REVIEW_TRIAGE]
    if rt_ab["status"] in ("identical", "changed") and rt_ba["status"] in ("identical", "changed"):
        if (
            rt_ab["outcome_count_deltas"]["untriaged_persistent_count"]["delta"]
            != -rt_ba["outcome_count_deltas"]["untriaged_persistent_count"]["delta"]
        ):
            errs.append(f"{label}: review-triage untriaged_persistent_count delta did not negate")

    env_ab = d_ab["schemas"][SCHEMA_STAFFING_ENVELOPE]
    env_ba = d_ba["schemas"][SCHEMA_STAFFING_ENVELOPE]
    if env_ab["status"] in ("identical", "changed") and env_ba["status"] in ("identical", "changed"):
        if (
            env_ab["matched_cell_diffs"]["sla_true_to_false_count"]
            != env_ba["matched_cell_diffs"]["sla_false_to_true_count"]
        ):
            errs.append(f"{label}: staffing-envelope SLA flip counts did not swap")

    return errs


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run deterministic self-verification across 7 pins, identity, antisymmetry, replay, and adversarial rejections."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in SELF_CHECK_KEYS}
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

    identity_antisymmetry_ok = False
    replay_gate_ok = False
    determinism_hygiene_ok = False
    adversarial_passed = 0
    adversarial_total = 4

    needed = ("handoffs.json", "handoffs-with-dependencies.json")
    if pin_failures == 0 and all(k in loaded_shas for k in needed):
        base_path = resolved_root / "handoffs.json"
        dep_path = resolved_root / "handoffs-with-dependencies.json"

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b_base = tmp / "bundle-base"
            b_dep_75 = tmp / "bundle-dep-75"
            b_dep_85 = tmp / "bundle-dep-85"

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
                artifact_bundle_export.export_bundle(
                    handoffs_path=dep_path,
                    out_dir=b_dep_75,
                    baseline_path=base_path,
                    as_of=55,
                    compare_from=46,
                    shifts=[("shift-01", 55, 75)],
                    triage_policy=review_triage.POLICY_ROOT_CAUSE_FIRST,
                    triage_review_minutes=10,
                    envelope_shift_starts=[55],
                    envelope_shift_durations=[20, 30],
                    envelope_review_minutes=[10],
                    envelope_sla_max_wait=20,
                    decision_job_id="bw-016-restoration-photos",
                    decision="acknowledged_in_simulation",
                    decision_as_of=55,
                    include_handoffs=True,
                    repo_root=resolved_root,
                )
                artifact_bundle_export.export_bundle(
                    handoffs_path=dep_path,
                    out_dir=b_dep_85,
                    baseline_path=base_path,
                    as_of=55,
                    compare_from=46,
                    shifts=[("shift-01", 55, 85)],
                    triage_policy=review_triage.POLICY_ROOT_CAUSE_FIRST,
                    triage_review_minutes=10,
                    envelope_shift_starts=[55],
                    envelope_shift_durations=[20, 30],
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
                # 2. Identity & Antisymmetry across cross-handoffs and same-handoffs shift-delta pairs.
                id_errs: list[str] = []
                d_self = diff_bundles(
                    before_dir=b_dep_75,
                    after_dir=b_dep_75,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                if not d_self["valid"] or d_self["diff"] is None:
                    id_errs.append("identity diff(B, B) failed verification")
                elif (
                    d_self["diff"]["identical"] is not True
                    or d_self["summary"]["regression_count"] != 0
                    or d_self["summary"]["improvement_count"] != 0
                    or d_self["summary"]["changed_schema_count"] != 0
                ):
                    id_errs.append("identity diff(B, B) did not report zero deltas")

                d_ab = diff_bundles(
                    before_dir=b_base,
                    after_dir=b_dep_75,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                d_ba = diff_bundles(
                    before_dir=b_dep_75,
                    after_dir=b_base,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                id_errs.extend(_check_antisymmetry_pair(d_ab, d_ba, "cross-handoffs"))

                d_bc = diff_bundles(
                    before_dir=b_dep_75,
                    after_dir=b_dep_85,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                d_cb = diff_bundles(
                    before_dir=b_dep_85,
                    after_dir=b_dep_75,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                id_errs.extend(_check_antisymmetry_pair(d_bc, d_cb, "shift-duration-delta"))

                if id_errs:
                    errors.extend(id_errs)
                    checks["canonical_diff_identity_and_antisymmetry"] = CHECK_FAIL
                else:
                    identity_antisymmetry_ok = True
                    checks["canonical_diff_identity_and_antisymmetry"] = CHECK_PASS

                # 3. Replay + generator provenance + --fail-on-regression gate check.
                rg_errs: list[str] = []
                if not (
                    d_bc["valid"]
                    and d_bc["bundles"]["before"]["checks"]["deterministic_replay"] == CHECK_PASS
                    and d_bc["bundles"]["after"]["checks"]["deterministic_replay"] == CHECK_PASS
                    and d_bc["bundles"]["before"]["checks"]["generator_provenance"] == CHECK_PASS
                    and d_bc["bundles"]["after"]["checks"]["generator_provenance"] == CHECK_PASS
                ):
                    rg_errs.append("replay/generator provenance checks did not pass on both sides")
                if d_bc["summary"]["regression_count"] != 0 or d_bc["summary"]["improvement_count"] <= 0:
                    rg_errs.append("improving shift [55,75)->[55,85) did not report 0 regressions and >0 improvements")
                if d_cb["summary"]["regression_count"] <= 0 or d_cb["summary"]["improvement_count"] != 0:
                    rg_errs.append("regressing shift [55,85)->[55,75) did not report >0 regressions and 0 improvements")

                rc_imp = _compute_diff_exit_code(d_bc, fail_on_regression=True)
                rc_reg = _compute_diff_exit_code(d_cb, fail_on_regression=True)
                rc_reg_off = _compute_diff_exit_code(d_cb, fail_on_regression=False)
                if rc_imp != 0 or rc_reg != 1 or rc_reg_off != 0:
                    rg_errs.append(
                        f"--fail-on-regression exit codes unexpected (imp={rc_imp}, reg={rc_reg}, off={rc_reg_off})"
                    )
                if rg_errs:
                    errors.extend(rg_errs)
                    checks["replay_and_regression_gate"] = CHECK_FAIL
                else:
                    replay_gate_ok = True
                    checks["replay_and_regression_gate"] = CHECK_PASS

                # 4. Four built-in adversarial rejections (exact exit codes 1, 2, 2, 2).
                adv_errs: list[str] = []

                # Adv 1: tampered JSON in bundle dir -> exit 1
                adv_tamper = tmp / "adv-tamper"
                shutil.copytree(b_dep_75, adv_tamper)
                rt_p = adv_tamper / "04-review-triage.json"
                rt_obj = json.loads(rt_p.read_text(encoding="utf-8"))
                rt_obj["summary"]["untriaged_persistent_count"] += 1
                rt_p.write_bytes(cli_hygiene.canonical_json_bytes(rt_obj))
                r_adv1 = diff_bundles(
                    before_dir=b_dep_75, after_dir=adv_tamper, repo_root=resolved_root
                )
                if (
                    not r_adv1["valid"]
                    and not r_adv1["unsafe_io"]
                    and r_adv1["diff"] is None
                    and _compute_diff_exit_code(r_adv1, fail_on_regression=False) == 1
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 1 failed: tampered JSON was not rejected with exit 1")

                # Adv 2: symlinked bundle dir -> exit 2
                adv_sym = tmp / "adv-sym-dir"
                os.symlink(b_dep_75, adv_sym)
                r_adv2 = diff_bundles(
                    before_dir=adv_sym, after_dir=b_dep_75, repo_root=resolved_root
                )
                if (
                    not r_adv2["valid"]
                    and r_adv2["unsafe_io"]
                    and r_adv2["diff"] is None
                    and _compute_diff_exit_code(r_adv2, fail_on_regression=False) == 2
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 2 failed: symlinked bundle dir was not rejected with exit 2")

                # Adv 3: stray/unsupported file inside bundle dir -> exit 2
                adv_stray = tmp / "adv-stray"
                shutil.copytree(b_dep_75, adv_stray)
                (adv_stray / "99-export-receipt.json").write_text(
                    json.dumps({"schema": artifact_bundle_export.SCHEMA_EXPORT}) + "\n",
                    encoding="utf-8",
                )
                r_adv3 = diff_bundles(
                    before_dir=adv_stray, after_dir=b_dep_75, repo_root=resolved_root
                )
                if (
                    not r_adv3["valid"]
                    and r_adv3["unsafe_io"]
                    and r_adv3["checks"]["strict_bundle_discovery"] == CHECK_FAIL
                    and _compute_diff_exit_code(r_adv3, fail_on_regression=False) == 2
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append(
                        "adversarial 3 failed: unsupported export receipt inside bundle dir was not rejected with exit 2"
                    )

                # Adv 4: symlinked --out rejected via CLI main() BEFORE reading inputs -> exit 2
                adv_sym_out = tmp / "adv-sym-out.json"
                adv_target = tmp / "adv-target.json"
                os.symlink(adv_target, adv_sym_out)
                out_buf4 = io.StringIO()
                err_buf4 = io.StringIO()
                with contextlib.redirect_stdout(out_buf4), contextlib.redirect_stderr(err_buf4):
                    rc_adv4 = main(
                        [
                            "diff",
                            "--before-dir",
                            str(tmp / "missing-before"),
                            "--after-dir",
                            str(tmp / "missing-after"),
                            "--out",
                            str(adv_sym_out),
                            "--repo-root",
                            str(resolved_root),
                        ]
                    )
                if (
                    rc_adv4 == 2
                    and "REPORT_WRITE_FAILED" in err_buf4.getvalue()
                    and out_buf4.getvalue() == ""
                    and not adv_target.exists()
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append(
                        f"adversarial 4 failed: symlinked --out CLI rejection unexpected (rc={rc_adv4})"
                    )

                if adv_errs:
                    errors.extend(adv_errs)
                    checks["adversarial_rejections"] = CHECK_FAIL
                else:
                    checks["adversarial_rejections"] = CHECK_PASS

                # 5. Determinism, float-free, host-path & privacy hygiene, and all 9 fail-closed flags.
                dh_errs: list[str] = []
                d_ab_2 = diff_bundles(
                    before_dir=b_base,
                    after_dir=b_dep_75,
                    replay=True,
                    check_generator_sha256=True,
                    repo_root=resolved_root,
                )
                for non_adv_rep in (d_self, d_ab, d_ba, d_bc, d_cb, d_ab_2):
                    if non_adv_rep.get("unsafe_io") is True:
                        saw_unsafe_file_io = True
                    if non_adv_rep.get("checks", {}).get("no_symlink_parent") == CHECK_FAIL:
                        saw_symlink_parent = True
                b1 = cli_hygiene.canonical_json_bytes(d_ab)
                b2 = cli_hygiene.canonical_json_bytes(d_ab_2)
                if b1 != b2:
                    dh_errs.append("diff_bundles output is non-deterministic across identical runs")
                for tag, rep in (("identity", d_self), ("cross", d_ab), ("shift", d_bc)):
                    if _contains_float(rep):
                        dh_errs.append(f"{tag} diff report contains a float")
                    raw_txt = cli_hygiene.canonical_json_bytes(rep).decode("utf-8")
                    leak = cli_hygiene.find_host_path_leak(raw_txt)
                    if leak is not None:
                        dh_errs.append(f"{tag} diff report leaked {leak}")
                    priv = cli_hygiene.find_forbidden_privacy_keys(rep)
                    if priv:
                        dh_errs.append(f"{tag} diff report contained privacy key {priv[0]}")
                    for flag, expected in FAIL_CLOSED_FLAGS.items():
                        if rep.get(flag) is not expected:
                            dh_errs.append(f"{tag} diff report violated fail-closed flag {flag!r}")
                    if (
                        rep.get("authorizes") != []
                        or rep.get("bg_gates_status") != "BG-001..015 UNRESOLVED"
                    ):
                        dh_errs.append(f"{tag} diff report violated non-authorization boundary")

                if dh_errs:
                    errors.extend(dh_errs)
                    checks["determinism_and_hygiene"] = CHECK_FAIL
                else:
                    determinism_hygiene_ok = True
                    checks["determinism_and_hygiene"] = CHECK_PASS
            else:
                checks["canonical_diff_identity_and_antisymmetry"] = CHECK_FAIL
                checks["replay_and_regression_gate"] = CHECK_FAIL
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
            "identity_and_antisymmetry_ok": identity_antisymmetry_ok,
            "pin_count": len(PINNED_CHECK_FILES),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
            "replay_and_regression_gate_ok": replay_gate_ok,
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
# CLI presentation & entrypoints
# ---------------------------------------------------------------------------


def _compute_diff_exit_code(report: dict[str, Any], *, fail_on_regression: bool) -> int:
    if report["unsafe_io"]:
        return 2
    if not report["valid"]:
        return 1
    if fail_on_regression and report["summary"]["regression_count"] > 0:
        return 1
    return 0


def _emit_diff_summary(report: dict[str, Any], *, fail_on_regression: bool) -> None:
    rc = _compute_diff_exit_code(report, fail_on_regression=fail_on_regression)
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
    print(
        f"{status}: artifact-bundle-diff | identical={s['identical']} "
        f"| compared={s['compared_schema_count']} | changed={s['changed_schema_count']} "
        f"| added={s['added_schema_count']} | removed={s['removed_schema_count']} "
        f"| regressions={s['regression_count']} | improvements={s['improvement_count']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {err}", file=sys.stderr)


def _emit_check_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    stream = sys.stdout if report["valid"] else sys.stderr
    s = report["summary"]
    c = report["checks"]
    print(
        f"{status}: artifact-bundle-diff check | pins={s['pin_verified_count']}/{s['pin_count']} "
        f"| identity_antisym={c['canonical_diff_identity_and_antisymmetry']} "
        f"| replay_gate={c['replay_and_regression_gate']} "
        f"| adversarial={s['adversarial_passed_count']}/{s['adversarial_total_count']} "
        f"| determinism_hygiene={c['determinism_and_hygiene']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {err}", file=sys.stderr)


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
    except (OSError, ValueError, RuntimeError):
        pass
    try:
        return os.path.samestat(os.lstat(left), os.lstat(right))
    except (OSError, ValueError):
        return False


def _collect_lexical_and_resolved_paths(raw_path: str) -> list[Path]:
    """Return unique lexical, lexical-resolved, and POSIX symlink-first resolved paths."""
    candidates: list[Path] = []
    try:
        lex_path: Path | None = Path(os.path.abspath(raw_path))
    except (OSError, ValueError):
        lex_path = None
    if lex_path is not None:
        candidates.append(lex_path)
        try:
            lex_res: Path | None = lex_path.resolve()
        except (OSError, ValueError, RuntimeError):
            lex_res = None
        if lex_res is not None and lex_res not in candidates:
            candidates.append(lex_res)
    try:
        raw_res: Path | None = Path(raw_path).resolve()
    except (OSError, ValueError, RuntimeError):
        raw_res = None
    if raw_res is not None and raw_res not in candidates:
        candidates.append(raw_res)
    return candidates


def _validate_out_outside_bundle_dirs(
    coerced_out: Path,
    before_dir: Path | str,
    after_dir: Path | str,
) -> None:
    """Refuse --out paths that lie inside or overlap --before-dir or --after-dir."""
    out_candidates = _collect_lexical_and_resolved_paths(os.fspath(coerced_out))
    if not out_candidates:
        raise safe_outputs.SafeOutputError(
            coerced_out,
            "artifact bundle diff report --out path could not be resolved",
            safe_outputs.KIND_INVALID_PATH,
        )
    for side, raw_dir in (("before", before_dir), ("after", after_dir)):
        if not isinstance(raw_dir, (str, os.PathLike)):
            continue
        try:
            raw_s = os.fspath(raw_dir)
        except TypeError:
            continue
        if not isinstance(raw_s, str) or not raw_s or "\x00" in raw_s:
            continue
        norm = raw_s.replace("\\", "/") if os.sep == "\\" else raw_s
        stripped = norm.rstrip("/") or "/"
        candidates = _collect_lexical_and_resolved_paths(stripped)
        if not candidates:
            continue

        overlap_msg = (
            f"artifact bundle diff report --out must lie strictly outside --{side}-dir "
            f"so read-only input bundles are never modified"
        )
        for cand_dir in candidates:
            try:
                dir_stat: os.stat_result | None = os.lstat(cand_dir)
            except OSError:
                dir_stat = None
            dir_name_lower = cand_dir.name.lower()

            for res_out in out_candidates:
                if (
                    _is_same_or_within(res_out, cand_dir)
                    or _is_same_or_within_casefold(res_out, cand_dir)
                    or _is_same_or_within(cand_dir, res_out)
                    or _is_same_or_within_casefold(cand_dir, res_out)
                ):
                    raise safe_outputs.SafeOutputError(
                        coerced_out, overlap_msg, safe_outputs.KIND_INVALID_PATH
                    )

                if dir_stat is not None:
                    for anc in (res_out, *res_out.parents):
                        try:
                            anc_stat = os.lstat(anc)
                        except OSError:
                            continue
                        if os.path.samestat(dir_stat, anc_stat):
                            raise safe_outputs.SafeOutputError(
                                coerced_out, overlap_msg, safe_outputs.KIND_INVALID_PATH
                            )

                if dir_name_lower:
                    for anc in (res_out, *res_out.parents):
                        if anc.name and anc.name.lower() == dir_name_lower and _same_existing_dir(
                            anc.parent, cand_dir.parent
                        ):
                            raise safe_outputs.SafeOutputError(
                                coerced_out, overlap_msg, safe_outputs.KIND_INVALID_PATH
                            )


def _cmd_diff(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        max_out_bytes = _validate_max_output_bytes(args.max_output_bytes)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            coerced_out = safe_outputs.preflight_exclusive_target(
                args.out, label="artifact bundle diff report"
            )
            _validate_out_outside_bundle_dirs(coerced_out, args.before_dir, args.after_dir)
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    try:
        report = diff_bundles(
            before_dir=args.before_dir,
            after_dir=args.after_dir,
            before_handoffs=args.before_handoffs,
            before_baseline=args.before_baseline,
            before_candidate=args.before_candidate,
            after_handoffs=args.after_handoffs,
            after_baseline=args.after_baseline,
            after_candidate=args.after_candidate,
            replay=bool(args.replay),
            check_generator_sha256=bool(args.check_generator_sha256),
            repo_root=repo_root,
        )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_host_paths(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = cli_hygiene.canonical_json_bytes(report)
    try:
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=max_out_bytes,
            label="artifact bundle diff report",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                payload,
                max_bytes=max_out_bytes,
                label="artifact bundle diff report",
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
        _emit_diff_summary(report, fail_on_regression=bool(args.fail_on_regression))

    return _compute_diff_exit_code(report, fail_on_regression=bool(args.fail_on_regression))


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
                label="artifact bundle diff check report",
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
            label="artifact bundle diff check report",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_redact_host_paths(str(exc), repo_root)}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_CHECK_OUTPUT_BYTES,
                label="artifact bundle diff check report",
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

    p_diff = sub.add_parser(
        "diff",
        help="Strictly verify and diff two exported analytical artifact bundle directories.",
    )
    p_diff.add_argument(
        "--before-dir",
        required=True,
        help="Regular non-symlink directory containing the baseline ('before') bundle.",
    )
    p_diff.add_argument(
        "--after-dir",
        required=True,
        help="Regular non-symlink directory containing the candidate ('after') bundle.",
    )
    p_diff.add_argument(
        "--before-handoffs",
        default=None,
        help="Optional explicit primary synthetic-aerial-handoffs/1 override for --before-dir.",
    )
    p_diff.add_argument(
        "--before-baseline",
        default=None,
        help="Optional explicit baseline synthetic-aerial-handoffs/1 override for --before-dir.",
    )
    p_diff.add_argument(
        "--before-candidate",
        default=None,
        help="Optional explicit candidate synthetic-aerial-handoffs/1 override for --before-dir.",
    )
    p_diff.add_argument(
        "--after-handoffs",
        default=None,
        help="Optional explicit primary synthetic-aerial-handoffs/1 override for --after-dir.",
    )
    p_diff.add_argument(
        "--after-baseline",
        default=None,
        help="Optional explicit baseline synthetic-aerial-handoffs/1 override for --after-dir.",
    )
    p_diff.add_argument(
        "--after-candidate",
        default=None,
        help="Optional explicit candidate synthetic-aerial-handoffs/1 override for --after-dir.",
    )
    p_diff.add_argument(
        "--replay",
        action="store_true",
        help="Re-run unmodified Python analytical engines for BOTH bundles before diffing.",
    )
    p_diff.add_argument(
        "--check-generator-sha256",
        action="store_true",
        help="Verify generator.sha256 against allowlisted scripts under --repo-root for BOTH bundles.",
    )
    p_diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit 1 when bookkeeping regression_count > 0 (exit 0 when clean or flag omitted).",
    )
    p_diff.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (default: directory containing artifact_bundle_diff.py).",
    )
    p_diff.add_argument(
        "--max-output-bytes",
        type=int,
        default=MAX_DIFF_OUTPUT_BYTES,
        help=f"Maximum serialized JSON output size in bytes (1..{HARD_MAX_OUTPUT_BYTES}; default: {MAX_DIFF_OUTPUT_BYTES}).",
    )
    p_diff.add_argument(
        "--out",
        default=None,
        help="Optional brand-new regular file path to write canonical JSON diff report (refuses existing files/symlinks).",
    )
    p_diff.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON diff report to stdout instead of concise text summary.",
    )
    p_diff.set_defaults(func=_cmd_diff)

    p_chk = sub.add_parser(
        "check",
        help="Run self-verification across 7 pins, identity, antisymmetry, replay/regression gate, and adversarial rejections.",
    )
    p_chk.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (default: directory containing artifact_bundle_diff.py).",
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
