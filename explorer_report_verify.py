#!/usr/bin/env python3
"""Standalone offline verifier for Explorer v8 meta-reports and co-dropped bundles.

Pure Python standard library (Python 3.9-3.13 compatible). Verifies exported
``synthetic-aerial-artifact-bundle-export/1``,
``synthetic-aerial-artifact-bundle-diff/1``, and
``synthetic-aerial-artifact-bundle-series/1`` meta-reports alongside any of the
7 analytical schemas and ``synthetic-aerial-handoffs/1`` files (individually or
as mixed directories + receipt co-drops) without mutating any input file, any
of the 83 frozen files, the 65/65 JSON inventory, or ``docs/index.html``.

Combines single-read zero-TOCTOU strict file/directory I/O via frozen
:mod:`strict_inputs`, meta-report and cross-file SHA-256 co-drop lineage
verification via :mod:`explorer_bundle_oracle`, and full-depth analytical
schema + internal conservation delegation via
:func:`artifact_bundle_verify.validate_analytical_artifact` (closing the
shallow analytical co-drop boundary without introducing circular imports).

This CLI is strictly non-replay: it verifies schemas, fail-closed flags,
hygiene/privacy, full-depth conservation, and SHA-256 lineage without
re-running analytical engines, and emits a deterministic ``replay_hint``
pointing to ``artifact_bundle_{verify,diff,series}.py --replay`` for
cryptographic recomputation.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.

Usage:
    python3 -B explorer_report_verify.py verify bundle-dir receipt.json
    python3 -B explorer_report_verify.py verify diff.json series.json --json
    python3 -B explorer_report_verify.py check
    python3 -B explorer_report_verify.py check --json --out /tmp/explorer-report-verify-check.json
"""

from __future__ import annotations

import argparse
import contextlib
import copy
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
from typing import Any, Sequence

import artifact_bundle_diff
import artifact_bundle_export
import artifact_bundle_series
import artifact_bundle_verify
import audit
import cli_hygiene
import explorer_bundle_oracle
import safe_outputs
import strict_inputs

SCHEMA_VERIFY = "synthetic-aerial-explorer-report-verify/1"
SCHEMA_CHECK = "synthetic-aerial-explorer-report-verify-check/1"
GENERATOR_NAME = "explorer_report_verify.py"
GENERATOR_VERSION = "1"
MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR

SCHEMA_HANDOFFS = explorer_bundle_oracle.SCHEMA_HANDOFFS
SCHEMA_BUNDLE_EXPORT = explorer_bundle_oracle.SCHEMA_BUNDLE_EXPORT
SCHEMA_BUNDLE_DIFF = explorer_bundle_oracle.SCHEMA_BUNDLE_DIFF
SCHEMA_BUNDLE_SERIES = explorer_bundle_oracle.SCHEMA_BUNDLE_SERIES
ANALYTICAL_SCHEMAS: tuple[str, ...] = explorer_bundle_oracle.ANALYTICAL_SCHEMAS
SUPPORTED_REPORT_SCHEMAS: tuple[str, ...] = explorer_bundle_oracle.SUPPORTED_REPORT_SCHEMAS
META_REPORT_SCHEMAS: tuple[str, ...] = (
    SCHEMA_BUNDLE_EXPORT,
    SCHEMA_BUNDLE_DIFF,
    SCHEMA_BUNDLE_SERIES,
)
_ANALYTICAL_SET = frozenset(ANALYTICAL_SCHEMAS)
_META_SET = frozenset(META_REPORT_SCHEMAS)

MAX_ARTIFACTS = explorer_bundle_oracle.MAX_ARTIFACTS
MAX_ARTIFACT_BYTES = explorer_bundle_oracle.MAX_ARTIFACT_BYTES
MAX_BUNDLE_BYTES = explorer_bundle_oracle.MAX_BUNDLE_BYTES
MAX_HANDOFFS_BYTES = explorer_bundle_oracle.MAX_HANDOFFS_BYTES
MAX_HANDOFFS_SOURCES = explorer_bundle_oracle.MAX_HANDOFFS_SOURCES
MAX_DIR_ENTRIES = 64
DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
HARD_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_CHECK_OUTPUT_BYTES = 262_144

CHECK_PASS = "pass"
CHECK_FAIL = "fail"
CHECK_NOT_EVALUATED = "not_evaluated"

VERIFY_CHECK_KEYS: tuple[str, ...] = (
    "strict_regular_file",
    "no_symlink_parent",
    "strict_json",
    "schema_and_fail_closed",
    "hygiene_and_privacy",
    "internal_conservation",
    "lineage_consistency",
)
SELF_CHECK_KEYS: tuple[str, ...] = (
    "pinned_inputs",
    "meta_and_codrop_verification",
    "deep_analytical_delegation",
    "adversarial_rejections",
    "determinism_and_safety",
)

FAIL_CLOSED_FLAGS: dict[str, bool] = dict(cli_hygiene.FAIL_CLOSED_FLAGS)
PINNED_CHECK_FILES: tuple[tuple[str, int, str], ...] = artifact_bundle_verify.PINNED_CHECK_FILES

UNSAFE_FILE_KINDS: frozenset[str] = frozenset(
    {
        strict_inputs.KIND_MISSING,
        strict_inputs.KIND_PARENT_MISSING,
        strict_inputs.KIND_SYMLINK,
        strict_inputs.KIND_SYMLINK_PARENT,
        strict_inputs.KIND_PARENT_NOT_DIR,
        strict_inputs.KIND_NOT_REGULAR,
        strict_inputs.KIND_TOO_LARGE,
        strict_inputs.KIND_READ_ERROR,
        strict_inputs.KIND_MEMORY,
        strict_inputs.KIND_PATH,
        strict_inputs.KIND_LIMIT,
    }
)
UNSAFE_JSON_KINDS: frozenset[str] = frozenset(
    {
        strict_inputs.KIND_DUPLICATE_KEY,
        strict_inputs.KIND_NONFINITE,
        strict_inputs.KIND_INT_DIGITS,
        strict_inputs.KIND_TOO_DEEP,
        strict_inputs.KIND_WORK_CAP,
        strict_inputs.KIND_MEMORY,
    }
)

NOTES: tuple[str, ...] = (
    "standalone offline meta-report and co-drop verifier across all 10 report schemas (3 meta + 7 analytical) plus handoffs/1",
    "single-read zero-TOCTOU strict file/directory I/O with full-depth analytical delegation via artifact_bundle_verify.validate_analytical_artifact()",
    "non-replay boundary: emits deterministic replay_hint pointing to artifact_bundle_{verify,diff,series}.py --replay for cryptographic recomputation",
    "AI-assisted personal hobby and learning prototype (agent-run; owner review pending)",
    "synthetic offline bookkeeping only; no physical, flight, robot, construction, site, or staffing authorization",
    "BG-001..015 remain UNRESOLVED; human review remains required",
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SCANDIR_SUPPORTS_FD = os.scandir in getattr(os, "supports_fd", ())


class UsageError(ValueError):
    """CLI usage or argument validation failure (exit code 2)."""


class OutputLimitError(ValueError):
    """Serialized JSON output exceeded byte cap (exit code 2)."""


class UnsafeIOError(ValueError):
    """Strict input/directory I/O safety violation carrying a stable kind (exit code 2)."""

    def __init__(self, message: str, kind: str = strict_inputs.KIND_OTHER) -> None:
        self.kind = kind
        super().__init__(message)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic LF-terminated UTF-8 JSON with ``allow_nan=False``."""
    return cli_hygiene.canonical_json_bytes(obj)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


def _redact_host_paths(text: str, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_host_paths(text, repo_root, REPO_ROOT)


def _redact_cli_error(text: Any, repo_root: Path | None = None) -> str:
    return cli_hygiene.redact_cli_text(text, extra_roots=(repo_root, REPO_ROOT))


def _resolve_repo_root(value: Path | str | None) -> Path:
    return cli_hygiene.resolve_repo_root(value, default_root=REPO_ROOT, error_cls=UsageError)


def _validate_max_output_bytes(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= HARD_MAX_OUTPUT_BYTES:
        raise UsageError(
            f"max_output_bytes must be an integer from 1 to {HARD_MAX_OUTPUT_BYTES}"
        )
    return value


def _has_surrogates(text: str) -> bool:
    """Return True if ``text`` contains lone UTF-16 surrogate code points (0xD800..0xDFFF)."""
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _sanitize_surrogates(text: str) -> str:
    """Replace any lone surrogate code points so UTF-8 encoding never raises UnicodeEncodeError."""
    if not _has_surrogates(text):
        return text
    return "".join(
        "<non-utf8>" if 0xD800 <= ord(ch) <= 0xDFFF else ch
        for ch in text
    )


def _finalize_errors(
    errors: Sequence[str],
    resolved_root: Path | None,
) -> tuple[list[str], bool]:
    """Redact host paths before AND after error bounding so truncation cannot synthesize leaks."""
    redacted = [
        _redact_host_paths(_sanitize_surrogates(msg), resolved_root)
        for msg in errors
    ]
    bounded, truncated = cli_hygiene.dedupe_and_bound_errors_with_flag(redacted)
    finalized: list[str] = []
    seen_final: set[str] = set()
    for item in bounded:
        post = _redact_host_paths(item, resolved_root)
        if len(post) > cli_hygiene.MAX_ERROR_CHARS:
            post = post[: cli_hygiene.MAX_ERROR_CHARS - 3] + "..."
            post = _redact_host_paths(post, resolved_root)
        if len(post) > cli_hygiene.MAX_ERROR_CHARS or cli_hygiene.find_host_path_leak(post) is not None:
            post = "<redacted>"
        if post not in seen_final:
            seen_final.add(post)
            finalized.append(post)
    return finalized, truncated


def _safe_display_name(raw_path: Path | str, repo_root: Path | None = None) -> str:
    try:
        raw = os.fspath(raw_path)
    except TypeError:
        return "<invalid-path>"
    if not isinstance(raw, str) or not raw or "\x00" in raw or _has_surrogates(raw):
        return "<invalid-path>"
    parts = [p for p in raw.replace("\\", "/").split("/") if p]
    base = parts[-1] if parts else "<file>"
    cleaned = _redact_host_paths(base, repo_root)
    if cli_hygiene.find_host_path_leak(cleaned) is not None:
        return "<redacted>"
    return cleaned


def _redact_structure(obj: Any, repo_root: Path | None = None) -> Any:
    """Recursively redact any host-path markers and lone surrogates inside strings and dict keys."""
    if isinstance(obj, str):
        cleaned = _redact_host_paths(_sanitize_surrogates(obj), repo_root)
        return "<redacted>" if cli_hygiene.find_host_path_leak(cleaned) is not None else cleaned
    if isinstance(obj, list):
        return [_redact_structure(item, repo_root) for item in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            clean_key = (
                _redact_structure(key, repo_root) if isinstance(key, str) else str(key)
            )
            out[clean_key] = _redact_structure(value, repo_root)
        return out
    return obj


def _build_replay_hint(detected_schemas: set[str]) -> dict[str, Any]:
    """Emit deterministic non-replay guidance pointing to Python --replay CLIs."""
    commands: list[str] = []
    has_analytical = any(s in _ANALYTICAL_SET for s in detected_schemas)
    has_export = SCHEMA_BUNDLE_EXPORT in detected_schemas
    has_diff = SCHEMA_BUNDLE_DIFF in detected_schemas
    has_series = SCHEMA_BUNDLE_SERIES in detected_schemas

    if has_analytical or has_export:
        commands.append(
            "python3 -B artifact_bundle_verify.py verify <reports...> --handoffs <handoffs.json> --check-generator-sha256 --replay"
        )
    if has_diff:
        commands.append(
            "python3 -B artifact_bundle_diff.py diff --before <before-dir> --after <after-dir> --check-generator-sha256 --replay"
        )
    if has_series:
        commands.append(
            "python3 -B artifact_bundle_series.py analyze <bundle-dir-1> <bundle-dir-2> [...] --check-generator-sha256 --replay"
        )
    if not commands:
        commands.append(
            "python3 -B artifact_bundle_verify.py verify <reports...> --handoffs <handoffs.json> --check-generator-sha256 --replay"
        )
    return {
        "commands": commands,
        "note": (
            "Non-replay offline verifier: verifies schemas, fail-closed flags, hygiene, "
            "conservation (including full-depth analytical delegation), and cross-file SHA-256 "
            "lineage without re-running analytical engines; run the listed Python CLI commands "
            "with --replay for cryptographic recomputation."
        ),
        "replay_performed": False,
    }


def _validate_raw_regular_file_path(path: Path | str, *, label: str) -> Path:
    """Validate path string and dual ancestor chains before reading a regular file."""
    if not isinstance(path, (str, os.PathLike)):
        raise UnsafeIOError(f"{label} path must be a string or Path", strict_inputs.KIND_PATH)
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise UnsafeIOError(
            f"{label} path must be a string or Path", strict_inputs.KIND_PATH
        ) from exc
    if isinstance(raw, bytes):
        raise UnsafeIOError(f"{label} path must be text, not bytes", strict_inputs.KIND_PATH)
    if raw == "" or "\x00" in raw:
        raise UnsafeIOError(f"{label} path is invalid", strict_inputs.KIND_PATH)

    norm = raw.replace("\\", "/") if os.sep == "\\" else raw
    stripped = norm.rstrip("/")
    if (
        norm.endswith("/")
        or stripped in ("", ".", "..")
        or stripped.endswith("/.")
        or stripped.endswith("/..")
    ):
        raise UnsafeIOError(
            f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH
        )

    raw_path = Path(raw)
    try:
        abs_path = Path(os.path.abspath(raw))
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise UnsafeIOError(
            f"{label} path cannot be resolved ({detail})", strict_inputs.KIND_READ_ERROR
        ) from exc

    chains: list[list[Path]] = [list(reversed(raw_path.parents))]
    if abs_path != raw_path:
        chains.append(list(reversed(abs_path.parents)))
    for chain in chains:
        for parent in chain:
            try:
                p_st = os.lstat(parent)
            except FileNotFoundError as exc:
                raise UnsafeIOError(
                    f"{label} parent directory does not exist",
                    strict_inputs.KIND_PARENT_MISSING,
                ) from exc
            except ValueError as exc:
                raise UnsafeIOError(
                    f"{label} parent path is invalid: {exc}", strict_inputs.KIND_PATH
                ) from exc
            except OSError as exc:
                raise UnsafeIOError(
                    f"{label} parent directory is not accessible: {exc.strerror or exc}",
                    strict_inputs.KIND_READ_ERROR,
                ) from exc
            if stat.S_ISLNK(p_st.st_mode):
                raise UnsafeIOError(
                    f"{label} has a symlinked parent component",
                    strict_inputs.KIND_SYMLINK_PARENT,
                )
            if not stat.S_ISDIR(p_st.st_mode):
                raise UnsafeIOError(
                    f"{label} has a non-directory parent component",
                    strict_inputs.KIND_PARENT_NOT_DIR,
                )
    return abs_path


def _inspect_positional_input_path(
    raw_input: Path | str,
    *,
    label: str,
) -> tuple[str, Path, os.stat_result]:
    """Validate dual ancestor chains and classify one positional path as ``file`` or ``dir``."""
    if not isinstance(raw_input, (str, os.PathLike)):
        raise UnsafeIOError(f"{label} path must be a string or Path", strict_inputs.KIND_PATH)
    try:
        raw = os.fspath(raw_input)
    except TypeError as exc:
        raise UnsafeIOError(
            f"{label} path must be a string or Path", strict_inputs.KIND_PATH
        ) from exc
    if isinstance(raw, bytes):
        raise UnsafeIOError(f"{label} path must be text, not bytes", strict_inputs.KIND_PATH)
    if raw == "" or "\x00" in raw:
        raise UnsafeIOError(f"{label} path is invalid", strict_inputs.KIND_PATH)

    norm = raw.replace("\\", "/") if os.sep == "\\" else raw
    had_trailing_slash = norm.endswith("/") and norm != "/"
    stripped = norm.rstrip("/") or "/"
    if stripped in (".", "..") or stripped.endswith("/.") or stripped.endswith("/.."):
        raise UnsafeIOError(
            f"{label} path must name a regular file or directory", strict_inputs.KIND_PATH
        )

    raw_path = Path(stripped)
    try:
        abs_path = Path(os.path.abspath(stripped))
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise UnsafeIOError(
            f"{label} path cannot be resolved ({detail})", strict_inputs.KIND_READ_ERROR
        ) from exc

    # Inspect unnormalized raw_path ancestors FIRST so 'sym/..' catches 'sym' before collapse,
    # then lexically normalized abs_path ancestors (catching symlinked CWD ancestors too).
    chains: list[list[Path]] = [list(reversed(raw_path.parents))]
    if abs_path != raw_path:
        chains.append(list(reversed(abs_path.parents)))

    for chain in chains:
        for parent in chain:
            try:
                p_st = os.lstat(parent)
            except FileNotFoundError as exc:
                raise UnsafeIOError(
                    f"{label} parent directory does not exist",
                    strict_inputs.KIND_PARENT_MISSING,
                ) from exc
            except ValueError as exc:
                raise UnsafeIOError(
                    f"{label} parent path is invalid: {exc}", strict_inputs.KIND_PATH
                ) from exc
            except OSError as exc:
                raise UnsafeIOError(
                    f"{label} parent directory is not accessible: {exc.strerror or exc}",
                    strict_inputs.KIND_READ_ERROR,
                ) from exc
            if stat.S_ISLNK(p_st.st_mode):
                raise UnsafeIOError(
                    f"{label} has a symlinked parent component",
                    strict_inputs.KIND_SYMLINK_PARENT,
                )
            if not stat.S_ISDIR(p_st.st_mode):
                raise UnsafeIOError(
                    f"{label} has a non-directory parent component",
                    strict_inputs.KIND_PARENT_NOT_DIR,
                )

    t_st: os.stat_result | None = None
    for candidate in (raw_path, abs_path) if abs_path != raw_path else (abs_path,):
        try:
            t_st = os.lstat(candidate)
        except FileNotFoundError as exc:
            raise UnsafeIOError(f"{label} does not exist", strict_inputs.KIND_MISSING) from exc
        except ValueError as exc:
            raise UnsafeIOError(
                f"{label} path is invalid: {exc}", strict_inputs.KIND_PATH
            ) from exc
        except OSError as exc:
            raise UnsafeIOError(
                f"{label} is not accessible: {exc.strerror or exc}",
                strict_inputs.KIND_READ_ERROR,
            ) from exc
        if stat.S_ISLNK(t_st.st_mode):
            raise UnsafeIOError(f"{label} must not be a symlink", strict_inputs.KIND_SYMLINK)
        if not (stat.S_ISREG(t_st.st_mode) or stat.S_ISDIR(t_st.st_mode)):
            raise UnsafeIOError(
                f"{label} is not a regular file or directory", strict_inputs.KIND_NOT_REGULAR
            )

    assert t_st is not None
    if stat.S_ISDIR(t_st.st_mode):
        return "dir", abs_path, t_st
    if had_trailing_slash:
        raise UnsafeIOError(
            f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH
        )
    return "file", abs_path, t_st


def _scan_regular_json_names(
    abs_dir: Path,
    *,
    lstat_res: os.stat_result,
    label: str,
) -> list[str]:
    """Open directory via O_RDONLY|O_DIRECTORY|O_NOFOLLOW and list regular .json entries."""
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
                    f"{label} directory must not be a symlink", strict_inputs.KIND_SYMLINK
                ) from exc
            if exc.errno == errno.ENOTDIR:
                try:
                    re_st = os.lstat(abs_dir)
                except OSError:
                    re_st = None
                if re_st is not None and stat.S_ISLNK(re_st.st_mode):
                    raise UnsafeIOError(
                        f"{label} directory must not be a symlink", strict_inputs.KIND_SYMLINK
                    ) from exc
                raise UnsafeIOError(
                    f"{label} is not a regular directory", strict_inputs.KIND_NOT_REGULAR
                ) from exc
            if exc.errno == errno.ENOENT:
                raise UnsafeIOError(
                    f"{label} directory does not exist", strict_inputs.KIND_MISSING
                ) from exc
            raise UnsafeIOError(
                f"{label} directory could not be opened: {exc.strerror or exc}",
                strict_inputs.KIND_READ_ERROR,
            ) from exc

        try:
            fd_stat = os.fstat(descriptor)
            if not stat.S_ISDIR(fd_stat.st_mode):
                raise UnsafeIOError(
                    f"{label} is not a regular directory", strict_inputs.KIND_NOT_REGULAR
                )
            if not os.path.samestat(fd_stat, lstat_res):
                raise UnsafeIOError(
                    f"{label} directory changed concurrently during inspection",
                    strict_inputs.KIND_READ_ERROR,
                )
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    if len(names) >= MAX_DIR_ENTRIES:
                        raise UnsafeIOError(
                            f"{label} directory exceeds maximum entry cap ({MAX_DIR_ENTRIES})",
                            strict_inputs.KIND_WORK_CAP,
                        )
                    safe_entry_name = _safe_display_name(entry.name)
                    est = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(est.st_mode):
                        raise UnsafeIOError(
                            f"{label} directory contains symlink: {safe_entry_name}",
                            strict_inputs.KIND_SYMLINK,
                        )
                    if stat.S_ISDIR(est.st_mode):
                        raise UnsafeIOError(
                            f"{label} directory contains subdirectory: {safe_entry_name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if not stat.S_ISREG(est.st_mode):
                        raise UnsafeIOError(
                            f"{label} directory contains non-regular entry: {safe_entry_name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if _has_surrogates(entry.name):
                        raise UnsafeIOError(
                            f"{label} directory contains non-UTF-8 filename: {safe_entry_name}",
                            strict_inputs.KIND_PATH,
                        )
                    if not entry.name.endswith(".json"):
                        raise UnsafeIOError(
                            f"{label} directory contains non-.json stray file: {safe_entry_name}",
                            strict_inputs.KIND_OTHER,
                        )
                    try:
                        cli_hygiene.validate_input_name(entry.name, field="bundle filename")
                    except ValueError as exc:
                        raise UnsafeIOError(
                            f"{label} directory contains invalid filename: {exc}",
                            strict_inputs.KIND_PATH,
                        ) from exc
                    names.append(entry.name)
        except UnsafeIOError:
            raise
        except OSError as exc:
            raise UnsafeIOError(
                f"{label} directory could not be scanned: {exc.strerror or exc}",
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
                            f"{label} directory exceeds maximum entry cap ({MAX_DIR_ENTRIES})",
                            strict_inputs.KIND_WORK_CAP,
                        )
                    safe_entry_name = _safe_display_name(entry.name)
                    est = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(est.st_mode):
                        raise UnsafeIOError(
                            f"{label} directory contains symlink: {safe_entry_name}",
                            strict_inputs.KIND_SYMLINK,
                        )
                    if stat.S_ISDIR(est.st_mode):
                        raise UnsafeIOError(
                            f"{label} directory contains subdirectory: {safe_entry_name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if not stat.S_ISREG(est.st_mode):
                        raise UnsafeIOError(
                            f"{label} directory contains non-regular entry: {safe_entry_name}",
                            strict_inputs.KIND_NOT_REGULAR,
                        )
                    if _has_surrogates(entry.name):
                        raise UnsafeIOError(
                            f"{label} directory contains non-UTF-8 filename: {safe_entry_name}",
                            strict_inputs.KIND_PATH,
                        )
                    if not entry.name.endswith(".json"):
                        raise UnsafeIOError(
                            f"{label} directory contains non-.json stray file: {safe_entry_name}",
                            strict_inputs.KIND_OTHER,
                        )
                    try:
                        cli_hygiene.validate_input_name(entry.name, field="bundle filename")
                    except ValueError as exc:
                        raise UnsafeIOError(
                            f"{label} directory contains invalid filename: {exc}",
                            strict_inputs.KIND_PATH,
                        ) from exc
                    names.append(entry.name)
        except UnsafeIOError:
            raise
        except OSError as exc:
            raise UnsafeIOError(
                f"{label} directory could not be scanned: {exc.strerror or exc}",
                strict_inputs.KIND_READ_ERROR,
            ) from exc

    names.sort()
    return names


def _scan_handoff_hygiene(
    parsed: Any,
    raw: bytes,
    *,
    label: str,
    errors: list[str],
) -> bool:
    """Scan a handoffs/1 document for forbidden privacy keys and host-path leaks."""
    ok = True
    priv = cli_hygiene.find_forbidden_privacy_keys(parsed, max_hits=20)
    if priv:
        ok = False
        for ptr in priv:
            errors.append(f"{label}: forbidden privacy/coordinate key at {ptr!r}")
    canon_txt = canonical_json_bytes(parsed).decode("utf-8")
    raw_txt = raw.decode("utf-8")
    leak = cli_hygiene.find_host_path_leak(canon_txt) or cli_hygiene.find_host_path_leak(raw_txt)
    if leak is not None:
        ok = False
        errors.append(f"{label}: {leak} leaked into handoffs document")
    return ok


def _extract_sniffed_report_lineage(
    parsed: Any,
) -> tuple[str | None, str | None, str | None, bool, set[str]]:
    """Extract (single_sha, baseline_sha, candidate_sha, is_export_include_handoffs, manifest_handoff_names)."""
    if not isinstance(parsed, dict):
        return None, None, None, False, set()
    sc = parsed.get("schema")
    if not isinstance(sc, str):
        return None, None, None, False, set()
    if sc == SCHEMA_BUNDLE_EXPORT:
        inputs = parsed.get("inputs")
        h_sha: str | None = None
        b_sha: str | None = None
        c_sha: str | None = None
        if isinstance(inputs, dict):
            h_obj = inputs.get("handoffs")
            if isinstance(h_obj, dict) and _is_sha256(h_obj.get("sha256")):
                h_sha = h_obj["sha256"]
            b_obj = inputs.get("baseline")
            if isinstance(b_obj, dict) and _is_sha256(b_obj.get("sha256")):
                b_sha = b_obj["sha256"]
                c_sha = h_sha
        bun = parsed.get("bundle")
        inc_h = isinstance(bun, dict) and bun.get("include_handoffs") is True
        man_h_names: set[str] = set()
        if isinstance(bun, dict) and isinstance(bun.get("files"), list):
            for mf in bun["files"]:
                if (
                    isinstance(mf, dict)
                    and mf.get("role") in ("handoffs", "baseline_handoffs")
                    and isinstance(mf.get("name"), str)
                ):
                    man_h_names.add(mf["name"])
        return h_sha, b_sha, c_sha, inc_h, man_h_names
    if sc in _ANALYTICAL_SET:
        s_sha, b_sha, c_sha = artifact_bundle_diff.extract_claimed_lineage(sc, parsed)
        return s_sha, b_sha, c_sha, False, set()
    return None, None, None, False, set()


def _verify_core(
    items: Sequence[tuple[str, bytes] | dict[str, Any]],
    *,
    handoff_files: Sequence[dict[str, Any]] | None = None,
    handoffs_sha256: str | None = None,
    handoffs_bytes: int | None = None,
    baseline_sha256: str | None = None,
    baseline_bytes: int | None = None,
    candidate_sha256: str | None = None,
    candidate_bytes: int | None = None,
    expected_handoffs_sha256: str | None = None,
    handoffs_failed: bool = False,
    baseline_failed: bool = False,
    candidate_failed: bool = False,
    pre_errors: Sequence[str] = (),
    evaluated_any_read: bool = False,
    evaluated_any_json: bool = False,
    saw_unsafe_file_io: bool = False,
    saw_symlink_parent: bool = False,
    saw_unsafe_discovery: bool = False,
    saw_strict_json_error: bool = False,
    saw_unsafe_json: bool = False,
    saw_handoff_hygiene_fail: bool = False,
    total_bytes_override: int | None = None,
    resolved_root: Path,
    gen_sha: str | None,
) -> dict[str, Any]:
    """Run explorer_bundle_oracle + full-depth analytical delegation and emit report dict."""
    errors: list[str] = list(pre_errors)
    handoff_list = list(handoff_files) if handoff_files else []
    detected_schemas: set[str] = set()
    artifacts_out: list[dict[str, Any]] = []
    deep_analytical_verified_count = 0
    analytical_count = 0
    meta_count = 0

    oracle_res: dict[str, Any] | None = None
    oracle_unsafe_io = False

    # Enforce cumulative bundle byte cap across report items.
    item_total_bytes = 0
    for idx, raw_item in enumerate(items):
        if isinstance(raw_item, dict):
            raw_bytes = raw_item.get("bytes")
        elif isinstance(raw_item, (tuple, list)) and len(raw_item) == 2:
            raw_bytes = raw_item[1]
        else:
            raw_bytes = None
        if isinstance(raw_bytes, (bytes, bytearray)):
            item_total_bytes += len(raw_bytes)
    effective_total_bytes = (
        total_bytes_override if total_bytes_override is not None else item_total_bytes
    )

    if effective_total_bytes > MAX_BUNDLE_BYTES:
        saw_unsafe_file_io = True
        errors.append(
            f"bundle cumulative size ({effective_total_bytes} bytes) exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES})"
        )
    elif len(items) > MAX_ARTIFACTS:
        saw_unsafe_discovery = True
        errors.append(
            f"report artifact count ({len(items)}) exceeds MAX_ARTIFACTS ({MAX_ARTIFACTS})"
        )
    elif items:
        oracle_res = explorer_bundle_oracle.verify_v8_bundle_bytes(
            items,
            handoff_files=handoff_list or None,
            handoffs_sha256=handoffs_sha256,
            handoffs_bytes=handoffs_bytes,
            baseline_sha256=baseline_sha256,
            baseline_bytes=baseline_bytes,
            candidate_sha256=candidate_sha256,
            candidate_bytes=candidate_bytes,
            expected_handoffs_sha256=expected_handoffs_sha256,
            handoffs_failed=handoffs_failed,
            baseline_failed=baseline_failed,
            candidate_failed=candidate_failed,
        )
        oracle_unsafe_io = bool(oracle_res["unsafe_io"])
        errors.extend(oracle_res["errors"])

    deep_schema_fail = False
    deep_cons_fail = False

    if oracle_res is not None:
        for rec in oracle_res["artifacts"]:
            schema = rec.get("schema")
            parsed = rec.get("parsed")
            if isinstance(schema, str):
                detected_schemas.add(schema)
                if schema in _ANALYTICAL_SET:
                    analytical_count += 1
                elif schema in _META_SET:
                    meta_count += 1

            # Strip 'parsed' so raw artifact payloads are never echoed into report JSON.
            rec_out: dict[str, Any] = {
                "bytes": rec.get("bytes"),
                "index": rec.get("index"),
                "name": _safe_display_name(rec.get("name", "<file>"), resolved_root),
                "schema": schema,
                "sha256": rec.get("sha256"),
                "summary": _redact_structure(rec.get("summary"), resolved_root),
                "valid": bool(rec.get("valid")),
            }

            if schema in _ANALYTICAL_SET and parsed is not None:
                lbl = f"artifact[{rec_out['index']}] ({rec_out['name']})"
                deep = artifact_bundle_verify.validate_analytical_artifact(parsed, label=lbl)
                d_s_errs = deep["schema_errs"]
                d_c_errs = deep["cons_errs"]
                if d_s_errs:
                    deep_schema_fail = True
                    errors.extend(d_s_errs)
                    rec_out["valid"] = False
                if d_c_errs:
                    deep_cons_fail = True
                    errors.extend(d_c_errs)
                    rec_out["valid"] = False
                if rec_out["valid"] and not d_s_errs and not d_c_errs:
                    deep_analytical_verified_count += 1

            artifacts_out.append(rec_out)

    # Finalize the 7 verify checks cleanly.
    o_checks = oracle_res["checks"] if oracle_res is not None else {}
    io_blocked = bool(
        saw_unsafe_file_io
        or saw_symlink_parent
        or saw_unsafe_discovery
        or saw_strict_json_error
        or oracle_unsafe_io
    )

    if saw_unsafe_file_io or (
        oracle_res is not None
        and any(r.get("bytes") is None for r in oracle_res["artifacts"])
    ):
        chk_reg = CHECK_FAIL
    elif evaluated_any_read or bool(items):
        chk_reg = CHECK_PASS
    else:
        chk_reg = CHECK_NOT_EVALUATED

    chk_sym_parent = (
        CHECK_FAIL
        if saw_symlink_parent
        else (CHECK_PASS if (evaluated_any_read or bool(items)) else CHECK_NOT_EVALUATED)
    )

    o_strict_json = o_checks.get("strict_json", CHECK_NOT_EVALUATED)
    if saw_strict_json_error or o_strict_json == CHECK_FAIL:
        chk_json = CHECK_FAIL
    elif o_strict_json == CHECK_PASS or evaluated_any_json:
        chk_json = CHECK_PASS
    else:
        chk_json = CHECK_NOT_EVALUATED

    o_schema = o_checks.get("schema_and_fail_closed", CHECK_NOT_EVALUATED)
    if o_schema == CHECK_FAIL or deep_schema_fail:
        chk_schema = CHECK_FAIL
    elif o_schema == CHECK_PASS and not io_blocked:
        chk_schema = CHECK_PASS
    else:
        chk_schema = CHECK_NOT_EVALUATED

    o_hyg = o_checks.get("hygiene_and_privacy", CHECK_NOT_EVALUATED)
    if o_hyg == CHECK_FAIL or saw_handoff_hygiene_fail:
        chk_hyg = CHECK_FAIL
    elif o_hyg == CHECK_PASS and not io_blocked:
        chk_hyg = CHECK_PASS
    else:
        chk_hyg = CHECK_NOT_EVALUATED

    o_cons = o_checks.get("internal_conservation", CHECK_NOT_EVALUATED)
    if o_cons == CHECK_FAIL or deep_cons_fail:
        chk_cons = CHECK_FAIL
    elif deep_schema_fail:
        chk_cons = CHECK_NOT_EVALUATED
    elif o_cons == CHECK_PASS and not io_blocked:
        chk_cons = CHECK_PASS
    else:
        chk_cons = CHECK_NOT_EVALUATED

    o_lin = o_checks.get("lineage_consistency", CHECK_NOT_EVALUATED)
    if o_lin == CHECK_FAIL or handoffs_failed or baseline_failed or candidate_failed:
        chk_lin = CHECK_FAIL
    elif o_lin == CHECK_PASS and not io_blocked:
        chk_lin = CHECK_PASS
    else:
        chk_lin = CHECK_NOT_EVALUATED

    checks: dict[str, str] = {
        "strict_regular_file": chk_reg,
        "no_symlink_parent": chk_sym_parent,
        "strict_json": chk_json,
        "schema_and_fail_closed": chk_schema,
        "hygiene_and_privacy": chk_hyg,
        "internal_conservation": chk_cons,
        "lineage_consistency": chk_lin,
    }

    if oracle_res is not None:
        lin_out = _redact_structure(oracle_res["lineage"], resolved_root)
    else:
        lin_out = {
            "baseline_sha256": baseline_sha256,
            "candidate_sha256": candidate_sha256,
            "compare_artifact_count": 0,
            "comparison_links": [],
            "expect_handoffs_sha256": expected_handoffs_sha256,
            "primary_handoffs_bytes": handoffs_bytes,
            "primary_handoffs_sha256": handoffs_sha256,
            "single_source_artifact_count": 0,
        }

    unsafe_io = bool(
        saw_unsafe_file_io
        or saw_symlink_parent
        or saw_unsafe_discovery
        or saw_unsafe_json
        or oracle_unsafe_io
    )

    bounded_errors, truncated = _finalize_errors(errors, resolved_root)
    errors_truncated = bool(
        truncated or (oracle_res is not None and oracle_res.get("errors_truncated"))
    )

    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[k] == CHECK_PASS for k in VERIFY_CHECK_KEYS)
    )

    report: dict[str, Any] = {
        "artifacts": artifacts_out,
        "authorizes": [],
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "checks": checks,
        "error_count": len(bounded_errors),
        "errors": bounded_errors,
        "errors_truncated": errors_truncated,
        "generator": {
            "name": GENERATOR_NAME,
            "sha256": gen_sha,
            "version": GENERATOR_VERSION,
        },
        "lineage": lin_out,
        "notes": list(NOTES),
        "replay_hint": _build_replay_hint(detected_schemas),
        "repo_root": {
            "anchored": resolved_root == REPO_ROOT.resolve(),
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_VERIFY,
        "summary": {
            "analytical_artifact_count": analytical_count,
            "artifact_count": len(artifacts_out),
            "deep_analytical_verified_count": deep_analytical_verified_count,
            "handoff_file_count": len(handoff_list),
            "meta_artifact_count": meta_count,
            "total_bytes": effective_total_bytes,
            "verified_artifact_count": sum(1 for r in artifacts_out if r["valid"]),
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }
    if cli_hygiene.contains_float(report):
        raise RuntimeError("internal error: verify report contained a float value")
    serialized_txt = canonical_json_bytes(report).decode("utf-8")
    leak = cli_hygiene.find_host_path_leak(serialized_txt)
    if leak is not None:
        raise RuntimeError(f"internal error: verify report leaked {leak}")
    return report


def verify_report_bundle_bytes(
    items: Sequence[tuple[str, bytes] | dict[str, Any]],
    *,
    handoff_files: Sequence[dict[str, Any]] | None = None,
    handoffs_sha256: str | None = None,
    handoffs_bytes: int | None = None,
    baseline_sha256: str | None = None,
    baseline_bytes: int | None = None,
    candidate_sha256: str | None = None,
    candidate_bytes: int | None = None,
    expected_handoffs_sha256: str | None = None,
    handoffs_failed: bool = False,
    baseline_failed: bool = False,
    candidate_failed: bool = False,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Pure in-memory meta-report + full-depth analytical co-drop verifier."""
    resolved_root = _resolve_repo_root(repo_root)
    if isinstance(items, (str, bytes, bytearray, dict)) or not isinstance(items, Sequence):
        raise UsageError("items must be a non-empty sequence of (name, bytes) pairs")
    if not items or len(items) > MAX_ARTIFACTS:
        raise UsageError(
            f"artifact count must be between 1 and {MAX_ARTIFACTS}, got {len(items)}"
        )
    for idx, item in enumerate(items):
        if not (isinstance(item, dict) or (isinstance(item, (tuple, list)) and len(item) == 2)):
            raise UsageError(
                f"items[{idx}] must be a dict or 2-element (name, bytes) pair"
            )
        raw_name = item.get("name") if isinstance(item, dict) else item[0]
        if isinstance(raw_name, str) and _has_surrogates(raw_name):
            raise UsageError(f"items[{idx}] name must not contain lone UTF-16 surrogates")
    if handoff_files is not None:
        if isinstance(handoff_files, (str, bytes, bytearray, dict)) or not isinstance(
            handoff_files, Sequence
        ):
            raise UsageError("handoff_files must be a sequence of dict records")
        if len(handoff_files) > MAX_HANDOFFS_SOURCES:
            raise UsageError(
                f"handoff_files count ({len(handoff_files)}) exceeds MAX_HANDOFFS_SOURCES ({MAX_HANDOFFS_SOURCES})"
            )
        for h_idx, hf in enumerate(handoff_files):
            if not isinstance(hf, dict):
                raise UsageError(f"handoff_files[{h_idx}] must be a dict")
            if not _is_sha256(hf.get("sha256")):
                raise UsageError(
                    f"handoff_files[{h_idx}].sha256 must be a 64-character lowercase hex digest"
                )
            hf_bytes = hf.get("bytes")
            if type(hf_bytes) is not int or hf_bytes < 0:
                raise UsageError(
                    f"handoff_files[{h_idx}].bytes must be a non-negative integer"
                )
            hf_name = hf.get("name")
            if hf_name is not None and (
                not isinstance(hf_name, str)
                or "\x00" in hf_name
                or _has_surrogates(hf_name)
            ):
                raise UsageError(
                    f"handoff_files[{h_idx}].name must be None or a valid UTF-8 string without NUL bytes"
                )
    for bytes_name, bytes_val in (
        ("handoffs_bytes", handoffs_bytes),
        ("baseline_bytes", baseline_bytes),
        ("candidate_bytes", candidate_bytes),
    ):
        if bytes_val is not None and (type(bytes_val) is not int or bytes_val < 0):
            raise UsageError(f"{bytes_name} must be a non-negative integer")
    for flag_name, flag_val in (
        ("handoffs_failed", handoffs_failed),
        ("baseline_failed", baseline_failed),
        ("candidate_failed", candidate_failed),
    ):
        if type(flag_val) is not bool:
            raise UsageError(f"{flag_name} must be a boolean")
    if expected_handoffs_sha256 is not None and not _is_sha256(expected_handoffs_sha256):
        raise UsageError(
            "expected_handoffs_sha256 must be a 64-character lowercase hex digest"
        )
    for sha_name, sha_val in (
        ("handoffs_sha256", handoffs_sha256),
        ("baseline_sha256", baseline_sha256),
        ("candidate_sha256", candidate_sha256),
    ):
        if sha_val is not None and not _is_sha256(sha_val):
            raise UsageError(f"{sha_name} must be a 64-character lowercase hex digest")

    pre_errors: list[str] = []
    saw_unsafe_file_io = False
    saw_symlink_parent = False
    gen_sha, gen_err_kind = cli_hygiene.generator_sha256_with_kind(
        MODULE_DIR / GENERATOR_NAME, label=GENERATOR_NAME
    )
    if gen_sha is None:
        saw_unsafe_file_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        pre_errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    return _verify_core(
        items,
        handoff_files=handoff_files,
        handoffs_sha256=handoffs_sha256,
        handoffs_bytes=handoffs_bytes,
        baseline_sha256=baseline_sha256,
        baseline_bytes=baseline_bytes,
        candidate_sha256=candidate_sha256,
        candidate_bytes=candidate_bytes,
        expected_handoffs_sha256=expected_handoffs_sha256,
        handoffs_failed=handoffs_failed,
        baseline_failed=baseline_failed,
        candidate_failed=candidate_failed,
        pre_errors=pre_errors,
        evaluated_any_read=True,
        saw_unsafe_file_io=saw_unsafe_file_io,
        saw_symlink_parent=saw_symlink_parent,
        resolved_root=resolved_root,
        gen_sha=gen_sha,
    )


def _read_explicit_handoffs_file(
    raw_path: Path | str,
    *,
    label: str,
    repo_root: Path,
    io_state: dict[str, Any],
    errors: list[str],
) -> dict[str, Any] | None:
    """Read, strict-parse, audit-validate, and hygiene-scan one explicit handoffs file ONCE."""
    io_state["evaluated_any_read"] = True
    disp = _safe_display_name(raw_path, repo_root)
    try:
        abs_path = _validate_raw_regular_file_path(raw_path, label=label)
        raw = strict_inputs.read_regular_file(
            abs_path, max_bytes=MAX_HANDOFFS_BYTES, label=label
        )
    except UnsafeIOError as exc:
        if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
            io_state["saw_symlink_parent"] = True
        if exc.kind in UNSAFE_FILE_KINDS:
            io_state["saw_unsafe_file_io"] = True
        else:
            io_state["saw_unsafe_discovery"] = True
        errors.append(f"{label} ({disp}): {_redact_host_paths(str(exc), repo_root)}")
        return None
    except strict_inputs.StrictInputError as exc:
        if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
            io_state["saw_symlink_parent"] = True
        if exc.kind in UNSAFE_FILE_KINDS:
            io_state["saw_unsafe_file_io"] = True
        errors.append(f"{label} ({disp}): {_redact_host_paths(exc.reason, repo_root)}")
        return None

    io_state["total_bytes"] += len(raw)
    if io_state["total_bytes"] > MAX_BUNDLE_BYTES:
        io_state["saw_unsafe_file_io"] = True
        errors.append(
            f"{label} ({disp}): cumulative bundle bytes exceed MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES})"
        )
        return None

    io_state["evaluated_any_json"] = True
    try:
        parsed = strict_inputs.parse_strict_json(raw, abs_path, max_bytes=MAX_HANDOFFS_BYTES)
    except strict_inputs.StrictInputError as exc:
        io_state["saw_strict_json_error"] = True
        if exc.kind in UNSAFE_JSON_KINDS:
            io_state["saw_unsafe_json"] = True
        errors.append(f"{label} ({disp}): {_redact_host_paths(exc.reason, repo_root)}")
        return None

    if not _scan_handoff_hygiene(parsed, raw, label=f"{label} ({disp})", errors=errors):
        io_state["saw_handoff_hygiene_fail"] = True

    try:
        audit.validate_document(parsed)
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(
            f"{label} ({disp}): invalid handoffs document: {_redact_host_paths(str(exc), repo_root)}"
        )
        return None

    return {
        "bytes": len(raw),
        "name": disp,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def verify_report_paths(
    paths: Sequence[Path | str],
    *,
    handoffs_paths: Sequence[Path | str] | None = None,
    baseline_path: Path | str | None = None,
    candidate_path: Path | str | None = None,
    expect_handoffs_sha256: str | None = None,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Single-read, zero-TOCTOU verifier over 1..32 report files and/or exported directories."""
    resolved_root = _resolve_repo_root(repo_root)
    if isinstance(paths, (str, bytes, bytearray, os.PathLike)) or not isinstance(paths, Sequence):
        raise UsageError("paths must be a non-empty sequence of file or directory paths")
    if not paths or len(paths) > MAX_ARTIFACTS:
        raise UsageError(
            f"input path count must be between 1 and {MAX_ARTIFACTS}, got {len(paths)}"
        )
    if handoffs_paths is not None and (
        isinstance(handoffs_paths, (str, bytes, bytearray, dict, os.PathLike))
        or not isinstance(handoffs_paths, Sequence)
    ):
        raise UsageError("handoffs_paths must be a sequence of file paths")
    explicit_h_paths = list(handoffs_paths) if handoffs_paths is not None else []
    if len(explicit_h_paths) > MAX_HANDOFFS_SOURCES:
        raise UsageError(
            f"--handoffs count ({len(explicit_h_paths)}) exceeds MAX_HANDOFFS_SOURCES ({MAX_HANDOFFS_SOURCES})"
        )
    if expect_handoffs_sha256 is not None and not _is_sha256(expect_handoffs_sha256):
        raise UsageError(
            "--expect-handoffs-sha256 must be a 64-character lowercase hex digest"
        )

    io_state: dict[str, Any] = {
        "evaluated_any_json": False,
        "evaluated_any_read": False,
        "saw_handoff_hygiene_fail": False,
        "saw_strict_json_error": False,
        "saw_symlink_parent": False,
        "saw_unsafe_discovery": False,
        "saw_unsafe_file_io": False,
        "saw_unsafe_json": False,
        "total_bytes": 0,
    }
    pre_errors: list[str] = []

    gen_sha, gen_err_kind = cli_hygiene.generator_sha256_with_kind(
        MODULE_DIR / GENERATOR_NAME, label=GENERATOR_NAME
    )
    if gen_sha is None:
        io_state["saw_unsafe_file_io"] = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            io_state["saw_symlink_parent"] = True
        pre_errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Discover positional files and directories fail-closed.
    discovered_files: list[tuple[str, Path, str]] = []
    seen_basenames: set[str] = set()

    for idx, raw_p in enumerate(paths):
        io_state["evaluated_any_read"] = True
        disp = _safe_display_name(raw_p, resolved_root)
        p_label = f"input[{idx}] ({disp})"
        try:
            kind, abs_target, target_stat = _inspect_positional_input_path(raw_p, label=p_label)
        except UnsafeIOError as exc:
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                io_state["saw_symlink_parent"] = True
            if exc.kind in UNSAFE_FILE_KINDS:
                io_state["saw_unsafe_file_io"] = True
            else:
                io_state["saw_unsafe_discovery"] = True
            pre_errors.append(_redact_host_paths(str(exc), resolved_root))
            continue

        if kind == "dir":
            try:
                names = _scan_regular_json_names(
                    abs_target, lstat_res=target_stat, label=p_label
                )
            except UnsafeIOError as exc:
                if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                    io_state["saw_symlink_parent"] = True
                if exc.kind in UNSAFE_FILE_KINDS:
                    io_state["saw_unsafe_file_io"] = True
                else:
                    io_state["saw_unsafe_discovery"] = True
                pre_errors.append(_redact_host_paths(str(exc), resolved_root))
                continue
            if not names:
                io_state["saw_unsafe_discovery"] = True
                pre_errors.append(f"{p_label}: directory contains 0 .json files")
                continue
            for fname in names:
                if fname in seen_basenames:
                    io_state["saw_unsafe_discovery"] = True
                    pre_errors.append(
                        f"{p_label}: duplicate basename {fname!r} across input paths"
                    )
                    continue
                if len(discovered_files) >= MAX_DIR_ENTRIES:
                    io_state["saw_unsafe_discovery"] = True
                    pre_errors.append(
                        f"discovered file count exceeds cap ({MAX_DIR_ENTRIES})"
                    )
                    break
                seen_basenames.add(fname)
                discovered_files.append((fname, abs_target / fname, f"{disp}/{fname}"))
        else:
            fname = abs_target.name
            if _has_surrogates(fname):
                io_state["saw_unsafe_file_io"] = True
                pre_errors.append(f"{p_label}: filename contains non-UTF-8 surrogate bytes")
                continue
            try:
                cli_hygiene.validate_input_name(fname, field="input filename")
            except ValueError as exc:
                io_state["saw_unsafe_file_io"] = True
                pre_errors.append(f"{p_label}: {exc}")
                continue
            if fname in seen_basenames:
                io_state["saw_unsafe_discovery"] = True
                pre_errors.append(
                    f"{p_label}: duplicate basename {fname!r} across input paths"
                )
                continue
            if len(discovered_files) >= MAX_DIR_ENTRIES:
                io_state["saw_unsafe_discovery"] = True
                pre_errors.append(f"discovered file count exceeds cap ({MAX_DIR_ENTRIES})")
                continue
            seen_basenames.add(fname)
            discovered_files.append((fname, abs_target, fname))

    # 2. Single-read every discovered file ONCE via strict_inputs.read_regular_file.
    report_entries: list[dict[str, Any]] = []
    discovered_handoffs: list[dict[str, Any]] = []
    handoffs_failed = False

    for fname, fpath, disp_lbl in discovered_files:
        if io_state["total_bytes"] > MAX_BUNDLE_BYTES:
            break
        io_state["evaluated_any_read"] = True
        try:
            raw = strict_inputs.read_regular_file(
                fpath, max_bytes=MAX_ARTIFACT_BYTES, label=disp_lbl
            )
        except strict_inputs.StrictInputError as exc:
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                io_state["saw_symlink_parent"] = True
            if exc.kind in UNSAFE_FILE_KINDS:
                io_state["saw_unsafe_file_io"] = True
            pre_errors.append(f"{disp_lbl}: {_redact_host_paths(exc.reason, resolved_root)}")
            continue

        io_state["total_bytes"] += len(raw)
        if io_state["total_bytes"] > MAX_BUNDLE_BYTES:
            io_state["saw_unsafe_file_io"] = True
            pre_errors.append(
                f"{disp_lbl}: cumulative bundle size exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES})"
            )
            break

        sniff_parsed: Any = None
        sniff_schema: str | None = None
        try:
            sniff_parsed = strict_inputs.parse_strict_json(
                raw, disp_lbl, max_bytes=MAX_ARTIFACT_BYTES
            )
            if isinstance(sniff_parsed, dict) and isinstance(sniff_parsed.get("schema"), str):
                sniff_schema = sniff_parsed["schema"]
        except strict_inputs.StrictInputError:
            sniff_parsed = None

        if sniff_schema == SCHEMA_HANDOFFS:
            io_state["evaluated_any_json"] = True
            if len(raw) > MAX_HANDOFFS_BYTES:
                io_state["saw_unsafe_file_io"] = True
                handoffs_failed = True
                pre_errors.append(
                    f"{disp_lbl}: handoffs file exceeds MAX_HANDOFFS_BYTES ({MAX_HANDOFFS_BYTES})"
                )
                continue
            if not _scan_handoff_hygiene(sniff_parsed, raw, label=disp_lbl, errors=pre_errors):
                io_state["saw_handoff_hygiene_fail"] = True
            try:
                audit.validate_document(sniff_parsed)
            except (KeyError, TypeError, ValueError) as exc:
                handoffs_failed = True
                pre_errors.append(
                    f"{disp_lbl}: invalid handoffs document: {_redact_host_paths(str(exc), resolved_root)}"
                )
                continue
            if len(discovered_handoffs) >= MAX_HANDOFFS_SOURCES:
                io_state["saw_unsafe_discovery"] = True
                handoffs_failed = True
                pre_errors.append(
                    f"discovered handoffs count exceeds MAX_HANDOFFS_SOURCES ({MAX_HANDOFFS_SOURCES})"
                )
                continue
            discovered_handoffs.append(
                {
                    "bytes": len(raw),
                    "name": fname,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
        else:
            report_entries.append(
                {
                    "bytes": raw,
                    "name": fname,
                    "sniff": sniff_parsed,
                }
            )

    # 3. Single-read optional explicit --handoffs / --baseline / --candidate files.
    explicit_handoffs: list[dict[str, Any]] = []
    if len(discovered_handoffs) + len(explicit_h_paths) > MAX_HANDOFFS_SOURCES:
        io_state["saw_unsafe_discovery"] = True
        handoffs_failed = True
        pre_errors.append(
            f"total handoffs source count ({len(discovered_handoffs) + len(explicit_h_paths)}) "
            f"exceeds MAX_HANDOFFS_SOURCES ({MAX_HANDOFFS_SOURCES})"
        )
    elif io_state["total_bytes"] <= MAX_BUNDLE_BYTES:
        for h_idx, h_path in enumerate(explicit_h_paths):
            if io_state["total_bytes"] > MAX_BUNDLE_BYTES:
                break
            rec_h = _read_explicit_handoffs_file(
                h_path,
                label=f"--handoffs[{h_idx}]",
                repo_root=resolved_root,
                io_state=io_state,
                errors=pre_errors,
            )
            if rec_h is None:
                handoffs_failed = True
            else:
                explicit_handoffs.append(rec_h)

    opt_baseline_sha: str | None = None
    opt_baseline_bytes: int | None = None
    baseline_failed = False
    if baseline_path is not None and io_state["total_bytes"] <= MAX_BUNDLE_BYTES:
        rec_b = _read_explicit_handoffs_file(
            baseline_path,
            label="--baseline",
            repo_root=resolved_root,
            io_state=io_state,
            errors=pre_errors,
        )
        if rec_b is None:
            baseline_failed = True
        else:
            opt_baseline_sha = rec_b["sha256"]
            opt_baseline_bytes = rec_b["bytes"]

    opt_candidate_sha: str | None = None
    opt_candidate_bytes: int | None = None
    candidate_failed = False
    if candidate_path is not None and io_state["total_bytes"] <= MAX_BUNDLE_BYTES:
        rec_c = _read_explicit_handoffs_file(
            candidate_path,
            label="--candidate",
            repo_root=resolved_root,
            io_state=io_state,
            errors=pre_errors,
        )
        if rec_c is None:
            candidate_failed = True
        else:
            opt_candidate_sha = rec_c["sha256"]
            opt_candidate_bytes = rec_c["bytes"]

    # 4. Auto-bind discovered + explicit handoff roles (matching Explorer v8 Section 10).
    single_shas: set[str] = set()
    base_shas: set[str] = set()
    cand_shas: set[str] = set()
    has_compare = False
    has_diff_or_series = False
    has_non_diff_series = False
    has_export_include_handoffs = False
    export_manifest_handoff_names: set[str] = set()

    for entry in report_entries:
        p = entry["sniff"]
        if not isinstance(p, dict) or not isinstance(p.get("schema"), str):
            continue
        sc = p["schema"]
        if sc in (SCHEMA_BUNDLE_DIFF, SCHEMA_BUNDLE_SERIES):
            has_diff_or_series = True
            continue
        has_non_diff_series = True
        s_sha, b_sha, c_sha, inc_h, man_h_names = _extract_sniffed_report_lineage(p)
        if s_sha is not None:
            single_shas.add(s_sha)
        if b_sha is not None:
            has_compare = True
            base_shas.add(b_sha)
        if c_sha is not None:
            cand_shas.add(c_sha)
        if inc_h:
            has_export_include_handoffs = True
            export_manifest_handoff_names.update(man_h_names)

    opt_handoffs_sha: str | None = None
    opt_handoffs_bytes: int | None = None
    combined_handoff_files: list[dict[str, Any]] = list(discovered_handoffs)
    seen_hf_tuples: set[tuple[str, int, str]] = {
        (hf["name"], hf["bytes"], hf["sha256"]) for hf in combined_handoff_files
    }

    # Bind discovered co-located handoffs.
    if len(discovered_handoffs) == 1:
        dh = discovered_handoffs[0]
        if not has_diff_or_series or has_non_diff_series:
            opt_handoffs_sha = dh["sha256"]
            opt_handoffs_bytes = dh["bytes"]
    elif len(discovered_handoffs) > 1:
        if not (has_diff_or_series and not has_non_diff_series):
            if not has_compare:
                pre_errors.append(
                    f"multiple handoffs/1 logs ({len(discovered_handoffs)}) found without a lifecycle-comparison/1 or baseline-bearing export artifact"
                )
                handoffs_failed = True
                pm = [h for h in discovered_handoffs if h["sha256"] in single_shas]
                if len(pm) == 1:
                    opt_handoffs_sha = pm[0]["sha256"]
                    opt_handoffs_bytes = pm[0]["bytes"]
            else:
                p_matches: list[dict[str, Any]] = []
                b_matches: list[dict[str, Any]] = []
                c_matches: list[dict[str, Any]] = []
                for dh in discovered_handoffs:
                    matched = False
                    if dh["sha256"] in single_shas:
                        p_matches.append(dh)
                        matched = True
                    if dh["sha256"] in base_shas:
                        b_matches.append(dh)
                        matched = True
                    if dh["sha256"] in cand_shas:
                        c_matches.append(dh)
                        matched = True
                    if not matched:
                        pre_errors.append(
                            f"{dh['name']}: unmatched/extraneous handoffs/1 log not referenced by bundle reports"
                        )
                        handoffs_failed = True
                if len(p_matches) > 1:
                    pre_errors.append("conflicting/duplicate primary handoffs/1 matches")
                    handoffs_failed = True
                elif len(p_matches) == 1:
                    opt_handoffs_sha = p_matches[0]["sha256"]
                    opt_handoffs_bytes = p_matches[0]["bytes"]
                if len(b_matches) > 1:
                    pre_errors.append("conflicting/duplicate baseline handoffs/1 matches")
                    baseline_failed = True
                    handoffs_failed = True
                elif len(b_matches) == 1:
                    if opt_baseline_sha is not None and (
                        opt_baseline_sha != b_matches[0]["sha256"]
                        or opt_baseline_bytes != b_matches[0]["bytes"]
                    ):
                        pre_errors.append(
                            "--baseline conflicts with co-located baseline handoffs/1"
                        )
                        baseline_failed = True
                    else:
                        opt_baseline_sha = b_matches[0]["sha256"]
                        opt_baseline_bytes = b_matches[0]["bytes"]
                if len(c_matches) > 1:
                    pre_errors.append("conflicting/duplicate candidate handoffs/1 matches")
                    candidate_failed = True
                    handoffs_failed = True
                elif len(c_matches) == 1:
                    if opt_candidate_sha is not None and (
                        opt_candidate_sha != c_matches[0]["sha256"]
                        or opt_candidate_bytes != c_matches[0]["bytes"]
                    ):
                        pre_errors.append(
                            "--candidate conflicts with co-located candidate handoffs/1"
                        )
                        candidate_failed = True
                    else:
                        opt_candidate_sha = c_matches[0]["sha256"]
                        opt_candidate_bytes = c_matches[0]["bytes"]

    # Bind explicit --handoffs files.
    if len(explicit_handoffs) == 1:
        eh = explicit_handoffs[0]
        if not has_diff_or_series or has_non_diff_series:
            if opt_handoffs_sha is not None and (
                opt_handoffs_sha != eh["sha256"] or opt_handoffs_bytes != eh["bytes"]
            ):
                pre_errors.append("--handoffs conflicts with co-located primary handoffs/1")
                handoffs_failed = True
            else:
                opt_handoffs_sha = eh["sha256"]
                opt_handoffs_bytes = eh["bytes"]
        eh_tup = (eh["name"], eh["bytes"], eh["sha256"])
        # When verifying a standalone include_handoffs=true export receipt with a single
        # explicit --handoffs (without co-dropped directory files), bind via
        # handoffs_sha256/bytes so an accompanying --baseline flag is not misread as a
        # missing co-dropped copy; forward into handoff_files for diff/series or
        # include_handoffs=false bundles.
        allow_in_hf = (
            not has_export_include_handoffs
            or has_diff_or_series
            or (bool(discovered_handoffs) and eh["name"] in export_manifest_handoff_names)
        )
        if allow_in_hf and eh_tup not in seen_hf_tuples:
            combined_handoff_files.append(eh)
            seen_hf_tuples.add(eh_tup)
    elif len(explicit_handoffs) > 1:
        for eh in explicit_handoffs:
            eh_tup = (eh["name"], eh["bytes"], eh["sha256"])
            allow_in_hf = (
                not has_export_include_handoffs
                or has_diff_or_series
                or (bool(discovered_handoffs) and eh["name"] in export_manifest_handoff_names)
            )
            if allow_in_hf and eh_tup not in seen_hf_tuples:
                combined_handoff_files.append(eh)
                seen_hf_tuples.add(eh_tup)
        if not (has_diff_or_series and not has_non_diff_series):
            if not has_compare:
                pre_errors.append(
                    f"multiple --handoffs logs ({len(explicit_handoffs)}) supplied without a lifecycle-comparison/1 or baseline-bearing export artifact"
                )
                handoffs_failed = True
            else:
                p_eh: list[dict[str, Any]] = []
                b_eh: list[dict[str, Any]] = []
                c_eh: list[dict[str, Any]] = []
                for eh in explicit_handoffs:
                    matched = False
                    if eh["sha256"] in single_shas:
                        p_eh.append(eh)
                        matched = True
                    if eh["sha256"] in base_shas:
                        b_eh.append(eh)
                        matched = True
                    if eh["sha256"] in cand_shas:
                        c_eh.append(eh)
                        matched = True
                    if not matched:
                        pre_errors.append(
                            f"{eh['name']}: unmatched/extraneous --handoffs log not referenced by bundle reports"
                        )
                        handoffs_failed = True
                if len(p_eh) > 1:
                    pre_errors.append("conflicting/duplicate primary --handoffs matches")
                    handoffs_failed = True
                elif len(p_eh) == 1:
                    if opt_handoffs_sha is not None and (
                        opt_handoffs_sha != p_eh[0]["sha256"]
                        or opt_handoffs_bytes != p_eh[0]["bytes"]
                    ):
                        pre_errors.append("--handoffs conflicts with co-located primary handoffs/1")
                        handoffs_failed = True
                    else:
                        opt_handoffs_sha = p_eh[0]["sha256"]
                        opt_handoffs_bytes = p_eh[0]["bytes"]
                if len(b_eh) > 1:
                    pre_errors.append("conflicting/duplicate baseline --handoffs matches")
                    baseline_failed = True
                    handoffs_failed = True
                elif len(b_eh) == 1:
                    if opt_baseline_sha is not None and (
                        opt_baseline_sha != b_eh[0]["sha256"]
                        or opt_baseline_bytes != b_eh[0]["bytes"]
                    ):
                        pre_errors.append("--handoffs conflicts with baseline handoffs/1")
                        baseline_failed = True
                    else:
                        opt_baseline_sha = b_eh[0]["sha256"]
                        opt_baseline_bytes = b_eh[0]["bytes"]
                if len(c_eh) > 1:
                    pre_errors.append("conflicting/duplicate candidate --handoffs matches")
                    candidate_failed = True
                    handoffs_failed = True
                elif len(c_eh) == 1:
                    if opt_candidate_sha is not None and (
                        opt_candidate_sha != c_eh[0]["sha256"]
                        or opt_candidate_bytes != c_eh[0]["bytes"]
                    ):
                        pre_errors.append("--handoffs conflicts with candidate handoffs/1")
                        candidate_failed = True
                    else:
                        opt_candidate_sha = c_eh[0]["sha256"]
                        opt_candidate_bytes = c_eh[0]["bytes"]

    if not report_entries and not pre_errors:
        pre_errors.append(
            "no report artifacts found (only synthetic-aerial-handoffs/1 inputs provided)"
        )

    items_for_oracle = [(e["name"], e["bytes"]) for e in report_entries]

    return _verify_core(
        items_for_oracle,
        handoff_files=combined_handoff_files or None,
        handoffs_sha256=opt_handoffs_sha,
        handoffs_bytes=opt_handoffs_bytes,
        baseline_sha256=opt_baseline_sha,
        baseline_bytes=opt_baseline_bytes,
        candidate_sha256=opt_candidate_sha,
        candidate_bytes=opt_candidate_bytes,
        expected_handoffs_sha256=expect_handoffs_sha256,
        handoffs_failed=handoffs_failed,
        baseline_failed=baseline_failed,
        candidate_failed=candidate_failed,
        pre_errors=pre_errors,
        evaluated_any_read=io_state["evaluated_any_read"],
        evaluated_any_json=io_state["evaluated_any_json"],
        saw_unsafe_file_io=io_state["saw_unsafe_file_io"],
        saw_symlink_parent=io_state["saw_symlink_parent"],
        saw_unsafe_discovery=io_state["saw_unsafe_discovery"],
        saw_strict_json_error=io_state["saw_strict_json_error"],
        saw_unsafe_json=io_state["saw_unsafe_json"],
        saw_handoff_hygiene_fail=io_state["saw_handoff_hygiene_fail"],
        total_bytes_override=io_state["total_bytes"],
        resolved_root=resolved_root,
        gen_sha=gen_sha,
    )


# ---------------------------------------------------------------------------
# Fast deterministic self-verification gate (`check`)
# ---------------------------------------------------------------------------


def evaluate_check(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run fast deterministic 5-check self-verification gate (< 0.7 s target)."""
    resolved_root = _resolve_repo_root(repo_root)
    anchored = resolved_root == REPO_ROOT.resolve()
    checks: dict[str, str] = {key: CHECK_NOT_EVALUATED for key in SELF_CHECK_KEYS}
    errors: list[str] = []
    saw_unsafe_file_io = False
    saw_symlink_parent = False

    gen_sha, gen_err_kind = cli_hygiene.generator_sha256_with_kind(
        MODULE_DIR / GENERATOR_NAME, label=GENERATOR_NAME
    )
    if gen_sha is None:
        saw_unsafe_file_io = True
        if gen_err_kind == strict_inputs.KIND_SYMLINK_PARENT:
            saw_symlink_parent = True
        errors.append(f"generator {GENERATOR_NAME}: unable to strictly read and hash self")

    # 1. Verify all 7 pinned files from artifact_bundle_verify.PINNED_CHECK_FILES.
    pins_verified = 0
    pin_failures = 0
    loaded_shas: dict[str, str] = {}
    for rel_path, expected_bytes, expected_sha in PINNED_CHECK_FILES:
        try:
            raw = strict_inputs.read_regular_file(
                resolved_root / rel_path,
                max_bytes=strict_inputs.MAX_PIN_BYTES,
                label=rel_path,
            )
        except strict_inputs.StrictInputError as exc:
            pin_failures += 1
            if exc.kind == strict_inputs.KIND_SYMLINK_PARENT:
                saw_symlink_parent = True
            if exc.kind in UNSAFE_FILE_KINDS:
                saw_unsafe_file_io = True
            errors.append(f"pinned input {rel_path}: {_redact_host_paths(exc.reason, resolved_root)}")
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if len(raw) != expected_bytes or actual_sha != expected_sha:
            pin_failures += 1
            errors.append(
                f"pinned input drift in {rel_path}: expected {expected_bytes}B "
                f"({expected_sha[:12]}), got {len(raw)}B ({actual_sha[:12]})"
            )
            continue
        if rel_path.endswith(".json"):
            try:
                parsed = strict_inputs.parse_strict_json(
                    raw, rel_path, max_bytes=MAX_HANDOFFS_BYTES
                )
                audit.validate_document(parsed)
            except (strict_inputs.StrictInputError, KeyError, TypeError, ValueError) as exc:
                pin_failures += 1
                errors.append(
                    f"pinned fixture {rel_path}: {_redact_host_paths(str(exc), resolved_root)}"
                )
                continue
        loaded_shas[rel_path] = actual_sha
        pins_verified += 1

    checks["pinned_inputs"] = CHECK_PASS if pin_failures == 0 else CHECK_FAIL

    meta_codrop_ok = False
    deep_delegation_ok = False
    det_safety_ok = False
    adversarial_passed = 0
    adversarial_total = 6

    needed = ("handoffs.json", "handoffs-with-delayed-evidence.json")
    if pin_failures == 0 and all(k in loaded_shas for k in needed):
        h_base = resolved_root / "handoffs.json"
        h_del = resolved_root / "handoffs-with-delayed-evidence.json"

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dir_a = tmp / "bundle-a"
            dir_b = tmp / "bundle-b"
            rcpt_a = tmp / "receipt-a.json"
            rcpt_b = tmp / "receipt-b.json"

            export_ok = True
            receipt_a_obj: dict[str, Any] | None = None
            try:
                receipt_a_obj = artifact_bundle_export.export_bundle(
                    handoffs_path=h_base,
                    out_dir=dir_a,
                    as_of=55,
                    compare_from=46,
                    shifts=[("shift-01", 55, 75)],
                    triage_policy="root_cause_first",
                    triage_review_minutes=10,
                    envelope_shift_starts=[55],
                    envelope_shift_durations=[20],
                    envelope_review_minutes=[10],
                    envelope_receipt_deltas=[0],
                    envelope_sla_max_wait=20,
                    envelope_policies=["root_cause_first"],
                    include_handoffs=True,
                    receipt_out=rcpt_a,
                    repo_root=resolved_root,
                )
                artifact_bundle_export.export_bundle(
                    handoffs_path=h_del,
                    out_dir=dir_b,
                    as_of=40,
                    compare_from=30,
                    shifts=[("shift-01", 40, 60)],
                    triage_policy="root_cause_first",
                    triage_review_minutes=10,
                    envelope_shift_starts=[40],
                    envelope_shift_durations=[20],
                    envelope_review_minutes=[10],
                    envelope_receipt_deltas=[0],
                    envelope_sla_max_wait=20,
                    envelope_policies=["root_cause_first"],
                    include_handoffs=True,
                    receipt_out=rcpt_b,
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
                    f"synthetic bundle export failed: {_redact_host_paths(str(exc), resolved_root)}"
                )

            if export_ok and receipt_a_obj is not None:
                diff_rep = artifact_bundle_diff.diff_bundles(
                    before_dir=dir_a,
                    after_dir=dir_b,
                    replay=False,
                    check_generator_sha256=False,
                    repo_root=resolved_root,
                )
                series_rep = artifact_bundle_series.analyze_series(
                    [("a0", dir_a), ("b1", dir_b), ("a2", dir_a)],
                    replay=False,
                    check_generator_sha256=False,
                    repo_root=resolved_root,
                )
                diff_path = tmp / "diff-ab.json"
                series_path = tmp / "series-aba.json"
                diff_path.write_bytes(canonical_json_bytes(diff_rep))
                series_path.write_bytes(canonical_json_bytes(series_rep))

                # 2. Meta-report standalone + directory co-drop + diff/series co-drop verification.
                mc_errs: list[str] = []
                if not diff_rep.get("valid"):
                    mc_errs.append("diff_bundles(replay=False) failed on synthetic bundles")
                if not series_rep.get("valid"):
                    mc_errs.append("analyze_series(replay=False) failed on synthetic bundles")

                r_exp = verify_report_paths([rcpt_a], repo_root=resolved_root)
                r_diff = verify_report_paths([diff_path], repo_root=resolved_root)
                r_ser = verify_report_paths([series_path], repo_root=resolved_root)
                r_codrop = verify_report_paths([dir_a, rcpt_a], repo_root=resolved_root)
                r_ds = verify_report_paths([diff_path, series_path], repo_root=resolved_root)

                for tag, res in (
                    ("standalone export", r_exp),
                    ("standalone diff", r_diff),
                    ("standalone series", r_ser),
                    ("dir+receipt co-drop", r_codrop),
                    ("diff+series co-drop", r_ds),
                ):
                    if not res["valid"] or res["unsafe_io"]:
                        mc_errs.append(f"{tag} verification failed: {res['errors']}")
                    if any("parsed" in a for a in res["artifacts"]):
                        mc_errs.append(f"{tag} leaked raw 'parsed' key into report artifacts")

                if r_codrop["summary"]["deep_analytical_verified_count"] != 4:
                    mc_errs.append(
                        f"dir+receipt co-drop expected 4 deep analytical reports, got {r_codrop['summary']['deep_analytical_verified_count']}"
                    )
                if r_ds["lineage"].get("series_matched_transition") != "step:0 (a0->b1)":
                    mc_errs.append(
                        f"diff+series co-drop unexpected matched transition: {r_ds['lineage'].get('series_matched_transition')!r}"
                    )

                if mc_errs:
                    errors.extend(mc_errs)
                    checks["meta_and_codrop_verification"] = CHECK_FAIL
                else:
                    meta_codrop_ok = True
                    checks["meta_and_codrop_verification"] = CHECK_PASS

                # 3. Deep analytical delegation proof (inner conservation tamper missed by raw oracle).
                dd_errs: list[str] = []
                tamper_dir = tmp / "bundle-tamper"
                shutil.copytree(dir_a, tamper_dir)
                triage_p = tamper_dir / "04-review-triage.json"
                triage_obj = json.loads(triage_p.read_text(encoding="utf-8"))
                triage_obj["summary"]["untriaged_persistent_count"] += 1
                triage_bytes = canonical_json_bytes(triage_obj)
                triage_p.write_bytes(triage_bytes)

                rcpt_tamper_obj = copy.deepcopy(receipt_a_obj)
                for mf in rcpt_tamper_obj["bundle"]["files"]:
                    if mf["name"] == "04-review-triage.json":
                        mf["bytes"] = len(triage_bytes)
                        mf["sha256"] = hashlib.sha256(triage_bytes).hexdigest()
                rcpt_tamper_obj["bundle"]["total_bytes"] = sum(
                    mf["bytes"] for mf in rcpt_tamper_obj["bundle"]["files"]
                )
                rcpt_tamper_p = tmp / "receipt-tamper.json"
                rcpt_tamper_p.write_bytes(canonical_json_bytes(rcpt_tamper_obj))

                oracle_items = [
                    (p.name, p.read_bytes())
                    for p in sorted(tamper_dir.glob("*.json"))
                    if p.name != "handoffs.json"
                ] + [(rcpt_tamper_p.name, rcpt_tamper_p.read_bytes())]
                h_raw = (tamper_dir / "handoffs.json").read_bytes()
                h_sha = hashlib.sha256(h_raw).hexdigest()
                raw_oracle = explorer_bundle_oracle.verify_v8_bundle_bytes(
                    oracle_items,
                    handoff_files=[{"name": "handoffs.json", "bytes": len(h_raw), "sha256": h_sha}],
                    handoffs_sha256=h_sha,
                    handoffs_bytes=len(h_raw),
                )
                if not raw_oracle["valid"]:
                    dd_errs.append(
                        "deep delegation invariant broken: raw explorer_bundle_oracle unexpectedly rejected inner conservation tamper"
                    )

                r_deep = verify_report_paths([tamper_dir, rcpt_tamper_p], repo_root=resolved_root)
                triage_rec = next(
                    (a for a in r_deep["artifacts"] if a["name"] == "04-review-triage.json"),
                    None,
                )
                if (
                    r_deep["valid"]
                    or r_deep["unsafe_io"]
                    or r_deep["checks"]["internal_conservation"] != CHECK_FAIL
                    or triage_rec is None
                    or triage_rec["valid"]
                ):
                    dd_errs.append(
                        "deep analytical delegation did not reject tampered 04-review-triage.json with internal_conservation=fail"
                    )

                if dd_errs:
                    errors.extend(dd_errs)
                    checks["deep_analytical_delegation"] = CHECK_FAIL
                else:
                    deep_delegation_ok = True
                    checks["deep_analytical_delegation"] = CHECK_PASS

                # 4. Six built-in adversarial rejections.
                adv_errs: list[str] = []

                # Adv 1: symlink input
                sym_in = tmp / "adv-sym.json"
                os.symlink(rcpt_a, sym_in)
                r_adv1 = verify_report_paths([sym_in], repo_root=resolved_root)
                if (
                    not r_adv1["valid"]
                    and r_adv1["unsafe_io"]
                    and r_adv1["checks"]["strict_regular_file"] == CHECK_FAIL
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 1 failed: symlink input was not rejected with unsafe_io")

                # Adv 2: symlinked parent directory (+ POSIX FIFO)
                sym_parent = tmp / "adv-sym-parent"
                os.symlink(dir_a, sym_parent, target_is_directory=True)
                r_adv2a = verify_report_paths(
                    [sym_parent / "01-strict-audit.json"], repo_root=resolved_root
                )
                adv2_ok = (
                    not r_adv2a["valid"]
                    and r_adv2a["unsafe_io"]
                    and r_adv2a["checks"]["no_symlink_parent"] == CHECK_FAIL
                )
                if hasattr(os, "mkfifo"):
                    fifo_in = tmp / "adv-pipe.json"
                    os.mkfifo(fifo_in)
                    r_adv2b = verify_report_paths([fifo_in], repo_root=resolved_root)
                    adv2_ok = adv2_ok and (
                        not r_adv2b["valid"]
                        and r_adv2b["unsafe_io"]
                        and r_adv2b["checks"]["strict_regular_file"] == CHECK_FAIL
                    )
                if adv2_ok:
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 2 failed: symlinked parent / FIFO was not rejected with unsafe_io")

                # Adv 3: --out overlapping input dir -> CLI rc=2 before reading inputs
                ov_target = dir_a / "overlap-out.json"
                out_buf3, err_buf3 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_buf3), contextlib.redirect_stderr(err_buf3):
                    rc_adv3 = main(
                        [
                            "verify",
                            str(dir_a),
                            "--out",
                            str(ov_target),
                            "--repo-root",
                            str(resolved_root),
                        ]
                    )
                if (
                    rc_adv3 == 2
                    and "REPORT_WRITE_FAILED" in err_buf3.getvalue()
                    and out_buf3.getvalue() == ""
                    and not ov_target.exists()
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append(
                        f"adversarial 3 failed: overlapping --out rejection unexpected (rc={rc_adv3})"
                    )

                # Adv 4: host-path leak in meta-report (rejected + zero leak in verifier output)
                leak_rcpt = copy.deepcopy(receipt_a_obj)
                leak_rcpt["notes"][0] = "leaked /" + "home/alice/secret.json"
                leak_p = tmp / "adv-leak.json"
                leak_p.write_bytes(canonical_json_bytes(leak_rcpt))
                r_adv4 = verify_report_paths([leak_p], repo_root=resolved_root)
                r_adv4_txt = canonical_json_bytes(r_adv4).decode("utf-8")
                if (
                    not r_adv4["valid"]
                    and not r_adv4["unsafe_io"]
                    and r_adv4["checks"]["hygiene_and_privacy"] == CHECK_FAIL
                    and cli_hygiene.find_host_path_leak(r_adv4_txt) is None
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 4 failed: host-path leak was not rejected cleanly")

                # Adv 5: float in meta-report (rejected + zero float in verifier output)
                flt_diff = copy.deepcopy(diff_rep)
                flt_diff["summary"]["compared_schema_count"] = 4.0
                flt_p = tmp / "adv-float.json"
                flt_p.write_bytes(canonical_json_bytes(flt_diff))
                r_adv5 = verify_report_paths([flt_p], repo_root=resolved_root)
                if (
                    not r_adv5["valid"]
                    and not r_adv5["unsafe_io"]
                    and r_adv5["checks"]["schema_and_fail_closed"] == CHECK_FAIL
                    and not cli_hygiene.contains_float(r_adv5)
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 5 failed: float in meta-report was not rejected cleanly")

                # Adv 6: oversize > cap (in-memory artifact > MAX_ARTIFACT_BYTES + CLI --max-output-bytes cap)
                r_adv6a = verify_report_bundle_bytes(
                    [("oversize.json", b" " * (MAX_ARTIFACT_BYTES + 1))],
                    repo_root=resolved_root,
                )
                out_buf6, err_buf6 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_buf6), contextlib.redirect_stderr(err_buf6):
                    rc_adv6b = main(
                        [
                            "verify",
                            str(rcpt_a),
                            "--max-output-bytes",
                            "32",
                            "--json",
                            "--repo-root",
                            str(resolved_root),
                        ]
                    )
                if (
                    not r_adv6a["valid"]
                    and r_adv6a["unsafe_io"]
                    and rc_adv6b == 2
                    and "REPORT_WRITE_FAILED" in err_buf6.getvalue()
                    and out_buf6.getvalue() == ""
                ):
                    adversarial_passed += 1
                else:
                    adv_errs.append("adversarial 6 failed: oversize artifact or output cap rejection failed")

                if adv_errs:
                    errors.extend(adv_errs)
                    checks["adversarial_rejections"] = CHECK_FAIL
                else:
                    checks["adversarial_rejections"] = CHECK_PASS

                # 5. Determinism, float-free, host-path hygiene, and exact fail-closed governance flags.
                ds_errs: list[str] = []
                r_det1 = r_codrop
                r_det2 = verify_report_paths([dir_a, rcpt_a], repo_root=resolved_root)
                b_det1 = canonical_json_bytes(r_det1)
                b_det2 = canonical_json_bytes(r_det2)
                if b_det1 != b_det2:
                    ds_errs.append("double-run verify_report_paths output was not byte-identical")
                if cli_hygiene.contains_float(r_det1):
                    ds_errs.append("verify report contained a float value")
                if cli_hygiene.find_host_path_leak(b_det1.decode("utf-8")) is not None:
                    ds_errs.append("verify report leaked a host path")
                for flag, expected_val in FAIL_CLOSED_FLAGS.items():
                    if r_det1.get(flag) is not expected_val:
                        ds_errs.append(f"verify report flag {flag} != {expected_val}")
                if r_det1.get("authorizes") != [] or r_det1.get("bg_gates_status") != "BG-001..015 UNRESOLVED":
                    ds_errs.append("verify report authorizes or bg_gates_status mismatch")

                if ds_errs:
                    errors.extend(ds_errs)
                    checks["determinism_and_safety"] = CHECK_FAIL
                else:
                    det_safety_ok = True
                    checks["determinism_and_safety"] = CHECK_PASS

    unsafe_io = bool(saw_unsafe_file_io or saw_symlink_parent)
    bounded_errors, truncated = _finalize_errors(errors, resolved_root)
    valid = (
        not unsafe_io
        and len(bounded_errors) == 0
        and all(checks[k] == CHECK_PASS for k in SELF_CHECK_KEYS)
    )

    report: dict[str, Any] = {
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
        "replay_hint": _build_replay_hint(set(SUPPORTED_REPORT_SCHEMAS)),
        "repo_root": {
            "anchored": anchored,
            "marker": GENERATOR_NAME,
        },
        "schema": SCHEMA_CHECK,
        "summary": {
            "adversarial_passed_count": adversarial_passed,
            "adversarial_total_count": adversarial_total,
            "deep_analytical_delegation_verified": deep_delegation_ok,
            "determinism_and_safety_ok": det_safety_ok,
            "meta_and_codrop_verified": meta_codrop_ok,
            "pin_count": len(PINNED_CHECK_FILES),
            "pin_failure_count": pin_failures,
            "pin_verified_count": pins_verified,
            "supported_schema_count": len(SUPPORTED_REPORT_SCHEMAS),
        },
        "unsafe_io": unsafe_io,
        "valid": valid,
        **FAIL_CLOSED_FLAGS,
    }
    if cli_hygiene.contains_float(report):
        raise RuntimeError("internal error: check report contained a float value")
    serialized_txt = canonical_json_bytes(report).decode("utf-8")
    leak = cli_hygiene.find_host_path_leak(serialized_txt)
    if leak is not None:
        raise RuntimeError(f"internal error: check report leaked {leak}")
    return report


# ---------------------------------------------------------------------------
# CLI presentation & entrypoints
# ---------------------------------------------------------------------------


def _emit_verify_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    stream = sys.stdout if report["valid"] else sys.stderr
    s = report["summary"]
    c = report["checks"]
    print(
        f"{status}: explorer-report-verify | artifacts={s['verified_artifact_count']}/{s['artifact_count']} "
        f"| deep_analytical={s['deep_analytical_verified_count']}/{s['analytical_artifact_count']} "
        f"| meta={s['meta_artifact_count']} | conservation={c['internal_conservation']} "
        f"| lineage={c['lineage_consistency']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {_redact_cli_error(err)}", file=sys.stderr)


def _emit_check_summary(report: dict[str, Any]) -> None:
    status = "OK" if report["valid"] else ("UNSAFE_IO" if report["unsafe_io"] else "FAIL")
    stream = sys.stdout if report["valid"] else sys.stderr
    s = report["summary"]
    c = report["checks"]
    print(
        f"{status}: explorer-report-verify check | pins={s['pin_verified_count']}/{s['pin_count']} "
        f"| schemas={s['supported_schema_count']} | meta_codrop={c['meta_and_codrop_verification']} "
        f"| deep_delegation={c['deep_analytical_delegation']} "
        f"| adversarial={s['adversarial_passed_count']}/{s['adversarial_total_count']}",
        file=stream,
    )
    for err in report["errors"]:
        print(f"- {_redact_cli_error(err)}", file=sys.stderr)


def _cmd_verify(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
        max_out_bytes = _validate_max_output_bytes(args.max_output_bytes)
        if not args.paths or len(args.paths) > MAX_ARTIFACTS:
            raise UsageError(
                f"input path count must be between 1 and {MAX_ARTIFACTS}, got {len(args.paths)}"
            )
        handoffs_list = list(args.handoffs) if args.handoffs else []
        if len(handoffs_list) > MAX_HANDOFFS_SOURCES:
            raise UsageError(
                f"--handoffs count ({len(handoffs_list)}) exceeds MAX_HANDOFFS_SOURCES ({MAX_HANDOFFS_SOURCES})"
            )
        if args.expect_handoffs_sha256 is not None and not _is_sha256(
            args.expect_handoffs_sha256
        ):
            raise UsageError(
                "--expect-handoffs-sha256 must be a 64-character lowercase hex digest"
            )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_cli_error(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        all_inputs: list[Path | str] = list(args.paths) + list(handoffs_list)
        if args.baseline is not None:
            all_inputs.append(args.baseline)
        if args.candidate is not None:
            all_inputs.append(args.candidate)
        try:
            safe_outputs.preflight_exclusive_target(
                args.out, label="explorer report verify output"
            )
            safe_outputs.preflight_target_outside_dirs(
                args.out,
                all_inputs,
                label="explorer report verify output",
                overlap_message="explorer report verify output must lie strictly outside all input files and directories",
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    try:
        report = verify_report_paths(
            args.paths,
            handoffs_paths=handoffs_list or None,
            baseline_path=args.baseline,
            candidate_path=args.candidate,
            expect_handoffs_sha256=args.expect_handoffs_sha256,
            repo_root=repo_root,
        )
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_cli_error(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = canonical_json_bytes(report)
    try:
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=max_out_bytes,
            label="explorer report verify output",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_exclusive_new_bytes(
                args.out,
                payload,
                max_bytes=max_out_bytes,
                label="explorer report verify output",
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    if args.json:
        sys.stdout.write(payload.decode("utf-8"))
    else:
        _emit_verify_summary(report)

    if report["valid"]:
        return 0
    return 2 if report["unsafe_io"] else 1


def _cmd_check(args: argparse.Namespace) -> int:
    repo_root: Path | None = None
    try:
        repo_root = _resolve_repo_root(args.repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_cli_error(str(exc), repo_root)}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            safe_outputs.preflight_atomic_target(
                args.out,
                label="explorer report verify check report",
                create_parents=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
                file=sys.stderr,
            )
            return 2

    try:
        report = evaluate_check(repo_root)
    except UsageError as exc:
        print(f"USAGE_ERROR: {_redact_cli_error(str(exc), repo_root)}", file=sys.stderr)
        return 2

    payload = canonical_json_bytes(report)
    try:
        cli_hygiene.check_output_byte_limit(
            payload,
            max_bytes=MAX_CHECK_OUTPUT_BYTES,
            label="explorer report verify check report",
            error_cls=OutputLimitError,
        )
    except OutputLimitError as exc:
        print(
            f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
            file=sys.stderr,
        )
        return 2

    if args.out is not None:
        try:
            safe_outputs.write_atomic_bytes(
                args.out,
                payload,
                max_bytes=MAX_CHECK_OUTPUT_BYTES,
                label="explorer report verify check report",
                create_parents=True,
                fsync=True,
            )
        except (safe_outputs.SafeOutputError, OSError) as exc:
            print(
                f"REPORT_WRITE_FAILED: {_redact_cli_error(str(exc), repo_root)}",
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


def build_parser() -> argparse.ArgumentParser:
    parser = cli_hygiene.RedactingArgumentParser(description=__doc__, redact_roots=(REPO_ROOT,))
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser(
        "verify",
        help="Verify 1..32 exported meta-report JSON files and/or bundle directories offline (non-replay).",
    )
    p_verify.add_argument(
        "paths",
        nargs="+",
        metavar="PATH",
        help=f"1..{MAX_ARTIFACTS} regular .json files or directories of exported .json files to verify.",
    )
    p_verify.add_argument(
        "--handoffs",
        action="append",
        default=None,
        metavar="FILE",
        help="Optional synthetic-aerial-handoffs/1 file (repeatable) for lineage verification.",
    )
    p_verify.add_argument(
        "--baseline",
        default=None,
        metavar="FILE",
        help="Optional baseline synthetic-aerial-handoffs/1 file for comparison/export lineage verification.",
    )
    p_verify.add_argument(
        "--candidate",
        default=None,
        metavar="FILE",
        help="Optional candidate synthetic-aerial-handoffs/1 file for comparison lineage verification.",
    )
    p_verify.add_argument(
        "--expect-handoffs-sha256",
        default=None,
        metavar="HEX",
        help="Expected lowercase 64-hex SHA-256 digest for the bundle's primary handoffs file.",
    )
    p_verify.add_argument(
        "--repo-root",
        default=None,
        metavar="DIR",
        help="Repository root directory (default: directory containing explorer_report_verify.py).",
    )
    p_verify.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        metavar="INT",
        help=f"Maximum serialized JSON output size in bytes (1..{HARD_MAX_OUTPUT_BYTES}; default: {DEFAULT_MAX_OUTPUT_BYTES}).",
    )
    p_verify.add_argument(
        "--out",
        default=None,
        metavar="FILE",
        help="Optional new regular file path to write canonical JSON report (refuses existing files, symlinks, and input overlaps).",
    )
    p_verify.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON report to stdout instead of concise text summary.",
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_check = sub.add_parser(
        "check",
        help="Run fast deterministic self-verification across pinned fixtures, meta/co-drop verification, deep analytical delegation, and adversarial rejections.",
    )
    p_check.add_argument(
        "--repo-root",
        default=None,
        metavar="DIR",
        help="Repository root directory (default: directory containing explorer_report_verify.py).",
    )
    p_check.add_argument(
        "--out",
        default=None,
        metavar="FILE",
        help="Optional path to atomically write deterministic JSON check report.",
    )
    p_check.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON check report to stdout instead of concise text summary.",
    )
    p_check.set_defaults(func=_cmd_check)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
