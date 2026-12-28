#!/usr/bin/env python3
"""Shared fail-closed strict path validation and POSIX directory scanning helpers.

Pure Python standard library (Python 3.9-3.13 compatible) plus frozen
:mod:`strict_inputs` and :mod:`cli_hygiene` only (acyclic dependency graph,
zero circular imports). Consolidates dual-chain raw+normalized ancestor
``os.lstat`` checks, display-name sanitization, regular-file/directory path
inspection, and POSIX ``O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`` +
``fstat``/``samestat`` + ``os.scandir(fd)`` scanning across
``artifact_bundle_verify.py``, ``artifact_bundle_diff.py``,
``artifact_bundle_series.py``, and ``explorer_report_verify.py``.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Strictly synthetic offline bookkeeping — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import stat
from typing import Any

import cli_hygiene
import strict_inputs

_SCANDIR_SUPPORTS_FD = os.scandir in getattr(os, "supports_fd", ())
_WIN_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:/+$")
_WIN_BARE_DRIVE_RE = re.compile(r"^[A-Za-z]:$")
_WIN_DRIVE_DOT_RE = re.compile(r"^[A-Za-z]:\.\.?$")


class StrictDirInputError(ValueError):
    """Fail-closed strict path or directory inspection error carrying a stable ``kind``."""

    def __init__(self, message: str, kind: str = strict_inputs.KIND_OTHER) -> None:
        self.reason = message
        self.kind = kind
        super().__init__(message)


def _strip_control_chars(text: str) -> str:
    return "".join(ch for ch in text if not (ord(ch) < 32 or ord(ch) == 127 or 0x80 <= ord(ch) <= 0x9F))


def _coerce_optional_root(repo_root: Path | str | None) -> Path | None:
    if repo_root is None or not isinstance(repo_root, (str, os.PathLike)):
        return None
    try:
        raw = os.fspath(repo_root)
    except TypeError:
        return None
    if isinstance(raw, str) and raw and "\x00" not in raw and not cli_hygiene.has_surrogates(raw):
        return Path(raw)
    return None


def safe_display_name(
    raw: Any,
    *,
    repo_root: Path | str | None = None,
    prefer_repo_relative: bool = False,
) -> str:
    """Derive a clean, surrogate-free, control-char-free, host-path-free display label."""
    if not isinstance(raw, (str, os.PathLike)):
        return "<invalid-path>"
    try:
        text = os.fspath(raw)
    except TypeError:
        return "<invalid-path>"
    if not isinstance(text, str) or not text or "\x00" in text or cli_hygiene.has_surrogates(text):
        return "<invalid-path>"

    root_path = _coerce_optional_root(repo_root)
    if (
        prefer_repo_relative
        and root_path is not None
        and not (
            os.sep == "/"
            and (text.startswith("\\") or bool(re.match(r"^[A-Za-z]:", text)))
        )
    ):
        coerced = Path(text)
        try:
            abs_p = coerced if coerced.is_absolute() else (Path.cwd() / coerced)
            rel_posix = _strip_control_chars(abs_p.relative_to(root_path).as_posix())
            rel_check = rel_posix.replace("\\", "/")
            if (
                rel_posix
                and any(p for p in rel_check.split("/") if p)
                and not any(
                    tok in rel_check
                    for tok in ("<host>", "<repo>", "<redacted>", "<invalid-path>", "<file>")
                )
                and not (
                    os.sep == "/"
                    and (rel_posix.startswith("\\") or bool(re.match(r"^[A-Za-z]:", rel_posix)))
                )
                and cli_hygiene.find_host_path_leak(rel_check) is None
            ):
                return rel_posix
        except (ValueError, OSError):
            pass

    raw_slash = text.replace("\\", "/")
    raw_parts = [p for p in raw_slash.split("/") if p]
    if not raw_parts or not _strip_control_chars(raw_parts[-1]):
        return "<file>"

    red1 = _strip_control_chars(cli_hygiene.redact_host_paths(raw_slash, root_path))
    red2 = _strip_control_chars(cli_hygiene.redact_host_paths(red1, root_path))
    parts = [p for p in red2.split("/") if p]
    base = parts[-1] if parts else "<file>"
    if base in ("<invalid-path>", "<file>"):
        return base
    if (
        "<host>" in base
        or "<repo>" in base
        or base == "<redacted>"
        or cli_hygiene.find_host_path_leak(base) is not None
    ):
        return "<redacted>"
    cleaned = _strip_control_chars(cli_hygiene.redact_host_paths(base, root_path))
    if not cleaned:
        return "<file>"
    if (
        "<host>" in cleaned
        or "<repo>" in cleaned
        or cleaned == "<redacted>"
        or cli_hygiene.find_host_path_leak(cleaned) is not None
    ):
        return "<redacted>"
    return cleaned


def _coerce_raw_path_text(raw_path: Any, *, label: str) -> str:
    if not isinstance(raw_path, (str, os.PathLike)):
        raise StrictDirInputError(f"{label} path must be a string or Path", strict_inputs.KIND_PATH)
    try:
        raw = os.fspath(raw_path)
    except TypeError as exc:
        raise StrictDirInputError(f"{label} path must be a string or Path", strict_inputs.KIND_PATH) from exc
    if isinstance(raw, bytes):
        raise StrictDirInputError(f"{label} path must be text, not bytes", strict_inputs.KIND_PATH)
    if not isinstance(raw, str) or raw == "" or "\x00" in raw:
        raise StrictDirInputError(f"{label} path is invalid", strict_inputs.KIND_PATH)
    if cli_hygiene.has_surrogates(raw):
        raise StrictDirInputError(f"{label} path contains non-UTF-8 surrogate bytes", strict_inputs.KIND_PATH)
    return raw


def _resolve_lexical_abs(text: str, *, label: str) -> Path:
    try:
        return Path(os.path.abspath(text))
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise StrictDirInputError(f"{label} path cannot be resolved ({detail})", strict_inputs.KIND_READ_ERROR) from exc


def _check_ancestor_chains(raw_path: Path, abs_path: Path, *, label: str) -> None:
    """Inspect unnormalized raw ancestors FIRST (catching ``sym/..``), then lexical abs ancestors."""
    chains = [list(reversed(raw_path.parents))]
    if abs_path != raw_path:
        chains.append(list(reversed(abs_path.parents)))
    for chain in chains:
        for parent in chain:
            try:
                p_st = os.lstat(parent)
            except FileNotFoundError as exc:
                raise StrictDirInputError(f"{label} parent directory does not exist", strict_inputs.KIND_PARENT_MISSING) from exc
            except ValueError as exc:
                raise StrictDirInputError(f"{label} parent path is invalid: {exc}", strict_inputs.KIND_PATH) from exc
            except OSError as exc:
                raise StrictDirInputError(f"{label} parent directory is not accessible: {exc.strerror or exc}", strict_inputs.KIND_READ_ERROR) from exc
            if stat.S_ISLNK(p_st.st_mode):
                raise StrictDirInputError(f"{label} has a symlinked parent component", strict_inputs.KIND_SYMLINK_PARENT)
            if not stat.S_ISDIR(p_st.st_mode):
                raise StrictDirInputError(f"{label} has a non-directory parent component", strict_inputs.KIND_PARENT_NOT_DIR)


def validate_regular_file_path(
    raw_path: Any,
    *,
    label: str = "input",
    max_name_utf8_bytes: int = 255,
) -> Path:
    """Validate a regular-file path string, UTF-8 basename cap, and dual ancestor ``os.lstat`` chains."""
    if isinstance(max_name_utf8_bytes, bool) or not isinstance(max_name_utf8_bytes, int) or max_name_utf8_bytes < 1:
        raise StrictDirInputError(f"{label}: max_name_utf8_bytes must be a positive integer", strict_inputs.KIND_LIMIT)
    raw = _coerce_raw_path_text(raw_path, label=label)
    norm = raw.replace("\\", "/") if os.sep == "\\" else raw
    stripped = norm.rstrip("/")
    if (
        norm.endswith("/")
        or stripped in ("", ".", "..")
        or stripped.endswith("/.")
        or stripped.endswith("/..")
        or (
            os.sep == "\\"
            and (
                bool(_WIN_BARE_DRIVE_RE.fullmatch(stripped))
                or bool(_WIN_DRIVE_DOT_RE.fullmatch(stripped))
            )
        )
    ):
        raise StrictDirInputError(f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH)

    raw_obj = Path(raw)
    abs_path = _resolve_lexical_abs(raw, label=label)
    _check_ancestor_chains(raw_obj, abs_path, label=label)

    if not abs_path.name or abs_path.name in (".", ".."):
        raise StrictDirInputError(f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH)
    if len(abs_path.name.encode("utf-8")) > max_name_utf8_bytes:
        raise StrictDirInputError(f"{label} filename exceeds {max_name_utf8_bytes}-byte UTF-8 limit", strict_inputs.KIND_PATH)
    return abs_path


def _inspect_strict_path_with_stat(
    raw_path: Any, *, label: str, allow_dir: bool, allow_file: bool
) -> tuple[Path, bool, os.stat_result]:
    if type(allow_dir) is not bool or type(allow_file) is not bool or not (allow_dir or allow_file):
        raise StrictDirInputError(f"{label}: allow_dir and allow_file must be booleans with at least one True", strict_inputs.KIND_LIMIT)
    raw = _coerce_raw_path_text(raw_path, label=label)
    norm = raw.replace("\\", "/") if os.sep == "\\" else raw
    if os.sep == "\\" and _WIN_DRIVE_ROOT_RE.fullmatch(norm):
        had_trailing_slash = False
        stripped = f"{norm[:2]}/"
    else:
        had_trailing_slash = norm.endswith("/") and norm != "/"
        stripped = norm.rstrip("/") or "/"
    is_win_drive_dot = os.sep == "\\" and bool(_WIN_DRIVE_DOT_RE.fullmatch(stripped))
    has_dot_tail = (
        stripped in (".", "..")
        or stripped.endswith("/.")
        or stripped.endswith("/..")
        or is_win_drive_dot
    )
    is_bare_win_drive = os.sep == "\\" and bool(_WIN_BARE_DRIVE_RE.fullmatch(stripped))
    if not allow_dir and (had_trailing_slash or has_dot_tail or is_bare_win_drive):
        raise StrictDirInputError(f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH)

    raw_obj = Path(stripped)
    abs_path = _resolve_lexical_abs(stripped, label=label)
    _check_ancestor_chains(raw_obj, abs_path, label=label)

    expected_desc = (
        "a regular file or directory"
        if (allow_dir and allow_file)
        else ("a regular directory" if allow_dir else "a regular file")
    )
    candidates = (raw_obj, abs_path) if abs_path != raw_obj else (abs_path,)
    stats: list[os.stat_result] = []
    for candidate in candidates:
        try:
            t_st = os.lstat(candidate)
        except FileNotFoundError as exc:
            raise StrictDirInputError(f"{label} does not exist", strict_inputs.KIND_MISSING) from exc
        except ValueError as exc:
            raise StrictDirInputError(f"{label} path is invalid: {exc}", strict_inputs.KIND_PATH) from exc
        except OSError as exc:
            raise StrictDirInputError(f"{label} is not accessible: {exc.strerror or exc}", strict_inputs.KIND_READ_ERROR) from exc
        if stat.S_ISLNK(t_st.st_mode):
            raise StrictDirInputError(f"{label} must not be a symlink", strict_inputs.KIND_SYMLINK)
        if not (stat.S_ISREG(t_st.st_mode) or stat.S_ISDIR(t_st.st_mode)):
            raise StrictDirInputError(f"{label} is not {expected_desc}", strict_inputs.KIND_NOT_REGULAR)
        stats.append(t_st)
    if len(stats) == 2 and not os.path.samestat(stats[0], stats[1]):
        raise StrictDirInputError(
            f"{label} resolved differently between raw and normalized paths",
            strict_inputs.KIND_SYMLINK,
        )

    t_st = stats[-1]
    if stat.S_ISDIR(t_st.st_mode):
        if not allow_dir:
            raise StrictDirInputError(f"{label} is not a regular file", strict_inputs.KIND_NOT_REGULAR)
        return abs_path, True, t_st
    if not allow_file:
        raise StrictDirInputError(f"{label} is not a regular directory", strict_inputs.KIND_NOT_REGULAR)
    if had_trailing_slash or has_dot_tail or is_bare_win_drive:
        raise StrictDirInputError(f"{label} must be a regular non-symlink file", strict_inputs.KIND_PATH)
    return abs_path, False, t_st


def inspect_strict_path_stat(
    raw_path: Any,
    *,
    label: str = "input",
    allow_dir: bool = True,
    allow_file: bool = True,
) -> tuple[Path, bool, os.stat_result]:
    """Inspect a path with dual ancestor ``os.lstat`` chains and return ``(abs_path, is_dir, lstat_res)``."""
    return _inspect_strict_path_with_stat(
        raw_path, label=label, allow_dir=allow_dir, allow_file=allow_file
    )


def inspect_strict_path(
    raw_path: Any,
    *,
    label: str = "input",
    allow_dir: bool = True,
    allow_file: bool = True,
) -> tuple[Path, bool]:
    """Inspect a path with dual ancestor ``os.lstat`` chains and return ``(abs_path, is_dir)``."""
    abs_path, is_dir, _ = _inspect_strict_path_with_stat(
        raw_path, label=label, allow_dir=allow_dir, allow_file=allow_file
    )
    return abs_path, is_dir


def _open_dir_fd_strict(abs_dir: Path, lstat_res: os.stat_result, label: str, flags: int) -> int:
    try:
        descriptor = os.open(abs_dir, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise StrictDirInputError(f"{label} must not be a symlink", strict_inputs.KIND_SYMLINK) from exc
        if exc.errno == errno.ENOTDIR:
            try:
                re_st = os.lstat(abs_dir)
            except OSError:
                re_st = None
            if re_st is not None and stat.S_ISLNK(re_st.st_mode):
                raise StrictDirInputError(f"{label} must not be a symlink", strict_inputs.KIND_SYMLINK) from exc
            raise StrictDirInputError(f"{label} is not a regular directory", strict_inputs.KIND_NOT_REGULAR) from exc
        if exc.errno == errno.ENOENT:
            raise StrictDirInputError(f"{label} does not exist", strict_inputs.KIND_MISSING) from exc
        raise StrictDirInputError(f"{label} could not be opened: {exc.strerror or exc}", strict_inputs.KIND_READ_ERROR) from exc

    try:
        fd_stat = os.fstat(descriptor)
        if not stat.S_ISDIR(fd_stat.st_mode):
            raise StrictDirInputError(f"{label} is not a regular directory", strict_inputs.KIND_NOT_REGULAR)
        if not os.path.samestat(fd_stat, lstat_res):
            raise StrictDirInputError(f"{label} changed concurrently during inspection", strict_inputs.KIND_READ_ERROR)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return descriptor


def _scan_entries(
    entries: Any, *, label: str, max_entries: int, max_json_files: int, strict_json_only: bool
) -> list[str]:
    names: list[str] = []
    seen_names: set[str] = set()
    entry_count = 0
    for entry in entries:
        entry_count += 1
        if entry_count > max_entries:
            raise StrictDirInputError(f"{label} exceeds maximum entry cap ({max_entries})", strict_inputs.KIND_WORK_CAP)
        safe_name = safe_display_name(entry.name)
        est = entry.stat(follow_symlinks=False)
        if stat.S_ISLNK(est.st_mode):
            raise StrictDirInputError(f"{label} contains symlink: {safe_name}", strict_inputs.KIND_SYMLINK)
        if stat.S_ISDIR(est.st_mode):
            raise StrictDirInputError(f"{label} contains subdirectory: {safe_name}", strict_inputs.KIND_NOT_REGULAR)
        if not stat.S_ISREG(est.st_mode):
            raise StrictDirInputError(f"{label} contains non-regular entry: {safe_name}", strict_inputs.KIND_NOT_REGULAR)
        if cli_hygiene.has_surrogates(entry.name):
            raise StrictDirInputError(f"{label} contains non-UTF-8 filename: {safe_name}", strict_inputs.KIND_PATH)
        if not entry.name.endswith(".json"):
            if strict_json_only:
                raise StrictDirInputError(f"{label} contains non-.json stray file: {safe_name}", strict_inputs.KIND_OTHER)
            continue
        try:
            cli_hygiene.validate_input_name(entry.name, field="bundle filename")
        except ValueError as exc:
            raise StrictDirInputError(f"{label} contains invalid filename: {exc}", strict_inputs.KIND_PATH) from exc
        if entry.name in seen_names:
            raise StrictDirInputError(f"{label} contains duplicate filename: {safe_name}", strict_inputs.KIND_OTHER)
        if len(names) >= max_json_files:
            raise StrictDirInputError(f"{label} exceeds maximum JSON file cap ({max_json_files})", strict_inputs.KIND_WORK_CAP)
        seen_names.add(entry.name)
        names.append(entry.name)
    names.sort()
    return names


def _scan_verified_dir(
    abs_dir: Path,
    lstat_res: os.stat_result,
    *,
    label: str,
    max_entries: int,
    max_json_files: int,
    allow_empty: bool,
    strict_json_only: bool,
) -> list[str]:
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        if o_directory and o_nofollow and _SCANDIR_SUPPORTS_FD:
            open_flags = os.O_RDONLY | o_directory | o_nofollow | getattr(os, "O_NONBLOCK", 0)
            descriptor = _open_dir_fd_strict(abs_dir, lstat_res, label, open_flags)
            scan_target: Any = descriptor
        else:
            try:
                cur_st = os.lstat(abs_dir)
            except FileNotFoundError as exc:
                raise StrictDirInputError(f"{label} does not exist", strict_inputs.KIND_MISSING) from exc
            if stat.S_ISLNK(cur_st.st_mode):
                raise StrictDirInputError(f"{label} must not be a symlink", strict_inputs.KIND_SYMLINK)
            if not stat.S_ISDIR(cur_st.st_mode):
                raise StrictDirInputError(f"{label} is not a regular directory", strict_inputs.KIND_NOT_REGULAR)
            if not os.path.samestat(cur_st, lstat_res):
                raise StrictDirInputError(f"{label} changed concurrently during inspection", strict_inputs.KIND_READ_ERROR)
            scan_target = abs_dir
        with os.scandir(scan_target) as entries:
            names = _scan_entries(
                entries,
                label=label,
                max_entries=max_entries,
                max_json_files=max_json_files,
                strict_json_only=strict_json_only,
            )
    except StrictDirInputError:
        raise
    except OSError as exc:
        raise StrictDirInputError(f"{label} could not be scanned: {exc.strerror or exc}", strict_inputs.KIND_READ_ERROR) from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass

    if not allow_empty and not names:
        raise StrictDirInputError(f"{label} contains 0 .json files", strict_inputs.KIND_OTHER)
    return names


def _validate_scan_bounds(
    label: str, max_entries: Any, max_json_files: Any, allow_empty: Any, strict_json_only: Any
) -> None:
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
        raise StrictDirInputError(f"{label}: max_entries must be a positive integer", strict_inputs.KIND_LIMIT)
    if isinstance(max_json_files, bool) or not isinstance(max_json_files, int) or max_json_files < 0:
        raise StrictDirInputError(f"{label}: max_json_files must be a non-negative integer", strict_inputs.KIND_LIMIT)
    if type(allow_empty) is not bool or type(strict_json_only) is not bool:
        raise StrictDirInputError(f"{label}: allow_empty and strict_json_only must be booleans", strict_inputs.KIND_LIMIT)


def open_and_scan_regular_json_dir(
    dir_path: Any,
    *,
    label: str = "directory",
    max_entries: int = 64,
    max_json_files: int = 32,
    allow_empty: bool = False,
    strict_json_only: bool = True,
) -> tuple[Path, list[str]]:
    """Inspect ``dir_path`` once, bind its ``lstat`` via ``samestat``, and return ``(abs_dir, names)``."""
    _validate_scan_bounds(label, max_entries, max_json_files, allow_empty, strict_json_only)
    abs_dir, _, lstat_res = _inspect_strict_path_with_stat(
        dir_path, label=label, allow_dir=True, allow_file=False
    )
    names = _scan_verified_dir(
        abs_dir,
        lstat_res,
        label=label,
        max_entries=max_entries,
        max_json_files=max_json_files,
        allow_empty=allow_empty,
        strict_json_only=strict_json_only,
    )
    return abs_dir, names


def inspect_or_scan_regular_json_dir(
    raw_path: Any,
    *,
    label: str = "input",
    dir_label: str | None = None,
    allow_dir: bool = True,
    allow_file: bool = True,
    max_entries: int = 64,
    max_json_files: int = 32,
    allow_empty: bool = False,
    strict_json_only: bool = True,
) -> tuple[Path, bool, list[str] | None]:
    """Inspect ``raw_path`` once; if it is a directory, open and scan it bound via ``samestat``."""
    effective_dir_label = dir_label if dir_label is not None else label
    _validate_scan_bounds(
        effective_dir_label, max_entries, max_json_files, allow_empty, strict_json_only
    )
    abs_path, is_dir, lstat_res = _inspect_strict_path_with_stat(
        raw_path, label=label, allow_dir=allow_dir, allow_file=allow_file
    )
    if not is_dir:
        return abs_path, False, None
    names = _scan_verified_dir(
        abs_path,
        lstat_res,
        label=effective_dir_label,
        max_entries=max_entries,
        max_json_files=max_json_files,
        allow_empty=allow_empty,
        strict_json_only=strict_json_only,
    )
    return abs_path, True, names


def scan_regular_json_dir(
    dir_path: Any,
    *,
    label: str = "directory",
    max_entries: int = 64,
    max_json_files: int = 32,
    allow_empty: bool = False,
    strict_json_only: bool = True,
    expected_stat: os.stat_result | None = None,
) -> list[str]:
    """Inspect ``dir_path`` via dual ancestor ``os.lstat``, open via ``O_NOFOLLOW|O_NONBLOCK`` + ``samestat``, and list regular ``.json`` names."""
    _validate_scan_bounds(label, max_entries, max_json_files, allow_empty, strict_json_only)
    if expected_stat is not None:
        if not isinstance(expected_stat, os.stat_result) or not stat.S_ISDIR(expected_stat.st_mode):
            raise StrictDirInputError(
                f"{label}: expected_stat must be a directory os.stat_result",
                strict_inputs.KIND_LIMIT,
            )
    abs_dir, _, lstat_res = _inspect_strict_path_with_stat(
        dir_path, label=label, allow_dir=True, allow_file=False
    )
    if expected_stat is not None and not os.path.samestat(lstat_res, expected_stat):
        raise StrictDirInputError(
            f"{label} changed concurrently during inspection",
            strict_inputs.KIND_READ_ERROR,
        )
    return _scan_verified_dir(
        abs_dir,
        lstat_res,
        label=label,
        max_entries=max_entries,
        max_json_files=max_json_files,
        allow_empty=allow_empty,
        strict_json_only=strict_json_only,
    )
