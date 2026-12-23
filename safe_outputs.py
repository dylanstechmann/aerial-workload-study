#!/usr/bin/env python3
"""Hardened atomic and create-new file writers companion to :mod:`strict_inputs`.

Pure standard library only (Python 3.9-3.13 compatible). Rejects symlinked
targets, symlinked or non-directory parent components, ``..`` traversal after
missing directories, non-regular targets (directories, FIFOs, devices), empty
or dot path names, NUL bytes, and payloads above explicit byte limits.

Two write primitives cover the repository's two output contracts:

- :func:`write_atomic_bytes`: for idempotent/regenerable artifacts (settlement
  contributions, dispatch audits, offline HTML explorer, repo integrity
  reports). Validates ancestors via ``os.lstat`` before any ``os.mkdir``,
  writes to a sibling ``tempfile.mkstemp`` file, applies umask-respecting or
  mode-preserving permissions, calls ``os.fsync``, re-checks target type before
  ``os.replace``, cleans up on any error, and fsyncs the parent directory.
- :func:`write_exclusive_new_bytes`: for create-new-only artifacts (v2 domain
  rollups, sensitivity sweeps, exported artifact bundles). Validates all
  existing parents via ``os.lstat``, refuses any existing or non-regular target,
  creates exclusively via ``O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK``,
  fsyncs the file and parent directory, and unlinks the newly created file if
  writing fails mid-stream.
- :func:`preflight_empty_or_new_dir` and :func:`ensure_empty_regular_dir`: for
  multi-file directory outputs (offline artifact bundle export). Rejects
  symlinks, symlinked or non-directory parents, ``..`` after missing
  directories, non-directories, and non-empty directories before writing any
  files.

This module is additive and leaves :mod:`strict_inputs` and all 82 immutable
files byte-identical.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, Callable, Iterable, Sequence

import cli_hygiene

KIND_INVALID_PATH = "invalid_path"
KIND_SYMLINK = "symlink"
KIND_SYMLINK_PARENT = "symlink_parent"
KIND_NOT_REGULAR = "not_regular"
KIND_PARENT_MISSING = "parent_missing"
KIND_PARENT_NOT_DIR = "parent_not_directory"
KIND_DOTDOT_AFTER_MISSING = "dotdot_after_missing"
KIND_EXISTS = "already_exists"
KIND_DIR_NOT_EMPTY = "directory_not_empty"
KIND_TOO_LARGE = "too_large"
KIND_LIMIT = "limit"
KIND_WRITE_ERROR = "write_error"

_SCANDIR_SUPPORTS_FD = os.scandir in getattr(os, "supports_fd", ())


class SafeOutputError(ValueError):
    """A strict output-path or write failure carrying path, reason, and stable kind."""

    def __init__(self, path: Path | str, reason: str, kind: str = KIND_WRITE_ERROR) -> None:
        coerced = Path(".")
        if isinstance(path, (str, os.PathLike)):
            try:
                raw = os.fspath(path)
            except TypeError:
                raw = None
            if (
                isinstance(raw, str)
                and raw
                and "\x00" not in raw
                and not cli_hygiene.has_surrogates(raw)
            ):
                coerced = Path(raw)
        self.path = coerced
        self.reason = reason
        self.kind = kind
        super().__init__(reason)


def _coerce_path(path: Path | str, *, label: str) -> Path:
    if not isinstance(path, (str, os.PathLike)):
        raise SafeOutputError(".", f"{label} path must be a string or Path", KIND_INVALID_PATH)
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise SafeOutputError(
            ".", f"{label} path must be a string or Path", KIND_INVALID_PATH
        ) from exc
    if isinstance(raw, bytes):
        raise SafeOutputError(".", f"{label} path must be text, not bytes", KIND_INVALID_PATH)
    if "\x00" in raw or raw == "":
        raise SafeOutputError(".", f"{label} path is invalid", KIND_INVALID_PATH)
    if cli_hygiene.has_surrogates(raw):
        raise SafeOutputError(
            ".",
            f"{label} path must not contain lone UTF-16 surrogates",
            KIND_INVALID_PATH,
        )
    normalized_sep = raw.replace("\\", "/") if os.sep == "\\" else raw
    stripped = normalized_sep.rstrip("/")
    if (
        normalized_sep.endswith("/")
        or stripped in ("", ".", "..")
        or stripped.endswith("/.")
        or stripped.endswith("/..")
    ):
        raise SafeOutputError(
            raw, f"{label} must be a regular non-symlink file", KIND_INVALID_PATH
        )
    coerced = Path(raw)
    if coerced.name in ("", ".", ".."):
        raise SafeOutputError(
            coerced, f"{label} must be a regular non-symlink file", KIND_INVALID_PATH
        )
    return coerced


def _coerce_dir_path(path: Path | str, *, label: str) -> Path:
    if not isinstance(path, (str, os.PathLike)):
        raise SafeOutputError(".", f"{label} path must be a string or Path", KIND_INVALID_PATH)
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise SafeOutputError(
            ".", f"{label} path must be a string or Path", KIND_INVALID_PATH
        ) from exc
    if isinstance(raw, bytes):
        raise SafeOutputError(".", f"{label} path must be text, not bytes", KIND_INVALID_PATH)
    if "\x00" in raw or raw == "":
        raise SafeOutputError(".", f"{label} path is invalid", KIND_INVALID_PATH)
    if cli_hygiene.has_surrogates(raw):
        raise SafeOutputError(
            ".",
            f"{label} path must not contain lone UTF-16 surrogates",
            KIND_INVALID_PATH,
        )
    normalized_sep = raw.replace("\\", "/") if os.sep == "\\" else raw
    stripped = normalized_sep.rstrip("/")
    if (
        stripped in ("", ".", "..")
        or stripped.endswith("/.")
        or stripped.endswith("/..")
    ):
        raise SafeOutputError(
            raw, f"{label} must be a regular non-symlink directory", KIND_INVALID_PATH
        )
    coerced = Path(stripped)
    if coerced.name in ("", ".", ".."):
        raise SafeOutputError(
            coerced, f"{label} must be a regular non-symlink directory", KIND_INVALID_PATH
        )
    return coerced


def _check_max_bytes(path: Path, max_bytes: Any, *, label: str) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise SafeOutputError(
            path,
            f"{label} max_bytes must be an integer, got {type(max_bytes).__name__}",
            KIND_LIMIT,
        )
    if max_bytes < 0:
        raise SafeOutputError(
            path, f"{label} max_bytes must be non-negative, got {max_bytes}", KIND_LIMIT
        )
    return max_bytes


def _check_payload(path: Path, payload: Any, *, max_bytes: int, label: str) -> bytes:
    if not isinstance(payload, bytes):
        raise SafeOutputError(
            path, f"{label} payload must be bytes, got {type(payload).__name__}", KIND_WRITE_ERROR
        )
    if len(payload) > max_bytes:
        raise SafeOutputError(
            path,
            f"{label} exceeds the {max_bytes}-byte output limit ({len(payload)} bytes)",
            KIND_TOO_LARGE,
        )
    return payload


def _temp_prefix(name: str, *, max_stem_bytes: int = 128) -> str:
    """Build a hidden mkstemp prefix bounded in UTF-8 bytes to avoid ENAMETOOLONG."""
    encoded = name.encode("utf-8", errors="ignore")
    if len(encoded) > max_stem_bytes:
        stem = encoded[:max_stem_bytes].decode("utf-8", errors="ignore")
    else:
        stem = name
    if not stem or stem in (".", ".."):
        stem = "tmp"
    return f".{stem}."


def _current_umask() -> int | None:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("Umask:"):
                    umask = int(line.split(":", 1)[1].strip(), 8)
                    if 0 <= umask <= 0o777:
                        return umask
    except (OSError, ValueError):
        pass
    if hasattr(os, "umask"):
        umask = os.umask(0o077)
        os.umask(umask)
        return umask
    return None


def default_file_mode() -> int:
    """Return default 0o644 file permissions respecting the current process umask."""
    umask = _current_umask()
    if umask is not None:
        return 0o644 & ~umask
    return 0o644


def default_dir_mode() -> int:
    """Return default 0o755 directory permissions respecting the current process umask."""
    umask = _current_umask()
    if umask is not None:
        return 0o755 & ~umask
    return 0o755


def fsync_directory(parent: Path) -> None:
    """Best-effort fsync on a parent directory after atomic rename or file creation."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(parent, flags)
    except (OSError, ValueError):
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _validate_parent_dirs_coerced(
    coerced: Path,
    *,
    label: str,
    allow_missing: bool,
    target_desc: str = "regular non-symlink file",
) -> bool:
    parents_top_down = list(reversed(coerced.parents))
    for idx, parent in enumerate(parents_top_down):
        try:
            parent_stat = os.lstat(parent)
        except FileNotFoundError as exc:
            if any(rem.name == ".." for rem in parents_top_down[idx:]):
                raise SafeOutputError(
                    coerced,
                    f"{label} path must not traverse '..' after a missing directory: {coerced}",
                    KIND_DOTDOT_AFTER_MISSING,
                ) from exc
            if allow_missing:
                return False
            raise SafeOutputError(
                coerced,
                f"{label} parent directory does not exist: {parent}",
                KIND_PARENT_MISSING,
            ) from exc
        except ValueError as exc:
            raise SafeOutputError(
                coerced, f"{label} parent path is not usable: {exc}", KIND_INVALID_PATH
            ) from exc
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} parent directory is not accessible: {parent}",
                KIND_WRITE_ERROR,
            ) from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise SafeOutputError(
                coerced,
                f"{label} must be a {target_desc} (symlinked parent component: {parent})",
                KIND_SYMLINK_PARENT,
            )
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise SafeOutputError(
                coerced,
                f"{label} parent path is not a directory: {parent}",
                KIND_PARENT_NOT_DIR,
            )
    return True


def validate_parent_dirs(
    path: Path | str, *, label: str, allow_missing: bool = False
) -> bool:
    """Walk parent components top-down via ``os.lstat``, rejecting symlinks and non-dirs.

    Returns ``True`` when every ancestor exists as a real non-symlink directory,
    or ``False`` when ``allow_missing`` is True and an uncreated tail directory
    was encountered after validating every existing ancestor above it. Rejects
    ``..`` traversal after any uncreated directory component.
    """
    coerced = _coerce_path(path, label=label)
    return _validate_parent_dirs_coerced(coerced, label=label, allow_missing=allow_missing)


def _ensure_parent_dirs_coerced(
    coerced: Path,
    *,
    label: str,
    target_desc: str = "regular non-symlink file",
    dir_mode: int | None = None,
) -> None:
    parents_top_down = list(reversed(coerced.parents))
    for idx, parent in enumerate(parents_top_down):
        try:
            parent_stat = os.lstat(parent)
        except FileNotFoundError as exc:
            if any(rem.name == ".." for rem in parents_top_down[idx:]):
                raise SafeOutputError(
                    coerced,
                    f"{label} path must not traverse '..' after a missing directory: {coerced}",
                    KIND_DOTDOT_AFTER_MISSING,
                ) from exc
            for rem in parents_top_down[idx:]:
                try:
                    if dir_mode is None:
                        os.mkdir(rem)
                    else:
                        os.mkdir(rem, dir_mode)
                except FileExistsError:
                    try:
                        rem_stat = os.lstat(rem)
                    except OSError as stat_exc:
                        raise SafeOutputError(
                            coerced,
                            f"{label} parent directory is not accessible: {rem}",
                            KIND_WRITE_ERROR,
                        ) from stat_exc
                    if stat.S_ISLNK(rem_stat.st_mode):
                        raise SafeOutputError(
                            coerced,
                            f"{label} must be a {target_desc} "
                            f"(symlinked parent component: {rem})",
                            KIND_SYMLINK_PARENT,
                        ) from None
                    if not stat.S_ISDIR(rem_stat.st_mode):
                        raise SafeOutputError(
                            coerced,
                            f"{label} parent path is not a directory: {rem}",
                            KIND_PARENT_NOT_DIR,
                        ) from None
                except OSError as mkdir_exc:
                    raise SafeOutputError(
                        coerced,
                        f"{label} parent directory could not be created safely: {rem}",
                        KIND_WRITE_ERROR,
                    ) from mkdir_exc
            break
        except ValueError as exc:
            raise SafeOutputError(
                coerced, f"{label} parent path is not usable: {exc}", KIND_INVALID_PATH
            ) from exc
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} parent directory is not accessible: {parent}",
                KIND_WRITE_ERROR,
            ) from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise SafeOutputError(
                coerced,
                f"{label} must be a {target_desc} (symlinked parent component: {parent})",
                KIND_SYMLINK_PARENT,
            )
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise SafeOutputError(
                coerced,
                f"{label} parent path is not a directory: {parent}",
                KIND_PARENT_NOT_DIR,
            )
    _validate_parent_dirs_coerced(
        coerced, label=label, allow_missing=False, target_desc=target_desc
    )


def ensure_parent_dirs(path: Path | str, *, label: str) -> None:
    """Validate existing ancestors via ``os.lstat`` and safely create missing tail dirs."""
    coerced = _coerce_path(path, label=label)
    _ensure_parent_dirs_coerced(coerced, label=label)


def _lstat_target(path: Path, *, label: str) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except ValueError as exc:
        raise SafeOutputError(path, f"{label} path is not usable: {exc}", KIND_INVALID_PATH) from exc
    except OSError as exc:
        raise SafeOutputError(path, f"{label} path is not accessible: {path}", KIND_WRITE_ERROR) from exc


def _write_all(descriptor: int, payload: bytes, *, path: Path, label: str) -> None:
    view = memoryview(payload)
    while view:
        try:
            written = os.write(descriptor, view)
        except OSError as exc:
            raise SafeOutputError(
                path,
                f"{label} write failed: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc
        if written <= 0:
            raise SafeOutputError(path, f"{label} write made no progress", KIND_WRITE_ERROR)
        view = view[written:]


def preflight_atomic_target(
    path: Path | str,
    *,
    label: str = "output",
    create_parents: bool = True,
) -> Path:
    """Validate an atomic output target without creating any directories or temp files."""
    coerced = _coerce_path(path, label=label)
    parents_exist = validate_parent_dirs(coerced, label=label, allow_missing=create_parents)
    if parents_exist:
        pre_stat = _lstat_target(coerced, label=label)
        if pre_stat is not None:
            if stat.S_ISLNK(pre_stat.st_mode):
                raise SafeOutputError(
                    coerced, f"{label} must be a regular non-symlink file", KIND_SYMLINK
                )
            if not stat.S_ISREG(pre_stat.st_mode):
                raise SafeOutputError(
                    coerced, f"{label} must be a regular non-symlink file", KIND_NOT_REGULAR
                )
    return coerced


def preflight_exclusive_target(path: Path | str, *, label: str = "output") -> Path:
    """Validate an exclusive create-new output target without creating or modifying anything."""
    coerced = _coerce_path(path, label=label)
    validate_parent_dirs(coerced, label=label, allow_missing=False)
    existing = _lstat_target(coerced, label=label)
    if existing is not None:
        if stat.S_ISLNK(existing.st_mode):
            raise SafeOutputError(
                coerced, f"{label} must be a regular non-symlink file", KIND_SYMLINK
            )
        if not stat.S_ISREG(existing.st_mode):
            raise SafeOutputError(
                coerced, f"{label} must be a regular non-symlink file", KIND_NOT_REGULAR
            )
        raise SafeOutputError(coerced, f"{label} already exists", KIND_EXISTS)
    return coerced


def _check_dir_empty(path: Path, *, label: str) -> None:
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_directory and o_nofollow and _SCANDIR_SUPPORTS_FD:
        flags = os.O_RDONLY | o_directory | o_nofollow | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SafeOutputError(
                    path, f"{label} must be a regular non-symlink directory", KIND_SYMLINK
                ) from exc
            if exc.errno == errno.ENOTDIR:
                # Linux returns ENOTDIR (not ELOOP) for O_DIRECTORY | O_NOFOLLOW on symlinks.
                st = _lstat_target(path, label=label)
                if st is not None and stat.S_ISLNK(st.st_mode):
                    raise SafeOutputError(
                        path, f"{label} must be a regular non-symlink directory", KIND_SYMLINK
                    ) from exc
                raise SafeOutputError(
                    path, f"{label} must be a regular non-symlink directory", KIND_NOT_REGULAR
                ) from exc
            if exc.errno == errno.ENOENT:
                raise SafeOutputError(
                    path,
                    f"{label} is not accessible: {path}",
                    KIND_WRITE_ERROR,
                ) from exc
            raise SafeOutputError(
                path,
                f"{label} could not be inspected: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc

        try:
            fd_stat = os.fstat(descriptor)
            if not stat.S_ISDIR(fd_stat.st_mode):
                raise SafeOutputError(
                    path, f"{label} must be a regular non-symlink directory", KIND_NOT_REGULAR
                )
            with os.scandir(descriptor) as entries:
                for _ in entries:
                    raise SafeOutputError(
                        path,
                        f"{label} must be empty: {path}",
                        KIND_DIR_NOT_EMPTY,
                    )
        except SafeOutputError:
            raise
        except OSError as exc:
            raise SafeOutputError(
                path,
                f"{label} could not be inspected: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
        return

    try:
        with os.scandir(path) as entries:
            for _ in entries:
                raise SafeOutputError(
                    path,
                    f"{label} must be empty: {path}",
                    KIND_DIR_NOT_EMPTY,
                )
    except SafeOutputError:
        raise
    except OSError as exc:
        raise SafeOutputError(
            path,
            f"{label} could not be inspected: {exc.strerror or exc}",
            KIND_WRITE_ERROR,
        ) from exc


def preflight_empty_or_new_dir(
    path: Path | str,
    *,
    label: str = "output directory",
    create_parents: bool = False,
) -> Path:
    """Validate an empty or uncreated regular output directory without mutating disk."""
    coerced = _coerce_dir_path(path, label=label)
    parents_exist = _validate_parent_dirs_coerced(
        coerced,
        label=label,
        allow_missing=create_parents,
        target_desc="regular non-symlink directory",
    )
    if parents_exist:
        existing = _lstat_target(coerced, label=label)
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise SafeOutputError(
                    coerced, f"{label} must be a regular non-symlink directory", KIND_SYMLINK
                )
            if not stat.S_ISDIR(existing.st_mode):
                raise SafeOutputError(
                    coerced,
                    f"{label} must be a regular non-symlink directory",
                    KIND_NOT_REGULAR,
                )
            _check_dir_empty(coerced, label=label)
    return coerced


def ensure_empty_regular_dir(
    path: Path | str,
    *,
    label: str = "output directory",
    create_parents: bool = False,
) -> Path:
    """Preflight, safely create if missing, and re-verify an empty regular output directory."""
    coerced = preflight_empty_or_new_dir(path, label=label, create_parents=create_parents)
    dir_mode = default_dir_mode()
    if create_parents:
        _ensure_parent_dirs_coerced(
            coerced,
            label=label,
            target_desc="regular non-symlink directory",
            dir_mode=dir_mode,
        )
    existing = _lstat_target(coerced, label=label)
    if existing is None:
        try:
            os.mkdir(coerced, dir_mode)
        except FileExistsError:
            pass
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} could not be created safely: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc

    _validate_parent_dirs_coerced(
        coerced,
        label=label,
        allow_missing=False,
        target_desc="regular non-symlink directory",
    )
    final_stat = _lstat_target(coerced, label=label)
    if final_stat is None:
        raise SafeOutputError(
            coerced, f"{label} is not accessible after creation: {coerced}", KIND_WRITE_ERROR
        )
    if stat.S_ISLNK(final_stat.st_mode):
        raise SafeOutputError(
            coerced, f"{label} must be a regular non-symlink directory", KIND_SYMLINK
        )
    if not stat.S_ISDIR(final_stat.st_mode):
        raise SafeOutputError(
            coerced, f"{label} must be a regular non-symlink directory", KIND_NOT_REGULAR
        )
    _check_dir_empty(coerced, label=label)
    fsync_directory(coerced.parent)
    return coerced


def write_atomic_bytes(
    path: Path | str,
    payload: bytes,
    *,
    max_bytes: int,
    label: str,
    create_parents: bool = True,
    fsync: bool = True,
) -> bytes:
    """Atomically write ``payload`` to a regular non-symlink file via mkstemp + replace."""
    coerced = _coerce_path(path, label=label)
    limit = _check_max_bytes(coerced, max_bytes, label=label)
    data = _check_payload(coerced, payload, max_bytes=limit, label=label)

    preflight_atomic_target(coerced, label=label, create_parents=create_parents)

    if create_parents:
        ensure_parent_dirs(coerced, label=label)

    existing = _lstat_target(coerced, label=label)
    if existing is not None:
        if stat.S_ISLNK(existing.st_mode):
            raise SafeOutputError(
                coerced, f"{label} must be a regular non-symlink file", KIND_SYMLINK
            )
        if not stat.S_ISREG(existing.st_mode):
            raise SafeOutputError(
                coerced, f"{label} must be a regular non-symlink file", KIND_NOT_REGULAR
            )
        mode = stat.S_IMODE(existing.st_mode) & 0o777
    else:
        mode = default_file_mode()

    try:
        descriptor, tmp_name = tempfile.mkstemp(
            dir=coerced.parent, prefix=_temp_prefix(coerced.name), suffix=".tmp"
        )
    except OSError as exc:
        raise SafeOutputError(
            coerced,
            f"{label} temporary file could not be created safely: {exc.strerror or exc}",
            KIND_WRITE_ERROR,
        ) from exc

    tmp_path = Path(tmp_name)
    closed = False
    try:
        _write_all(descriptor, data, path=coerced, label=label)
        fchmod = getattr(os, "fchmod", None)
        try:
            if fchmod is not None:
                fchmod(descriptor, mode)
            else:
                os.chmod(tmp_path, mode)
            if fsync:
                os.fsync(descriptor)
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} could not finalize temporary file: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc
        closed = True
        try:
            os.close(descriptor)
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} temporary file close failed: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc

        validate_parent_dirs(coerced, label=label, allow_missing=False)
        pre_replace = _lstat_target(coerced, label=label)
        if pre_replace is not None:
            if stat.S_ISLNK(pre_replace.st_mode):
                raise SafeOutputError(
                    coerced, f"{label} must be a regular non-symlink file", KIND_SYMLINK
                )
            if not stat.S_ISREG(pre_replace.st_mode):
                raise SafeOutputError(
                    coerced, f"{label} must be a regular non-symlink file", KIND_NOT_REGULAR
                )
        try:
            os.replace(tmp_path, coerced)
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} atomic replace failed: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc
    except BaseException:
        if not closed:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    if fsync:
        fsync_directory(coerced.parent)
    return data


def write_exclusive_new_bytes(
    path: Path | str,
    payload: bytes,
    *,
    max_bytes: int,
    label: str,
    fsync: bool = True,
) -> bytes:
    """Create and write a brand-new regular non-symlink file, refusing existing targets."""
    coerced = _coerce_path(path, label=label)
    limit = _check_max_bytes(coerced, max_bytes, label=label)
    data = _check_payload(coerced, payload, max_bytes=limit, label=label)

    preflight_exclusive_target(coerced, label=label)

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(coerced, flags, 0o644)
    except FileExistsError as exc:
        raise SafeOutputError(coerced, f"{label} already exists", KIND_EXISTS) from exc
    except OSError as exc:
        raise SafeOutputError(
            coerced,
            f"{label} could not be created safely: {exc.strerror or exc}",
            KIND_WRITE_ERROR,
        ) from exc

    closed = False
    try:
        try:
            fd_stat = os.fstat(descriptor)
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} descriptor cannot be inspected: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc
        if not stat.S_ISREG(fd_stat.st_mode):
            raise SafeOutputError(
                coerced, f"{label} must be a regular file", KIND_NOT_REGULAR
            )
        _write_all(descriptor, data, path=coerced, label=label)
        if fsync:
            try:
                os.fsync(descriptor)
            except OSError as exc:
                raise SafeOutputError(
                    coerced,
                    f"{label} fsync failed: {exc.strerror or exc}",
                    KIND_WRITE_ERROR,
                ) from exc
        closed = True
        try:
            os.close(descriptor)
        except OSError as exc:
            raise SafeOutputError(
                coerced,
                f"{label} close failed: {exc.strerror or exc}",
                KIND_WRITE_ERROR,
            ) from exc
    except BaseException:
        if not closed:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.unlink(coerced)
        except OSError:
            pass
        raise

    if fsync:
        fsync_directory(coerced.parent)
    return data


def format_safe_output_error(
    exc: SafeOutputError,
    *,
    out_path: Path | str | None = None,
    extra_roots: Sequence[Path | str | None] | None = (),
) -> str:
    """Format and redact a :class:`SafeOutputError` for CLI stderr diagnostics.

    Preserves explicit ``symlink`` and ``non-regular`` diagnostics expected by
    strict CLI contracts while redacting host paths and escaping terminal
    control characters.
    """
    display_path: Path | str = exc.path if out_path is None else out_path
    if exc.kind in (KIND_SYMLINK, KIND_SYMLINK_PARENT):
        msg = f"refusing to write through symlink path: {display_path}"
    elif exc.kind in (KIND_NOT_REGULAR, KIND_INVALID_PATH):
        msg = f"refusing to write to non-regular file path: {display_path}"
    else:
        msg = str(exc)
    return cli_hygiene.redact_cli_text(msg, extra_roots=extra_roots)


def write_json_out(
    path: Path | str,
    payload: Any,
    *,
    max_bytes: int,
    create_parents: bool = False,
    serializer: Callable[[Any], bytes] = cli_hygiene.canonical_json_bytes,
    label: str = "JSON output",
    fsync: bool = True,
    error_cls: type[Exception] = SafeOutputError,
    extra_roots: Sequence[Path | str | None] | None = (),
) -> int:
    """Serialize ``payload`` and atomically write it via :func:`write_atomic_bytes`.

    Returns the exact byte count written. Maps :class:`SafeOutputError`,
    serialization errors, and :class:`OSError` onto ``error_cls`` with
    host-path-redacted, terminal-sanitized messages.
    """
    try:
        coerced = _coerce_path(path, label=label)
        limit = _check_max_bytes(coerced, max_bytes, label=label)
        preflight_atomic_target(coerced, label=label, create_parents=create_parents)
        data = serializer(payload)
        written = write_atomic_bytes(
            coerced,
            data,
            max_bytes=limit,
            label=label,
            create_parents=create_parents,
            fsync=fsync,
        )
    except SafeOutputError as exc:
        formatted = format_safe_output_error(
            exc, out_path=path, extra_roots=extra_roots
        )
        if issubclass(error_cls, SafeOutputError):
            raise error_cls(exc.path, formatted, exc.kind) from exc
        raise error_cls(formatted) from exc
    except (OSError, TypeError, ValueError, OverflowError, error_cls) as exc:
        redacted = cli_hygiene.redact_cli_text(str(exc), extra_roots=extra_roots)
        if issubclass(error_cls, SafeOutputError):
            raise error_cls(path, redacted, KIND_WRITE_ERROR) from exc
        raise error_cls(redacted) from exc
    return len(written)


_WIN_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:[/\\]+$")
_WIN_EXTENDED_DRIVE_ROOT_RE = re.compile(r"^[\\/]{2}[?.][\\/]([A-Za-z]):[\\/]*$")
_WIN_EXTENDED_DRIVE_PREFIX_RE = re.compile(r"^[\\/]{2}[?.][\\/]([A-Za-z]):")
_WIN_PLAIN_DRIVE_PREFIX_RE = re.compile(r"^([A-Za-z]):")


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


def _win_drive_root_letter(raw_path: str) -> str | None:
    if _WIN_DRIVE_ROOT_RE.fullmatch(raw_path):
        return raw_path[0].lower() + ":"
    ext_match = _WIN_EXTENDED_DRIVE_ROOT_RE.fullmatch(raw_path)
    if ext_match:
        return ext_match.group(1).lower() + ":"
    return None


def _extract_win_drive_letter(raw_path: str) -> str | None:
    if not raw_path:
        return None
    ext_match = _WIN_EXTENDED_DRIVE_PREFIX_RE.match(raw_path)
    if ext_match:
        return ext_match.group(1).lower() + ":"
    plain_match = _WIN_PLAIN_DRIVE_PREFIX_RE.match(raw_path)
    if plain_match:
        return plain_match.group(1).lower() + ":"
    return None


def _strip_win_extended_prefix(raw_path: str) -> str | None:
    if _WIN_EXTENDED_DRIVE_PREFIX_RE.match(raw_path):
        return raw_path[4:]
    return None


def same_existing_dir(left: Path, right: Path) -> bool:
    """Return True when both paths resolve identically (including nonexistent parents) or share an existing directory inode."""
    left_res: Path | None = None
    right_res: Path | None = None
    try:
        left_res = left.resolve()
        right_res = right.resolve()
        if left_res == right_res:
            return True
    except (OSError, ValueError, RuntimeError):
        pass
    stat_left = left_res if left_res is not None else left
    stat_right = right_res if right_res is not None else right
    try:
        st_l = os.stat(stat_left)
        st_r = os.stat(stat_right)
        return (
            stat.S_ISDIR(st_l.st_mode)
            and stat.S_ISDIR(st_r.st_mode)
            and os.path.samestat(st_l, st_r)
        )
    except (OSError, ValueError):
        pass
    try:
        st_l = os.lstat(left)
        st_r = os.lstat(right)
        return (
            stat.S_ISDIR(st_l.st_mode)
            and stat.S_ISDIR(st_r.st_mode)
            and os.path.samestat(st_l, st_r)
        )
    except (OSError, ValueError):
        return False


def collect_lexical_and_resolved_paths(raw_path: str) -> list[Path]:
    """Return unique lexical, lexical-resolved, and POSIX symlink-first resolved paths."""
    candidates: list[Path] = []
    raw_variants = [raw_path]
    if os.sep == "\\":
        stripped_ext = _strip_win_extended_prefix(raw_path)
        if stripped_ext:
            raw_variants.append(stripped_ext)
    for variant in raw_variants:
        norm_v = variant.replace("\\", "/") if os.sep == "\\" else variant
        try:
            lex_path: Path | None = Path(os.path.abspath(norm_v))
        except (OSError, ValueError):
            lex_path = None
        if lex_path is not None:
            if lex_path not in candidates:
                candidates.append(lex_path)
            try:
                lex_res: Path | None = lex_path.resolve()
            except (OSError, ValueError, RuntimeError):
                lex_res = None
            if lex_res is not None and lex_res not in candidates:
                candidates.append(lex_res)
        try:
            raw_res: Path | None = Path(norm_v).resolve()
        except (OSError, ValueError, RuntimeError):
            raw_res = None
        if raw_res is not None and raw_res not in candidates:
            candidates.append(raw_res)
    return candidates


def preflight_target_outside_dirs(
    target: Path | str,
    protected_dirs: Iterable[Path | str],
    *,
    label: str = "output",
    error_cls: type[Exception] | None = None,
    overlap_message: str | None = None,
    reverse_overlap_message: str | None = None,
) -> None:
    """Refuse output targets overlapping any protected directory or input path.

    Checks lexical, lexical-resolved, symlink-first resolved, casefold,
    ``os.path.samestat`` bind-mount, Python 3.9-3.12 cyclic-symlink
    ``RuntimeError``, and Windows ``C:/`` / ``\\\\?\\C:`` drive-root overlaps.
    """
    raw_target = ""
    if isinstance(target, (str, os.PathLike)):
        try:
            coerced_raw = os.fspath(target)
        except TypeError:
            coerced_raw = ""
        if isinstance(coerced_raw, str) and coerced_raw and "\x00" not in coerced_raw:
            if cli_hygiene.has_surrogates(coerced_raw):
                if error_cls is not None:
                    raise error_cls(f"{label} path must not contain lone UTF-16 surrogates")
                raise SafeOutputError(
                    Path("."),
                    f"{label} path must not contain lone UTF-16 surrogates",
                    KIND_INVALID_PATH,
                )
            raw_target = coerced_raw
    target_path = Path(raw_target) if raw_target else Path(".")

    def _raise_overlap(message: str) -> None:
        if error_cls is not None:
            raise error_cls(message)
        raise SafeOutputError(target_path, message, KIND_INVALID_PATH)

    out_candidates = collect_lexical_and_resolved_paths(raw_target) if raw_target else []
    if not out_candidates:
        _raise_overlap(f"{label} path could not be resolved")

    out_drives: set[str] = set()
    target_drive_root: str | None = None
    if os.sep == "\\":
        target_drive_root = _win_drive_root_letter(raw_target)
        drv = _extract_win_drive_letter(raw_target)
        if drv is not None:
            out_drives.add(drv)
        for cand_out in out_candidates:
            for probe in (cand_out.drive, os.fspath(cand_out)):
                drv_c = _extract_win_drive_letter(probe)
                if drv_c is not None:
                    out_drives.add(drv_c)

    fwd_msg = overlap_message or f"{label} must lie strictly outside protected input directories"
    rev_msg = reverse_overlap_message or fwd_msg

    protected_items: Iterable[Path | str] = (
        (protected_dirs,)
        if isinstance(protected_dirs, (str, os.PathLike))
        else protected_dirs
    )

    out_stats: list[tuple[Path, os.stat_result | None, str]] = []
    for res_out in out_candidates:
        try:
            o_stat: os.stat_result | None = os.lstat(res_out)
        except (OSError, ValueError):
            o_stat = None
        out_stats.append((res_out, o_stat, res_out.name.lower()))

    for raw_dir in protected_items:
        if not isinstance(raw_dir, (str, os.PathLike)):
            continue
        try:
            raw_s = os.fspath(raw_dir)
        except TypeError:
            continue
        if not isinstance(raw_s, str) or not raw_s or "\x00" in raw_s:
            continue

        if os.sep == "\\":
            prot_drive = _win_drive_root_letter(raw_s)
            if prot_drive is not None:
                if prot_drive in out_drives:
                    _raise_overlap(fwd_msg)
                continue

        norm = raw_s.replace("\\", "/") if os.sep == "\\" else raw_s
        stripped = norm.rstrip("/") or "/"
        dir_candidates = collect_lexical_and_resolved_paths(stripped)
        if not dir_candidates:
            _raise_overlap(fwd_msg)

        if os.sep == "\\" and target_drive_root is not None:
            prot_drives: set[str] = set()
            drv_raw = _extract_win_drive_letter(raw_s)
            if drv_raw is not None:
                prot_drives.add(drv_raw)
            for cand_dir in dir_candidates:
                for probe in (cand_dir.drive, os.fspath(cand_dir)):
                    drv_p = _extract_win_drive_letter(probe)
                    if drv_p is not None:
                        prot_drives.add(drv_p)
            if target_drive_root in prot_drives:
                _raise_overlap(rev_msg)

        for cand_dir in dir_candidates:
            try:
                dir_stat: os.stat_result | None = os.lstat(cand_dir)
            except (OSError, ValueError):
                dir_stat = None
            dir_name_lower = cand_dir.name.lower()

            for res_out, out_stat, out_name_lower in out_stats:
                if _is_same_or_within(res_out, cand_dir) or _is_same_or_within_casefold(
                    res_out, cand_dir
                ):
                    _raise_overlap(fwd_msg)
                if _is_same_or_within(cand_dir, res_out) or _is_same_or_within_casefold(
                    cand_dir, res_out
                ):
                    _raise_overlap(rev_msg)

                if dir_stat is not None:
                    for anc in (res_out, *res_out.parents):
                        try:
                            anc_stat = os.lstat(anc)
                        except (OSError, ValueError):
                            continue
                        if os.path.samestat(dir_stat, anc_stat):
                            _raise_overlap(fwd_msg)

                if out_stat is not None:
                    for anc in (cand_dir, *cand_dir.parents):
                        try:
                            anc_stat = os.lstat(anc)
                        except (OSError, ValueError):
                            continue
                        if os.path.samestat(out_stat, anc_stat):
                            _raise_overlap(rev_msg)

                if dir_name_lower:
                    for anc in (res_out, *res_out.parents):
                        if anc.name and anc.name.lower() == dir_name_lower and same_existing_dir(
                            anc.parent, cand_dir.parent
                        ):
                            _raise_overlap(fwd_msg)

                if out_name_lower:
                    for anc in (cand_dir, *cand_dir.parents):
                        if anc.name and anc.name.lower() == out_name_lower and same_existing_dir(
                            anc.parent, res_out.parent
                        ):
                            _raise_overlap(rev_msg)
