#!/usr/bin/env python3
"""Strict regular-file and bounded JSON readers for the additive settlement preflight.

Pure standard library only. Every read rejects a symlinked final component, any
symlinked or non-directory parent component, directories, FIFOs, dangling links,
devices, missing files, and files above the explicit byte cap. JSON parsing
rejects invalid UTF-8, duplicate object keys, ``NaN``/``Infinity`` constants, non-finite or
overflowing float tokens, integer literals longer than 4300 digits, and
documents above the structural work bounds (nesting depth, total nodes, and
largest container) before ``json.loads`` runs.

Every :class:`StrictInputError` carries a stable ``kind`` so callers can map
failures onto receipt checks without substring matching.

This module is additive: it does not replace or modify any pinned vendored
``settlement_*_contract.py`` loader.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import stat
import sys
from typing import Any

MAX_INPUT_BYTES = 1_048_576
MAX_PIN_BYTES = 8 * 1024 * 1024
MAX_INT_DIGITS = 4300
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_CONTAINER_ENTRIES = 20_000

KIND_OTHER = "other"
KIND_MISSING = "missing"
KIND_PARENT_MISSING = "parent_missing"
KIND_PARENT_NOT_DIR = "parent_not_directory"
KIND_SYMLINK = "symlink"
KIND_SYMLINK_PARENT = "symlink_parent"
KIND_NOT_REGULAR = "not_regular"
KIND_TOO_LARGE = "too_large"
KIND_READ_ERROR = "read_error"
KIND_UTF8 = "utf8"
KIND_DUPLICATE_KEY = "duplicate_key"
KIND_NONFINITE = "nonfinite"
KIND_INT_DIGITS = "integer_digits"
KIND_MALFORMED = "malformed"
KIND_TOO_DEEP = "too_deep"
KIND_WORK_CAP = "work_cap"
KIND_MEMORY = "memory"
KIND_OUTPUT = "output"
KIND_LIMIT = "limit"
KIND_PATH = "invalid_path"


class StrictInputError(ValueError):
    """A strict read or parse failure carrying the offending path and reason."""

    def __init__(self, path: Path | str, reason: str, kind: str = KIND_OTHER) -> None:
        self.path = Path(path)
        self.reason = reason
        self.kind = kind
        super().__init__(f"{self.path}: {reason}")


def _lstat(path: Path | str, label: str, kind: str = KIND_READ_ERROR) -> os.stat_result:
    try:
        return os.lstat(path)
    except FileNotFoundError as exc:
        raise StrictInputError(path, f"{label} does not exist", KIND_MISSING) from exc
    except ValueError as exc:
        raise StrictInputError(path, f"{label} path is not usable: {exc}", KIND_PATH) from exc
    except OSError as exc:
        raise StrictInputError(
            path, f"{label} is not readable: {exc.strerror or exc}", kind
        ) from exc


def _close(descriptor: int, path: Path, label: str) -> None:
    try:
        os.close(descriptor)
    except OSError as exc:
        raise StrictInputError(
            path, f"{label} descriptor cannot be closed: {exc.strerror or exc}", KIND_READ_ERROR
        ) from exc


def _check_max_bytes(path: Path, max_bytes: Any) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise StrictInputError(
            path,
            f"max_bytes must be an integer, got {type(max_bytes).__name__} {max_bytes!r}",
            KIND_LIMIT,
        )
    if max_bytes < 0:
        raise StrictInputError(path, f"max_bytes must be non-negative, got {max_bytes}", KIND_LIMIT)
    return max_bytes


def read_regular_file(path: Path | str, *, max_bytes: int, label: str) -> bytes:
    """Read one bounded regular file without following symlinks anywhere."""
    path = Path(path)
    _check_max_bytes(path, max_bytes)

    for parent in path.parents:
        try:
            parent_stat = os.lstat(parent)
        except FileNotFoundError as exc:
            raise StrictInputError(
                path,
                f"{label} parent directory does not exist: {parent}",
                KIND_PARENT_MISSING,
            ) from exc
        except ValueError as exc:
            raise StrictInputError(
                path, f"{label} parent path is not usable: {exc}", KIND_PATH
            ) from exc
        except OSError as exc:
            raise StrictInputError(
                path,
                f"{label} parent directory is not readable: {exc.strerror or exc}",
                KIND_READ_ERROR,
            ) from exc
        if stat.S_ISLNK(parent_stat.st_mode):
            raise StrictInputError(
                path, f"{label} has a symlinked parent component: {parent}", KIND_SYMLINK_PARENT
            )
        if not stat.S_ISDIR(parent_stat.st_mode):
            raise StrictInputError(
                path,
                f"{label} has a non-directory parent component: {parent}",
                KIND_PARENT_NOT_DIR,
            )

    final_stat = _lstat(path, label)
    if stat.S_ISLNK(final_stat.st_mode):
        raise StrictInputError(path, f"{label} is a symlink", KIND_SYMLINK)
    if not stat.S_ISREG(final_stat.st_mode):
        raise StrictInputError(path, f"{label} is not a regular file", KIND_NOT_REGULAR)
    if final_stat.st_size > max_bytes:
        raise StrictInputError(
            path,
            f"{label} is {final_stat.st_size} bytes, above the {max_bytes}-byte limit",
            KIND_TOO_LARGE,
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except ValueError as exc:
        raise StrictInputError(path, f"{label} path is not usable: {exc}", KIND_PATH) from exc
    except OSError as exc:
        raise StrictInputError(
            path,
            f"{label} is not a readable regular file: {exc.strerror or exc}",
            KIND_READ_ERROR,
        ) from exc
    chunks: list[bytes] = []
    try:
        try:
            opened_stat = os.fstat(descriptor)
        except OSError as exc:
            raise StrictInputError(
                path,
                f"{label} descriptor cannot be inspected: {exc.strerror or exc}",
                KIND_READ_ERROR,
            ) from exc
        if not stat.S_ISREG(opened_stat.st_mode):
            raise StrictInputError(path, f"{label} is not a regular file", KIND_NOT_REGULAR)
        if opened_stat.st_size > max_bytes:
            raise StrictInputError(
                path,
                f"{label} is {opened_stat.st_size} bytes, above the {max_bytes}-byte limit",
                KIND_TOO_LARGE,
            )
        total = 0
        while True:
            try:
                chunk = os.read(descriptor, 65536)
            except OSError as exc:
                raise StrictInputError(
                    path, f"{label} cannot be read: {exc.strerror or exc}", KIND_READ_ERROR
                ) from exc
            except MemoryError as exc:
                raise StrictInputError(
                    path, f"{label} cannot be held in memory while reading", KIND_MEMORY
                ) from exc
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise StrictInputError(
                    path,
                    f"{label} exceeds the {max_bytes}-byte limit while reading",
                    KIND_TOO_LARGE,
                )
            chunks.append(chunk)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    _close(descriptor, path, label)
    try:
        return b"".join(chunks)
    except MemoryError as exc:
        raise StrictInputError(
            path, f"{label} cannot be held in memory while reading", KIND_MEMORY
        ) from exc


def _scan_structure(
    text: str,
    path: Path,
    *,
    max_depth: int,
    max_nodes: int,
    max_container_entries: int,
) -> None:
    """Reject documents whose shape would make validation expensive.

    The scan is a single iterative pass over the decoded text, so it cannot hit
    the recursion limit and it stops at the first bound breach. Node counting is
    a conservative upper bound: one node is counted for every comma, colon, and
    container opener, plus one for the root value.
    """
    depth = 0
    nodes = 1
    stack: list[int] = []
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            nodes += 1
            stack.append(1)
            if depth > max_depth:
                raise StrictInputError(
                    path,
                    f"malformed JSON: nesting depth {depth} is above the {max_depth} depth limit",
                    KIND_TOO_DEEP,
                )
        elif char in "}]":
            if depth > 0:
                depth -= 1
            if stack:
                stack.pop()
        elif char == ",":
            nodes += 1
            if stack:
                stack[-1] += 1
                if stack[-1] > max_container_entries:
                    raise StrictInputError(
                        path,
                        f"JSON container holds more than {max_container_entries} entries",
                        KIND_WORK_CAP,
                    )
        elif char == ":":
            nodes += 1
        if nodes > max_nodes:
            raise StrictInputError(
                path,
                f"JSON document holds more than {max_nodes} nodes",
                KIND_WORK_CAP,
            )


def parse_strict_json(
    raw: bytes,
    path: Path | str,
    *,
    max_bytes: int | None = None,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_container_entries: int = MAX_CONTAINER_ENTRIES,
) -> Any:
    """Parse strict UTF-8 JSON from already-read bytes.

    ``max_bytes`` is optional because the caller's reader normally enforces the
    cap already; pass it to double-check a payload that did not come from
    :func:`read_regular_file`.
    """
    path = Path(path)
    if max_bytes is not None and len(raw) > max_bytes:
        raise StrictInputError(
            path, f"input is {len(raw)} bytes, above the {max_bytes}-byte limit", KIND_TOO_LARGE
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictInputError(path, f"invalid UTF-8: {exc}", KIND_UTF8) from exc

    _scan_structure(
        text,
        path,
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_container_entries=max_container_entries,
    )

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise StrictInputError(path, f"duplicate JSON object key: {key!r}", KIND_DUPLICATE_KEY)
            result[key] = value
        return result

    def reject_constant(token: str) -> Any:
        raise StrictInputError(path, f"nonstandard JSON number: {token}", KIND_NONFINITE)

    def parse_int(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        limit = MAX_INT_DIGITS
        get_runtime_limit = getattr(sys, "get_int_max_str_digits", None)
        if get_runtime_limit is not None:
            try:
                runtime_limit = get_runtime_limit()
            except (AttributeError, ValueError):
                runtime_limit = 0
            if runtime_limit and runtime_limit < limit:
                limit = runtime_limit
        if len(digits) > limit:
            raise StrictInputError(
                path, f"integer literal has {len(digits)} digits, above {limit}", KIND_INT_DIGITS
            )
        try:
            return int(token)
        except ValueError as exc:
            raise StrictInputError(
                path, f"integer literal is not convertible: {exc}", KIND_INT_DIGITS
            ) from exc

    def parse_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise StrictInputError(path, f"nonfinite JSON number: {token}", KIND_NONFINITE)
        return value

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
            parse_int=parse_int,
            parse_float=parse_float,
        )
    except StrictInputError:
        raise
    except MemoryError as exc:
        raise StrictInputError(path, "out of memory while parsing JSON", KIND_MEMORY) from exc
    except RecursionError as exc:
        raise StrictInputError(
            path,
            f"malformed JSON: nesting exceeds the parser recursion limit: {exc}",
            KIND_TOO_DEEP,
        ) from exc
    except json.JSONDecodeError as exc:
        raise StrictInputError(path, f"malformed JSON: {exc}", KIND_MALFORMED) from exc


def load_strict_json(
    path: Path | str, *, max_bytes: int = MAX_INPUT_BYTES, label: str = "input"
) -> tuple[Any, bytes, str]:
    """Strictly read, parse, and SHA-256 one JSON document."""
    raw = read_regular_file(path, max_bytes=max_bytes, label=label)
    parsed = parse_strict_json(raw, path, max_bytes=max_bytes)
    return parsed, raw, hashlib.sha256(raw).hexdigest()
