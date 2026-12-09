#!/usr/bin/env python3
"""Strict regular-file and bounded JSON readers for the additive settlement preflight.

Pure standard library only. Every read rejects a symlinked final component, any
symlinked parent component, directories, FIFOs, dangling links, devices, missing
files, and files above the explicit byte cap. JSON parsing rejects invalid
UTF-8, duplicate object keys, ``NaN``/``Infinity`` constants, non-finite or
overflowing float tokens, and integer literals longer than 4300 digits.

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
MAX_INT_DIGITS = 4300


class StrictInputError(ValueError):
    """A strict read or parse failure carrying the offending path and reason."""

    def __init__(self, path: Path | str, reason: str) -> None:
        self.path = Path(path)
        self.reason = reason
        super().__init__(f"{self.path}: {reason}")


def _lstat(path: Path | str, label: str) -> os.stat_result:
    try:
        return os.lstat(path)
    except FileNotFoundError as exc:
        raise StrictInputError(path, f"{label} does not exist") from exc
    except OSError as exc:
        raise StrictInputError(path, f"{label} is not readable: {exc.strerror or exc}") from exc


def read_regular_file(path: Path | str, *, max_bytes: int, label: str) -> bytes:
    """Read one bounded regular file without following symlinks anywhere."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    path = Path(path)

    for parent in path.parents:
        parent_stat = _lstat(parent, f"{label} parent directory")
        if stat.S_ISLNK(parent_stat.st_mode):
            raise StrictInputError(path, f"{label} has a symlinked parent component: {parent}")

    final_stat = _lstat(path, label)
    if stat.S_ISLNK(final_stat.st_mode):
        raise StrictInputError(path, f"{label} is a symlink")
    if not stat.S_ISREG(final_stat.st_mode):
        raise StrictInputError(path, f"{label} is not a regular file")
    if final_stat.st_size > max_bytes:
        raise StrictInputError(
            path, f"{label} is {final_stat.st_size} bytes, above the {max_bytes}-byte limit"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise StrictInputError(path, f"{label} is not a readable regular file: {exc.strerror or exc}") from exc
    try:
        opened_stat = os.fstat(descriptor)
        if not stat.S_ISREG(opened_stat.st_mode):
            raise StrictInputError(path, f"{label} is not a regular file")
        if opened_stat.st_size > max_bytes:
            raise StrictInputError(
                path, f"{label} is {opened_stat.st_size} bytes, above the {max_bytes}-byte limit"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise StrictInputError(path, f"{label} exceeds the {max_bytes}-byte limit while reading")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def parse_strict_json(raw: bytes, path: Path | str, *, max_bytes: int = MAX_INPUT_BYTES) -> Any:
    """Parse strict UTF-8 JSON from already-read bytes."""
    path = Path(path)
    if len(raw) > max_bytes:
        raise StrictInputError(path, f"input is {len(raw)} bytes, above the {max_bytes}-byte limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictInputError(path, f"invalid UTF-8: {exc}") from exc

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise StrictInputError(path, f"duplicate JSON object key: {key!r}")
            result[key] = value
        return result

    def reject_constant(token: str) -> Any:
        raise StrictInputError(path, f"nonstandard JSON number: {token}")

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
                path, f"integer literal has {len(digits)} digits, above {limit}"
            )
        try:
            return int(token)
        except ValueError as exc:
            raise StrictInputError(path, f"integer literal is not convertible: {exc}") from exc

    def parse_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise StrictInputError(path, f"nonfinite JSON number: {token}")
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
    except (json.JSONDecodeError, RecursionError) as exc:
        raise StrictInputError(path, f"malformed JSON: {exc}") from exc


def load_strict_json(path: Path | str, *, max_bytes: int = MAX_INPUT_BYTES, label: str = "input") -> tuple[Any, bytes, str]:
    """Strictly read, parse, and SHA-256 one JSON document."""
    raw = read_regular_file(path, max_bytes=max_bytes, label=label)
    parsed = parse_strict_json(raw, path, max_bytes=max_bytes)
    return parsed, raw, hashlib.sha256(raw).hexdigest()
