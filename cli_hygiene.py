#!/usr/bin/env python3
"""Shared fail-closed CLI hygiene, host-path redaction, and canonical JSON helpers.

Pure Python standard library (Python 3.9-3.13 compatible). Centralizes shared
unpinned CLI hygiene logic across all 20 unpinned CLIs (``queue_lifecycle.py``,
``review_triage.py``, ``staffing_envelope.py``, ``artifact_bundle_verify.py``,
``artifact_bundle_export.py``, ``artifact_bundle_diff.py``,
``artifact_bundle_series.py``, ``explorer_report_verify.py``,
``repo_integrity_audit.py``, ``stress_fuzz_harness.py``, ``build_explorer.py``,
``domain_rollup_v2.py``, ``sensitivity_sweep.py``, ``oce_evidence.py``,
``survey_evidence.py``, ``settlement_operations_contribution.py``,
``settlement_006_contribution.py``, ``settlement_007_contribution.py``,
``settlement_006_dispatch_audit.py``, and ``settlement_007_dispatch_audit.py``)
plus ``explorer_bundle_oracle.py``,
while leaving all 83 frozen files (82 immutable files + ``strict_inputs.py``) and
the 65/65 JSON inventory byte-identical.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, or closure of any ``BG-001..015`` gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Callable, NoReturn, Sequence

import strict_inputs

MAX_ERRORS = 50
MAX_ERROR_CHARS = 400
MAX_ERROR_TEXT_BYTES = 24 * 1024

FAIL_CLOSED_FLAGS: dict[str, bool] = {
    "synthetic": True,
    "controls_robot": False,
    "controls_flight": False,
    "physical_operation_authorized": False,
    "construction_authorized": False,
    "site_approved": False,
    "resolves_human_gate": False,
    "human_review_still_required": True,
    "software_auto_clears_unconfirmed_or_overdue": False,
}

FORBIDDEN_PRIVACY_KEYS: frozenset[str] = frozenset(
    {
        "lat",
        "lon",
        "latitude",
        "longitude",
        "coordinates",
        "gps",
        "route",
        "ticks",
        "gpx_path",
        "skipped_indices",
        "gap_locations",
        "timestamp",
        "recorded_at",
    }
)


def _escape_json_pointer_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def find_forbidden_privacy_keys(obj: Any, *, max_hits: int = 20) -> list[str]:
    """Iteratively scan a JSON-like object for forbidden privacy/coordinate keys.

    Matches string dictionary keys case-insensitively against :data:`FORBIDDEN_PRIVACY_KEYS`
    and returns RFC 6901 JSON Pointer paths in deterministic sorted-key DFS order,
    stopping once ``max_hits`` matches have been collected.
    """
    if isinstance(max_hits, bool) or not isinstance(max_hits, int) or max_hits < 0:
        raise ValueError(f"max_hits must be a non-negative integer, got {max_hits!r}")
    if max_hits == 0:
        return []
    hits: list[str] = []
    stack: list[tuple[str, Any, bool]] = [("", obj, False)]
    while stack:
        path, current, is_hit = stack.pop()
        if is_hit:
            hits.append(path)
            if len(hits) >= max_hits:
                return hits
        if isinstance(current, dict):
            items = sorted(current.items(), key=lambda kv: str(kv[0]))
            for key, value in reversed(items):
                key_str = str(key)
                child_path = f"{path}/{_escape_json_pointer_token(key_str)}"
                hit = isinstance(key, str) and key.lower() in FORBIDDEN_PRIVACY_KEYS
                if hit or isinstance(value, (dict, list)):
                    stack.append((child_path, value, hit))
        elif isinstance(current, list):
            for idx in range(len(current) - 1, -1, -1):
                item = current[idx]
                if isinstance(item, (dict, list)):
                    stack.append((f"{path}/{idx}", item, False))
    return hits

# Single negated character class (exact 42 excluded Unicode scalar values: Python
# \s minus [\x1c-\x1f\x85] == JS \s minus [\ufeff], plus 20 delimiters) so
# CPython compiles to a single O(1)-stack REPEAT_ONE loop without backtracking DoS.
_HOST_USER_TOKEN = (
    "[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
    r'/\\"' + "'" + r"`,;:()\[\]{}<>?!]+"
)
LABELED_HOST_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("host workspace path", re.compile("/" + r"+workspace(?![A-Za-z0-9_-])")),
    ("host /home path", re.compile("/" + r"+home/+" + _HOST_USER_TOKEN)),
    (
        "host Windows user path",
        re.compile(
            r"[A-Za-z]:(?:\\+|/+)"
            + "[Uu][Ss][Ee][Rr][Ss]"
            + r"(?:"
            + r"\\+(?:"
            + _HOST_USER_TOKEN
            + r"(?: +"
            + _HOST_USER_TOKEN
            + r")*(?=\\)|"
            + _HOST_USER_TOKEN
            + r")"
            + r"|/+(?:"
            + _HOST_USER_TOKEN
            + r"(?: +"
            + _HOST_USER_TOKEN
            + r")*(?=/)|"
            + _HOST_USER_TOKEN
            + r")"
            + r"|(?![A-Za-z0-9_-])"
            + r")"
        ),
    ),
    ("host /Users path", re.compile("/" + r"+Users/+" + _HOST_USER_TOKEN)),
)

HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    pattern for _, pattern in LABELED_HOST_PATH_PATTERNS
)

# Redaction-only patterns catching control-split (\t, \x0b, \x0c, \r) and
# Python repr() / sanitize_terminal_text() escaped (\t, \x.., \u...., \U........)
# host usernames (leading or mid-username) after Unix, macOS, and Windows user
# roots. Mutually disjoint backslash-escape vs non-backslash alternatives
# guarantee linear O(n) scanning.
_PY_ESCAPE_SEQ = (
    r"\\(?:[abfnrtv]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3})"
)
_WIN_SINGLE_BS_ESCAPE_SEQ = r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})"
_ESCAPED_HOST_USER_CHAR = (
    "[^\n \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
    r'/\\"' + "'" + r"`,;:()\[\]{}<>?!]"
)
_ESCAPED_HOST_USER_TOKEN = r"(?:" + _PY_ESCAPE_SEQ + r"|" + _ESCAPED_HOST_USER_CHAR + r")+"
_WIN_SINGLE_BS_USER_TOKEN = (
    r"(?:" + _WIN_SINGLE_BS_ESCAPE_SEQ + r"|" + _ESCAPED_HOST_USER_CHAR + r")+"
)
_ESCAPED_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile("/" + r"+home/+" + _ESCAPED_HOST_USER_TOKEN),
    re.compile("/" + r"+Users/+" + _ESCAPED_HOST_USER_TOKEN),
    # 1. repr()-escaped double-backslash Windows user paths (separators are \\, escapes are single \).
    re.compile(
        r"[A-Za-z]:\\\\+[Uu][Ss][Ee][Rr][Ss]\\\\+"
        + r"(?:"
        + _ESCAPED_HOST_USER_TOKEN
        + r"(?: +"
        + _ESCAPED_HOST_USER_TOKEN
        + r")*(?=\\\\)|"
        + _ESCAPED_HOST_USER_TOKEN
        + r")"
    ),
    # 2. Raw single-backslash Windows user paths (keeps \temp.txt intact while catching raw controls and \x/\u/\U).
    re.compile(
        r"[A-Za-z]:\\+[Uu][Ss][Ee][Rr][Ss]\\+"
        + r"(?:"
        + _WIN_SINGLE_BS_USER_TOKEN
        + r"(?: +"
        + _WIN_SINGLE_BS_USER_TOKEN
        + r")*(?=\\)|"
        + _WIN_SINGLE_BS_USER_TOKEN
        + r")"
    ),
    # 3. Forward-slash Windows user paths.
    re.compile(
        r"[A-Za-z]:/+[Uu][Ss][Ee][Rr][Ss]/+"
        + r"(?:"
        + _ESCAPED_HOST_USER_TOKEN
        + r"(?: +"
        + _ESCAPED_HOST_USER_TOKEN
        + r")*(?=/)|"
        + _ESCAPED_HOST_USER_TOKEN
        + r")"
    ),
)
# Non-bare-Windows subset of HOST_PATH_PATTERNS (skips bare Windows user-root fallback during pre-sanitize pass).
_HOST_PATH_PATTERNS_NO_BARE_WIN: tuple[re.Pattern[str], ...] = (
    HOST_PATH_PATTERNS[0],
    HOST_PATH_PATTERNS[1],
    HOST_PATH_PATTERNS[3],
)


def find_host_path_leak(text: str) -> str | None:
    """Return the first matched host-path leak label, or ``None`` if clean."""
    for label, pattern in LABELED_HOST_PATH_PATTERNS:
        if pattern.search(text):
            return label
    return None


def _strip_repo_roots(text: str, *roots: Path | str | None) -> str:
    """Strip absolute repo-root prefixes (longest first) without running host-path patterns."""
    redacted = text
    candidate_roots: list[Path] = []
    for root in roots:
        if root is None:
            continue
        if isinstance(root, Path):
            coerced = root
        elif isinstance(root, (str, os.PathLike)):
            try:
                raw = os.fspath(root)
            except TypeError:
                continue
            if not isinstance(raw, str) or not raw or "\x00" in raw:
                continue
            coerced = Path(raw)
        else:
            continue
        if coerced.is_absolute() and coerced.parent != coerced:
            candidate_roots.append(coerced)

    candidate_roots.sort(key=lambda r: len(str(r)), reverse=True)
    seen_roots: set[str] = set()
    for root in candidate_roots:
        root_str = str(root).rstrip("/\\")
        if not root_str or root_str in seen_roots:
            continue
        seen_roots.add(root_str)
        forms = [root_str.replace("\\", "\\\\"), root_str] if "\\" in root_str else [root_str]
        for form in forms:
            escaped = re.escape(form)
            sep_re = r"(?:/+|\\+)" if "\\" in form else r"/+"
            redacted = re.sub(
                escaped + sep_re + r'(?=[^\s\'"`,;:()\[\]{}<>\\/])',
                "",
                redacted,
            )
            redacted = re.sub(escaped + r"(?![A-Za-z0-9._-])", "<repo>", redacted)
    return redacted


def _redact_host_paths_core(
    text: str,
    *roots: Path | str | None,
    include_bare_win: bool = True,
) -> str:
    redacted = _strip_repo_roots(text, *roots)
    # Run escaped/control-split user-path patterns FIRST so leading and mid-username
    # raw controls (\t, \x0b, \x0c, \r) and repr() escapes (\t, \x.., \u....) are
    # consumed as a single user token before HOST_PATH_PATTERNS can split at them.
    for pattern in _ESCAPED_HOST_PATH_PATTERNS:
        redacted = pattern.sub("<host>", redacted)
    base_patterns = HOST_PATH_PATTERNS if include_bare_win else _HOST_PATH_PATTERNS_NO_BARE_WIN
    for pattern in base_patterns:
        redacted = pattern.sub("<host>", redacted)
    return redacted


def redact_host_paths(text: str, *roots: Path | str | None) -> str:
    """Strip repo-root prefixes (longest first) and redact host path markers to ``<host>``."""
    return _redact_host_paths_core(text, *roots, include_bare_win=True)


def resolve_repo_root(
    value: Path | str | None,
    *,
    default_root: Path,
    error_cls: type[Exception] = ValueError,
) -> Path:
    """Resolve and validate ``--repo-root`` (including all ancestor parents via ``os.lstat``)."""
    target: Any = default_root if value is None else value
    if not isinstance(target, (str, os.PathLike)):
        raise error_cls(f"--repo-root is invalid: {target!r}")
    try:
        raw = os.fspath(target)
    except TypeError as exc:
        raise error_cls(f"--repo-root is invalid: {target!r}") from exc
    if not isinstance(raw, str) or raw == "" or "\x00" in raw:
        raise error_cls(f"--repo-root is invalid: {target!r}")
    root = Path(raw)

    for parent in reversed(root.parents):
        try:
            p_st = os.lstat(parent)
        except (OSError, ValueError) as exc:
            detail = getattr(exc, "strerror", None) or str(exc)
            raise error_cls(
                f"--repo-root parent directory is not accessible: {parent} ({detail})"
            ) from exc
        if stat.S_ISLNK(p_st.st_mode):
            raise error_cls(f"--repo-root has a symlinked parent component: {parent}")
        if not stat.S_ISDIR(p_st.st_mode):
            raise error_cls(f"--repo-root has a non-directory parent component: {parent}")

    try:
        st = os.lstat(root)
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise error_cls(f"--repo-root is not accessible: {root} ({detail})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise error_cls(f"--repo-root must not be a symlink: {root}")
    if not stat.S_ISDIR(st.st_mode):
        raise error_cls(f"--repo-root is not a directory: {root}")
    return root.resolve()


def has_surrogates(text: str) -> bool:
    """Return True if ``text`` contains lone UTF-16 surrogate code points (0xD800..0xDFFF)."""
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def sanitize_surrogates(text: str) -> str:
    """Escape lone UTF-16 surrogates (0xD800..0xDFFF) so UTF-8 encoding never raises."""
    if not has_surrogates(text):
        return text
    return "".join(
        f"\\u{ord(ch):04x}" if 0xD800 <= ord(ch) <= 0xDFFF else ch
        for ch in text
    )


_CONTROL_CHAR_TRANS = dict.fromkeys((*range(32), 127, *range(0x80, 0xA0)), None)


def strip_control_chars(text: str) -> str:
    """Remove ASCII C0 (< 0x20), DEL (0x7F), and C1 (0x80..0x9F) control characters."""
    return text.translate(_CONTROL_CHAR_TRANS)


def _has_redacted_token(text: str) -> bool:
    return (
        "<host>" in text
        or "<repo>" in text
        or text == "<redacted>"
        or find_host_path_leak(text) is not None
    )


def safe_display_basename(text: Any, repo_root: Path | str | None = None) -> str:
    """Derive a clean, surrogate-free, control-char-free, host-path-free basename label.

    Normalizes backslashes and evaluates host-path redaction **before** splitting
    on ``/`` across both the raw-first pipeline (catching boundary leaks where a
    control byte trails a host root) and the control-stripped pipeline (catching
    control-split Windows/Unix user paths with embedded tabs or newlines), so
    bare-home, bare-workspace, UNC, WSL, and control-obfuscated host paths never
    leak usernames.
    """
    if not isinstance(text, str) or not text or "\x00" in text or has_surrogates(text):
        return "<invalid-path>"
    raw_slash = text.replace("\\", "/")
    raw_parts = [p for p in raw_slash.split("/") if p]
    if not raw_parts or not strip_control_chars(raw_parts[-1]):
        return "<file>"

    # Pass A (raw-first): redact before stripping controls so raw boundary leaks are caught.
    a1 = strip_control_chars(redact_host_paths(raw_slash, repo_root))
    a2 = strip_control_chars(redact_host_paths(a1, repo_root))
    # Pass B (strip-first): strip controls before redacting so embedded tabs/newlines cannot split host tokens.
    b1 = strip_control_chars(redact_host_paths(strip_control_chars(raw_slash), repo_root))
    b2 = strip_control_chars(redact_host_paths(b1, repo_root))

    parts_a = [p for p in a2.split("/") if p]
    parts_b = [p for p in b2.split("/") if p]
    base_a = parts_a[-1] if parts_a else "<file>"
    base_b = parts_b[-1] if parts_b else "<file>"
    if _has_redacted_token(base_a) or _has_redacted_token(base_b):
        return "<redacted>"
    if base_a in ("<invalid-path>", "<file>"):
        return base_a
    if base_b in ("<invalid-path>", "<file>"):
        return base_b

    cleaned_a = strip_control_chars(redact_host_paths(base_a, repo_root))
    cleaned_b = strip_control_chars(redact_host_paths(base_b, repo_root))
    if _has_redacted_token(cleaned_a) or _has_redacted_token(cleaned_b):
        return "<redacted>"
    return cleaned_a if cleaned_a else "<file>"


def validate_input_name(
    name: Any,
    *,
    field: str = "input",
    error_cls: type[Exception] = ValueError,
) -> str:
    """Validate a clean relative POSIX input label free of surrogates, control chars, ``..``, and host leaks."""
    if not isinstance(name, str) or not name or "\x00" in name:
        raise error_cls(f"{field} must be a nonempty text string without NUL bytes")
    if has_surrogates(name):
        raise error_cls(f"{field} must not contain lone UTF-16 surrogates")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise error_cls(f"{field} must not contain ASCII control characters")
    if os.path.isabs(name) or name.startswith("/") or re.match(r"^[A-Za-z]:[/\\]", name):
        raise error_cls(f"{field} must be a relative name, not an absolute host path")
    if "\\" in name or any(part == ".." for part in name.split("/")):
        raise error_cls(
            f"{field} must be a clean relative POSIX name without '..' or backslashes"
        )
    leak = find_host_path_leak(name)
    if leak is not None:
        raise error_cls(f"{field} must not embed a {leak}")
    return name


def _validate_error_bounds(limit: Any, max_chars: Any, max_text_bytes: Any) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError(f"limit must be a non-negative integer, got {limit!r}")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValueError(f"max_chars must be a positive integer, got {max_chars!r}")
    if isinstance(max_text_bytes, bool) or not isinstance(max_text_bytes, int) or max_text_bytes < 0:
        raise ValueError(f"max_text_bytes must be a non-negative integer, got {max_text_bytes!r}")


def dedupe_and_bound_errors_with_flag(
    errors: Sequence[str],
    *,
    limit: int = MAX_ERRORS,
    max_chars: int = MAX_ERROR_CHARS,
    max_text_bytes: int = MAX_ERROR_TEXT_BYTES,
) -> tuple[list[str], bool]:
    """Deduplicate, sanitize surrogates, truncate per-line length, and bound error count and UTF-8 bytes."""
    _validate_error_bounds(limit, max_chars, max_text_bytes)

    seen: set[str] = set()
    unique: list[str] = []
    for err in errors:
        safe_err = sanitize_surrogates(err)
        if len(safe_err) <= max_chars:
            cleaned = safe_err
        elif max_chars >= 4:
            cleaned = safe_err[: max_chars - 3] + "..."
        else:
            cleaned = safe_err[:max_chars]
        if cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)

    truncated = len(unique) > limit
    bounded: list[str] = []
    total_bytes = 0
    for err in unique[:limit]:
        size = len(err.encode("utf-8"))
        if bounded and total_bytes + size > max_text_bytes:
            truncated = True
            break
        bounded.append(err)
        total_bytes += size
    return bounded, truncated


def dedupe_and_bound_errors(
    errors: Sequence[str],
    *,
    limit: int = MAX_ERRORS,
    max_chars: int = MAX_ERROR_CHARS,
    max_text_bytes: int = MAX_ERROR_TEXT_BYTES,
) -> list[str]:
    """Deduplicate and bound a sequence of error strings."""
    bounded, _ = dedupe_and_bound_errors_with_flag(
        errors, limit=limit, max_chars=max_chars, max_text_bytes=max_text_bytes
    )
    return bounded


def finalize_redacted_errors(
    errors: Sequence[str],
    *,
    extra_roots: Sequence[Path | str | None] | None = (),
    redactor: Callable[[str], str] | None = None,
    limit: int = MAX_ERRORS,
    max_chars: int = MAX_ERROR_CHARS,
    max_text_bytes: int = MAX_ERROR_TEXT_BYTES,
) -> tuple[list[str], bool]:
    """Redact host paths and sanitize surrogates before AND after error bounding.

    Redacts raw text before escaping lone UTF-16 surrogates so surrogate code
    points inside host usernames or roots cannot bypass redaction, prevents
    post-truncation host-path pattern synthesis, enforces ``<= max_chars``,
    deduplicates, and falls back to ``'<redacted>'`` if a bounded entry still
    exceeds ``max_chars`` or matches :func:`find_host_path_leak`.
    """
    _validate_error_bounds(limit, max_chars, max_text_bytes)
    roots: tuple[Path | str | None, ...]
    if extra_roots is None:
        roots = ()
    elif isinstance(extra_roots, (bytes, bytearray, memoryview)):
        raise TypeError("extra_roots must not be bytes, bytearray, or memoryview")
    elif isinstance(extra_roots, (str, os.PathLike)):
        roots = (extra_roots,)
    else:
        roots = tuple(extra_roots)

    fallback = "<redacted>" if max_chars >= len("<redacted>") else "<redacted>"[:max_chars]

    def _apply_redact(text: str) -> str:
        if redactor is not None:
            try:
                raw_out = redactor(text)
            except UnicodeEncodeError:
                raw_out = redactor(sanitize_surrogates(redact_host_paths(text, *roots)))
            if roots:
                raw_out = redact_host_paths(raw_out, *roots)
            raw_leaked = find_host_path_leak(raw_out) is not None
            safe_out = sanitize_surrogates(raw_out)
            if safe_out != raw_out:
                try:
                    re_out = redactor(safe_out)
                except UnicodeEncodeError:
                    re_out = safe_out
                if roots:
                    re_out = redact_host_paths(re_out, *roots)
                if find_host_path_leak(re_out) is not None:
                    raw_leaked = True
                safe_out = sanitize_surrogates(re_out)
            if raw_leaked and find_host_path_leak(safe_out) is None:
                return fallback
            return safe_out
        redacted_raw = redact_host_paths(text, *roots)
        safe = sanitize_surrogates(redacted_raw)
        return redact_host_paths(safe, *roots) if safe != redacted_raw else safe

    redacted = [_apply_redact(msg if isinstance(msg, str) else str(msg)) for msg in errors]
    bounded, truncated = dedupe_and_bound_errors_with_flag(
        redacted,
        limit=limit,
        max_chars=max_chars,
        max_text_bytes=max_text_bytes,
    )
    finalized: list[str] = []
    seen_final: set[str] = set()
    total_bytes = 0
    for item in bounded:
        post = _apply_redact(item)
        if len(post) > max_chars:
            post = (post[: max_chars - 3] + "...") if max_chars >= 4 else post[:max_chars]
            post = _apply_redact(post)
        if len(post) > max_chars or find_host_path_leak(post) is not None:
            post = fallback
        if post in seen_final:
            continue
        size = len(post.encode("utf-8"))
        if finalized and total_bytes + size > max_text_bytes:
            truncated = True
            break
        seen_final.add(post)
        finalized.append(post)
        total_bytes += size
    return finalized, truncated


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic LF-terminated UTF-8 JSON with ``allow_nan=False``."""
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def check_output_byte_limit(
    payload: bytes,
    *,
    max_bytes: int,
    label: str,
    error_cls: type[Exception] = ValueError,
) -> None:
    """Raise ``error_cls`` if ``payload`` exceeds ``max_bytes``."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise error_cls(f"{label} max_bytes must be a non-negative integer")
    if not isinstance(payload, (bytes, bytearray)):
        raise error_cls(f"{label} payload must be bytes")
    if len(payload) > max_bytes:
        raise error_cls(
            f"{label} exceeds the {max_bytes}-byte output limit ({len(payload)} bytes)"
        )


def generator_sha256_with_kind(
    path: Path | str,
    *,
    label: str | None = None,
    max_bytes: int = strict_inputs.MAX_PIN_BYTES,
) -> tuple[str | None, str | None]:
    """Read and SHA-256 a generator file strictly via :mod:`strict_inputs`."""
    try:
        coerced = Path(path)
        effective_label = label if label is not None else (coerced.name or "generator")
        raw = strict_inputs.read_regular_file(
            coerced,
            max_bytes=max_bytes,
            label=effective_label,
        )
        return hashlib.sha256(raw).hexdigest(), None
    except strict_inputs.StrictInputError as exc:
        return None, exc.kind
    except (OSError, MemoryError, TypeError, ValueError):
        return None, strict_inputs.KIND_READ_ERROR


def sanitize_terminal_text(text: str) -> str:
    """Escape C0 (< 0x20), DEL (0x7F), C1 (0x80..0x9F), and lone UTF-16 surrogates for safe stderr output."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            out.append(f"\\x{code:02x}")
        elif 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def redact_cli_text(
    text: Any,
    extra_roots: Sequence[Path | str | None] | None = (),
) -> str:
    """Redact host paths (including ``extra_roots``) and escape terminal control chars."""
    raw_text = text if isinstance(text, str) else str(text)
    roots: tuple[Path | str | None, ...]
    if extra_roots is None:
        roots = ()
    elif isinstance(extra_roots, (str, os.PathLike)):
        roots = (extra_roots,)
    else:
        roots = tuple(extra_roots)
    first = _redact_host_paths_core(raw_text, *roots, include_bare_win=False)
    sanitized = sanitize_terminal_text(first)
    return sanitize_terminal_text(redact_host_paths(sanitized, *roots))


def contains_float(obj: Any) -> bool:
    """Iteratively return True if ``obj`` contains any ``float`` in dicts, lists, or tuples."""
    stack: list[Any] = [obj]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if isinstance(cur, float):
            return True
        if isinstance(cur, dict):
            obj_id = id(cur)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            obj_id = id(cur)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            stack.extend(cur)
    return False


class RedactingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass redacting host paths (and control chars) from CLI usage errors.

    Overrides :meth:`add_subparsers` so subcommand parsers automatically inherit
    ``redact_roots`` and ``sanitize_terminal`` across Python 3.9-3.13 without
    requiring callers to pass ``parser_class`` manually.
    """

    def __init__(
        self,
        *args: Any,
        redact_roots: Sequence[Path | str | None] = (),
        sanitize_terminal: bool = True,
        **kwargs: Any,
    ) -> None:
        if isinstance(redact_roots, (str, os.PathLike)):
            self._redact_roots: tuple[Path | str | None, ...] = (redact_roots,)
        else:
            self._redact_roots = tuple(redact_roots)
        self._sanitize_terminal: bool = bool(sanitize_terminal)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        if self._sanitize_terminal:
            usage = "\n".join(
                redact_cli_text(line, extra_roots=self._redact_roots)
                for line in self.format_usage().split("\n")
            )
            prog = redact_cli_text(self.prog, extra_roots=self._redact_roots)
            cleaned = redact_cli_text(message, extra_roots=self._redact_roots)
        else:
            usage = redact_host_paths(self.format_usage(), *self._redact_roots)
            prog = redact_host_paths(self.prog, *self._redact_roots)
            cleaned = redact_host_paths(message, *self._redact_roots)
        self._print_message(usage, sys.stderr)
        self.exit(2, f"{prog}: error: {cleaned}\n")

    def add_subparsers(self, **kwargs: Any) -> Any:
        if kwargs.get("parser_class") is None:
            roots = self._redact_roots
            sanitize = self._sanitize_terminal
            base_cls = getattr(type(self), "_subparser_base", type(self))

            class _BoundSubparser(base_cls):  # type: ignore[valid-type,misc]
                _subparser_base = base_cls

                def __init__(self, *sp_args: Any, **sp_kwargs: Any) -> None:
                    sp_kwargs.setdefault("redact_roots", roots)
                    sp_kwargs.setdefault("sanitize_terminal", sanitize)
                    super().__init__(*sp_args, **sp_kwargs)

            kwargs["parser_class"] = _BoundSubparser
        return super().add_subparsers(**kwargs)
