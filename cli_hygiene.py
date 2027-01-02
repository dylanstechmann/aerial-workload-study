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
import functools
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


def _sanitize_privacy_token(raw_tok: Any) -> str:
    """Format and sanitize a single RFC 6901 pointer segment."""
    if type(raw_tok) is int:
        return str(raw_tok)
    raw_key = str(raw_tok)
    key_str = redact_cli_text(raw_key)
    raw_trimmed = raw_key.rstrip(" \t\r\n")
    sanitized_raw = sanitize_terminal_text(raw_key)
    if has_surrogates(raw_key):
        key_str = "<redacted>"
    elif (
        (
            sanitized_raw != raw_key
            and (
                "<host>" in key_str
                or _has_cli_host_path_leak(raw_trimmed + "/")
                or _has_cli_host_path_leak(sanitized_raw.rstrip(" ") + "/")
                or _has_cli_host_path_leak(strip_control_chars(raw_key))
            )
        )
        or _has_cli_host_path_leak(key_str.rstrip(" ") + "/")
        or (
            "<host>" in key_str
            and redact_cli_text(raw_trimmed + "/") != key_str.rstrip(" ") + "/"
        )
    ):
        key_str = "<redacted>"
    if len(key_str) > MAX_ERROR_CHARS:
        key_str = key_str[: MAX_ERROR_CHARS - 3] + "..."
    if _has_cli_host_path_leak(key_str) or has_surrogates(key_str):
        key_str = "<redacted>"
    return _escape_json_pointer_token(key_str)


def _format_privacy_pointer(
    tokens: Sequence[Any], cached_segs: list[str | None]
) -> str:
    """Lazily assemble, memoize per active ancestor, sanitize, and bound an RFC 6901 pointer."""
    segs: list[str] = []
    for idx, raw_tok in enumerate(tokens):
        seg = cached_segs[idx]
        if seg is None:
            seg = _sanitize_privacy_token(raw_tok)
            cached_segs[idx] = seg
        segs.append(seg)

    if not segs:
        return ""
    leaf = segs[-1]
    if len(leaf) > MAX_ERROR_CHARS:
        leaf = leaf[: MAX_ERROR_CHARS - 3] + "..."
    ptr = "/" + "/".join(segs)
    if len(ptr) > MAX_ERROR_CHARS:
        tail = "/.../" + leaf
        prefix_budget = MAX_ERROR_CHARS - len(tail)
        if prefix_budget >= 2:
            ptr = ptr[:prefix_budget].rstrip("/") + tail
        else:
            ptr = "/.../" + leaf
    if (
        _has_cli_host_path_leak(ptr)
        or _has_cli_host_path_leak(ptr.replace("\\", "/"))
        or _has_cli_host_path_leak(repr(ptr))
        or has_surrogates(ptr)
    ):
        safe_leaf = leaf if (not _has_cli_host_path_leak(leaf) and not has_surrogates(leaf)) else "<redacted>"
        candidate = f"/<redacted>/{safe_leaf}"
        if (
            _has_cli_host_path_leak(candidate)
            or _has_cli_host_path_leak(candidate.replace("\\", "/"))
            or _has_cli_host_path_leak(repr(candidate))
        ):
            return "/<redacted>"
        return candidate
    return ptr


def find_forbidden_privacy_keys(obj: Any, *, max_hits: int = 20) -> list[str]:
    """Iteratively scan a JSON-like object for forbidden privacy/coordinate keys.

    Matches string dictionary keys case-insensitively against :data:`FORBIDDEN_PRIVACY_KEYS`
    and returns bounded, host-path-safe RFC 6901 JSON Pointer paths in deterministic
    sorted-key DFS order using O(depth) active-path memory and lazy ancestor-segment
    memoization, stopping once ``max_hits`` matches have been collected.
    """
    if isinstance(max_hits, bool) or not isinstance(max_hits, int) or max_hits < 0:
        raise ValueError(f"max_hits must be a non-negative integer, got {max_hits!r}")
    if max_hits == 0:
        return []
    hits: list[str] = []
    active_tokens: list[Any] = []
    active_segs: list[str | None] = []
    stack: list[tuple[int, Any, Any, bool]] = [(0, None, obj, False)]
    while stack:
        depth, tok, current, is_hit = stack.pop()
        if depth == 0:
            active_tokens.clear()
            active_segs.clear()
        else:
            del active_tokens[depth - 1 :]
            del active_segs[depth - 1 :]
            active_tokens.append(tok)
            active_segs.append(None)
        if is_hit:
            hits.append(_format_privacy_pointer(active_tokens, active_segs))
            if len(hits) >= max_hits:
                return hits
        next_depth = depth + 1
        if isinstance(current, dict):
            items = sorted(current.items(), key=lambda kv: str(kv[0]))
            for key, value in reversed(items):
                hit = isinstance(key, str) and key.lower() in FORBIDDEN_PRIVACY_KEYS
                if hit or isinstance(value, (dict, list)):
                    stack.append((next_depth, key, value, hit))
        elif isinstance(current, list):
            for idx in range(len(current) - 1, -1, -1):
                item = current[idx]
                if isinstance(item, (dict, list)):
                    stack.append((next_depth, idx, item, False))
    return hits

# Single negated character class (exact 42 excluded Unicode scalar values: Python
# \s minus [\x1c-\x1f\x85] == JS \s minus [\ufeff], plus 20 delimiters) so
# CPython compiles each quantifier in these O(1)-stack leak-detection patterns
# to a single REPEAT_ONE loop without backtracking DoS (symmetric with the JS
# mirror _R_HOST_PATS).
# NOTE: These patterns are for leak detection (`find_host_path_leak()`). Callers
# performing host-path redaction (including multi-word Windows usernames, UNC,
# and control-split paths) MUST use `redact_host_paths()` / `redact_cli_text()`
# rather than calling `HOST_PATH_PATTERNS[i].sub()` directly.
_HOST_USER_TOKEN = (
    "[^\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
    r'/\\"' + "'" + r"`,;:()\[\]{}<>?!]+"
)
LABELED_HOST_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("host workspace path", re.compile(r"(?<!/)/+workspace(?![A-Za-z0-9_-])")),
    ("host /home path", re.compile(r"(?<!/)/+home/+" + _HOST_USER_TOKEN)),
    (
        "host Windows user path",
        re.compile(
            r"[A-Za-z]:(?:\\+|/+)"
            + "[Uu][Ss][Ee][Rr][Ss]"
            + r"(?:\\+"
            + _HOST_USER_TOKEN
            + r"|/+"
            + _HOST_USER_TOKEN
            + r"|(?![A-Za-z0-9_-]))"
        ),
    ),
    ("host /Users path", re.compile(r"(?<!/)/+Users/+" + _HOST_USER_TOKEN)),
)

HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    pattern for _, pattern in LABELED_HOST_PATH_PATTERNS
)

# Defensive host-path patterns catching control-split (\t, \x0b, \x0c, \r,
# newline-split before a separator), Python repr() / sanitize_terminal_text() escaped
# (\t, non-printable \x.., \u...., \U........, single-digit octal \0..\7), and UNC
# (single-share, multi-segment, and extended-length) user-root paths.
# Kept separate from LABELED_HOST_PATH_PATTERNS / find_host_path_leak() so the core
# detector uses exclusively O(1)-stack REPEAT_ONE patterns symmetric with the JS
# mirror (_R_HOST_PATS), while redact_host_paths(), finalize_redacted_errors(),
# redact_cli_text(), and RedactingArgumentParser.error() use a bounded-prefix +
# iterative O(n)-time, O(1)-memory scanner (zero unbounded multi-character regex
# quantifiers, zero sre REPEAT stack amplification).
_NON_PRINTABLE_NON_NL_HEX_ESC = r"x(?:0[0-9b-fB-F]|[189a-fA-F][0-9a-fA-F]|7[fF])"
_PY_NON_NL_ESC_AT_RE = re.compile(
    r"\\(?:[abfrtv]|"
    + _NON_PRINTABLE_NON_NL_HEX_ESC
    + r"|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7])"
)
_PY_NL_ESC_AT_RE = re.compile(r"\\(?:n|x0[aA])")
_WIN_BS1_NON_NL_ESC_AT_RE = re.compile(
    r"\\(?:" + _NON_PRINTABLE_NON_NL_HEX_ESC + r"|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})"
)
_WIN_BS1_NL_ESC_AT_RE = re.compile(r"\\x0[aA]")
_ESCAPED_HOST_USER_CHAR = (
    "[^\n \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
    r'/\\"' + "'" + r"`,;:()\[\]{}<>?!]"
)
_PLAIN_USER_RUN_RE = re.compile(_ESCAPED_HOST_USER_CHAR + "+")
_UNC_SEGMENT = _HOST_USER_TOKEN

# Prefix-only matcher: every quantifier is O(1)-stack REPEAT_ONE or bounded {1,4}.
# UNC and drive-letter prefixes precede POSIX /home/ and /Users/ prefixes so full
# server/share and drive prefixes are consumed first.
_CLI_HOST_PREFIX_RE = re.compile(
    r"(?P<unc_bs2>(?<!\\)\\{4,}(?:\?\\{2,}[Uu][Nn][Cc]\\{2,})?(?:"
    + _UNC_SEGMENT
    + r"\\{2,}){1,4}(?:(?:[Uu][Ss][Ee][Rr][Ss]|[Hh][Oo][Mm][Ee])\\{2,}|workspace(?![A-Za-z0-9_-])))"
    + r"|(?P<unc_bs1>(?<!\\)\\{2,}(?:\?\\+[Uu][Nn][Cc]\\+)?(?:"
    + _UNC_SEGMENT
    + r"\\+){1,4}(?:(?:[Uu][Ss][Ee][Rr][Ss]|[Hh][Oo][Mm][Ee])\\+|workspace(?![A-Za-z0-9_-])))"
    + r"|(?P<unc_fs>(?<!/)/{2,}(?:\?/+[Uu][Nn][Cc]/+)?(?:"
    + _UNC_SEGMENT
    + r"/+){1,4}(?:(?:[Uu][Ss][Ee][Rr][Ss]|[Hh][Oo][Mm][Ee])/+|workspace(?![A-Za-z0-9_-])))"
    + r"|(?P<win_bs2>[A-Za-z]:(?:\\{2,}|/+)[Uu][Ss][Ee][Rr][Ss]\\{2,})"
    + r"|(?P<win_bs1>[A-Za-z]:(?:\\+|/+)[Uu][Ss][Ee][Rr][Ss]\\+)"
    + r"|(?P<win_fs>[A-Za-z]:(?:\\+|/+)[Uu][Ss][Ee][Rr][Ss]/+)"
    + r"|(?P<posix>(?<!/)/+(?:home|Users)/+)"
)
_PREFIX_GROUP_MODE: dict[str, str] = {
    "unc_bs2": "win_esc",
    "win_bs2": "win_esc",
    "unc_bs1": "win_bs1",
    "win_bs1": "win_bs1",
    "unc_fs": "win_fs",
    "win_fs": "win_fs",
    "posix": "posix",
}


_PY_TAB_ESC_AT_RE = re.compile(r"\\(?:t|x09)")
_WIN_BS1_TAB_ESC_AT_RE = re.compile(r"\\x09")
_TERM_ESC_AT_RE = re.compile(
    r"\\(?:x(?:[0189a-fA-F][0-9a-fA-F]|7[fF])|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})"
)
_UNC_PREFIX_GROUPS = frozenset(("unc_bs2", "unc_bs1", "unc_fs"))
_BS_PREFIX_GROUPS = frozenset(("unc_bs2", "unc_bs1", "win_bs2", "win_bs1"))
_DOUBLE_BS_PREFIX_GROUPS = frozenset(("unc_bs2", "win_bs2"))


def _scan_cli_user_body(text: str, start: int, mode: str) -> int:
    """Iteratively scan a CLI/UNC/Windows/POSIX username body in O(n) time and O(1) memory."""
    n = len(text)
    if start >= n:
        return -1
    allow_space_only = mode != "posix"
    is_win_bs1 = mode == "win_bs1"
    track_single_bs = mode != "posix"
    plain_match = _PLAIN_USER_RUN_RE.match
    esc_match = (_WIN_BS1_NON_NL_ESC_AT_RE if is_win_bs1 else _PY_NON_NL_ESC_AT_RE).match
    nl_esc_match = (_WIN_BS1_NL_ESC_AT_RE if is_win_bs1 else _PY_NL_ESC_AT_RE).match
    tab_esc_match = (_WIN_BS1_TAB_ESC_AT_RE if is_win_bs1 else _PY_TAB_ESC_AT_RE).match

    def _consume_token(pos: int, track_mixed: bool) -> tuple[int, int]:
        cur_p = pos
        mixed_p = -1
        while cur_p < n:
            if text[cur_p] == "\\":
                em = esc_match(text, cur_p)
                if em is None:
                    break
                if track_mixed and cur_p > pos:
                    mixed_p = cur_p
                cur_p = em.end()
            else:
                pm = plain_match(text, cur_p)
                if pm is None:
                    break
                cur_p = pm.end()
        return cur_p, mixed_p

    def _is_sep(pos: int) -> bool:
        if pos >= n:
            return False
        ch = text[pos]
        if ch == "/":
            return True
        if ch != "\\":
            return False
        return nl_esc_match(text, pos) is None

    t_end, _ = _consume_token(start, False)
    if t_end > start:
        best_bare_end = t_end
        best_sep_end = t_end if _is_sep(t_end) else -1
        pure_esc_nl_only = True
        cur = t_end
    else:
        if text[start] == " ":
            return -1
        p2 = start
        had_raw_nl = False
        had_nl = False
        had_space_after_nl = False
        while p2 < n:
            ch = text[p2]
            if ch == "\n":
                had_raw_nl = True
                had_nl = True
                p2 += 1
            elif ch == "\t" and had_nl:
                had_raw_nl = True
                p2 += 1
            elif ch == "\\":
                em = nl_esc_match(text, p2)
                if em is not None:
                    had_nl = True
                    p2 = em.end()
                elif had_nl:
                    tm = tab_esc_match(text, p2)
                    if tm is None:
                        break
                    p2 = tm.end()
                else:
                    break
            elif ch == " " and had_nl:
                had_space_after_nl = True
                p2 += 1
            else:
                break
        if not had_nl:
            return -1
        pure_esc_nl_only = (not had_raw_nl) and (not had_space_after_nl)
        best_bare_end = p2 if pure_esc_nl_only else -1
        best_sep_end = -1
        cur, mixed_sep = _consume_token(p2, track_single_bs)
        if cur == p2:
            return best_bare_end
        if pure_esc_nl_only:
            best_bare_end = cur
        if mixed_sep > p2:
            best_sep_end = mixed_sep
        if _is_sep(cur) or (track_single_bs and cur < n and text[cur] == "\\"):
            best_sep_end = cur

    while cur < n:
        p1 = cur
        while p1 < n and text[p1] == " ":
            p1 += 1
        had_lead_space = p1 > cur
        p2 = p1
        had_raw_nl = False
        had_nl = False
        had_after_space = False
        while p2 < n:
            ch = text[p2]
            if ch == "\n":
                had_raw_nl = True
                had_nl = True
                p2 += 1
            elif ch == "\t" and had_nl:
                had_raw_nl = True
                p2 += 1
            elif ch == "\\":
                em = nl_esc_match(text, p2)
                if em is not None:
                    if track_single_bs and (had_nl or (allow_space_only and had_lead_space)):
                        best_sep_end = max(best_sep_end, p2)
                    had_nl = True
                    p2 = em.end()
                elif had_nl:
                    tm = tab_esc_match(text, p2)
                    if tm is None:
                        break
                    if track_single_bs:
                        best_sep_end = max(best_sep_end, p2)
                    p2 = tm.end()
                else:
                    break
            elif ch == " " and had_nl:
                had_after_space = True
                p2 += 1
            else:
                break
        if had_nl:
            sep_end = p2
            if had_raw_nl or had_lead_space or had_after_space:
                pure_esc_nl_only = False
        elif allow_space_only and had_lead_space:
            sep_end = p1
            pure_esc_nl_only = False
        else:
            break

        if track_single_bs and sep_end < n and text[sep_end] == "\\":
            best_sep_end = max(best_sep_end, sep_end)

        next_end, next_mixed = _consume_token(sep_end, track_single_bs)
        if next_end == sep_end:
            if pure_esc_nl_only:
                best_bare_end = sep_end
            if had_nl and (_is_sep(sep_end) or (track_single_bs and sep_end < n and text[sep_end] == "\\")):
                best_sep_end = max(best_sep_end, sep_end)
            elif (
                not had_nl
                and allow_space_only
                and sep_end < n
                and text[sep_end] == "\\"
                and nl_esc_match(text, sep_end) is None
            ):
                best_sep_end = max(best_sep_end, sep_end)
            break
        cur = next_end
        if pure_esc_nl_only:
            best_bare_end = cur
        if next_mixed > sep_end:
            best_sep_end = max(best_sep_end, next_mixed)
        if _is_sep(cur) or (track_single_bs and cur < n and text[cur] == "\\"):
            best_sep_end = max(best_sep_end, cur)

    return max(best_sep_end, best_bare_end)


def _match_prefix_body(text: str, match: re.Match[str]) -> tuple[int, int]:
    """Evaluate a matched CLI host-path prefix, adjusting for terminal-escape backslashes."""
    m_start, m_end = match.span()
    if match.group(0)[-1] not in "/\\":
        return m_start, m_end
    group = match.lastgroup or "posix"
    mode = _PREFIX_GROUP_MODE[group]
    scan_start = m_end
    if group in _BS_PREFIX_GROUPS and _TERM_ESC_AT_RE.match(text, scan_start - 1) is not None:
        # Only step back 2->1 backslash (and downgrade to win_bs1) on single-backslash prefixes
        # or mixed forward-slash drive prefixes (where sanitize_terminal_text turns a single
        # trailing backslash + hex/unicode escape into a doubled backslash). Pure double-backslash
        # prefixes (unc_bs2 and backslash-delimited win_bs2) require >=3 trailing backslashes
        # so repr()/json.dumps() usernames starting with x86/u1234/uface stay in win_esc mode.
        if group in _DOUBLE_BS_PREFIX_GROUPS and not (
            group == "win_bs2" and m_start + 2 < m_end and text[m_start + 2] == "/"
        ):
            if scan_start - m_start >= 3 and text[scan_start - 3 : scan_start] == "\\\\\\":
                scan_start -= 1
        elif scan_start - m_start >= 2 and text[scan_start - 2 : scan_start] == "\\\\":
            scan_start -= 1
            if group in _DOUBLE_BS_PREFIX_GROUPS and (
                scan_start - m_start < 2 or text[scan_start - 2 : scan_start] != "\\\\"
            ):
                mode = "win_bs1"
    body_end = _scan_cli_user_body(text, scan_start, mode)
    if body_end > scan_start:
        return m_start, body_end
    return m_start, -1


def _iter_cli_host_path_spans(text: str) -> Any:
    """Yield non-overlapping ``(start, end)`` host-path match spans in O(n) time, O(1) memory."""
    cursor = 0
    n = len(text)
    while cursor < n:
        match = _CLI_HOST_PREFIX_RE.search(text, cursor)
        if match is None:
            return
        m_start, m_end = match.span()
        span_start, span_end = _match_prefix_body(text, match)
        if span_end > span_start:
            yield span_start, span_end
            cursor = span_end
            continue

        # Bounded retry (<= 4 steps) if a greedy UNC prefix over-consumed past an earlier
        # user-root keyword onto a trailing Users/home with no user body.
        group = match.lastgroup or "posix"
        if group in _UNC_PREFIX_GROUPS:
            retry_end = m_end
            matched_retry = False
            for _ in range(4):
                trimmed = retry_end
                while trimmed > m_start and text[trimmed - 1] in "/\\":
                    trimmed -= 1
                limit = trimmed - 1
                if limit <= m_start:
                    break
                shorter = _CLI_HOST_PREFIX_RE.match(text, m_start, limit)
                if shorter is None:
                    break
                s_start, s_end = _match_prefix_body(text, shorter)
                if s_end > s_start:
                    yield s_start, s_end
                    cursor = s_end
                    matched_retry = True
                    break
                retry_end = shorter.end()
            if matched_retry:
                continue
            # Advance only past the leading slash/backslash run so inner prefixes remain scannable.
            lead_sep = text[m_start]
            next_cursor = m_start
            while next_cursor < m_end and text[next_cursor] == lead_sep:
                next_cursor += 1
            cursor = max(next_cursor, m_start + 1)
            continue

        cursor = m_end


def _redact_cli_host_paths(text: str) -> str:
    """Replace all CLI/UNC/control-split/escaped host-path matches with ``<host>`` in O(n) time, O(1) memory."""
    parts: list[str] = []
    last = 0
    for start, end in _iter_cli_host_path_spans(text):
        parts.append(text[last:start])
        parts.append("<host>")
        last = end
    if not parts:
        return text
    parts.append(text[last:])
    return "".join(parts)


def _has_cli_host_path_leak(text: str) -> bool:
    """Return True if ``text`` matches any core or CLI/UNC/control-split host-path pattern."""
    for _ in _iter_cli_host_path_spans(text):
        return True
    return find_host_path_leak(text) is not None


def find_host_path_leak(text: str) -> str | None:
    """Return the first matched host-path leak label, or ``None`` if clean."""
    for label, pattern in LABELED_HOST_PATH_PATTERNS:
        if pattern.search(text):
            return label
    return None


@functools.lru_cache(maxsize=64)
def _compiled_root_patterns(
    root_str: str,
) -> tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...]:
    forms = (root_str.replace("\\", "\\\\"), root_str) if "\\" in root_str else (root_str,)
    compiled: list[tuple[str, re.Pattern[str], re.Pattern[str]]] = []
    for form in forms:
        escaped = re.escape(form)
        sep_re = r"(?:/+|\\+)" if "\\" in form else r"/+"
        compiled.append(
            (
                form,
                re.compile(escaped + sep_re + r'(?=[^\s\'"`,;:()\[\]{}<>\\/])'),
                re.compile(escaped + r"(?![A-Za-z0-9._-])"),
            )
        )
    return tuple(compiled)


def _strip_repo_roots(text: str, *roots: Path | str | None) -> str:
    """Strip absolute repo-root prefixes (longest first) without running host-path patterns."""
    redacted = text
    candidate_roots: list[str] = []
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
            root_str = str(coerced).rstrip("/\\")
            if root_str:
                candidate_roots.append(root_str)

    if not candidate_roots:
        return redacted
    candidate_roots.sort(key=len, reverse=True)
    seen_roots: set[str] = set()
    for root_str in candidate_roots:
        if root_str in seen_roots:
            continue
        seen_roots.add(root_str)
        for form, sep_pat, exact_pat in _compiled_root_patterns(root_str):
            if form not in redacted:
                continue
            redacted = sep_pat.sub("", redacted)
            if form in redacted:
                redacted = exact_pat.sub("<repo>", redacted)
    return redacted


def _apply_host_path_patterns(text: str) -> str:
    """Apply defensive O(1)-memory CLI/UNC/control-split scanner and core host-path patterns."""
    redacted = _redact_cli_host_paths(text)
    for pattern in HOST_PATH_PATTERNS:
        redacted = pattern.sub("<host>", redacted)
    return redacted


def redact_host_paths(text: str, *roots: Path | str | None) -> str:
    """Strip repo-root prefixes (longest first) and redact host paths (including UNC, control-split, and escaped usernames) to ``<host>``.

    ``find_host_path_leak()`` and ``LABELED_HOST_PATH_PATTERNS`` remain strictly
    symmetric with the frozen browser JS mirror, while ``redact_host_paths()``
    defensively applies the iterative CLI scanner first so both direct and
    two-stage CLI error redaction never split control-obfuscated usernames or
    leave UNC user paths exposed.
    """
    return _apply_host_path_patterns(_strip_repo_roots(text, *roots))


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
            raw_leaked = _has_cli_host_path_leak(raw_out)
            safe_out = sanitize_surrogates(raw_out)
            if safe_out != raw_out:
                try:
                    re_out = redactor(safe_out)
                except UnicodeEncodeError:
                    re_out = safe_out
                if roots:
                    re_out = redact_host_paths(re_out, *roots)
                if _has_cli_host_path_leak(re_out):
                    raw_leaked = True
                safe_out = sanitize_surrogates(re_out)
            if raw_leaked or _has_cli_host_path_leak(safe_out):
                return fallback
            return safe_out
        redacted_raw = redact_host_paths(text, *roots)
        safe = sanitize_surrogates(redacted_raw)
        out = redact_host_paths(safe, *roots) if safe != redacted_raw else safe
        if _has_cli_host_path_leak(out):
            return fallback
        return out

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
        if len(post) > max_chars or _has_cli_host_path_leak(post):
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
    stripped = _strip_repo_roots(raw_text, *roots)
    sanitized = sanitize_terminal_text(stripped)
    redacted = (
        redact_host_paths(sanitized, *roots)
        if sanitized != stripped
        else _apply_host_path_patterns(sanitized)
    )
    return sanitize_terminal_text(redacted)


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
        saved_prog = self.prog
        if self._sanitize_terminal:
            prog = redact_cli_text(saved_prog, extra_roots=self._redact_roots)
            cleaned = redact_cli_text(message, extra_roots=self._redact_roots)
            try:
                self.prog = prog
                raw_usage = redact_host_paths(self.format_usage(), *self._redact_roots)
                usage = "\n".join(
                    redact_cli_text(line, extra_roots=self._redact_roots)
                    for line in raw_usage.split("\n")
                )
            finally:
                self.prog = saved_prog
        else:
            prog = redact_host_paths(saved_prog, *self._redact_roots)
            cleaned = redact_host_paths(message, *self._redact_roots)
            try:
                self.prog = prog
                usage = redact_host_paths(self.format_usage(), *self._redact_roots)
            finally:
                self.prog = saved_prog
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
