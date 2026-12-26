#!/usr/bin/env python3
"""Deterministic JS, CSS, and HTML compactors for Offline Audit Explorer v8.

Pure Python standard library leaf module (Python 3.9-3.13 compatible). Imports
only :mod:`re` and has zero dependencies on any repository module.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site approval, staffing decisions, or closure of any
``BG-001..015`` gate.
"""

from __future__ import annotations

import re

__all__ = [
    "compact_base_engine_js",
    "compact_css",
    "compact_html",
    "compact_js",
]


def compact_base_engine_js(code: str) -> str:
    """Compact base audit engine JS while preserving BEGIN_AUDIT_ENGINE & staffingSlaSatisfied signature."""
    marker = "function staffingSlaSatisfied(untriaged, maxWait, slaMaxWait)"
    out = compact_js(code)
    out = out.replace("function staffingSlaSatisfied(untriaged,maxWait,slaMaxWait)", marker)
    return "      // BEGIN_AUDIT_ENGINE\n" + out


_REGEX_PREV_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "else",
        "throw",
        "typeof",
        "void",
        "in",
        "of",
        "new",
        "delete",
        "yield",
        "await",
        "do",
        "instanceof",
    }
)
_REGEX_PREV_PUNCT = frozenset("=(,[!&|?:;{}+-*%^~<>")


def compact_js(source: str) -> str:
    """Deterministically strip JS comments and redundant whitespace outside string/regex literals."""
    code = source
    out: list[str] = []
    i = 0
    n = len(code)
    in_str: str | None = None
    while i < n:
        ch = code[i]
        if in_str is not None:
            if ch in "\r\n":
                raise ValueError("unterminated string literal in compact_js")
            out.append(ch)
            if ch == "\\":
                if i + 1 >= n:
                    raise ValueError("unterminated string literal in compact_js")
                i += 1
                out.append(code[i])
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            end = code.find("\n", i)
            i = n if end == -1 else end
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            end = code.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment in compact_js")
            has_nl = "\n" in code[i + 2 : end]
            i = end + 2
            if out and i < n:
                prev_c = out[-1]
                next_c = code[i]
                if has_nl:
                    if prev_c != "\n" and not (prev_c in "{;," and next_c != "/"):
                        out.append("\n")
                else:
                    prev_w = prev_c.isalnum() or prev_c in "_$"
                    next_w = next_c.isalnum() or next_c in "_$"
                    if (prev_w and next_w) or (prev_c == next_c and prev_c in "+-/"):
                        out.append(" ")
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "`":
            raise ValueError("template literals not supported by compact_js")
        if ch == "/":
            # Detect regex literal from previous emitted non-whitespace char/token.
            j = len(out) - 1
            while j >= 0 and out[j] in " \t\r\n":
                j -= 1
            prev_c = out[j] if j >= 0 else ""
            is_inc_dec = prev_c in "+-" and j >= 1 and out[j - 1] == prev_c
            is_punct = bool(prev_c) and (prev_c in _REGEX_PREV_PUNCT) and not is_inc_dec
            is_kw = False
            if prev_c and (prev_c.isalnum() or prev_c in "_$"):
                k = j
                while k >= 0 and (out[k].isalnum() or out[k] in "_$"):
                    k -= 1
                m = k
                while m >= 0 and out[m] in " \t\r\n":
                    m -= 1
                is_kw = (m < 0 or out[m] != ".") and ("".join(out[k + 1 : j + 1]) in _REGEX_PREV_KEYWORDS)
            if not prev_c or is_punct or is_kw:
                out.append(ch)
                i += 1
                in_cls = False
                closed_regex = False
                while i < n:
                    c2 = code[i]
                    if c2 in "\r\n\u2028\u2029":
                        raise ValueError("unterminated regex literal in compact_js")
                    out.append(c2)
                    if c2 == "\\":
                        if i + 1 >= n or code[i + 1] in "\r\n\u2028\u2029":
                            raise ValueError("unterminated regex literal in compact_js")
                        i += 1
                        out.append(code[i])
                    elif c2 == "[":
                        in_cls = True
                    elif c2 == "]":
                        in_cls = False
                    elif c2 == "/" and not in_cls:
                        closed_regex = True
                        i += 1
                        break
                    i += 1
                if not closed_regex:
                    raise ValueError("unterminated regex literal in compact_js")
                continue
        if ch in " \t\r\n":
            saw_nl = False
            while i < n and code[i] in " \t\r\n":
                if code[i] == "\n":
                    saw_nl = True
                i += 1
            if not out or i >= n:
                continue
            prev_c = out[-1]
            next_c = code[i]
            if saw_nl:
                if prev_c == "\n" or (prev_c in "{;," and next_c != "/"):
                    pass
                else:
                    out.append("\n")
            else:
                prev_w = prev_c.isalnum() or prev_c in "_$"
                next_w = next_c.isalnum() or next_c in "_$"
                if (prev_w and next_w) or (prev_c == next_c and prev_c in "+-/"):
                    out.append(" ")
            continue
        out.append(ch)
        i += 1
    if in_str is not None:
        raise ValueError("unterminated string literal in compact_js")
    return "".join(out)


_CSS_MATH_FUNCS = frozenset(
    {
        "calc",
        "min",
        "max",
        "clamp",
        "abs",
        "sign",
        "round",
        "mod",
        "rem",
        "sin",
        "cos",
        "tan",
        "asin",
        "acos",
        "atan",
        "atan2",
        "pow",
        "sqrt",
        "hypot",
        "log",
        "exp",
        "calc-size",
    }
)
_CSS_WS_CHARS = " \t\r\n\f"
_CSS_HEX_DIGITS = "0123456789abcdefABCDEF"


def _is_css_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in "-_" or ord(ch) >= 0x80


def _scan_css_escape(css: str, start: int) -> int:
    """Return end index of a CSS backslash escape beginning at ``start``."""
    n = len(css)
    if start + 1 >= n:
        return start + 1
    nxt = css[start + 1]
    if nxt in _CSS_HEX_DIGITS:
        j = start + 1
        limit = min(n, start + 7)
        while j < limit and css[j] in _CSS_HEX_DIGITS:
            j += 1
        if j < n and css[j] in _CSS_WS_CHARS:
            if css[j] == "\r" and j + 1 < n and css[j + 1] == "\n":
                j += 2
            else:
                j += 1
        return j
    if nxt == "\r" and start + 2 < n and css[start + 2] == "\n":
        return start + 3
    return start + 2


def _scan_css_unquoted_url(css: str, start: int) -> tuple[str, int] | None:
    """If ``css[start:]`` begins an unquoted ``url(...)``, return ``(token, end)``."""
    n = len(css)
    if css[start : start + 4].lower() != "url(":
        return None
    j = start + 4
    while j < n and css[j] in _CSS_WS_CHARS:
        j += 1
    if j < n and css[j] in ('"', "'"):
        return None
    body_parts: list[str] = []
    while j < n:
        c2 = css[j]
        if c2 == ")":
            return css[start : start + 4] + "".join(body_parts) + ")", j + 1
        if c2 in ('"', "'", "("):
            raise ValueError("invalid character in unquoted url() in compact_css")
        if c2 in _CSS_WS_CHARS:
            while j < n and css[j] in _CSS_WS_CHARS:
                j += 1
            if j < n and css[j] == ")":
                return css[start : start + 4] + "".join(body_parts) + ")", j + 1
            raise ValueError("invalid unquoted url() in compact_css")
        if c2 == "\\":
            if j + 1 >= n or css[j + 1] in "\r\n\f":
                raise ValueError("unterminated escape in unquoted url() in compact_css")
            esc_end = _scan_css_escape(css, j)
            body_parts.append(css[j:esc_end])
            j = esc_end
            continue
        body_parts.append(c2)
        j += 1
    raise ValueError("unterminated url() in compact_css")


def _is_bare_hex_escape(tok: tuple[str, str]) -> bool:
    """Return True if ``tok`` is a CSS hex escape without an already-consumed trailing space."""
    return (
        tok[0] == "ESC"
        and len(tok[1]) >= 2
        and tok[1][1] in _CSS_HEX_DIGITS
        and tok[1][-1] not in _CSS_WS_CHARS
    )


def _css_comment_needs_space(
    prev: tuple[str, str],
    nxt: tuple[str, str],
    nxt2: tuple[str, str] | None = None,
) -> bool:
    """Return True if dropping a CSS comment between ``prev`` and ``nxt`` would fuse tokens."""
    pk, pv = prev
    nk, nv = nxt
    prev_word = pk in ("ESC", "URL") or (pk == "CH" and (_is_css_ident_char(pv) or pv == "%"))
    nxt_word = nk in ("ESC", "URL") or (nk == "CH" and (_is_css_ident_char(nv) or nv == "%"))
    if prev_word and nxt_word:
        return True
    if (pk == "ESC" or (pk == "CH" and _is_css_ident_char(pv))) and nk == "CH" and nv == "(":
        return True
    if pk == "CH" and pv in "#@" and (nk in ("ESC", "URL") or (nk == "CH" and _is_css_ident_char(nv))):
        return True
    if pk == "CH" and nk == "CH":
        nxt_dot_digit = (
            nv == "." and nxt2 is not None and nxt2[0] == "CH" and nxt2[1].isdigit()
        )
        if pv.isdigit() and nxt_dot_digit:
            return True
        if pv == "." and nv.isdigit():
            return True
        if pv == "/" and nv == "*":
            return True
        if pv == "<" and nv == "!":
            return True
        if pv == "-" and (nv == ">" or nxt_dot_digit):
            return True
        if pv == "+" and (nv.isdigit() or nv == "+" or nxt_dot_digit):
            return True
        if pv in "eE" and nv == "+":
            return True
        if pv in "~^$*|" and nv == "=":
            return True
        if pv == "|" and nv == "|":
            return True
    return False


def _inspect_css_stmt(toks: list[tuple[str, str]], start: int) -> tuple[bool, bool]:
    """Return ``(is_declaration, is_custom_property)`` for a statement inside ``{ ... }``."""
    n = len(toks)
    k = start
    while k < n and toks[k][0] in ("WS", "CMT"):
        k += 1
    is_custom = k + 1 < n and toks[k] == ("CH", "-") and toks[k + 1] == ("CH", "-")
    p_d = 0
    b_d = 0
    saw_colon = False
    while k < n:
        tk, tv = toks[k]
        if tk == "CH":
            if tv == "(":
                p_d += 1
            elif tv == ")" and p_d > 0:
                p_d -= 1
            elif tv == "[":
                b_d += 1
            elif tv == "]" and b_d > 0:
                b_d -= 1
            elif p_d == 0 and b_d == 0:
                if tv == "{":
                    return False, False
                if tv in (";", "}"):
                    return saw_colon, (saw_colon and is_custom)
                if tv == ":":
                    saw_colon = True
        k += 1
    return saw_colon, (saw_colon and is_custom)


def compact_css(css: str) -> str:
    """Deterministically strip CSS comments and redundant whitespace safely.

    Preserves quoted strings, unquoted ``url(...)`` tokens, hex/character
    escapes, CSS Values 4 math-function and declaration-value ``+`` spacing,
    custom-property whitespace toggles (``--flag: ;``), ``@media`` /
    ``@supports`` keyword spacing before ``(``, negative-sign spacing, and
    descendant pseudo-class spacing before ``:``, while dropping comments
    without fabricating descendant combinators. Raises :class:`ValueError` on
    unterminated strings, comments, or malformed unquoted ``url(...)`` tokens.
    """
    if not isinstance(css, str):
        raise TypeError("compact_css expects a str")
    toks: list[tuple[str, str]] = []
    i = 0
    n = len(css)
    while i < n:
        ch = css[i]
        if ch in ('"', "'"):
            quote = ch
            j = i + 1
            closed = False
            while j < n:
                c2 = css[j]
                if c2 in "\r\n\f":
                    raise ValueError("unterminated string literal in compact_css")
                if c2 == "\\":
                    if j + 1 >= n:
                        raise ValueError("unterminated string literal in compact_css")
                    if css[j + 1] == "\r" and j + 2 < n and css[j + 2] == "\n":
                        j += 3
                    else:
                        j += 2
                    continue
                if c2 == quote:
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                raise ValueError("unterminated string literal in compact_css")
            toks.append(("STR", css[i:j]))
            i = j
            continue
        if ch == "/" and i + 1 < n and css[i + 1] == "*":
            end = css.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated comment in compact_css")
            if toks and toks[-1][0] not in ("WS", "CMT"):
                toks.append(("CMT", ""))
            i = end + 2
            continue
        if ch in _CSS_WS_CHARS:
            while i < n and css[i] in _CSS_WS_CHARS:
                i += 1
            if toks and toks[-1][0] == "CMT":
                toks.pop()
            if not toks or toks[-1][0] != "WS":
                toks.append(("WS", " "))
            continue
        if ch == "\\":
            end = _scan_css_escape(css, i)
            toks.append(("ESC", css[i:end]))
            i = end
            continue
        if ch in ("u", "U"):
            prev_tok = toks[-1] if toks else None
            can_start_url = prev_tok is None or (
                prev_tok[0] != "ESC"
                and not (
                    prev_tok[0] == "CH"
                    and (_is_css_ident_char(prev_tok[1]) or prev_tok[1] in ".#@")
                )
            )
            if can_start_url:
                url_res = _scan_css_unquoted_url(css, i)
                if url_res is not None:
                    toks.append(("URL", url_res[0]))
                    i = url_res[1]
                    continue
        toks.append(("CH", ch))
        i += 1

    while toks and toks[0][0] in ("WS", "CMT"):
        toks.pop(0)
    while toks and toks[-1][0] in ("WS", "CMT"):
        toks.pop()

    # Drop redundant trailing semicolons immediately before '}' outside parens.
    filtered: list[tuple[str, str]] = []
    p_depth = 0
    t_len = len(toks)
    idx = 0
    while idx < t_len:
        tok = toks[idx]
        if tok == ("CH", "("):
            p_depth += 1
        elif tok == ("CH", ")") and p_depth > 0:
            p_depth -= 1
        elif tok == ("CH", ";") and p_depth == 0:
            k = idx + 1
            while k < t_len and (toks[k][0] in ("WS", "CMT") or toks[k] == ("CH", ";")):
                k += 1
            if k < t_len and toks[k] == ("CH", "}"):
                idx = k
                continue
        if tok[0] == "WS":
            if filtered and filtered[-1][0] == "CMT":
                filtered.pop()
            if filtered and filtered[-1][0] == "WS":
                idx += 1
                continue
        elif tok[0] == "CMT":
            if not filtered or filtered[-1][0] in ("WS", "CMT"):
                idx += 1
                continue
        filtered.append(tok)
        idx += 1

    out: list[tuple[str, str]] = []
    paren_stack: list[bool] = []
    bracket_depth = 0
    brace_depth = 0
    stmt_is_decl = False
    stmt_is_custom_prop = False
    in_decl_value = False
    f_len = len(filtered)
    for idx, tok in enumerate(filtered):
        kind, val = tok
        if kind == "CMT":
            prev = out[-1] if out else None
            nxt = filtered[idx + 1] if idx + 1 < f_len else None
            nxt2 = filtered[idx + 2] if idx + 2 < f_len else None
            if prev is not None and nxt is not None and _css_comment_needs_space(prev, nxt, nxt2):
                out.append(("WS", "  ") if _is_bare_hex_escape(prev) else ("WS", " "))
            continue
        if kind == "WS":
            prev = out[-1] if out else None
            nxt = filtered[idx + 1] if idx + 1 < f_len else None
            if prev is None or nxt is None:
                continue
            pk, pv = prev
            nk, nv = nxt
            if stmt_is_custom_prop and pk == "CH" and pv == ":" and nk == "CH" and nv in ";}":
                out.append(tok)
                continue
            preserve_plus = bool(paren_stack and paren_stack[-1]) or in_decl_value
            if pk == "CH" and (pv in "{};,:>~(" or (pv == "+" and not preserve_plus)):
                continue
            if nk == "CH" and (nv in "{};,>~)" or (nv == "+" and not preserve_plus)):
                continue
            out.append(("WS", "  ") if _is_bare_hex_escape(prev) else tok)
            continue
        if kind == "CH":
            if val == "(":
                if paren_stack and paren_stack[-1]:
                    paren_stack.append(True)
                else:
                    chars: list[str] = []
                    k = len(out) - 1
                    while k >= 0 and out[k][0] == "CH" and (out[k][1].isalnum() or out[k][1] in "-_"):
                        chars.append(out[k][1])
                        k -= 1
                    ident = "".join(reversed(chars)).lower()
                    paren_stack.append(ident in _CSS_MATH_FUNCS or ident.endswith("-calc"))
            elif val == ")" and paren_stack:
                paren_stack.pop()
            elif val == "[":
                bracket_depth += 1
            elif val == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif not paren_stack and bracket_depth == 0:
                if val == "{":
                    brace_depth += 1
                    in_decl_value = False
                    stmt_is_decl, stmt_is_custom_prop = _inspect_css_stmt(filtered, idx + 1)
                elif val == "}":
                    if brace_depth > 0:
                        brace_depth -= 1
                    in_decl_value = False
                    if brace_depth > 0:
                        stmt_is_decl, stmt_is_custom_prop = _inspect_css_stmt(filtered, idx + 1)
                    else:
                        stmt_is_decl, stmt_is_custom_prop = False, False
                elif val == ";":
                    in_decl_value = False
                    if brace_depth > 0:
                        stmt_is_decl, stmt_is_custom_prop = _inspect_css_stmt(filtered, idx + 1)
                    else:
                        stmt_is_decl, stmt_is_custom_prop = False, False
                elif val == ":" and stmt_is_decl and not in_decl_value:
                    in_decl_value = True
        out.append(tok)
    return "".join(v for _, v in out)


_HTML_RAW_TAGS = frozenset({"script", "style", "textarea"})
_HTML_METADATA_PHRASING_TAGS = frozenset({"script", "style"})
_HTML_BLOCK_TAGS = frozenset(
    {
        "html",
        "head",
        "body",
        "meta",
        "title",
        "link",
        "base",
        "header",
        "nav",
        "main",
        "footer",
        "section",
        "article",
        "aside",
        "div",
        "p",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "pre",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "table",
        "caption",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "th",
        "td",
        "colgroup",
        "col",
        "form",
        "fieldset",
        "legend",
        "hr",
        "br",
        "blockquote",
        "figure",
        "figcaption",
        "details",
        "summary",
    }
)
_HTML_RAW_END_RES: dict[str, re.Pattern[str]] = {
    tag: re.compile(r"</" + tag + r"[ \t\r\n\f]*>", re.IGNORECASE)
    for tag in _HTML_RAW_TAGS
}
_HTML_WS_RE = re.compile(r"[ \t\r\n\f]+")
_HTML_WS_CHARS = " \t\r\n\f"


def _scan_html_comment_end(html: str, start: int) -> int:
    """Return end index of an HTML5 comment starting at ``start`` (``<!--``)."""
    n = len(html)
    body = start + 4
    if body < n and html[body] == ">":
        return body + 1
    if body + 1 < n and html[body : body + 2] == "->":
        return body + 2
    end_std = html.find("-->", body)
    end_bang = html.find("--!>", body)
    if end_std == -1 and end_bang == -1:
        raise ValueError("unterminated HTML comment in compact_html")
    if end_std != -1 and (end_bang == -1 or end_std < end_bang):
        return end_std + 3
    return end_bang + 4


def _scan_html_tag_end(html: str, start: int) -> int:
    """Return index immediately past ``>`` closing a tag starting at ``start``."""
    n = len(html)
    j = start + 1
    quote: str | None = None
    while j < n:
        ch = html[j]
        if quote is not None:
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == ">":
            return j + 1
        j += 1
    raise ValueError("unterminated HTML tag in compact_html")


def _parse_html_tag_head(raw_tag: str) -> tuple[bool, str]:
    """Return ``(is_close, lower_tag_name)`` for a ``<...>`` tag."""
    inner = raw_tag[1:-1]
    is_close = inner.startswith("/")
    k = 1 if is_close else 0
    start = k
    while k < len(inner) and (inner[k].isalnum() or inner[k] in "-:"):
        k += 1
    tag_name = inner[start:k].lower()
    return is_close, tag_name


def _compact_html_tag(raw_tag: str) -> str:
    """Collapse redundant whitespace inside an HTML tag outside quoted attribute values."""
    out: list[str] = []
    i = 0
    n = len(raw_tag)
    quote: str | None = None
    # 0 = tag/attr name or after quoted value, 1 = saw '=', 2 = inside unquoted value.
    attr_state = 0
    while i < n:
        ch = raw_tag[i]
        if quote is not None:
            out.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            attr_state = 0
            out.append(ch)
            i += 1
            continue
        if ch in _HTML_WS_CHARS:
            while i < n and raw_tag[i] in _HTML_WS_CHARS:
                i += 1
            if i >= n:
                break
            nxt = raw_tag[i]
            if nxt == ">":
                attr_state = 0
                continue
            if nxt == "/" and i + 1 < n and raw_tag[i + 1] == ">":
                if attr_state == 0:
                    continue
                attr_state = 0
                out.append(" ")
                continue
            if attr_state == 2:
                attr_state = 0
            if out and out[-1] != "<" and not (len(out) == 2 and out[0] == "<" and out[1] == "/"):
                out.append(" ")
            continue
        if ch == "=":
            attr_state = 1
        elif attr_state == 1:
            attr_state = 2
        out.append(ch)
        i += 1
    return "".join(out)


def _is_html_markup_start(html: str, pos: int) -> bool:
    """Return True if ``html[pos] == '<'`` begins an HTML tag, comment, or declaration."""
    n = len(html)
    if pos + 1 >= n:
        return False
    c1 = html[pos + 1]
    if c1.isalpha() or c1 == "!":
        return True
    if c1 == "/" and pos + 2 < n and html[pos + 2].isalpha():
        return True
    return False


def compact_html(html: str) -> str:
    """Deterministically compact HTML whitespace while preserving raw/inline semantics.

    Leaves ``<pre>``, ``<textarea>``, ``<code>``, ``<script>``, and ``<style>``
    inner content 100% verbatim (handling mixed-case tags, attributes with
    quoted ``>`` or unquoted trailing ``/``, and nested ``<pre>``/``<code>``
    safely), preserves quoted attribute values verbatim, strips non-conditional
    HTML5 comments, collapses inter-block-tag whitespace, and preserves a
    single space between adjacent inline/phrasing nodes so inline text never
    visually concatenates. Raises :class:`ValueError` on unterminated tags,
    comments, raw elements, ``<pre>``, or ``<code>``.
    """
    if not isinstance(html, str):
        raise TypeError("compact_html expects a str")
    toks: list[tuple[str, str, str, bool]] = []
    raw_tag: str | None = None
    pre_depth = 0
    code_depth = 0
    i = 0
    n = len(html)

    def emit_ws() -> None:
        if not toks or toks[-1][0] != "WS":
            toks.append(("WS", "", " ", False))

    while i < n:
        if raw_tag is not None:
            end_m = _HTML_RAW_END_RES[raw_tag].search(html, i)
            if end_m is None:
                raise ValueError(f"unterminated <{raw_tag}> in compact_html")
            if end_m.start() > i:
                toks.append(("RAW", "", html[i : end_m.start()], False))
            toks.append(("TAG", raw_tag, _compact_html_tag(end_m.group(0)), True))
            i = end_m.end()
            raw_tag = None
            continue

        if pre_depth > 0 or code_depth > 0:
            lt = html.find("<", i)
            if lt == -1:
                toks.append(("RAW", "", html[i:], False))
                break
            if lt > i:
                toks.append(("RAW", "", html[i:lt], False))
                i = lt
                continue
            if html.startswith("<!--", i):
                end = _scan_html_comment_end(html, i)
                toks.append(("RAW", "", html[i:end], False))
                i = end
                continue
            if _is_html_markup_start(html, i) and not html.startswith("<!", i):
                end = _scan_html_tag_end(html, i)
                chunk = html[i:end]
                is_close, tname = _parse_html_tag_head(chunk)
                if not is_close:
                    if tname == "pre":
                        pre_depth += 1
                    elif tname == "code":
                        code_depth += 1
                    toks.append(("RAW", "", chunk, False))
                elif is_close and tname == "pre" and pre_depth > 0:
                    pre_depth -= 1
                    if pre_depth == 0 and code_depth == 0:
                        toks.append(("TAG", "pre", _compact_html_tag(chunk), True))
                    else:
                        toks.append(("RAW", "", chunk, False))
                elif is_close and tname == "code" and code_depth > 0:
                    code_depth -= 1
                    if pre_depth == 0 and code_depth == 0:
                        toks.append(("TAG", "code", _compact_html_tag(chunk), True))
                    else:
                        toks.append(("RAW", "", chunk, False))
                else:
                    toks.append(("RAW", "", chunk, False))
                i = end
                continue
            toks.append(("RAW", "", "<", False))
            i += 1
            continue

        if html[i] == "<":
            if html.startswith("<!--", i):
                end = _scan_html_comment_end(html, i)
                comment = html[i:end]
                if comment[:7].lower() == "<!--[if":
                    toks.append(("RAW", "", comment, False))
                i = end
                continue
            if html.startswith("<!", i):
                end = _scan_html_tag_end(html, i)
                toks.append(("DECL", "", _compact_html_tag(html[i:end]), False))
                i = end
                continue
            if _is_html_markup_start(html, i):
                end = _scan_html_tag_end(html, i)
                chunk = html[i:end]
                compact_chunk = _compact_html_tag(chunk)
                is_close, tname = _parse_html_tag_head(chunk)
                toks.append(("TAG", tname, compact_chunk, is_close))
                if not is_close:
                    if tname in _HTML_RAW_TAGS:
                        raw_tag = tname
                    elif tname == "pre":
                        pre_depth = 1
                    elif tname == "code":
                        code_depth = 1
                i = end
                continue

        # Collect plain text until the next markup start.
        start = i
        i += 1
        while i < n:
            if html[i] == "<" and _is_html_markup_start(html, i):
                break
            i += 1
        text = html[start:i]
        stripped = text.strip(_HTML_WS_CHARS)
        if not stripped:
            emit_ws()
        else:
            if text[0] in _HTML_WS_CHARS:
                emit_ws()
            toks.append(("TEXT", "", _HTML_WS_RE.sub(" ", stripped), False))
            if text[-1] in _HTML_WS_CHARS:
                emit_ws()

    if raw_tag is not None:
        raise ValueError(f"unterminated <{raw_tag}> in compact_html")
    if pre_depth > 0:
        raise ValueError("unterminated <pre> in compact_html")
    if code_depth > 0:
        raise ValueError("unterminated <code> in compact_html")

    out: list[str] = []
    t_len = len(toks)
    for idx, tok in enumerate(toks):
        if tok[0] != "WS":
            out.append(tok[2])
            continue
        if idx == 0 or idx + 1 >= t_len:
            continue
        prev = toks[idx - 1]
        nxt = toks[idx + 1]
        prev_block = prev[0] == "DECL" or (prev[0] == "TAG" and prev[1] in _HTML_BLOCK_TAGS)
        nxt_block = nxt[0] == "DECL" or (nxt[0] == "TAG" and nxt[1] in _HTML_BLOCK_TAGS)
        if prev_block or nxt_block:
            continue
        prev_meta = prev[0] == "TAG" and prev[1] in _HTML_METADATA_PHRASING_TAGS
        nxt_meta = nxt[0] == "TAG" and nxt[1] in _HTML_METADATA_PHRASING_TAGS
        if prev_meta and nxt_meta:
            continue
        out.append(" ")
    return "".join(out)
