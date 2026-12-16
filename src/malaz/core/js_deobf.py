"""Bounded static JavaScript deobfuscation for scripts, PDF JS, and HTML/SVG.

Decodes common string-hiding primitives WITHOUT executing anything:
``\\xNN`` / ``\\uNNNN`` / ES6 ``\\u{NNNN}`` escapes, ``unescape('%XX')``,
``String.fromCharCode``, array joins (incl. ``.reverse().join(...)``),
single-level string lookup tables, literal concatenation, and static
``atob('...')`` / ``window.atob('...')``.

All scanners are linear O(N) with hard input, expansion, table, and pass
budgets (Spec 016 / DET-003).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote as _url_unquote

from .binary_iocs import is_external_non_benign_http_url
from .eml_parser import classify_url
from .script_deobf import (
    MAX_B64_DECODED_BYTES,
    MAX_CHAR_ITEMS,
    MAX_DEOBF_PASSES,
    MAX_JS_ARRAY_ITEMS,
    MAX_JS_ITEM_CHARS,
    MAX_JS_TABLES,
    MAX_TOTAL_DECODED_CHARS,
    REASON_B64_LIMIT,
    REASON_INPUT_LIMIT,
    REASON_OUTPUT_LIMIT,
    REASON_PASS_LIMIT,
    REASON_PS_LIMIT,
    REASON_TABLE_LIMIT,
    DeobfBudget,
    ScriptDeobfResult,
    decode_b64_bounded,
    decode_text_bytes,
)

# Backwards-compatible legacy constants (kept for existing callers/tests)
MAX_INPUT = 512 * 1024
MAX_PASSES = MAX_DEOBF_PASSES
MAX_FROMCHARCODE_ARGS = MAX_CHAR_ITEMS

_HEX_ESCAPE = re.compile(r"(?<!\\)\\x([0-9a-fA-F]{2})")
_UNICODE_ESCAPE = re.compile(r"(?<!\\)\\u([0-9a-fA-F]{4})")
_UNICODE_ES6_ESCAPE = re.compile(r"(?<!\\)\\u\{([0-9a-fA-F]{1,6})\}")
_FROM_CHAR_CODE = re.compile(
    r"String\s*\.\s*fromCharCode\s*"
    r"(?:\.\s*apply\s*\(\s*(?:null|undefined|String|this|\{\})\s*,\s*\[([^\[\]]*)\]\s*\)"
    r"|\(\s*(?:\.\.\.\s*\[([^\[\]]*)\]|([^()]*))\))",
    re.IGNORECASE,
)
_CONCAT = re.compile(
    r"(['\"])([^'\"\\]*)\1\s*\+\s*(['\"])([^'\"\\]*)\3"
)
_PERCENT_U = re.compile(r"%u([0-9a-fA-F]{4})")
_PERCENT = re.compile(r"%([0-9a-fA-F]{2})")
# UTF-16 surrogate pairs as produced by fromCharCode/%uXXXX, and lone surrogates.
_SURROGATE_PAIR = re.compile("[\ud800-\udbff][\udc00-\udfff]")
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")

_JS_TABLE_DECL_RE = re.compile(
    r"\b(?:var|let|const)[ \t]+([A-Za-z_$][A-Za-z0-9_$]{0,63})[ \t]*=[ \t]*\["
)
_JS_TABLE_INDEX_RE = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]{0,63})[ \t]*\[[ \t]*(0x[0-9a-fA-F]{1,6}|\d{1,6})[ \t]*\]"
)

# Execution / DOM sinks that qualify static atob() as high-confidence (Spec 016 §3.2)
_JS_ATOB_SINKS = (
    "eval(",
    "new function",
    "<script",
    "activexobject",
    "wscript",
    "document.write",
    "document.createelement",
    "location.href",
    "powershell",
    "cmd.exe",
)


def _percent_decode(value: str) -> str:
    value = _PERCENT_U.sub(lambda match: chr(int(match.group(1), 16)), value)
    return _PERCENT.sub(lambda match: chr(int(match.group(1), 16)), value)


def _skip_space(text: str, pos: int) -> int:
    while pos < len(text) and text[pos].isspace():
        pos += 1
    return pos


_PERCENT_HIGH_SIGNAL_MARKERS = (
    "<script",
    "<form",
    "<input",
    "<iframe",
    "<meta",
    "<object",
    "http://",
    "https://",
    "eval(",
    "document.write",
    "activexobject",
    "wscript",
    "location",
)
_PERCENT_CALL_NAMES = ("decodeURIComponent", "decodeURI", "unescape")


def _decode_percent_calls(
    text: str, *, budget: DeobfBudget | None = None
) -> tuple[str, bool, bool, bool, bool]:
    """Decode ``unescape(...)``, ``decodeURIComponent(...)``, and ``decodeURI(...)`` in O(N).

    Returns ``(decoded_text, unescape_changed, uri_changed, uri_high_conf, limit_hit)``.
    Guards against oversized literals before calling ``unquote`` and tracks
    unclosed quote positions to prevent O(N^2) rescanning.
    """
    if (
        "unescape" not in text
        and "decodeURIComponent" not in text
        and "decodeURI" not in text
    ):
        return text, False, False, False, False

    out: list[str] = []
    pos = 0
    end = len(text)
    exhausted: dict[str, int] = {}
    unescape_changed = False
    uri_changed = False
    uri_high_conf = False
    limit_hit = False
    max_literal = (
        budget.remaining_extra() if budget is not None else MAX_TOTAL_DECODED_CHARS
    )
    decoded_budget_left = max(0, max_literal)

    # Cache next occurrence per name so absent names never rescan to EOF (O(N) guarantee).
    next_hit: dict[str, int] = {fname: text.find(fname, 0) for fname in _PERCENT_CALL_NAMES}

    while pos < end:
        best_start = -1
        best_name = ""
        for fname in _PERCENT_CALL_NAMES:
            idx = next_hit[fname]
            if idx != -1 and idx < pos:
                idx = text.find(fname, pos)
                next_hit[fname] = idx
            if idx >= 0 and (best_start < 0 or idx < best_start):
                best_start = idx
                best_name = fname
        if best_start < 0:
            out.append(text[pos:])
            break
        # Require identifier boundary on the left so foo_unescape() is skipped.
        if best_start > 0 and (
            text[best_start - 1].isalnum() or text[best_start - 1] in ("_", "$")
        ):
            out.append(text[pos : best_start + len(best_name)])
            pos = best_start + len(best_name)
            continue
        open_paren = _skip_space(text, best_start + len(best_name))
        if open_paren >= end or text[open_paren] != "(":
            out.append(text[pos:open_paren])
            pos = open_paren
            continue
        quote_at = _skip_space(text, open_paren + 1)
        if quote_at >= end or text[quote_at] not in "'\"`":
            out.append(text[pos:quote_at])
            pos = quote_at
            continue
        quote = text[quote_at]
        search = quote_at + 1
        if search >= exhausted.get(quote, end + 1):
            out.append(text[pos:search])
            pos = search
            continue
        close = text.find(quote, search)
        if close < 0:
            exhausted[quote] = search
            out.append(text[pos:search])
            pos = search
            continue
        after = _skip_space(text, close + 1)
        if after < end and text[after] == ")":
            lit_len = close - search
            if lit_len > decoded_budget_left and lit_len > 0:
                limit_hit = True
                out.append(text[pos:])
                break
            raw_lit = text[search:close]
            if best_name == "unescape":
                decoded = _percent_decode(raw_lit)
                unescape_changed = True
            else:
                decoded = _url_unquote(raw_lit)
                uri_changed = True
                if not uri_high_conf and raw_lit.count("%") >= 16:
                    low_dec = decoded.lower()
                    if any(m in low_dec for m in _PERCENT_HIGH_SIGNAL_MARKERS):
                        uri_high_conf = True
            decoded_budget_left = max(0, decoded_budget_left - len(decoded))
            out.append(text[pos:best_start])
            out.append(decoded)
            pos = after + 1
            continue
        out.append(text[pos : quote_at + 1])
        pos = quote_at + 1

    if not (unescape_changed or uri_changed):
        return text, False, False, False, limit_hit
    return "".join(out), unescape_changed, uri_changed, uri_high_conf, limit_hit


def _decode_unescape_calls(text: str) -> str:
    """Backwards-compatible wrapper decoding ``unescape/decodeURI*`` calls."""
    return _decode_percent_calls(text)[0]


def _normalise_surrogates(text: str) -> str:
    """Combine UTF-16 surrogate pairs and replace lone surrogates with U+FFFD."""

    def _combine(match: re.Match) -> str:
        high, low = match.group(0)
        return chr(0x10000 + ((ord(high) - 0xD800) << 10) + (ord(low) - 0xDC00))

    return _LONE_SURROGATE.sub("\ufffd", _SURROGATE_PAIR.sub(_combine, text))


def _decode_es6_unicode(text: str) -> tuple[str, bool]:
    if "\\u{" not in text:
        return text, False
    changed = False

    def _repl(match: re.Match) -> str:
        nonlocal changed
        cp = int(match.group(1), 16)
        if 0 <= cp <= 0x10FFFF:
            changed = True
            return chr(cp)
        return match.group(0)

    out = _UNICODE_ES6_ESCAPE.sub(_repl, text)
    return out, changed


def _decode_from_char_code(text: str) -> tuple[str, bool, bool]:
    """Decode ``String.fromCharCode(...)`` with ``MAX_CHAR_ITEMS`` cap."""
    if "fromcharcode" not in text.lower():
        return text, False, False
    changed = False
    limit_hit = False

    def _repl(match: re.Match) -> str:
        nonlocal changed, limit_hit
        raw_inner = match.group(1) if match.group(1) is not None else (
            match.group(2) if match.group(2) is not None else (match.group(3) or "")
        )
        raw_parts = raw_inner.split(",")
        if len(raw_parts) > MAX_CHAR_ITEMS:
            limit_hit = True
            raw_parts = raw_parts[:MAX_CHAR_ITEMS]
        chars: list[str] = []
        for part in raw_parts:
            tok = part.strip()
            if not tok:
                continue
            try:
                code = int(tok, 0)
            except ValueError:
                continue
            if 0 <= code <= 0x10FFFF:
                chars.append(chr(code))
        if not chars:
            return match.group(0)
        changed = True
        return "".join(chars)

    out = _FROM_CHAR_CODE.sub(_repl, text)
    return out, changed, limit_hit


def _read_js_quoted_literal(text: str, start: int) -> tuple[str, int] | None:
    """Read one single- or double-quoted JS string literal linearly."""
    n = len(text)
    if start >= n or text[start] not in ("'", '"'):
        return None
    q = text[start]
    i = start + 1
    buf: list[str] = []
    while i < n:
        c = text[i]
        if c == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "n":
                buf.append("\n")
            elif nxt == "r":
                buf.append("\r")
            elif nxt == "t":
                buf.append("\t")
            else:
                buf.append(nxt)
            i += 2
            continue
        if c == q:
            return "".join(buf), i + 1
        if c in ("\r", "\n"):
            return None
        buf.append(c)
        i += 1
    return None


def _parse_js_string_array_inner(
    inner: str, *, max_items: int, max_item_chars: int = MAX_JS_ITEM_CHARS
) -> tuple[list[str] | None, bool]:
    """Parse comma-separated JS string literals linearly.

    Returns ``(items_or_none, limit_hit)``.
    """
    items: list[str] = []
    i = 0
    n = len(inner)
    expect_item = True
    while i < n:
        while i < n and inner[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        if not expect_item:
            if inner[i] == ",":
                expect_item = True
                i += 1
                continue
            return None, False
        lit = _read_js_quoted_literal(inner, i)
        if lit is None:
            return None, False
        val, end = lit
        if len(val) > max_item_chars:
            return None, True
        items.append(val)
        if len(items) > max_items:
            return None, True
        i = end
        expect_item = False
    if not items:
        return None, False
    return items, False


def merge_js_array_joins(
    text: str,
    *,
    max_items: int = MAX_JS_ARRAY_ITEMS,
    max_output: int = MAX_TOTAL_DECODED_CHARS,
) -> tuple[str, bool, bool]:
    """Linear O(N) resolver for JS ``['a','b'].join('')`` & ``.reverse().join('')``.

    Returns ``(merged_text, changed, limit_hit)`` (Spec 016 §3.2).
    """
    marker = ".join("
    if marker not in text:
        return text, False, False

    out: list[str] = []
    out_len = 0
    pos = 0
    n = len(text)
    changed = False
    limit_hit = False

    while pos < n:
        idx = text.find(marker, pos)
        if idx == -1:
            tail = text[pos:]
            if out_len + len(tail) > max_output:
                limit_hit = True
                out.append(tail[: max(0, max_output - out_len)])
            else:
                out.append(tail)
            break

        # Parse separator inside .join(...)
        j = idx + len(marker)
        while j < n and text[j] in " \t":
            j += 1
        sep_str: str | None = None
        after_sep = j
        if j < n and text[j] in ("'", '"'):
            lit = _read_js_quoted_literal(text, j)
            if lit is not None and len(lit[0]) <= 8:
                sep_str, after_sep = lit
        elif j < n and text[j] == ")":
            sep_str = ","
            after_sep = j

        if sep_str is not None:
            k = after_sep
            while k < n and text[k] in " \t":
                k += 1
            if k < n and text[k] == ")":
                # Check optional .reverse() immediately before .join(
                rb = idx - 1
                while rb >= pos and text[rb] in " \t\r\n":
                    rb -= 1
                reversed_arr = False
                if rb >= pos and text[rb] == ")":
                    rev_open = rb - 1
                    while rev_open >= pos and text[rev_open] in " \t":
                        rev_open -= 1
                    if rev_open >= pos and text[rev_open] == "(":
                        rev_start = rev_open - len(".reverse")
                        if rev_start >= pos and text[rev_start:rev_open] == ".reverse":
                            reversed_arr = True
                            rb = rev_start - 1
                            while rb >= pos and text[rb] in " \t\r\n":
                                rb -= 1

                if rb >= pos and text[rb] == "]":
                    search_start = max(pos, rb - 131_072)
                    lb = text.rfind("[", search_start, rb)
                    if lb != -1:
                        items, arr_lim = _parse_js_string_array_inner(
                            text[lb + 1 : rb], max_items=max_items
                        )
                        if arr_lim:
                            limit_hit = True
                        elif items is not None and (len(items) >= 2 or reversed_arr):
                            if reversed_arr:
                                items = list(reversed(items))
                            merged = json.dumps(sep_str.join(items))
                            prefix = text[pos:lb]
                            if out_len + len(prefix) + len(merged) > max_output:
                                limit_hit = True
                                out.append(text[pos : pos + max(0, max_output - out_len)])
                                pos = n
                                break
                            out.append(prefix)
                            out.append(merged)
                            out_len += len(prefix) + len(merged)
                            changed = True
                            pos = k + 1
                            continue

        seg = text[pos : idx + len(marker)]
        if out_len + len(seg) > max_output:
            limit_hit = True
            out.append(seg[: max(0, max_output - out_len)])
            pos = n
            break
        out.append(seg)
        out_len += len(seg)
        pos = idx + len(marker)

    if not changed and not limit_hit:
        return text, False, False
    return "".join(out), changed, limit_hit


def _resolve_js_string_tables(
    text: str, *, max_output: int
) -> tuple[str, bool, bool, str]:
    """Single-level ``var/let/const _arr = ['a', 'b']; _arr[0x0]`` lookup resolver.

    Returns ``(new_text, changed, limit_hit, limit_reason)``.
    """
    if "[" not in text or ("var" not in text and "let" not in text and "const" not in text):
        return text, False, False, ""

    tables: dict[str, list[str]] = {}
    limit_hit = False
    limit_reason = ""
    n = len(text)

    next_rb = -1
    next_lb = -1
    for m in _JS_TABLE_DECL_RE.finditer(text):
        ident = m.group(1)
        if ident not in tables and len(tables) >= MAX_JS_TABLES:
            limit_hit = True
            limit_reason = REASON_TABLE_LIMIT
            break
        m_end = m.end()
        if m_end > next_rb:
            next_rb = text.find("]", m_end)
            if next_rb == -1:
                break
        if m_end > next_lb:
            next_lb = text.find("[", m_end)
        # Skip in O(1) when another '[' precedes the matching ']' (not a flat string array)
        if next_lb != -1 and next_lb < next_rb:
            continue
        rb = next_rb
        items, arr_lim = _parse_js_string_array_inner(
            text[m_end:rb],
            max_items=MAX_JS_ARRAY_ITEMS,
            max_item_chars=MAX_JS_ITEM_CHARS,
        )
        if arr_lim:
            limit_hit = True
            limit_reason = REASON_TABLE_LIMIT
            continue
        if items is not None:
            tables[ident] = items

    if not tables:
        return text, False, limit_hit, limit_reason

    out: list[str] = []
    out_len = 0
    pos = 0
    changed = False

    for m in _JS_TABLE_INDEX_RE.finditer(text):
        ident = m.group(1)
        arr = tables.get(ident)
        if arr is None:
            continue
        try:
            idx = int(m.group(2), 0)
        except ValueError:
            continue
        if not (0 <= idx < len(arr)):
            continue
        prefix = text[pos : m.start()]
        repl = json.dumps(arr[idx])
        if out_len + len(prefix) + len(repl) > max_output:
            limit_hit = True
            limit_reason = REASON_OUTPUT_LIMIT
            out.append(prefix[: max(0, max_output - out_len)])
            pos = n
            break
        out.append(prefix)
        out.append(repl)
        out_len += len(prefix) + len(repl)
        pos = m.end()
        changed = True

    if pos < n:
        tail = text[pos:]
        if out_len + len(tail) > max_output:
            limit_hit = True
            limit_reason = REASON_OUTPUT_LIMIT
            out.append(tail[: max(0, max_output - out_len)])
        else:
            out.append(tail)

    if not changed:
        return text, False, limit_hit, limit_reason
    return "".join(out), True, limit_hit, limit_reason


def _decode_js_atob_calls(
    text: str,
    *,
    budget: DeobfBudget,
    max_output: int,
    dry_run: bool = False,
) -> tuple[str, bool, bool, bool, str]:
    """Linear O(N) resolver for static ``atob('...')`` / ``window.atob('...')``.

    Replaces valid printable text payloads inline as JSON-quoted JS string literals
    so follow-up passes can concatenate ``atob(...)+atob(...)``.
    Returns ``(new_text, changed, high_confidence, limit_hit, limit_reason)``.
    """
    if "atob" not in text:
        return text, False, False, False, ""

    out: list[str] = []
    out_len = 0
    pos = 0
    n = len(text)
    changed = False
    high_conf = False
    limit_hit = False
    limit_reason = ""

    while pos < n:
        idx = text.find("atob", pos)
        if idx == -1:
            tail = text[pos:]
            if out_len + len(tail) > max_output:
                limit_hit = True
                limit_reason = REASON_OUTPUT_LIMIT
                out.append(tail[: max(0, max_output - out_len)])
            else:
                out.append(tail)
            break

        # Ensure word boundary or window./self./globalThis. prefix before 'atob'
        call_start = idx
        valid_prefix = True
        if idx > 0:
            prev_ch = text[idx - 1]
            if prev_ch.isalnum() or prev_ch in ("_", "$"):
                valid_prefix = False
            elif prev_ch == ".":
                for pfx in ("window.", "self.", "globalThis."):
                    ps = idx - len(pfx)
                    if ps >= pos and text[ps:idx] == pfx:
                        if ps > pos and (text[ps - 1].isalnum() or text[ps - 1] in ("_", "$")):
                            valid_prefix = False
                        else:
                            call_start = ps
                        break
                else:
                    valid_prefix = False

        if valid_prefix:
            open_p = _skip_space(text, idx + 4)
            if open_p < n and text[open_p] == "(":
                q_at = _skip_space(text, open_p + 1)
                lit = _read_js_quoted_literal(text, q_at)
                if lit is not None:
                    b64_str, after_lit = lit
                    close_p = _skip_space(text, after_lit)
                    if close_p < n and text[close_p] == ")":
                        if not dry_run:
                            if budget.used_b64_blobs >= budget.max_b64_blobs:
                                limit_hit = True
                                limit_reason = REASON_B64_LIMIT
                                seg = text[pos:]
                                out.append(seg[: max(0, max_output - out_len)])
                                break
                            budget.used_b64_blobs += 1
                        raw, b64_lim = decode_b64_bounded(
                            b64_str, max_bytes=MAX_B64_DECODED_BYTES
                        )
                        if b64_lim:
                            limit_hit = True
                            limit_reason = REASON_B64_LIMIT
                        elif raw is not None:
                            decoded = decode_text_bytes(raw)
                            if decoded is not None:
                                if dry_run:
                                    return text, True, False, False, ""
                                repl = json.dumps(decoded)
                                prefix = text[pos:call_start]
                                if out_len + len(prefix) + len(repl) > max_output:
                                    limit_hit = True
                                    limit_reason = REASON_OUTPUT_LIMIT
                                    out.append(prefix[: max(0, max_output - out_len)])
                                    break
                                out.append(prefix)
                                out.append(repl)
                                out_len += len(prefix) + len(repl)
                                changed = True
                                low_dec = decoded.lower()
                                if any(sink in low_dec for sink in _JS_ATOB_SINKS):
                                    high_conf = True
                                pos = close_p + 1
                                continue

        seg = text[pos : idx + 4]
        if out_len + len(seg) > max_output:
            limit_hit = True
            limit_reason = REASON_OUTPUT_LIMIT
            out.append(seg[: max(0, max_output - out_len)])
            break
        out.append(seg)
        out_len += len(seg)
        pos = idx + 4

    if not changed:
        return text, False, False, limit_hit, limit_reason
    return "".join(out), True, high_conf, limit_hit, limit_reason


_DEAN_EDWARDS_HEAD_RE = re.compile(
    r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)\s*\{",
    re.IGNORECASE,
)
_DEAN_WORD_RE = re.compile(r"\b[0-9A-Za-z]+\b")
_DEAN_MAX_DICT = 4096
_BASE62_ALPHA = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _encode_base_n(num: int, radix: int) -> str:
    """Encode non-negative integer ``num`` in base ``radix`` (2..62) matching Dean Edwards."""
    if num == 0:
        return "0"
    digits: list[str] = []
    val = num
    while val > 0:
        val, rem = divmod(val, radix)
        digits.append(_BASE62_ALPHA[rem])
    return "".join(reversed(digits))


def _decode_split_join_literals(
    text: str, *, max_output: int = MAX_TOTAL_DECODED_CHARS
) -> tuple[str, bool, bool, bool]:
    """Linear O(N) decoder for ``'p#o#w#e#r'.split('#').join('')`` string obfuscation.

    Collects literal replacements first so clean files with ``.split()``/``.join()``
    on variables never trip ``limit_hit`` or truncate even when larger than
    ``max_output``. Returns ``(new_text, changed, high_confidence, limit_hit)``.
    """
    marker = ".split("
    if marker not in text or ".join(" not in text:
        return text, False, False, False

    edits: list[tuple[int, int, str]] = []
    pos = 0
    n = len(text)
    high_conf = False
    planned_cursor = 0
    planned_out_len = 0
    limit_hit = False

    while pos < n:
        idx = text.find(marker, pos)
        if idx == -1:
            break

        # Must immediately precede .split( with a closing quote of a string literal
        q_end = idx - 1
        while q_end >= pos and text[q_end] in " \t":
            q_end -= 1
        matched_end = -1
        if q_end >= pos and text[q_end] in ("'", '"'):
            quote = text[q_end]
            # Scan backwards within bounded window for opening quote
            search_lo = max(pos, q_end - 16_384)
            q_start = q_end - 1
            while q_start >= search_lo:
                if text[q_start] == quote:
                    # Ensure not escaped by odd number of backslashes
                    bs = 0
                    t = q_start - 1
                    while t >= search_lo and text[t] == "\\":
                        bs += 1
                        t -= 1
                    if bs % 2 == 0:
                        break
                elif text[q_start] in ("\r", "\n"):
                    q_start = -1
                    break
                q_start -= 1
            else:
                q_start = -1

            if q_start >= pos:
                lit_parsed = _read_js_quoted_literal(text, q_start)
                if lit_parsed is not None and lit_parsed[1] == q_end + 1:
                    raw_str = lit_parsed[0]
                    # Parse .split('delim')
                    j = idx + len(marker)
                    while j < n and text[j] in " \t":
                        j += 1
                    delim_lit = _read_js_quoted_literal(text, j)
                    if delim_lit is not None and 1 <= len(delim_lit[0]) <= 8:
                        delim, after_d = delim_lit
                        while after_d < n and text[after_d] in " \t":
                            after_d += 1
                        if after_d < n and text[after_d] == ")":
                            k = after_d + 1
                            while k < n and text[k] in " \t":
                                k += 1
                            if text.startswith(".join(", k):
                                m = k + len(".join(")
                                while m < n and text[m] in " \t":
                                    m += 1
                                join_lit = _read_js_quoted_literal(text, m)
                                if join_lit is not None and len(join_lit[0]) <= 8:
                                    join_sep, after_j = join_lit
                                    while after_j < n and text[after_j] in " \t":
                                        after_j += 1
                                    if after_j < n and text[after_j] == ")":
                                        splits = raw_str.count(delim)
                                        if splits >= 2:
                                            prefix_len = q_start - planned_cursor
                                            rebuilt_est = len(raw_str) + splits * (
                                                len(join_sep) - len(delim)
                                            )
                                            if (
                                                planned_out_len + prefix_len + rebuilt_est + 2
                                                > max_output
                                            ):
                                                limit_hit = True
                                                break
                                            rebuilt = join_sep.join(raw_str.split(delim))
                                            merged = json.dumps(rebuilt)
                                            if (
                                                planned_out_len + prefix_len + len(merged)
                                                > max_output
                                            ):
                                                limit_hit = True
                                                break
                                            edits.append((q_start, after_j + 1, merged))
                                            planned_out_len += prefix_len + len(merged)
                                            planned_cursor = after_j + 1
                                            if splits >= 6 and join_sep == "":
                                                high_conf = True
                                            matched_end = after_j + 1

        pos = matched_end if matched_end != -1 else idx + len(marker)

    if not edits:
        return text, False, False, limit_hit

    out: list[str] = []
    out_len = 0
    cursor = 0
    for start, end, repl in edits:
        prefix = text[cursor:start]
        if out_len + len(prefix) + len(repl) > max_output:
            limit_hit = True
            rem = max(0, max_output - out_len)
            out.append((prefix + repl)[:rem])
            out_len = max_output
            cursor = n
            break
        out.append(prefix)
        out.append(repl)
        out_len += len(prefix) + len(repl)
        cursor = end
    if cursor < n:
        tail = text[cursor:]
        if out_len + len(tail) > max_output:
            limit_hit = True
            out.append(tail[: max(0, max_output - out_len)])
        else:
            out.append(tail)
    return "".join(out), True, high_conf, limit_hit


_DEAN_MAX_BLOCKS = 8


def _decode_dean_edwards_packer(
    text: str, *, max_output: int = MAX_TOTAL_DECODED_CHARS
) -> tuple[str, bool, bool]:
    """Static O(N) unpacker for Dean Edwards ``eval(function(p,a,c,k,e,d)...)``.

    Handles multiple packed blocks per file (up to ``_DEAN_MAX_BLOCKS``),
    whitespace variants (tabs/newlines), and custom ``.split(delim)``
    separators, with zero code execution and strict dictionary/output bounds.
    Returns ``(new_text, changed, limit_hit)``.
    """
    low = text.lower()
    if "eval" not in low or "function" not in low:
        return text, False, False

    n = len(text)
    unpacked_chunks: list[str] = []
    unpacked_len = 0
    limit_hit = False

    for m in _DEAN_EDWARDS_HEAD_RE.finditer(text):
        if len(unpacked_chunks) >= _DEAN_MAX_BLOCKS:
            limit_hit = True
            break
        # Find matching closing '}' of function body bounded within 2048 chars,
        # skipping quoted strings so '{' / '}' inside strings do not miscount.
        i = m.end()
        depth = 1
        body_limit = min(n, i + 2048)
        while i < body_limit and depth > 0:
            ch = text[i]
            if ch in ("'", '"'):
                lit = _read_js_quoted_literal(text, i)
                if lit is not None:
                    i = lit[1]
                    continue
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        if depth != 0:
            continue

        # Advance to argument list '('
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n or text[i] != "(":
            continue
        i += 1
        while i < n and text[i] in " \t\r\n":
            i += 1

        payload_lit = _read_js_quoted_literal(text, i)
        if payload_lit is None:
            continue
        payload, i = payload_lit

        # Parse ", radix, count, "
        args_tail = text[i : min(n, i + 64)]
        num_m = re.match(
            r"^[ \t\r\n]{0,16},[ \t\r\n]{0,16}(\d{1,2})"
            r"[ \t\r\n]{0,16},[ \t\r\n]{0,16}(\d{1,5})"
            r"[ \t\r\n]{0,16},[ \t\r\n]{0,16}",
            args_tail,
        )
        if num_m is None:
            continue
        radix = int(num_m.group(1))
        count = int(num_m.group(2))
        if not (2 <= radix <= 62) or count <= 0:
            continue
        if count > _DEAN_MAX_DICT:
            limit_hit = True
            continue
        i += num_m.end()

        dict_lit = _read_js_quoted_literal(text, i)
        if dict_lit is None:
            continue
        dict_raw, i = dict_lit
        while i < n and text[i] in " \t\r\n":
            i += 1
        if not text.startswith(".split(", i):
            continue
        i += len(".split(")
        while i < n and text[i] in " \t\r\n":
            i += 1
        delim_lit = _read_js_quoted_literal(text, i)
        if delim_lit is None or not (1 <= len(delim_lit[0]) <= 8):
            continue
        split_delim = delim_lit[0]

        symbols = dict_raw.split(split_delim, _DEAN_MAX_DICT + 1)
        if len(symbols) > _DEAN_MAX_DICT:
            limit_hit = True
            continue
        lookup: dict[str, str] = {}
        for idx in range(min(count, len(symbols))):
            sym = symbols[idx]
            if sym:
                lookup[_encode_base_n(idx, radix)] = sym
        if not lookup:
            continue

        sep_cost = 1 if unpacked_chunks else 0
        block_budget = max_output - unpacked_len - sep_cost
        if block_budget <= 0:
            limit_hit = True
            break

        parts: list[str] = []
        block_len = 0
        last = 0
        block_exceeded = False
        for tok in _DEAN_WORD_RE.finditer(payload):
            start, end = tok.span()
            gap_len = start - last
            word = tok.group(0)
            repl = lookup.get(word, word)
            if block_len + gap_len + len(repl) > block_budget:
                if gap_len and block_len + gap_len <= block_budget:
                    parts.append(payload[last:start])
                    block_len += gap_len
                block_exceeded = True
                break
            if gap_len:
                parts.append(payload[last:start])
            parts.append(repl)
            block_len += gap_len + len(repl)
            last = end

        if not block_exceeded:
            tail_len = len(payload) - last
            if block_len + tail_len > block_budget:
                block_exceeded = True
            elif tail_len:
                parts.append(payload[last:])
                block_len += tail_len

        if parts:
            unpacked_chunks.append("".join(parts))
            unpacked_len += block_len + sep_cost

        if block_exceeded:
            limit_hit = True
            break

    if not unpacked_chunks:
        return text, False, limit_hit

    unpacked_all = "\n".join(unpacked_chunks)
    if len(unpacked_all) >= max_output:
        return unpacked_all[:max_output], True, True
    if len(text) + 1 + len(unpacked_all) > max_output:
        prefix_budget = max_output - len(unpacked_all) - 1
        if prefix_budget <= 0:
            return unpacked_all, True, True
        return text[:prefix_budget] + "\n" + unpacked_all, True, True
    return text + "\n" + unpacked_all, True, limit_hit


def _run_js_single_pass(
    current: str,
    *,
    max_out: int,
    budget: DeobfBudget,
    result: ScriptDeobfResult,
    dry_run: bool = False,
) -> tuple[str, bool]:
    """One JS deobfuscation pass (Spec 016 §3.3.4 order)."""
    before = current
    step_changed = False

    # 1. Escapes (\xNN, \uNNNN, \u{NNNN}, unescape, fromCharCode)
    cand = _HEX_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), current)
    cand = _UNICODE_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), cand)
    if cand != current:
        step_changed = True
        if dry_run:
            return current, True
        current = cand

    es6_text, es6_chg = _decode_es6_unicode(current)
    if es6_chg:
        step_changed = True
        if dry_run:
            return current, True
        current = es6_text
        result.add_technique("js_unicode_es6", high_confidence=False)

    un_text, un_chg, uri_chg, uri_hi, un_lim = _decode_percent_calls(
        current, budget=budget
    )
    if un_lim and not dry_run:
        result.set_limit(REASON_OUTPUT_LIMIT)
    if un_text != current:
        step_changed = True
        if dry_run:
            return current, True
        current = un_text
        if un_chg:
            result.add_technique("unescape", high_confidence=False)
        if uri_chg:
            result.add_technique("decode_uri_component", high_confidence=uri_hi)

    fcc_text, fcc_chg, fcc_lim = _decode_from_char_code(current)
    if fcc_lim and not dry_run:
        result.set_limit(REASON_PS_LIMIT)
    if fcc_chg:
        step_changed = True
        if dry_run:
            return current, True
        current = fcc_text

    # 1b. Static .split('d').join('') obfuscation
    sj_text, sj_chg, sj_hi, sj_lim = _decode_split_join_literals(
        current, max_output=max_out
    )
    if sj_lim and not dry_run:
        result.set_limit(REASON_OUTPUT_LIMIT)
    if sj_chg:
        step_changed = True
        if dry_run:
            return current, True
        current = sj_text
        result.add_technique("js_split_join", high_confidence=sj_hi)

    # 1c. Dean Edwards p,a,c,k,e,d static unpacker (only once per pass when present)
    if "dean_edwards_packer" not in result.techniques:
        de_text, de_chg, de_lim = _decode_dean_edwards_packer(
            current, max_output=max_out
        )
        if de_lim and not dry_run:
            result.set_limit(REASON_OUTPUT_LIMIT)
        if de_chg:
            step_changed = True
            if dry_run:
                return current, True
            current = de_text
            result.add_technique("dean_edwards_packer", high_confidence=True)

    # 2. Array joins (['a','b'].join(''), .reverse().join(''))
    aj_text, aj_chg, aj_lim = merge_js_array_joins(current, max_output=max_out)
    if aj_lim and not dry_run:
        result.set_limit(REASON_TABLE_LIMIT)
    if aj_chg:
        step_changed = True
        if dry_run:
            return current, True
        current = aj_text
        result.add_technique("js_array_join", high_confidence=False)

    # 3. Single-level string lookup tables
    tb_text, tb_chg, tb_lim, tb_reason = _resolve_js_string_tables(
        current, max_output=max_out
    )
    if tb_lim and not dry_run:
        result.set_limit(tb_reason or REASON_TABLE_LIMIT)
    if tb_chg:
        step_changed = True
        if dry_run:
            return current, True
        current = tb_text
        result.add_technique("js_string_table", high_confidence=False)

    # 4. JS string concatenation ('a' + 'b')
    cc_text = _CONCAT.sub(
        lambda match: json.dumps(match.group(2) + match.group(4)), current
    )
    if cc_text != current:
        if len(cc_text) > max_out:
            if not dry_run:
                result.set_limit(REASON_OUTPUT_LIMIT)
        else:
            step_changed = True
            if dry_run:
                return current, True
            current = cc_text

    # 5. Static atob('...') / window.atob('...')
    at_text, at_chg, at_hi, at_lim, at_reason = _decode_js_atob_calls(
        current, budget=budget, max_output=max_out, dry_run=dry_run
    )
    if at_lim and not dry_run:
        result.set_limit(at_reason or REASON_B64_LIMIT)
    if at_chg:
        step_changed = True
        if dry_run:
            return current, True
        current = at_text
        result.add_technique("js_atob", high_confidence=at_hi)

    return current, (step_changed or current != before)


def deobfuscate_js_detailed(
    text: str,
    *,
    explicit_script: bool = False,
    budget: DeobfBudget | None = None,
    charge_input: bool = True,
) -> ScriptDeobfResult:
    """Statically deobfuscate JavaScript under strict DoS & budget limits."""
    b = budget if budget is not None else DeobfBudget()

    if b.used_extra_chars >= b.max_total_chars:
        res = ScriptDeobfResult(text=_normalise_surrogates(text))
        res.set_limit(REASON_OUTPUT_LIMIT)
        return res

    input_truncated = False
    if charge_input:
        if b.used_input_chars >= b.max_input_chars:
            res = ScriptDeobfResult(text=_normalise_surrogates(text))
            if explicit_script:
                res.set_limit(REASON_INPUT_LIMIT)
            return res
        allowed, fits = b.charge_chunk_input(len(text))
        if not fits:
            input_truncated = True
            work = text[:allowed]
        else:
            work = text
    else:
        if len(text) > MAX_TOTAL_DECODED_CHARS:
            input_truncated = True
        work = text[:MAX_TOTAL_DECODED_CHARS]

    chunk_input_len = len(work)
    res = ScriptDeobfResult(text=work)
    current = work
    made_change_on_last = False

    for _pass in range(MAX_DEOBF_PASSES):
        max_out = min(
            MAX_TOTAL_DECODED_CHARS,
            chunk_input_len + b.remaining_extra(),
        )
        current, chg = _run_js_single_pass(
            current, max_out=max_out, budget=b, result=res
        )
        made_change_on_last = chg
        if chg:
            res.changed = True
        if not chg or res.limit_hit:
            break

    if made_change_on_last and not res.limit_hit:
        max_out = min(
            MAX_TOTAL_DECODED_CHARS,
            chunk_input_len + b.remaining_extra(),
        )
        _, would_chg = _run_js_single_pass(
            current, max_out=max_out, budget=b, result=res, dry_run=True
        )
        if would_chg:
            res.set_limit(REASON_PASS_LIMIT)

    res.text = _normalise_surrogates(current)
    b.used_extra_chars += max(0, len(res.text) - chunk_input_len)

    if input_truncated and (explicit_script or res.changed or res.decoded_blobs):
        res.set_limit(REASON_INPUT_LIMIT)

    return res


def deobfuscate_js(text: str) -> str:
    """Backwards-compatible wrapper returning only the decoded JS string."""
    return deobfuscate_js_detailed(text).text


# --------------------------------------------------------------------------- #
# Paket A: obfuscator.io / JS obfuscator structural detection (Spec 021a)
# --------------------------------------------------------------------------- #

_OBF_MIN_ARRAY_ITEMS = 12
_OBF_MAX_ARRAY_SCAN_ITEMS = 4_096
_OBF_MAX_SHIFT_ANCHORS = 64
_OBF_MAX_OFFSET_ANCHORS = 256
_OBF_MAX_RESOLVER_ALIASES = 64
_OBF_DECODED_CAP_CHARS = 64 * 1024

_OBF_CUSTOM_B64_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
)
_STD_B64_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
_OBF_CUSTOM_B64_TRANS = str.maketrans(_OBF_CUSTOM_B64_ALPHABET, _STD_B64_ALPHABET)
_OBF_CUSTOM_B64_CHARS = frozenset(_OBF_CUSTOM_B64_ALPHABET + "=")

_OBF_SHIFT_ANCHOR_NEEDLES = (
    ".shift",
    "['shift']",
    '["shift"]',
    "['\\x73",
    '["\\x73',
    "['\\u0073",
    '["\\u0073',
    "['\\u{73}",
    '["\\u{73}',
)

_OBF_LOOP_KW_RE = re.compile(r"\b(?:while|for)\b")
_OBF_ROTATION_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$]{0,31})"
    r"(?:\s*\.\s*push|\s*\[\s*['\"]push['\"]\s*\])\s*\(\s*"
    r"([A-Za-z_$][A-Za-z0-9_$]{0,31})"
    r"(?:\s*\.\s*shift|\s*\[\s*['\"]shift['\"]\s*\])\s*\(\s*\)\s*\)"
)

_OBF_OFFSET_FORM_A_RE = re.compile(
    r"(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*"
    r"(?:=\s*([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*-\s*|-=\s*)"
    r"(0x[0-9a-fA-F]{1,6}|[0-9]{2,7})(?![A-Za-z0-9_$])"
)
_OBF_OFFSET_FORM_B_RE = re.compile(
    r"\[\s*([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*-\s*(0x[0-9a-fA-F]{1,6}|[0-9]{2,7})\s*\]"
)
_OBF_FUNC_HEADER_RE = re.compile(
    r"(?:"
    r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*\(([^()]{0,128})\)"
    r"|(?<![A-Za-z0-9_$.])([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*=\s*function\s*(?:[A-Za-z_$][A-Za-z0-9_$]{0,31}\s*)?\(([^()]{0,128})\)"
    r"|\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*=\s*\(([^()]{0,128})\)\s*=>"
    r"|\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*=\s*([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*=>"
    r")"
)
_OBF_RESOLVER_ALIAS_RE = re.compile(
    r"(?<![A-Za-z0-9_$.])([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*=(?!=)\s*"
    r"([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*(?![A-Za-z0-9_$.(\[])"
)
_OBF_NUMERIC_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*\(\s*"
    r"(?:0x[0-9a-fA-F]{1,8}|[0-9]{1,8})\s*[,)]"
)

# Boilerplate stubs injected by obfuscator.io (never count as dangerous sinks)
_OBF_BOILERPLATE_RE = re.compile(
    r"(?:constructor\s*\(\s*['\"]return this['\"]\s*\)"
    r"|new\s+Function\s*\(\s*['\"]return this['\"]\s*\)"
    r"|(?<![A-Za-z0-9_$.])Function\s*\(\s*['\"]return this['\"]\s*\))"
)

_OBF_WSH_OS_SINKS: tuple[str, ...] = (
    "activexobject",
    "wscript.shell",
    "wscript.createobject",
    "scripting.filesystemobject",
    "adodb.stream",
    "msxml2.xmlhttp",
    "winhttp.winhttprequest",
    "shell.application",
    "savetofile",
    "shellexecute",
    "regwrite",
    "powershell",
    "cmd.exe",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
)

_OBF_DOM_MARKERS: tuple[str, ...] = (
    "<form",
    "<input",
    "<iframe",
    "password",
    "document.write",
    "innerhtml",
    "insertadjacenthtml",
    "atob",
    "fromcharcode",
    "location",
    "fetch",
    "xmlhttprequest",
)

_JS_SINK_EVAL_RE = re.compile(r"(?<![A-Za-z0-9_$.])eval\s*\(")
_JS_SINK_NEW_FUNC_RE = re.compile(r"\bnew\s+Function\s*\(")
_JS_SINK_DOC_WRITE_RE = re.compile(r"\bdocument\s*\.\s*write(?:ln)?\b", re.IGNORECASE)
_JS_SINK_DOC_BRACKET_RE = re.compile(r"\bdocument\s*\[", re.IGNORECASE)
_JS_SINK_WRITE_LIT_RE = re.compile(r"['\"]write(?:ln)?['\"]")
_JS_SINK_INNERHTML_ASSIGN_RE = re.compile(
    r"\.innerHTML\s*(?:\+=|=(?!=))", re.IGNORECASE
)
_JS_SINK_LOC_BRACKET_RE = re.compile(r"\blocation\s*\[", re.IGNORECASE)
_JS_SINK_LOC_PROP_LIT_RE = re.compile(r"['\"](?:href|replace|assign)['\"]")
_JS_HTTP_URL_RE = re.compile(
    r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&*+,;=%]{4,512}", re.IGNORECASE
)
_JS_EXFIL_CALL_RE = re.compile(
    r"(?:\bfetch\s*\(|\bxmlhttprequest\b|\bsendbeacon\s*\(|\blocation\s*\.\s*(?:href|replace|assign)\b)",
    re.IGNORECASE,
)


@dataclass
class JsObfuscatorFindings:
    """Structured result of :func:`detect_js_obfuscator_structure` (Spec 021a)."""

    has_rotation_iife: bool = False
    has_offset_resolver: bool = False
    has_obf_custom_b64: bool = False
    array_item_count: int = 0
    decoded_array_strings: list[str] = field(default_factory=list)
    matched_sinks: list[str] = field(default_factory=list)
    matched_strong_sinks: list[str] = field(default_factory=list)
    matched_dom_markers: list[str] = field(default_factory=list)
    limit_hit: bool = False
    limit_reason: str = ""

    @property
    def is_obfuscator_structure(self) -> bool:
        return self.has_rotation_iife or self.has_offset_resolver


def _read_js_quoted_literal_escaped(
    text: str, start: int, exhausted_quotes: set[str], max_chars: int = MAX_JS_ITEM_CHARS
) -> tuple[str | None, int, bool]:
    """Linearly read a JS single/double quoted literal with escape decoding.

    Returns ``(decoded_or_none, end_pos, truncated)``.
    Tracks unclosed quote characters in ``exhausted_quotes`` so scanning is
    strictly O(N) even on pathological inputs full of unmatched quotes.
    """
    n = len(text)
    if start >= n or text[start] not in ("'", '"'):
        return None, start, False
    q = text[start]
    if q in exhausted_quotes:
        return None, start + 1, False
    i = start + 1
    buf: list[str] = []
    truncated = False
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                exhausted_quotes.add(q)
                return None, n, False
            nxt = text[i + 1]
            decoded_ch: str | None = None
            advance = 2
            if nxt == "x" and i + 3 < n:
                hx = text[i + 2 : i + 4]
                try:
                    decoded_ch = chr(int(hx, 16))
                    advance = 4
                except ValueError:
                    decoded_ch = nxt
            elif nxt == "u":
                if i + 2 < n and text[i + 2] == "{":
                    brace_end = text.find("}", i + 3, min(n, i + 10))
                    if brace_end != -1:
                        try:
                            cp = int(text[i + 3 : brace_end], 16)
                            if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                                decoded_ch = chr(cp)
                                advance = brace_end + 1 - i
                        except ValueError:
                            decoded_ch = nxt
                elif i + 5 < n:
                    hx = text[i + 2 : i + 6]
                    try:
                        cp = int(hx, 16)
                        if not (0xD800 <= cp <= 0xDFFF):
                            decoded_ch = chr(cp)
                        advance = 6
                    except ValueError:
                        decoded_ch = nxt
            elif nxt == "n":
                decoded_ch = "\n"
            elif nxt == "r":
                decoded_ch = "\r"
            elif nxt == "t":
                decoded_ch = "\t"
            elif nxt in ("'", '"', "\\", "/"):
                decoded_ch = nxt
            elif nxt in ("\r", "\n"):
                decoded_ch = ""
                if nxt == "\r" and i + 2 < n and text[i + 2] == "\n":
                    advance = 3
            else:
                decoded_ch = nxt
            if decoded_ch:
                if len(buf) < max_chars:
                    buf.append(decoded_ch)
                else:
                    truncated = True
            i += advance
            continue
        if ch == q:
            return "".join(buf), i + 1, truncated
        if ch in ("\r", "\n"):
            return None, i + 1, False
        if len(buf) < max_chars:
            buf.append(ch)
        else:
            truncated = True
        i += 1
    exhausted_quotes.add(q)
    return None, n, False


def _decode_js_window_escapes(window: str) -> str:
    """Decode ``\\xNN``, ``\\uNNNN``, and ``\\u{NNNN}`` in a bounded window."""
    if "\\" not in window:
        return window
    out = _HEX_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), window)
    out = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), out)

    def _es6(match: re.Match) -> str:
        cp = int(match.group(1), 16)
        if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
            return chr(cp)
        return match.group(0)

    return _UNICODE_ES6_ESCAPE.sub(_es6, out)


def _extract_js_string_pool_arrays(
    text: str,
) -> tuple[list[list[str]], int, bool]:
    """Linearly extract flat JS string-literal arrays with >= 12 items.

    Returns ``(qualifying_arrays, max_item_count, pool_capped)``.
    Small everyday arrays (< 12 items) do NOT consume ``MAX_JS_TABLES`` (64).
    Oversized arrays (> 512 items) or items (> 2048 chars) are prefix-kept
    rather than discarded and set ``pool_capped = True``.
    """
    n = len(text)
    if "[" not in text or ("'" not in text and '"' not in text):
        return [], 0, False

    arrays: list[list[str]] = []
    max_item_count = 0
    pool_capped = False
    exhausted_quotes: set[str] = set()
    pos = 0

    while pos < n:
        lb = text.find("[", pos)
        if lb == -1:
            break
        i = _skip_space(text, lb + 1)
        if i >= n or text[i] not in ("'", '"'):
            pos = lb + 1
            continue

        items: list[str] = []
        total_seen = 0
        arr_capped = False
        valid = True

        while i < n:
            if text[i] == "]":
                i += 1
                break
            lit, next_i, lit_trunc = _read_js_quoted_literal_escaped(
                text, i, exhausted_quotes, MAX_JS_ITEM_CHARS
            )
            if lit is None:
                valid = False
                i = max(next_i, i + 1)
                break
            total_seen += 1
            if lit_trunc:
                arr_capped = True
            if len(items) < MAX_JS_ARRAY_ITEMS:
                items.append(lit)
            else:
                arr_capped = True

            i = _skip_space(text, next_i)
            if i >= n:
                valid = False
                break
            if text[i] == ",":
                i = _skip_space(text, i + 1)
                if i < n and text[i] == "]":
                    i += 1
                    break
                if total_seen >= _OBF_MAX_ARRAY_SCAN_ITEMS:
                    arr_capped = True
                    # Fast-forward to closing bracket or advance safely
                    rb = text.find("]", i)
                    i = rb + 1 if rb != -1 else n
                    break
                continue
            if text[i] == "]":
                i += 1
                break
            valid = False
            break
        else:
            valid = False

        if valid and total_seen >= _OBF_MIN_ARRAY_ITEMS:
            if total_seen > max_item_count:
                max_item_count = total_seen
            if arr_capped:
                pool_capped = True
            if len(arrays) < MAX_JS_TABLES:
                arrays.append(items)
            else:
                pool_capped = True
                break
            pos = i
        else:
            pos = max(i, lb + 1)

    return arrays, max_item_count, pool_capped


def _has_obf_rotation_iife(text: str) -> bool:
    """Detect S1: ``while``/``for`` + ``X.push(X.shift())`` anchored on shift."""
    n = len(text)
    anchor_positions: list[int] = []
    for needle_idx, needle in enumerate(_OBF_SHIFT_ANCHOR_NEEDLES):
        per_cap = 24 if needle_idx == 0 else 8
        found_for_needle = 0
        start = 0
        while (
            found_for_needle < per_cap
            and len(anchor_positions) < _OBF_MAX_SHIFT_ANCHORS
        ):
            idx = text.find(needle, start)
            if idx == -1:
                break
            anchor_positions.append(idx)
            found_for_needle += 1
            start = idx + len(needle)

    if not anchor_positions:
        return False

    seen_windows: set[int] = set()
    for pos in anchor_positions[:_OBF_MAX_SHIFT_ANCHORS]:
        bucket = pos // 128
        if bucket in seen_windows:
            continue
        seen_windows.add(bucket)
        lo = max(0, pos - 4_096)
        hi = min(n, pos + 128)
        win = _decode_js_window_escapes(text[lo:hi])
        for m in _OBF_ROTATION_CALL_RE.finditer(win):
            id1, id2 = m.group(1), m.group(2)
            if id1 == id2 and _OBF_LOOP_KW_RE.search(win[: m.start()]):
                return True
    return False


def _extract_param_names(raw_params: str) -> set[str]:
    names: set[str] = set()
    for part in raw_params.split(","):
        tok = part.strip()
        if tok.startswith("..."):
            tok = tok[3:].strip()
        if "=" in tok:
            tok = tok.split("=", 1)[0].strip()
        if tok and (tok[0].isalpha() or tok[0] in "_$"):
            names.add(tok)
    return names


def _has_indexed_array_access(window: str, ident: str) -> bool:
    """Check if ``<arr>[<ident>]`` appears in bounded ``window`` (linear)."""
    pos = 0
    n = len(window)
    while pos < n:
        lb = window.find("[", pos)
        if lb == -1:
            return False
        j = _skip_space(window, lb + 1)
        if window.startswith(ident, j):
            after = _skip_space(window, j + len(ident))
            if after < n and window[after] == "]":
                # Verify identifier precedes '['
                k = lb - 1
                while k >= 0 and window[k] in " \t":
                    k -= 1
                if k >= 0 and (window[k].isalnum() or window[k] in "_$"):
                    return True
        pos = lb + 1
    return False


def _has_obf_offset_resolver(text: str) -> bool:
    """Detect S2: offset-subtracting resolver + >= 6 numeric calls in O(N)."""
    n = len(text)
    resolver_names: set[str] = set()
    anchors_checked = 0

    def _record_enclosing_resolver(anchor_start: int, param_ident: str) -> None:
        lo = max(0, anchor_start - 512)
        head_win = text[lo:anchor_start]
        last_match: tuple[str, set[str]] | None = None
        for hm in _OBF_FUNC_HEADER_RE.finditer(head_win):
            if hm.group(1):
                fname, pset = hm.group(1), _extract_param_names(hm.group(2))
            elif hm.group(3):
                fname, pset = hm.group(3), _extract_param_names(hm.group(4))
            elif hm.group(5):
                fname, pset = hm.group(5), _extract_param_names(hm.group(6))
            else:
                fname, pset = hm.group(7), {hm.group(8)}
            last_match = (fname, pset)
        if last_match is not None and param_ident in last_match[1]:
            resolver_names.add(last_match[0])

    # Pass 1A: separate subtraction (p = p - 0x1a3 / p -= 0x1a3) + arr[p]
    for m in _OBF_OFFSET_FORM_A_RE.finditer(text):
        anchors_checked += 1
        if anchors_checked > _OBF_MAX_OFFSET_ANCHORS:
            break
        id1, id2, num_s = m.group(1), m.group(2), m.group(3)
        if id2 is not None and id1 != id2:
            continue
        try:
            offset_val = int(num_s, 0)
        except ValueError:
            continue
        if offset_val < 16:
            continue
        fwd = text[m.end() : min(n, m.end() + 512)]
        if _has_indexed_array_access(fwd, id1):
            _record_enclosing_resolver(m.start(), id1)

    # Pass 1B: inline offset index (arr[p - 0x1a3])
    if anchors_checked < _OBF_MAX_OFFSET_ANCHORS:
        for m in _OBF_OFFSET_FORM_B_RE.finditer(text):
            anchors_checked += 1
            if anchors_checked > _OBF_MAX_OFFSET_ANCHORS:
                break
            id1, num_s = m.group(1), m.group(2)
            try:
                offset_val = int(num_s, 0)
            except ValueError:
                continue
            if offset_val < 16:
                continue
            _record_enclosing_resolver(m.start(), id1)

    if not resolver_names:
        return False

    # Pass 2: single linear pass for 1-level aliases (const a = F, b = F)
    alias_to_canonical: dict[str, str] = {r: r for r in resolver_names}
    alias_count = 0
    for m in _OBF_RESOLVER_ALIAS_RE.finditer(text):
        lhs, rhs = m.group(1), m.group(2)
        if rhs in resolver_names and lhs not in alias_to_canonical:
            alias_to_canonical[lhs] = rhs
            alias_count += 1
            if alias_count >= _OBF_MAX_RESOLVER_ALIASES:
                break

    # Pass 3: single linear pass counting numeric calls with early exit at >= 6
    counts: dict[str, int] = {}
    for m in _OBF_NUMERIC_CALL_RE.finditer(text):
        ident = m.group(1)
        canon = alias_to_canonical.get(ident)
        if canon is not None:
            new_cnt = counts.get(canon, 0) + 1
            if new_cnt >= 6:
                return True
            counts[canon] = new_cnt
    return False


def _normalize_b64_padding(raw: str) -> str | None:
    stripped = raw.strip()
    if not stripped or len(stripped) % 4 == 1:
        return None
    pad = (4 - (len(stripped) % 4)) % 4
    return stripped + ("=" * pad)


def _is_normalized_external_url(url: str) -> bool:
    """Validate both raw URL and IDNA-normalized host via shared Layer-2 helper."""
    return is_external_non_benign_http_url(url)


def _is_suspicious_classified_url(url: str) -> bool:
    lf = classify_url(url, canonicalize=True)
    if lf is None or not lf.host:
        return False
    norm_host_url = f"https://[{lf.host}]" if ":" in lf.host else f"https://{lf.host}"
    if not is_external_non_benign_http_url(norm_host_url):
        return False
    return bool(
        lf.is_ip_literal
        or lf.is_shortener
        or lf.is_punycode
        or lf.risky_tld
        or lf.has_credentials
    )


def detect_js_obfuscator_structure(
    text: str,
    *,
    budget: DeobfBudget | None = None,
    max_scan_chars: int = MAX_INPUT,
) -> JsObfuscatorFindings:
    """Statically detect JS obfuscator structures (S1/S2) + sinks in O(N).

    Secondary-pass budget contract (Spec 021a A.2): never re-charges
    ``budget.used_input_chars``; charges only ``used_extra_chars`` (and at most
    1 ``used_b64_blobs`` slot per decoded array) when an obfuscator structure is
    confirmed. Harmless large bundles never trigger ``limit_hit``.
    """
    findings = JsObfuscatorFindings()
    if not text:
        return findings

    b = budget if budget is not None else DeobfBudget()
    input_truncated = len(text) > max_scan_chars
    scan_text = text[:max_scan_chars]

    # 1. Extract flat string-pool arrays (>= 12 string literals)
    arrays, max_item_count, pool_capped = _extract_js_string_pool_arrays(scan_text)
    findings.array_item_count = max_item_count
    if not arrays:
        return findings

    # 2. Structural signals S1 (rotation IIFE) and S2 (offset resolver)
    findings.has_rotation_iife = _has_obf_rotation_iife(scan_text)
    findings.has_offset_resolver = _has_obf_offset_resolver(scan_text)
    if not findings.is_obfuscator_structure:
        return findings

    # From here on, S1 or S2 is confirmed: now apply completeness limits
    if pool_capped:
        findings.limit_hit = True
        findings.limit_reason = REASON_TABLE_LIMIT
    if input_truncated and not findings.limit_hit:
        findings.limit_hit = True
        findings.limit_reason = REASON_INPUT_LIMIT

    # 3. Static string-array inspection (incl. obfuscator.io custom Base64)
    has_custom_b64 = (
        f"'{_OBF_CUSTOM_B64_ALPHABET}'" in scan_text
        or f'"{_OBF_CUSTOM_B64_ALPHABET}"' in scan_text
        or f"'{_OBF_CUSTOM_B64_ALPHABET}='" in scan_text
        or f'"{_OBF_CUSTOM_B64_ALPHABET}="' in scan_text
    )
    findings.has_obf_custom_b64 = has_custom_b64
    has_atob = "atob" in scan_text.lower()

    extra_cap = min(_OBF_DECODED_CAP_CHARS, b.remaining_extra())
    collected_chars = 0
    collected_entries = 0
    decoded_strings: list[str] = []
    seen_decoded: set[str] = set()

    def _add_decoded(val: str) -> bool:
        nonlocal collected_chars
        if not val or val in seen_decoded:
            return True
        if collected_chars + len(val) > extra_cap:
            findings.limit_hit = True
            if not findings.limit_reason:
                findings.limit_reason = REASON_OUTPUT_LIMIT
            return False
        seen_decoded.add(val)
        decoded_strings.append(val)
        collected_chars += len(val)
        b.used_extra_chars += len(val)
        return True

    for arr in arrays:
        custom_slot_charged = False
        atob_slot_charged = False
        for item in arr:
            if collected_entries >= MAX_JS_ARRAY_ITEMS:
                findings.limit_hit = True
                if not findings.limit_reason:
                    findings.limit_reason = REASON_TABLE_LIMIT
                break
            collected_entries += 1
            if not _add_decoded(item):
                break
            if (
                has_custom_b64
                and 4 <= len(item) <= 256
                and all(ch in _OBF_CUSTOM_B64_CHARS for ch in item)
            ):
                if not custom_slot_charged:
                    if b.used_b64_blobs >= b.max_b64_blobs:
                        findings.limit_hit = True
                        if not findings.limit_reason:
                            findings.limit_reason = REASON_B64_LIMIT
                        continue
                    b.used_b64_blobs += 1
                    custom_slot_charged = True
                std_b64 = _normalize_b64_padding(item.translate(_OBF_CUSTOM_B64_TRANS))
                if std_b64:
                    raw_dec, _lim = decode_b64_bounded(std_b64, max_bytes=MAX_B64_DECODED_BYTES)
                    if raw_dec:
                        txt_dec = decode_text_bytes(raw_dec, min_ratio=0.80)
                        if txt_dec and not _add_decoded(txt_dec):
                            break
            elif (
                has_atob
                and 12 <= len(item) <= 256
                and all(ch in _OBF_CUSTOM_B64_CHARS for ch in item)
            ):
                if not atob_slot_charged:
                    if b.used_b64_blobs >= b.max_b64_blobs:
                        findings.limit_hit = True
                        if not findings.limit_reason:
                            findings.limit_reason = REASON_B64_LIMIT
                        continue
                    b.used_b64_blobs += 1
                    atob_slot_charged = True
                std_b64 = _normalize_b64_padding(item)
                if std_b64:
                    raw_dec, _lim = decode_b64_bounded(std_b64, max_bytes=MAX_B64_DECODED_BYTES)
                    if raw_dec:
                        txt_dec = decode_text_bytes(raw_dec, min_ratio=0.80)
                        if txt_dec and not _add_decoded(txt_dec):
                            break

    findings.decoded_array_strings = decoded_strings

    # 4. Boilerplate-stripped sink & DOM-marker inspection
    clean_code = _OBF_BOILERPLATE_RE.sub(" ", scan_text)
    clean_code_low = clean_code.lower()
    decoded_joined = "\n".join(decoded_strings)
    decoded_low = decoded_joined.lower()
    combined_low = clean_code_low + ("\n" + decoded_low if decoded_low else "")
    exact_strings = set(decoded_strings)

    sinks: list[str] = []
    strong_sinks: list[str] = []

    def _add_sink(name: str, *, strong: bool) -> None:
        if name not in sinks:
            sinks.append(name)
        if strong and name not in strong_sinks:
            strong_sinks.append(name)

    # Category 1: WSH / COM / OS execution sinks (always strong)
    for tok in _OBF_WSH_OS_SINKS:
        if tok in combined_low:
            _add_sink(tok, strong=True)

    # Category 2: Dynamic code / DOM injection sinks
    if _JS_SINK_EVAL_RE.search(clean_code) or "eval" in exact_strings:
        _add_sink("eval", strong=True)
    if _JS_SINK_NEW_FUNC_RE.search(clean_code):
        _add_sink("new Function", strong=True)
    if (
        _JS_SINK_DOC_WRITE_RE.search(clean_code)
        or "document.write" in combined_low
        or "document.writeln" in combined_low
    ):
        _add_sink("document.write", strong=True)
    elif (
        (_JS_SINK_DOC_BRACKET_RE.search(clean_code) or "document" in exact_strings)
        and (
            _JS_SINK_WRITE_LIT_RE.search(clean_code)
            or "write" in exact_strings
            or "writeln" in exact_strings
        )
    ):
        _add_sink("document[write]", strong=True)
    if "insertadjacenthtml" in combined_low:
        _add_sink("insertAdjacentHTML", strong=True)
    if "fromcharcode" in combined_low and any(
        t in combined_low for t in ("eval", "document.write", "innerhtml", "location")
    ):
        _add_sink("fromCharCode+exec", strong=True)
    if "atob" in combined_low and any(
        t in combined_low
        for t in ("blob", "createobjecturl", "eval", "document.write", "innerhtml", "location")
    ):
        _add_sink("atob+exec", strong=True)

    # Softer DOM assignment (matched_sinks only, not alone in matched_strong_sinks)
    if _JS_SINK_INNERHTML_ASSIGN_RE.search(clean_code) or (
        "innerHTML" in exact_strings
        and ("document" in combined_low or "createelement" in combined_low)
    ):
        _add_sink("innerHTML", strong=False)

    # Category 3: Exfil / Redirect sinks paired with external non-benign HTTP URL
    has_exfil_sink = bool(_JS_EXFIL_CALL_RE.search(clean_code)) or any(
        t in decoded_low
        for t in (
            "xmlhttprequest",
            "sendbeacon",
            "location.href",
            "location.replace",
            "location.assign",
        )
    ) or ("fetch" in exact_strings) or (
        (_JS_SINK_LOC_BRACKET_RE.search(clean_code) or "location" in exact_strings)
        and (
            _JS_SINK_LOC_PROP_LIT_RE.search(clean_code)
            or "href" in exact_strings
            or "replace" in exact_strings
            or "assign" in exact_strings
        )
    )
    if has_exfil_sink:
        ext_urls: list[str] = []
        url_sources = clean_code + ("\n" + decoded_joined if decoded_joined else "")
        for um in _JS_HTTP_URL_RE.finditer(url_sources):
            raw_u = um.group(0).rstrip(".,;:")
            if _is_normalized_external_url(raw_u):
                ext_urls.append(raw_u)
                if len(ext_urls) >= 64:
                    break
        if ext_urls:
            has_cred_ctx = ("password" in combined_low) or ("passwd" in combined_low)
            is_strong_cat3 = has_cred_ctx or any(
                _is_suspicious_classified_url(u) for u in ext_urls
            )
            _add_sink("exfil/redirect+url", strong=is_strong_cat3)

    findings.matched_sinks = sinks
    findings.matched_strong_sinks = strong_sinks

    # 5. DOM / Phishing marker channel for Phase-2 HTML stub decision
    findings.matched_dom_markers = [
        marker for marker in _OBF_DOM_MARKERS if marker in combined_low
    ]
    return findings


# --------------------------------------------------------------------------- #
# Paket C: Static JS XOR / CharCode loop detection & decoding (Spec 021a)
# --------------------------------------------------------------------------- #

_XOR_MIN_STRING_LEN = 64
_XOR_MAX_STRING_LEN = 32 * 1024
_XOR_MIN_ARRAY_ITEMS = 24
_XOR_MAX_ARRAY_ITEMS = 8_192
_XOR_MAX_ANCHORS = 64
_XOR_MAX_DECODE_ATTEMPTS = 8
_XOR_MAX_PAYLOAD_CANDIDATES = 16
_XOR_MAX_DECODED_BYTES = 32 * 1024

_XOR_LOOP_CONSTRUCT_RE = re.compile(r"(?:\b(?:for|while)\b|\.\s*(?:map|reduce)\s*\()")
_XOR_OPERAND_RE = re.compile(r"[A-Za-z0-9_$\])]\s*\^=?\s*[A-Za-z0-9_$\[(]")
_XOR_KEY_NUM_RE = re.compile(r"\^=?\s*(0x[0-9a-fA-F]{1,2}|[1-9][0-9]{0,2})\b")
_XOR_KEY_VAR_RE = re.compile(
    r"\^=?\s*([A-Za-z_$][A-Za-z0-9_$]{0,31})(?![A-Za-z0-9_$])"
)
_XOR_VAR_NUM_DECL_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*=\s*"
    r"(0x[0-9a-fA-F]{1,2}|[1-9][0-9]{0,2})\b"
)
_XOR_VAR_STR_DECL_RE = re.compile(
    r"\b(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]{0,31}\s*=\s*"
    r"(?:'([^'\r\n\\]{2,64})'|\"([^\"\r\n\\]{2,64})\")"
)
_XOR_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{64,}$")

_XOR_SKIP_KEY_STRINGS = frozenset(
    {
        "utf-8",
        "utf8",
        "ascii",
        "latin1",
        "hex",
        "base64",
        "utf-16",
        "utf-16le",
        "utf-16be",
    }
)

_XOR_SINK_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("eval", _JS_SINK_EVAL_RE),
    ("new Function", _JS_SINK_NEW_FUNC_RE),
    ("document.write", _JS_SINK_DOC_WRITE_RE),
    ("innerHTML", _JS_SINK_INNERHTML_ASSIGN_RE),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(", re.IGNORECASE)),
    (
        "location=",
        re.compile(
            r"(?:(?<![A-Za-z0-9_$.])|\b(?:window|document|self|top)\.)"
            r"location(?:\.href)?\s*=(?!=)",
            re.IGNORECASE,
        ),
    ),
    (
        "location.replace",
        re.compile(
            r"(?:(?<![A-Za-z0-9_$.])|\b(?:window|document|self|top)\.)"
            r"location\.(?:replace|assign)\s*\(",
            re.IGNORECASE,
        ),
    ),
    ("ActiveXObject", re.compile(r"\bActiveXObject\s*\(", re.IGNORECASE)),
    ("WScript", re.compile(r"\bWScript\.", re.IGNORECASE)),
)


@dataclass
class JsXorFindings:
    """Structured result of :func:`detect_js_xor_decoder` (Spec 021a)."""

    detected: bool = False
    has_string_payload: bool = False
    has_byte_array_payload: bool = False
    decoded_payloads: list[str] = field(default_factory=list)
    matched_sinks: list[str] = field(default_factory=list)
    limit_hit: bool = False
    limit_reason: str = ""


def _extract_xor_payload_literals(
    text: str,
) -> tuple[list[str], list[list[int]], bool]:
    """Extract long string literals (1a) and byte/uint16 arrays (1b) in O(N).

    Returns ``(string_payloads, int_arrays, array_capped)``.
    Arrays with > 8,192 elements prefix-accept the first 8,192 elements and set
    ``array_capped = True`` (no 8.2 KiB evasion).
    """
    n = len(text)
    string_payloads: list[str] = []
    int_arrays: list[list[int]] = []
    array_capped = False
    exhausted_quotes: set[str] = set()

    # 1a. Quoted string literals (single, double, backtick) >= 64 chars
    i = 0
    while i < n and len(string_payloads) < _XOR_MAX_PAYLOAD_CANDIDATES:
        ch = text[i]
        if ch in ("'", '"'):
            lit, end_i, _trunc = _read_js_quoted_literal_escaped(
                text, i, exhausted_quotes, _XOR_MAX_STRING_LEN
            )
            if lit is not None and len(lit) >= _XOR_MIN_STRING_LEN:
                low_lit = lit.lstrip().lower()
                if not low_lit.startswith(("http://", "https://")):
                    ws_count = sum(1 for c in lit if c.isspace())
                    if ws_count * 5 < len(lit):  # < 20% whitespace
                        string_payloads.append(lit)
            i = max(end_i, i + 1)
            continue
        if ch == "`":
            if "`" in exhausted_quotes:
                i += 1
                continue
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < n and (j - i) <= _XOR_MAX_STRING_LEN + 1024:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    if len(buf) < _XOR_MAX_STRING_LEN:
                        buf.append(text[j + 1])
                    j += 2
                    continue
                if c == "`":
                    closed = True
                    j += 1
                    break
                if len(buf) < _XOR_MAX_STRING_LEN:
                    buf.append(c)
                j += 1
            if not closed:
                if j >= n:
                    exhausted_quotes.add("`")
                i = max(j, i + 1)
                continue
            lit = "".join(buf)
            if len(lit) >= _XOR_MIN_STRING_LEN:
                low_lit = lit.lstrip().lower()
                if not low_lit.startswith(("http://", "https://")):
                    ws_count = sum(1 for c in lit if c.isspace())
                    if ws_count * 5 < len(lit):
                        string_payloads.append(lit)
            i = j
            continue
        i += 1

    # 1b. Flat numeric arrays [n1, n2, ...] with >= 24 ints all in 0..65535
    pos = 0
    while pos < n and len(int_arrays) < _XOR_MAX_PAYLOAD_CANDIDATES:
        lb = text.find("[", pos)
        if lb == -1:
            break
        k = _skip_space(text, lb + 1)
        if k >= n or not text[k].isdigit():
            pos = lb + 1
            continue
        vals: list[int] = []
        valid = True
        arr_hit_cap = False
        while k < n:
            if text[k] == "]":
                k += 1
                break
            tok_start = k
            if text.startswith(("0x", "0X"), k):
                k += 2
                while k < n and text[k] in "0123456789abcdefABCDEF":
                    k += 1
            else:
                while k < n and text[k].isdigit():
                    k += 1
            if k == tok_start:
                valid = False
                break
            try:
                num = int(text[tok_start:k], 0)
            except ValueError:
                valid = False
                break
            if not (0 <= num <= 65535):
                valid = False
                break
            if len(vals) < _XOR_MAX_ARRAY_ITEMS:
                vals.append(num)
            else:
                arr_hit_cap = True
                # Prefix-accept first 8,192 elements and advance past closing ']'
                rb = text.find("]", k)
                k = rb + 1 if rb != -1 else n
                break
            k = _skip_space(text, k)
            if k < n and text[k] == ",":
                k = _skip_space(text, k + 1)
                if k < n and text[k] == "]":
                    k += 1
                    break
                continue
            if k < n and text[k] == "]":
                k += 1
                break
            valid = False
            break
        else:
            valid = False

        if valid and len(vals) >= _XOR_MIN_ARRAY_ITEMS:
            int_arrays.append(vals)
            if arr_hit_cap:
                array_capped = True
            pos = k
        else:
            pos = max(k, lb + 1)

    return string_payloads, int_arrays, array_capped


def _is_plausible_unicode_text(text: str, *, min_ratio: float = 0.80) -> bool:
    if not text:
        return False
    printable = 0
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            return False
        if 0x20 <= cp <= 0x7E or cp in (9, 10, 13) or (cp >= 0xA0 and ch.isprintable()):
            printable += 1
    return (printable / len(text)) >= min_ratio


def _find_xor_sinks(clean_text: str) -> list[str]:
    hits: list[str] = []
    for name, pat in _XOR_SINK_PATTERNS:
        if pat.search(clean_text):
            hits.append(name)
    if (
        "document.write" not in hits
        and _JS_SINK_DOC_BRACKET_RE.search(clean_text)
        and _JS_SINK_WRITE_LIT_RE.search(clean_text)
    ):
        hits.append("document[write]")
    if (
        "location.replace" not in hits
        and "location=" not in hits
        and _JS_SINK_LOC_BRACKET_RE.search(clean_text)
        and _JS_SINK_LOC_PROP_LIT_RE.search(clean_text)
    ):
        hits.append("location[prop]")
    return hits


def detect_js_xor_decoder(
    text: str,
    *,
    budget: DeobfBudget | None = None,
    max_scan_chars: int = MAX_INPUT,
) -> JsXorFindings:
    """Statically detect & decode JS XOR/CharCode loops under 3-AND gate (Spec 021a).

    Secondary-pass budget contract: never re-charges ``budget.used_input_chars``.
    """
    findings = JsXorFindings()
    if not text:
        return findings

    b = budget if budget is not None else DeobfBudget()
    input_truncated = len(text) > max_scan_chars
    scan_text = text[:max_scan_chars]
    low_scan = scan_text.lower()

    # Fast pre-check for Condition 2 anchors before full literal scan
    if "fromcharcode" not in low_scan and "textdecoder" not in low_scan:
        return findings

    # Condition 1: long static payload literal (1a string or 1b byte/uint16 array)
    str_payloads, int_arrays, array_capped = _extract_xor_payload_literals(scan_text)
    findings.has_string_payload = bool(str_payloads)
    findings.has_byte_array_payload = bool(int_arrays)
    if not str_payloads and not int_arrays:
        return findings

    # Condition 2: XOR + CharCode/Byte reconstruction loop anchored on rare primitives
    anchors: list[tuple[int, str]] = []
    per_needle_cap = _XOR_MAX_ANCHORS // 2
    for needle in ("fromcharcode", "textdecoder"):
        pos = 0
        found_for_needle = 0
        while found_for_needle < per_needle_cap and len(anchors) < _XOR_MAX_ANCHORS:
            idx = low_scan.find(needle, pos)
            if idx == -1:
                break
            anchors.append((idx, needle))
            found_for_needle += 1
            pos = idx + len(needle)

    confirmed_anchors: list[tuple[int, str, str]] = []
    n = len(scan_text)
    for pos, kind in anchors:
        lo = max(0, pos - 1_024)
        hi = min(n, pos + 1_024)
        win = scan_text[lo:hi]
        win_low = win.lower()
        if not _XOR_LOOP_CONSTRUCT_RE.search(win):
            continue
        if not _XOR_OPERAND_RE.search(win):
            continue
        if kind == "textdecoder" and "uint8array" not in win_low:
            continue
        if (
            kind == "fromcharcode"
            and not int_arrays
            and "charcodeat" not in win_low
            and "parseint(" not in win_low
        ):
            continue
        confirmed_anchors.append((pos, kind, win))

    if not confirmed_anchors:
        return findings

    # Gate 1 + Gate 2 satisfied: now array_capped can escalate to limit_hit
    if array_capped:
        findings.limit_hit = True
        findings.limit_reason = REASON_TABLE_LIMIT

    # C.3 Optional static XOR decoding (runs BEFORE Condition 3 so decoded sinks count!)
    candidate_keys: list[bytes] = []
    seen_keys: set[bytes] = set()

    def _add_key(kb: bytes) -> None:
        if kb and kb not in seen_keys and len(candidate_keys) < 8:
            seen_keys.add(kb)
            candidate_keys.append(kb)

    has_parseint = False
    for pos, _kind, win in confirmed_anchors[:4]:
        if "parseint(" in win.lower():
            has_parseint = True
        # 1. Direct single-byte key
        for km in _XOR_KEY_NUM_RE.finditer(win):
            try:
                kv = int(km.group(1), 0)
            except ValueError:
                continue
            if 1 <= kv <= 255:
                _add_key(bytes([kv]))
        # 1b. 1-level variable single-byte key in <= 1,024 backward window
        back_lo = max(0, pos - 2_048)
        back_win = scan_text[back_lo : min(n, pos + 1_024)]
        key_var_names = {km.group(1) for km in _XOR_KEY_VAR_RE.finditer(win)}
        if key_var_names:
            for vm in _XOR_VAR_NUM_DECL_RE.finditer(back_win):
                if vm.group(1) in key_var_names:
                    try:
                        kv = int(vm.group(2), 0)
                    except ValueError:
                        continue
                    if 1 <= kv <= 255:
                        _add_key(bytes([kv]))
        # 2. Repeating-key string literal in ±1,024 window + <= 1,024 before loop
        for sm in _XOR_VAR_STR_DECL_RE.finditer(back_win):
            raw_k = sm.group(1) if sm.group(1) is not None else sm.group(2)
            if raw_k and raw_k.lower() not in _XOR_SKIP_KEY_STRINGS:
                kb = raw_k.encode("latin-1", errors="ignore")
                if 2 <= len(kb) <= 64:
                    _add_key(kb)

    decoded_payloads: list[str] = []
    seen_decoded: set[str] = set()
    attempts = 0

    def _record_decoded(txt: str) -> bool:
        if not txt or txt in seen_decoded:
            return True
        if len(txt) > b.remaining_extra():
            findings.limit_hit = True
            if not findings.limit_reason:
                findings.limit_reason = REASON_OUTPUT_LIMIT
            return False
        seen_decoded.add(txt)
        decoded_payloads.append(txt)
        b.used_extra_chars += len(txt)
        return True

    # Build ordered list of (kind, payload) pairs and enforce global attempts cap = 8
    payload_items: list[tuple[str, list[int] | str]] = []
    for arr in int_arrays:
        payload_items.append(("arr", arr))
    for s in str_payloads:
        payload_items.append(("str", s))

    budget_exhausted = False
    for p_kind, payload in payload_items:
        if attempts >= _XOR_MAX_DECODE_ATTEMPTS or budget_exhausted:
            break
        for kb in candidate_keys:
            if attempts >= _XOR_MAX_DECODE_ATTEMPTS or budget_exhausted:
                break
            rem = b.remaining_extra()
            if rem <= 0:
                findings.limit_hit = True
                if not findings.limit_reason:
                    findings.limit_reason = REASON_OUTPUT_LIMIT
                budget_exhausted = True
                break
            cap = min(_XOR_MAX_DECODED_BYTES, rem)
            attempts += 1
            klen = len(kb)
            decoded: str | None = None

            if p_kind == "arr" and isinstance(payload, list):
                vals = payload
                sliced = vals[:cap]
                if all(0 <= v <= 255 for v in sliced):
                    xored = bytes(v ^ kb[idx % klen] for idx, v in enumerate(sliced))
                    decoded = decode_text_bytes(xored, min_ratio=0.80)
                else:
                    # uint16 code units: decode via chr() to avoid bytes() ValueError
                    cand = "".join(
                        chr(v ^ kb[idx % klen]) for idx, v in enumerate(sliced)
                    )
                    if _is_plausible_unicode_text(cand, min_ratio=0.80):
                        decoded = cand
            elif isinstance(payload, str):
                s_val = payload
                # Format 1: Hex-pair string
                if (
                    len(s_val) % 2 == 0
                    and _XOR_HEX_ONLY_RE.match(s_val)
                    and (has_parseint or len(s_val) >= 64)
                ):
                    try:
                        raw_h = bytes.fromhex(s_val[: cap * 2])
                    except ValueError:
                        raw_h = b""
                    if raw_h:
                        xored = bytes(
                            bv ^ kb[idx % klen] for idx, bv in enumerate(raw_h)
                        )
                        decoded = decode_text_bytes(xored, min_ratio=0.80)
                # Format 2: Raw string literal
                if decoded is None:
                    sliced_s = s_val[:cap]
                    if all(ord(c) <= 255 for c in sliced_s):
                        xored = bytes(
                            (ord(c) ^ kb[idx % klen]) & 0xFF
                            for idx, c in enumerate(sliced_s)
                        )
                        decoded = decode_text_bytes(xored, min_ratio=0.80)
                    else:
                        cand = "".join(
                            chr(ord(c) ^ kb[idx % klen])
                            for idx, c in enumerate(sliced_s)
                        )
                        if _is_plausible_unicode_text(cand, min_ratio=0.80):
                            decoded = cand

            if decoded:
                if not _record_decoded(decoded):
                    budget_exhausted = True
                    break
                # Found valid key for this payload; move to next payload
                break

    # Condition 3: Dangerous dynamic sink with spatial proximity (boilerplate-stripped)
    matched_sinks: list[str] = []

    def _merge_sinks(found_list: list[str]) -> None:
        for s_name in found_list:
            if s_name not in matched_sinks:
                matched_sinks.append(s_name)

    if len(scan_text) < 32_768:
        clean_full = _OBF_BOILERPLATE_RE.sub(" ", scan_text)
        _merge_sinks(_find_xor_sinks(clean_full))
    else:
        for pos, _kind, _win in confirmed_anchors:
            near_slice = scan_text[pos : min(n, pos + 8_192)]
            clean_near = _OBF_BOILERPLATE_RE.sub(" ", near_slice)
            _merge_sinks(_find_xor_sinks(clean_near))
            if matched_sinks:
                break

    for dec_text in decoded_payloads:
        clean_dec = _OBF_BOILERPLATE_RE.sub(" ", dec_text)
        _merge_sinks(_find_xor_sinks(clean_dec))

    if not matched_sinks:
        return findings

    findings.detected = True
    findings.matched_sinks = matched_sinks
    findings.decoded_payloads = decoded_payloads
    if input_truncated and not findings.limit_hit:
        findings.limit_hit = True
        findings.limit_reason = REASON_INPUT_LIMIT
    return findings
