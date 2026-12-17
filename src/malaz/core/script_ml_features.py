"""Deterministic 160-dim offline feature extractor and canonical router for Script & HTML ML.

Layer 2 module (Stdlib + NumPy + Layer-2 Malaz core helpers; zero ``gui``/``workers``/
``PySide6``/``pefile``/``lightgbm`` imports). Implements Spec 024 (Rev. 2 Final):

* Canonical 7-class disjoint router (:func:`resolve_script_ml_route`) shared by
  ``GenericPipeline``, ``WebContentPipeline``, and the lab feature extractor.
* Bounded Head+Tail text window (256 KiB + 64 KiB = 320 KiB) with deterministic
  UTF-16/BOM decoding (:func:`malaz.core.magic.decode_utf16_if_detected`).
* Strict $O(N)$ regexes with in-loop deadline checks every 1,000 matches.
* Identical train/serve deobfuscation path (no ``pre_deobf_text`` shortcut).
* URL/IP/Blob masking before MurmurHash3 token (60) and structural bigram (32) bins.
"""

from __future__ import annotations

import math
import re
import time
from typing import Literal

import numpy as np

from .ember_common_features import (
    SkipReason,
    _shannon_entropy_from_counts,
    murmurhash3_x86_32,
)
from .js_deobf import deobfuscate_js_detailed
from .magic import decode_utf16_if_detected
from .script_deobf import (
    DeobfBudget,
    deobfuscate_batch,
    deobfuscate_powershell,
    extract_vba_strings,
)

# --------------------------------------------------------------------------- #
# Canonical constants (Single Source of Truth, imported by core/script_ml.py)
# --------------------------------------------------------------------------- #

SCRIPT_ML_FEATURE_DIM: int = 160
SCRIPT_ML_TYPES: tuple[str, ...] = (
    "js",
    "ps1",
    "vbs",
    "hta",
    "batch",
    "html",
    "svg",
)
SCRIPT_ML_TYPE_TO_ID: dict[str, int] = {
    kind: idx for idx, kind in enumerate(SCRIPT_ML_TYPES)
}
SCRIPT_ML_HEAD_BYTES: int = 256 * 1024
SCRIPT_ML_TAIL_BYTES: int = 64 * 1024
SCRIPT_ML_WINDOW_BYTES: int = SCRIPT_ML_HEAD_BYTES + SCRIPT_ML_TAIL_BYTES
SCRIPT_ML_MAX_TOKENS: int = 20_000
SCRIPT_ML_DEADLINE_SECONDS: float = 1.5

_SCRIPT_ML_RAW_CHUNK_BYTES: int = 256 * 1024
_SCRIPT_ML_MAX_LINES: int = 50_000
_SCRIPT_ML_HTML_MAX_TAGS: int = 20_000
_SCRIPT_ML_DEOBF_MAX_CHARS: int = 256 * 1024
_SCRIPT_ML_DEADLINE_STRIDE: int = 1_000
_SCRIPT_ML_TOKEN_BINS: int = 60
_SCRIPT_ML_BIGRAM_BINS: int = 32

_SCRIPT_ML_HTML_SUFFIXES: frozenset[str] = frozenset(
    {".html", ".htm", ".shtml", ".xhtml", ".xht", ".mht", ".mhtml"}
)
_SCRIPT_ML_GENERIC_SUFFIX_MAP: dict[str, str] = {
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".ps1": "ps1",
    ".psm1": "ps1",
    ".psd1": "ps1",
    ".vbs": "vbs",
    ".vbe": "vbs",
    ".bat": "batch",
    ".cmd": "batch",
}
_SCRIPT_ML_GENERIC_MAGIC_TYPES: frozenset[str] = frozenset({"js", "ps1", "vbs", "batch"})

# Precomputed ASCII byte class index arrays for fast C-speed character ratios.
_ASCII_WS_IDX = np.array([9, 10, 11, 12, 13, 32], dtype=np.intp)
_ASCII_DIGIT_IDX = np.arange(48, 58, dtype=np.intp)
_ASCII_UPPER_IDX = np.arange(65, 91, dtype=np.intp)
_ASCII_ALPHA_IDX = np.concatenate(
    [np.arange(65, 91, dtype=np.intp), np.arange(97, 123, dtype=np.intp)]
)
_ASCII_PUNCT_IDX = np.concatenate(
    [
        np.arange(33, 48, dtype=np.intp),
        np.arange(58, 65, dtype=np.intp),
        np.arange(91, 97, dtype=np.intp),
        np.arange(123, 127, dtype=np.intp),
    ]
)
_ASCII_QUOTE_IDX = np.array([34, 39], dtype=np.intp)
_ASCII_ESCAPE_IDX = np.array([92, 94, 96], dtype=np.intp)  # \, ^, `
_ASCII_BRACKET_IDX = np.array([40, 41, 91, 93, 123, 125], dtype=np.intp)  # ()[]{}

# --------------------------------------------------------------------------- #
# Linear regex patterns (all audited by tests/test_regex_safety.py)
# --------------------------------------------------------------------------- #

_ALNUM_RUN_RX = re.compile(r"[A-Za-z0-9+/=_-]+")
_B64_CANDIDATE_RX = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_HEX_UNI_ESC_RX = re.compile(
    r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}|%[0-9a-fA-F]{2})"
)
_SCRIPT_URL_RX = re.compile(r"https?://[^\s\"'<>`]{1,2048}", re.IGNORECASE)
_SCRIPT_IPV4_RX = re.compile(
    r"(?<![0-9.])(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    r"\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    r"\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    r"\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9.])"
)
_VBS_CHR_CALL_RX = re.compile(r"\bchr[wb$]?\s*\(\s*(\d{1,5})\s*\)", re.IGNORECASE)
_VBS_CONCAT_RX = re.compile(r'"\s*[&+]\s*"')
_JS_FUNCTION_CTOR_RX = re.compile(r"(?<![A-Za-z0-9_$.])Function\s*\(", re.ASCII)

_TOKEN_HASH_RX = re.compile(r"[a-z_][a-z0-9_]{1,31}")
_STRUCT_LEXER_RX = re.compile(
    r"[a-z_][a-z0-9_]{0,31}|[()\[\]{}=+\-*/^&|<>!;:,\"']"
)

# Block 4: 24 strictly linear suspicious API / LOLBin / Phishing clusters (NO mailto:!)
# Compiled in ASCII lowercase mode and matched against ``text.lower()`` after a C-speed
# substring pre-check, eliminating 24x Unicode IGNORECASE scans on 320 KiB inputs.
_API_CLUSTER_SPECS: tuple[tuple[tuple[str, ...], re.Pattern[str]], ...] = (
    # --- Exec / Shell (6) ---
    (
        ("eval", "function"),
        re.compile(r"(?:\beval\s*\(|\bnew\s+function\b)", re.ASCII),
    ),
    (
        ("wscript.shell", "createobject", "activexobject", "filesystemobject"),
        re.compile(
            r"\b(?:wscript\.shell|createobject|activexobject|scripting\.filesystemobject)\b",
            re.ASCII,
        ),
    ),
    (
        ("invoke-expression", "iex"),
        re.compile(r"\b(?:invoke-expression|iex)\b", re.ASCII),
    ),
    (
        ("start-process", "shellexecute", "shell.application"),
        re.compile(
            r"\b(?:start-process|shellexecute[aw]?|shell\.application)\b",
            re.ASCII,
        ),
    ),
    (
        ("cmd", "powershell", "pwsh"),
        re.compile(
            r"\b(?:cmd(?:\.exe)?\s+/c|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b",
            re.ASCII,
        ),
    ),
    (
        ("mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "cscript", "wscript"),
        re.compile(
            r"\b(?:mshta|rundll32|regsvr32|certutil|bitsadmin|cscript|wscript)(?:\.exe)?\b",
            re.ASCII,
        ),
    ),
    # --- Network / Dropper (6) ---
    (
        ("webclient", "downloadstring", "downloadfile", "downloaddata"),
        re.compile(
            r"\b(?:webclient|downloadstring|downloadfile|downloaddata)\b",
            re.ASCII,
        ),
    ),
    (
        ("invoke-webrequest", "invoke-restmethod", "iwr", "irm"),
        re.compile(
            r"\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b",
            re.ASCII,
        ),
    ),
    (
        ("curl", "wget"),
        re.compile(r"\b(?:curl|wget)(?:\.exe)?\b", re.ASCII),
    ),
    (
        ("xmlhttprequest", "msxml2.", "winhttp."),
        re.compile(
            r"\b(?:xmlhttprequest|msxml2\.xmlhttp|msxml2\.serverxmlhttp|winhttp\.winhttprequest)\b",
            re.ASCII,
        ),
    ),
    (
        ("fetch",),
        re.compile(r"\bfetch\s*\(", re.ASCII),
    ),
    (
        ("adodb.stream", "savetofile", "writeallbytes", "out-file", "set-content"),
        re.compile(
            r"\b(?:adodb\.stream|savetofile|writeallbytes|out-file|set-content)\b",
            re.ASCII,
        ),
    ),
    # --- Obfuscation / Evasion (6) ---
    (
        ("-enc",),
        re.compile(r"(?<![a-z0-9_])-(?:enc|enco|encod|encodedcommand)\b", re.ASCII),
    ),
    (
        ("-nop", "-ep", "-executionpolicy", "-bypass"),
        re.compile(
            r"(?<![a-z0-9_])-(?:nop|noprofile|ep\s+bypass|executionpolicy\s+bypass|bypass)\b",
            re.ASCII,
        ),
    ),
    (
        ("-windowstyle", "-w"),
        re.compile(r"(?<![a-z0-9_])-(?:windowstyle\s+hidden|w\s+hidden|w\s+1)\b", re.ASCII),
    ),
    (
        ("frombase64string", "atob", "unescape", "decodeuri"),
        re.compile(
            r"\b(?:frombase64string|atob|unescape|decodeuricomponent|decodeuri)\b",
            re.ASCII,
        ),
    ),
    (
        ("fromcharcode", "chr", "[char]"),
        re.compile(r"(?:\bfromcharcode\b|\bchr[wb$]?\s*\(|\[char\])", re.ASCII),
    ),
    (
        (
            "amsi",
            "etweventwrite",
            "virtualalloc",
            "writeprocessmemory",
            "reflection.assembly",
            "loadwithpartialname",
        ),
        re.compile(
            r"\b(?:amsiinitfailed|amsiscanbuffer|amsiutils|etweventwrite|"
            r"virtualalloc|writeprocessmemory|reflection\.assembly|loadwithpartialname)\b",
            re.ASCII,
        ),
    ),
    # --- HTML / Phishing / Smuggling (6, explicitly NO mailto:) ---
    (
        ("blob", "createobjecturl", "mssave"),
        re.compile(
            r"\b(?:new\s+blob|createobjecturl|mssaveoropenblob|mssaveblob)\b",
            re.ASCII,
        ),
    ),
    (
        ("document.write", "innerhtml", "outerhtml", "insertadjacenthtml"),
        re.compile(
            r"\b(?:document\.write|document\.writeln|innerhtml|outerhtml|insertadjacenthtml)\b",
            re.ASCII,
        ),
    ),
    (
        ("<iframe", "srcdoc"),
        re.compile(r"(?:<iframe\b|\bsrcdoc\s*=)", re.ASCII),
    ),
    (
        ("location", "refresh"),
        re.compile(
            r"(?:\bwindow\.location|\blocation\.replace|\blocation\.href\s*=|"
            r"http-equiv\s*=\s*[\"']?refresh\b)",
            re.ASCII,
        ),
    ),
    (
        ("password", "formaction", "action"),
        re.compile(
            r"(?:type\s*=\s*[\"']?password\b|\bformaction\s*=|<form\b[^<>\n]{0,80}\baction\s*=)",
            re.ASCII,
        ),
    ),
    (
        ("onload", "onerror", "onmouseover", "api.telegram.org", "discord.com/api/webhooks", "sendbeacon"),
        re.compile(
            r"(?:\bonload\s*=|\bonerror\s*=|\bonmouseover\s*=|"
            r"api\.telegram\.org|discord\.com/api/webhooks|\bsendbeacon\s*\()",
            re.ASCII,
        ),
    ),
)

_API_CLUSTER_PATTERNS = tuple(pat for _, pat in _API_CLUSTER_SPECS)

if len(_API_CLUSTER_PATTERNS) != 24:
    raise RuntimeError("Block 4 must contain exactly 24 API clusters")


# --------------------------------------------------------------------------- #
# Canonical disjoint routing (Single Source of Truth)
# --------------------------------------------------------------------------- #


def resolve_script_ml_route(
    detected_type: str,
    suffix: str,
    *,
    is_svg: bool = False,
) -> tuple[Literal["generic", "web"] | None, str | None]:
    """Return the unique ``(pipeline_route, canonical_script_type)`` or ``(None, None)``.

    Strictly disjoint across ``GenericPipeline`` and ``WebContentPipeline``:
    Web types take priority (mirroring ``Dispatcher._select_pipelines``), plain
    XML without ``<svg>`` always returns ``(None, None)``, and generic script
    types run only when no Web predicate matches.
    """
    det = (detected_type or "").lower().strip()
    suf = (suffix or "").lower().strip()

    # 1. Web priority (exact mirror of Dispatcher._select_pipelines)
    if suf == ".hta":
        return ("web", "hta")
    if is_svg or suf == ".svg":
        return ("web", "svg")
    if det == "html" or suf in _SCRIPT_ML_HTML_SUFFIXES:
        return ("web", "html")
    if det == "xml":
        return (None, None)

    # 2. Generic fallback (only when Web predicate does not match)
    kind = _SCRIPT_ML_GENERIC_SUFFIX_MAP.get(suf)
    if kind is not None:
        return ("generic", kind)
    if det in _SCRIPT_ML_GENERIC_MAGIC_TYPES:
        return ("generic", det)
    return (None, None)


# --------------------------------------------------------------------------- #
# Internal helpers (bounded, deadline-checked, linear)
# --------------------------------------------------------------------------- #


def _deadline_expired(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _signed_log1p(delta: int | float) -> float:
    if delta == 0:
        return 0.0
    return math.copysign(math.log1p(abs(float(delta))), float(delta))


_ASCII_DIGIT_RX = re.compile(r"[0-9]", re.ASCII)
_ASCII_ALPHA_RX = re.compile(r"[A-Za-z]", re.ASCII)


def _is_blob_token(tok: str) -> bool:
    """True for long Base64/Hex-like tokens (>= 40 chars) while preserving CamelCase JS IDs."""
    has_digit = _ASCII_DIGIT_RX.search(tok) is not None
    has_alpha = _ASCII_ALPHA_RX.search(tok) is not None
    if has_digit and has_alpha:
        return True
    if not (has_digit or has_alpha):
        return False
    return ("+" in tok) or ("/" in tok) or ("=" in tok)


def _count_regex_bounded(
    pattern: re.Pattern[str],
    text: str,
    *,
    deadline: float | None,
) -> tuple[int, bool]:
    """Count regex matches with in-loop deadline checks every 1,000 matches."""
    count = 0
    for match_idx, _m in enumerate(pattern.finditer(text), start=1):
        count += 1
        if match_idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return count, True
    return count, False


def _count_b64_blobs(text: str, *, deadline: float | None) -> tuple[int, bool]:
    count = 0
    for match_idx, m in enumerate(_B64_CANDIDATE_RX.finditer(text), start=1):
        if _is_blob_token(m.group(0)):
            count += 1
        if match_idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return count, True
    return count, False


def _longest_alnum_run(text: str, *, deadline: float | None) -> tuple[int, bool]:
    best = 0
    for match_idx, m in enumerate(_ALNUM_RUN_RX.finditer(text), start=1):
        length = m.end() - m.start()
        if length > best:
            best = length
        if match_idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return best, True
    return best, False


def _text_shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    raw = text.encode("utf-8", errors="replace")
    if not raw:
        return 0.0
    counts = np.bincount(np.frombuffer(raw, dtype=np.uint8), minlength=256)
    return _shannon_entropy_from_counts(counts, len(raw))


_HTML_WS: str = " \t\r\n\f"
_HTML_ATTR_NAME_STOP: str = " \t\r\n\f=/>\"'<"
_HTML_ATTR_UNQUOTED_STOP: str = " \t\r\n\f><"
_HTML_SCRIPT_END_FOLLOW: str = ">/ \t\n\r\f"
_ASCII_LOWER_TABLE: dict[int, int] = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)


def _scan_open_tag_linear(
    work: str,
    low_work: str,
    start_idx: int,
    n: int,
    exhausted_quotes: set[str],
    deadline: float | None,
) -> tuple[int, int, bool, list[str], bool]:
    """Strict O(N) quote-aware attribute & end-of-tag scanner (zero regexes).

    Returns ``(gt_idx, next_pos, self_closing, extracted_scripts, timed_out)``.
    ``gt_idx == -1`` indicates an unclosed tag (either hit an unquoted ``<`` or
    EOF); ``next_pos`` always advances strictly monotonically past ``start_idx``
    so the caller never re-scans bytes.
    """
    idx = start_idx
    extracted: list[str] = []
    attr_steps = 0
    while idx < n:
        while idx < n and work[idx] in _HTML_WS:
            idx += 1
        if idx >= n:
            return -1, n, False, extracted, False

        ch = work[idx]
        if ch == ">":
            return idx, idx + 1, False, extracted, False
        if ch == "<":
            return -1, idx, False, extracted, False
        if ch == "/":
            if idx + 1 < n and work[idx + 1] == ">":
                return idx + 1, idx + 2, True, extracted, False
            idx += 1
            continue

        attr_steps += 1
        if attr_steps % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return -1, n, False, extracted, True

        a_start = idx
        while idx < n and work[idx] not in _HTML_ATTR_NAME_STOP:
            idx += 1
        if idx == a_start:
            # Stray '=', '"', or "'" outside attribute position — advance 1 char.
            idx += 1
            continue
        attr_name = low_work[a_start:idx]

        while idx < n and work[idx] in _HTML_WS:
            idx += 1
        if idx >= n or work[idx] != "=":
            continue

        idx += 1  # consume '='
        while idx < n and work[idx] in _HTML_WS:
            idx += 1
        if idx >= n:
            return -1, n, False, extracted, False

        val_ch = work[idx]
        if val_ch == '"' or val_ch == "'":
            if val_ch in exhausted_quotes:
                idx += 1
                continue
            q_end = work.find(val_ch, idx + 1)
            if q_end == -1:
                exhausted_quotes.add(val_ch)
                idx += 1
                continue
            val = work[idx + 1 : q_end]
            idx = q_end + 1
        else:
            v_start = idx
            while idx < n and work[idx] not in _HTML_ATTR_UNQUOTED_STOP:
                idx += 1
            val = work[v_start:idx]

        if not val:
            continue
        if attr_name.startswith("on") and len(attr_name) >= 3:
            extracted.append(val)
        elif attr_name in ("href", "src", "xlink:href", "action"):
            stripped = val.lstrip()
            low_val = stripped[:16].translate(_ASCII_LOWER_TABLE)
            if low_val.startswith(("javascript:", "vbscript:")):
                extracted.append(stripped)

    return -1, n, False, extracted, False


def _extract_web_scripts(
    text: str,
    *,
    deadline: float | None,
) -> tuple[str, bool, bool]:
    """Strict O(N) HTML/SVG/HTA extractor for ``<script>`` bodies and inline handlers.

    Replaces stdlib ``HTMLParser`` to avoid Python's quadratic ``O(N^2)``
    backtracking on adversarial unclosed tags (``<a <a ...``) and HTML5 abrupt
    comments (``<!-- --!>``), while keeping full HTML5 comment (``<!-->``,
    ``<!--->``, ``-->``, ``--!>``), quote-aware attribute, oversized tag,
    ``>320 KiB`` Head+Tail window, and SVG ``<![CDATA[...]]>`` fidelity.
    """
    window_truncated = len(text) > SCRIPT_ML_WINDOW_BYTES
    work = text[: SCRIPT_ML_WINDOW_BYTES + 1]
    # Length-preserving 1:1 ASCII fold: Unicode .lower() expands chars like
    # U+0130 ("\u0130" -> "i\u0307"), which would desynchronize work/low_work indices.
    low_work = work.translate(_ASCII_LOWER_TABLE)
    n = len(work)
    scan_limit_hit = False
    chunks: list[str] = []
    collected_chars = 0
    tag_count = 0

    def _append_chunk(chunk: str) -> None:
        nonlocal collected_chars, scan_limit_hit
        if not chunk or scan_limit_hit:
            return
        remaining = _SCRIPT_ML_DEOBF_MAX_CHARS - collected_chars
        if remaining <= 0:
            scan_limit_hit = True
            return
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            collected_chars += remaining
            scan_limit_hit = True
        else:
            chunks.append(chunk)
            collected_chars += len(chunk)

    exhausted_quotes: set[str] = set()
    no_std_comment = False
    no_bang_comment = False
    next_std_comment = -1
    next_bang_comment = -1
    no_close_gt = False
    next_close_gt = -1

    pos = 0
    while pos < n and not scan_limit_hit:
        lt = work.find("<", pos)
        if lt == -1:
            break
        tag_count += 1
        if tag_count > _SCRIPT_ML_HTML_MAX_TAGS:
            scan_limit_hit = True
            break
        if (
            tag_count % _SCRIPT_ML_DEADLINE_STRIDE == 0
            and _deadline_expired(deadline)
        ):
            return "", True, True

        # 1. HTML5 comment: handle abrupt '<!-->' / '<!--->' and cached '-->' / '--!>'
        if work.startswith("<!--", lt):
            if work.startswith("<!-->", lt):
                pos = lt + 5
                continue
            if work.startswith("<!--->", lt):
                pos = lt + 6
                continue
            if not no_std_comment and next_std_comment < lt + 4:
                next_std_comment = work.find("-->", lt + 4)
                if next_std_comment == -1:
                    no_std_comment = True
            if not no_bang_comment and next_bang_comment < lt + 4:
                next_bang_comment = work.find("--!>", lt + 4)
                if next_bang_comment == -1:
                    no_bang_comment = True
            if no_std_comment and no_bang_comment:
                break
            pos = (
                next_std_comment + 3
                if not no_std_comment
                and (no_bang_comment or next_std_comment < next_bang_comment)
                else next_bang_comment + 4
            )
            continue

        # 2. Closing tag </...> (cached '>' lookup so unclosed '</' stays O(N))
        if lt + 1 < n and work[lt + 1] == "/":
            if not no_close_gt and next_close_gt < lt + 2:
                next_close_gt = work.find(">", lt + 2)
                if next_close_gt == -1:
                    no_close_gt = True
            if no_close_gt:
                break
            pos = next_close_gt + 1
            continue

        # 3. Opening tag <tagname ...>
        if lt + 1 < n and work[lt + 1].isascii() and work[lt + 1].isalpha():
            name_end = lt + 2
            while name_end < n and (
                work[name_end].isalnum() or work[name_end] in ("-", ":", "_")
            ):
                name_end += 1
            tag_name = low_work[lt + 1 : name_end]

            gt, next_pos, self_closing, attr_scripts, timed_out = _scan_open_tag_linear(
                work, low_work, name_end, n, exhausted_quotes, deadline
            )
            if timed_out:
                return "", True, True
            for script_val in attr_scripts:
                _append_chunk(script_val)
            if gt == -1:
                pos = next_pos
                continue

            if tag_name == "script" and not self_closing:
                search_from = gt + 1
                close_idx = -1
                while True:
                    cand = low_work.find("</script", search_from)
                    if cand == -1:
                        break
                    after = low_work[cand + 8 : cand + 9]
                    if not after or after in _HTML_SCRIPT_END_FOLLOW:
                        close_idx = cand
                        break
                    search_from = cand + 8
                body = work[gt + 1 :] if close_idx == -1 else work[gt + 1 : close_idx]
                if "<![CDATA[" in body:
                    body = body.replace("<![CDATA[", "").replace("]]>", "")
                _append_chunk(body)
                if close_idx == -1:
                    break
                close_gt = work.find(">", close_idx + 8)
                pos = (close_gt + 1) if close_gt != -1 else n
            else:
                pos = next_pos
            continue

        # 4. Any other '<' (<!DOCTYPE>, <?xml?>, literal '<')
        pos = lt + 1

    return "\n".join(chunks), (window_truncated or scan_limit_hit), False

def _deobfuscate_vbs_linear(
    text: str,
    *,
    deadline: float | None,
) -> tuple[str, bool, list[str], bool, bool]:
    """Linear VBS Chr/ChrW & string-concat normalization (Spec 024 Block 3).

    Returns ``(deobf_text, changed, techniques, limit_hit, timed_out)``.
    """
    limit_hit = len(text) > _SCRIPT_ML_DEOBF_MAX_CHARS
    work = text[:_SCRIPT_ML_DEOBF_MAX_CHARS]
    techniques: list[str] = []

    out_parts: list[str] = []
    last_end = 0
    chr_replaced = False
    for match_idx, m in enumerate(_VBS_CHR_CALL_RX.finditer(work), start=1):
        if match_idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return text, False, techniques, limit_hit, True
        code = int(m.group(1))
        if 9 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
            out_parts.append(work[last_end : m.start()])
            ch = chr(code)
            escaped = '""' if ch == '"' else ch
            out_parts.append(f'"{escaped}"')
            last_end = m.end()
            chr_replaced = True

    if chr_replaced:
        out_parts.append(work[last_end:])
        work = "".join(out_parts)
        techniques.append("vbs_chr")

    if _deadline_expired(deadline):
        return text, False, techniques, limit_hit, True

    merged, n_concat = _VBS_CONCAT_RX.subn("", work)
    if n_concat > 0:
        work = merged
        techniques.append("vbs_concat")

    reconstructed = extract_vba_strings(text[:_SCRIPT_ML_DEOBF_MAX_CHARS])
    if reconstructed:
        extra = "\n".join(reconstructed)[:_SCRIPT_ML_DEOBF_MAX_CHARS]
        if extra:
            work = f"{work}\n{extra}"
            if "vbs_concat" not in techniques:
                techniques.append("vbs_extract_strings")

    changed = bool(techniques) and work != text[:_SCRIPT_ML_DEOBF_MAX_CHARS]
    return work, changed, techniques, limit_hit, False


def _run_type_deobf(
    text: str,
    file_type: str,
    *,
    deadline: float | None,
) -> tuple[str, bool, int, bool, bool]:
    """Run deterministic per-type deobfuscation (identical train & serve).

    Returns ``(deobf_text, changed, n_techniques, limit_hit, timed_out)``.
    """
    if _deadline_expired(deadline):
        return text, False, 0, False, True

    budget = DeobfBudget(max_input_chars=_SCRIPT_ML_DEOBF_MAX_CHARS)

    if file_type == "ps1":
        res = deobfuscate_powershell(text, explicit_script=True, budget=budget)
        deobf_text = res.text
        if res.decoded_blobs:
            deobf_text = f"{deobf_text}\n" + "\n".join(res.decoded_blobs)
        return (
            deobf_text,
            bool(res.changed or res.decoded_blobs),
            len(res.techniques),
            bool(res.limit_hit),
            False,
        )

    if file_type == "batch":
        res = deobfuscate_batch(text, explicit_script=True, budget=budget)
        return (
            res.text,
            bool(res.changed),
            len(res.techniques),
            bool(res.limit_hit),
            False,
        )

    if file_type == "js":
        res = deobfuscate_js_detailed(text, explicit_script=True, budget=budget)
        return (
            res.text,
            bool(res.changed),
            len(res.techniques),
            bool(res.limit_hit),
            False,
        )

    if file_type in ("html", "svg"):
        extracted, html_limit, timed_out = _extract_web_scripts(text, deadline=deadline)
        if timed_out:
            return text, False, 0, True, True
        if not extracted:
            return text, False, 0, html_limit, False
        res = deobfuscate_js_detailed(extracted, explicit_script=True, budget=budget)
        return (
            res.text if res.changed else extracted,
            bool(res.changed),
            len(res.techniques),
            bool(html_limit or res.limit_hit),
            False,
        )

    if file_type == "hta":
        extracted, html_limit, timed_out = _extract_web_scripts(text, deadline=deadline)
        if timed_out:
            return text, False, 0, True, True
        target = extracted if extracted else text[:_SCRIPT_ML_DEOBF_MAX_CHARS]
        js_res = deobfuscate_js_detailed(target, explicit_script=True, budget=budget)
        if _deadline_expired(deadline):
            return text, False, 0, True, True
        vbs_text, vbs_changed, vbs_techs, vbs_limit, vbs_timeout = _deobfuscate_vbs_linear(
            target, deadline=deadline
        )
        if vbs_timeout:
            return text, False, 0, True, True
        merged_techs = set(js_res.techniques) | set(vbs_techs)
        parts: list[str] = []
        if js_res.changed:
            parts.append(js_res.text)
        if vbs_changed:
            parts.append(vbs_text)
        if not parts:
            parts.append(target)
        return (
            "\n".join(parts),
            bool(js_res.changed or vbs_changed),
            len(merged_techs),
            bool(html_limit or js_res.limit_hit or vbs_limit),
            False,
        )

    # file_type == "vbs"
    vbs_text, vbs_changed, vbs_techs, vbs_limit, vbs_timeout = _deobfuscate_vbs_linear(
        text, deadline=deadline
    )
    if vbs_timeout:
        return text, False, 0, True, True
    return vbs_text, vbs_changed, len(vbs_techs), vbs_limit, False


def _count_api_clusters(
    text: str,
    *,
    deadline: float | None,
) -> tuple[list[int], bool]:
    low = text.lower()
    counts: list[int] = []
    for idx, (needles, pat) in enumerate(_API_CLUSTER_SPECS):
        if _deadline_expired(deadline):
            return counts, True
        if not any(needle in low for needle in needles):
            counts.append(0)
            continue
        cnt, timed_out = _count_regex_bounded(pat, low, deadline=deadline)
        if timed_out:
            return counts, True
        if idx == 0 and "Function" in text:
            # Count bare JS Function(...) constructor calls case-sensitively
            # without counting benign lowercase function() declarations or
            # double-counting "new Function(". Match the exact ASCII \bnew\s+
            # condition of _API_CLUSTER_SPECS[0] in O(N) so Unicode JS whitespace
            # (e.g. U+00A0 NBSP in ``new\u00a0Function(...)``) is never dropped
            # between the two checks, non-word-boundary ``aNew Function(...)``
            # is not suppressed, and >5 ASCII spaces do not double-count.
            bare_cnt = 0
            prev_end = 0
            for m_idx, m in enumerate(_JS_FUNCTION_CTOR_RX.finditer(text), start=1):
                if m_idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
                    return counts, True
                k = m.start()
                while k > prev_end and text[k - 1] in " \t\n\r\f\v":
                    k -= 1
                preceded_by_new = (
                    k < m.start()
                    and k >= 3
                    and text[k - 3 : k].translate(_ASCII_LOWER_TABLE) == "new"
                    and (
                        k == 3
                        or not (
                            text[k - 4].isascii()
                            and (text[k - 4].isalnum() or text[k - 4] == "_")
                        )
                    )
                )
                if not preceded_by_new:
                    bare_cnt += 1
                prev_end = m.end()
            cnt += bare_cnt
        counts.append(cnt)
    return counts, False


def _mask_script_text_for_hashing(
    text: str,
    *,
    deadline: float | None = None,
) -> tuple[str, bool]:
    """Replace URLs, IPv4 addresses, and long Base64/Hex blobs with placeholders.

    Prevents the GBDT from memorizing C2 URLs, campaign IPs, or static payloads
    while keeping normal CamelCase JS/PS identifiers intact.
    """
    if _deadline_expired(deadline):
        return "", True
    # Step 1: mask URLs -> __url__
    masked = _SCRIPT_URL_RX.sub(" __url__ ", text)
    if _deadline_expired(deadline):
        return "", True
    # Step 2: mask IPv4 -> __ip__
    masked = _SCRIPT_IPV4_RX.sub(" __ip__ ", masked)
    if _deadline_expired(deadline):
        return "", True
    # Step 3: mask Base64/Hex blobs >= 40 chars (requires digit+alpha or b64 symbol)
    out_parts: list[str] = []
    last_end = 0
    for match_idx, m in enumerate(_B64_CANDIDATE_RX.finditer(masked), start=1):
        if match_idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return "", True
        if _is_blob_token(m.group(0)):
            out_parts.append(masked[last_end : m.start()])
            out_parts.append(" __blob__ ")
            last_end = m.end()
    if last_end:
        out_parts.append(masked[last_end:])
        masked = "".join(out_parts)
    return masked, False


def _accumulate_murmur_bin(
    out: np.ndarray,
    item_bytes: bytes,
    *,
    n_bins: int,
    seed: int,
    weight: float = 1.0,
) -> None:
    """Hash ``item_bytes`` with exact sklearn INT32_MIN + alternating sign semantics."""
    h = murmurhash3_x86_32(item_bytes, seed)
    if h == -2147483648:
        h = 2147483647 - (n_bins - 1)
    idx = abs(h) % n_bins
    if h < 0:
        out[idx] -= weight
    else:
        out[idx] += weight


def _l2_normalize_inplace(vec: np.ndarray) -> np.ndarray:
    norm = float(np.linalg.norm(vec))
    if norm > 0.0 and math.isfinite(norm):
        vec /= norm
    else:
        vec.fill(0.0)
    return vec


def _extract_hashed_blocks(
    masked_lower: str,
    *,
    deadline: float | None,
) -> tuple[np.ndarray, np.ndarray, bool]:
    """Compute Block 5a (60 token bins, seed=0) and Block 5b (32 bigram bins, seed=1)."""
    tok_bins = np.zeros(_SCRIPT_ML_TOKEN_BINS, dtype=np.float64)
    bigram_bins = np.zeros(_SCRIPT_ML_BIGRAM_BINS, dtype=np.float64)

    # 5a: 60 token bins (seed=0) — count unique tokens first for bit-exact 15x speedup
    tok_counts: dict[str, int] = {}
    for idx, m in enumerate(_TOKEN_HASH_RX.finditer(masked_lower), start=1):
        if idx > SCRIPT_ML_MAX_TOKENS:
            break
        if idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return tok_bins, bigram_bins, True
        tok = m.group(0)
        tok_counts[tok] = tok_counts.get(tok, 0) + 1
    for idx, (tok, cnt) in enumerate(tok_counts.items(), start=1):
        if idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return tok_bins, bigram_bins, True
        _accumulate_murmur_bin(
            tok_bins,
            tok.encode("utf-8"),
            n_bins=_SCRIPT_ML_TOKEN_BINS,
            seed=0,
            weight=float(cnt),
        )
    _l2_normalize_inplace(tok_bins)

    if _deadline_expired(deadline):
        return tok_bins, bigram_bins, True

    # 5b: 32 structural bigram bins (seed=1)
    pair_counts: dict[tuple[str, str], int] = {}
    prev_tok: str | None = None
    for idx, m in enumerate(_STRUCT_LEXER_RX.finditer(masked_lower), start=1):
        if idx > SCRIPT_ML_MAX_TOKENS:
            break
        if idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return tok_bins, bigram_bins, True
        cur_tok = m.group(0)
        if prev_tok is not None:
            pair = (prev_tok, cur_tok)
            pair_counts[pair] = pair_counts.get(pair, 0) + 1
        prev_tok = cur_tok
    for idx, ((a_tok, b_tok), cnt) in enumerate(pair_counts.items(), start=1):
        if idx % _SCRIPT_ML_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return tok_bins, bigram_bins, True
        _accumulate_murmur_bin(
            bigram_bins,
            f"{a_tok}\x1f{b_tok}".encode(),
            n_bins=_SCRIPT_ML_BIGRAM_BINS,
            seed=1,
            weight=float(cnt),
        )
    _l2_normalize_inplace(bigram_bins)

    return tok_bins, bigram_bins, False


# --------------------------------------------------------------------------- #
# Public 160-dim feature extractor
# --------------------------------------------------------------------------- #


def extract_script_ml_features(
    data: bytes,
    *,
    file_type: str,
    max_bytes: int | None = None,
    deadline: float | None = None,
) -> tuple[np.ndarray | None, SkipReason | None]:
    """Extract the canonical 160-dim ``float32`` feature vector for Script & HTML ML.

    Returns ``(vector, None)`` on success or ``(None, SkipReason)`` if empty,
    oversize, or the time deadline expires. Never raises on untrusted byte content.
    """
    kind = (file_type or "").lower().strip()
    type_id = SCRIPT_ML_TYPE_TO_ID.get(kind)
    if type_id is None:
        raise ValueError(
            f"Unsupported script_ml file_type {file_type!r}; expected one of {SCRIPT_ML_TYPES}"
        )

    byte_len = len(data)
    if byte_len == 0:
        return None, SkipReason("empty", "0-byte script input")
    if max_bytes is not None and byte_len > max_bytes:
        return None, SkipReason(
            "oversize", f"script size {byte_len} exceeds limit {max_bytes}"
        )
    if _deadline_expired(deadline):
        return None, SkipReason("deadline", "deadline expired before raw byte stats")

    # ------------------------------------------------------------------ #
    # Raw byte statistics over full data (chunked for deadline checks)
    # ------------------------------------------------------------------ #
    raw_counts = np.zeros(256, dtype=np.int64)
    mv = memoryview(data)
    for offset in range(0, byte_len, _SCRIPT_ML_RAW_CHUNK_BYTES):
        if _deadline_expired(deadline):
            return None, SkipReason("deadline", "deadline expired during raw histogram")
        chunk = mv[offset : offset + _SCRIPT_ML_RAW_CHUNK_BYTES]
        raw_counts += np.bincount(np.frombuffer(chunk, dtype=np.uint8), minlength=256)

    raw_entropy = _shannon_entropy_from_counts(raw_counts, byte_len)
    non_ascii_ratio = float(raw_counts[128:].sum()) / float(byte_len)
    null_byte_ratio = float(raw_counts[0]) / float(byte_len)

    # ------------------------------------------------------------------ #
    # Deterministic Head + Tail text window (256 KiB + 64 KiB = 320 KiB)
    # Detect UTF-16 BEFORE Head+Tail concatenation so a 1-byte newline never
    # misaligns 2-byte UTF-16 code units in the 64 KiB tail.
    # ------------------------------------------------------------------ #
    head_bytes = data[:SCRIPT_ML_HEAD_BYTES] if byte_len > SCRIPT_ML_WINDOW_BYTES else data
    utf16_codec: str | None = None
    if head_bytes.startswith(b"\xff\xfe"):
        utf16_codec = "utf-16-le"
    elif head_bytes.startswith(b"\xfe\xff"):
        utf16_codec = "utf-16-be"
    elif len(head_bytes) >= 8:
        probe = head_bytes[:256]
        half = max(1, len(probe) // 2)
        even_nuls = probe[0::2].count(0)
        odd_nuls = probe[1::2].count(0)
        if odd_nuls >= half * 0.4 and even_nuls <= half * 0.1:
            utf16_codec = "utf-16-le"
        elif even_nuls >= half * 0.4 and odd_nuls <= half * 0.1:
            utf16_codec = "utf-16-be"

    if utf16_codec is not None:
        is_utf16 = 1.0
        if byte_len <= SCRIPT_ML_WINDOW_BYTES:
            decoded_full = decode_utf16_if_detected(data)
            if decoded_full is not None:
                text = decoded_full
            else:
                text = data.decode(utf16_codec, errors="replace").lstrip("\ufeff")
        else:
            head_dec = decode_utf16_if_detected(head_bytes)
            if head_dec is None:
                head_dec = head_bytes.decode(utf16_codec, errors="replace").lstrip("\ufeff")
            # Align tail slice to 2-byte UTF-16 code-unit boundary (even offset).
            tail_start = (byte_len - SCRIPT_ML_TAIL_BYTES) & ~1
            tail_end = byte_len & ~1
            tail_bytes = data[tail_start:tail_end]
            tail_dec = tail_bytes.decode(utf16_codec, errors="replace").lstrip("\ufeff")
            text = f"{head_dec}\n{tail_dec}"
    else:
        window = (
            data
            if byte_len <= SCRIPT_ML_WINDOW_BYTES
            else data[:SCRIPT_ML_HEAD_BYTES] + b"\n" + data[-SCRIPT_ML_TAIL_BYTES:]
        )
        utf16_fallback = decode_utf16_if_detected(window)
        if utf16_fallback is not None:
            is_utf16 = 1.0
            text = utf16_fallback
        else:
            is_utf16 = 0.0
            if window.startswith(b"\xef\xbb\xbf"):
                window = window[3:]
            text = window.decode("utf-8", errors="replace")

    if _deadline_expired(deadline):
        return None, SkipReason("deadline", "deadline expired after text decode")

    feat = np.zeros(SCRIPT_ML_FEATURE_DIM, dtype=np.float64)

    # ------------------------------------------------------------------ #
    # Block 1 [0..6] (7 dims): canonical file_type one-hot
    # ------------------------------------------------------------------ #
    feat[type_id] = 1.0

    # ------------------------------------------------------------------ #
    # Block 2 [7..31] (25 dims): raw byte & Head+Tail text statistics
    # ------------------------------------------------------------------ #
    feat[7] = math.log1p(byte_len)
    feat[8] = raw_entropy
    feat[9] = non_ascii_ratio
    feat[10] = null_byte_ratio
    feat[11] = is_utf16

    # Fast exact ASCII char ratios via UTF-8 byte histogram (ASCII <128 never in multibyte)
    n_chars = max(len(text), 1)
    text_utf8 = text.encode("utf-8", errors="replace")
    ascii_counts = np.bincount(
        np.frombuffer(text_utf8, dtype=np.uint8), minlength=256
    )
    raw_text_entropy = _shannon_entropy_from_counts(ascii_counts, len(text_utf8))

    feat[12] = float(ascii_counts[_ASCII_WS_IDX].sum()) / float(n_chars)
    nl_count = int(ascii_counts[10])
    if nl_count == 0 and int(ascii_counts[13]) > 0:
        nl_count = int(ascii_counts[13])
    feat[13] = float(nl_count) / float(n_chars)
    feat[14] = float(ascii_counts[_ASCII_DIGIT_IDX].sum()) / float(n_chars)
    feat[15] = float(ascii_counts[_ASCII_ALPHA_IDX].sum()) / float(n_chars)
    feat[16] = float(ascii_counts[_ASCII_UPPER_IDX].sum()) / float(n_chars)
    feat[17] = float(ascii_counts[_ASCII_PUNCT_IDX].sum()) / float(n_chars)
    feat[18] = float(ascii_counts[_ASCII_QUOTE_IDX].sum()) / float(n_chars)
    feat[19] = float(ascii_counts[_ASCII_ESCAPE_IDX].sum()) / float(n_chars)
    feat[20] = float(ascii_counts[_ASCII_BRACKET_IDX].sum()) / float(n_chars)

    # Prefix line stats (first 50,000 lines in text window)
    lines = text.splitlines()[:_SCRIPT_ML_MAX_LINES]
    line_count = len(lines)
    if line_count > 0:
        lens = np.fromiter((len(ln) for ln in lines), dtype=np.float64, count=line_count)
        sorted_lens = np.sort(lens)
        p95_idx = max(0, min(line_count - 1, math.ceil(0.95 * line_count) - 1))
        feat[21] = math.log1p(line_count)
        feat[22] = math.log1p(float(np.mean(lens)))
        feat[23] = math.log1p(float(np.std(lens)))
        feat[24] = math.log1p(float(sorted_lens[-1]))
        feat[25] = math.log1p(float(sorted_lens[p95_idx]))
        feat[26] = float(np.mean(lens > 200.0))
        feat[27] = float(np.mean(lens > 1000.0))

    # Encoding density (in-loop deadline checks)
    longest_run, timed_out = _longest_alnum_run(text, deadline=deadline)
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during alnum scan")
    raw_b64_count, timed_out = _count_b64_blobs(text, deadline=deadline)
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during b64 scan")
    hex_uni_count, timed_out = _count_regex_bounded(_HEX_UNI_ESC_RX, text, deadline=deadline)
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during escape scan")
    raw_url_count, timed_out = _count_regex_bounded(_SCRIPT_URL_RX, text, deadline=deadline)
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during URL scan")
    raw_ip_count, timed_out = _count_regex_bounded(_SCRIPT_IPV4_RX, text, deadline=deadline)
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during IP scan")

    feat[28] = math.log1p(longest_run)
    feat[29] = math.log1p(raw_b64_count)
    feat[30] = math.log1p(hex_uni_count)
    feat[31] = math.log1p(raw_url_count + raw_ip_count)

    # ------------------------------------------------------------------ #
    # Block 3 [32..43] (12 dims) + Block 4 [44..67] (24 dims)
    # ------------------------------------------------------------------ #
    deobf_text, deobf_changed, n_techs, deobf_limit_hit, timed_out = _run_type_deobf(
        text, kind, deadline=deadline
    )
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during deobfuscation")

    raw_api_counts, timed_out = _count_api_clusters(text, deadline=deadline)
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during raw API scan")
    api_total_raw = sum(raw_api_counts)

    if deobf_changed:
        deobf_entropy = _text_shannon_entropy(deobf_text)
        deobf_url_count, timed_out = _count_regex_bounded(
            _SCRIPT_URL_RX, deobf_text, deadline=deadline
        )
        if timed_out:
            return None, SkipReason("deadline", "deadline expired during deobf URL scan")
        deobf_ip_count, timed_out = _count_regex_bounded(
            _SCRIPT_IPV4_RX, deobf_text, deadline=deadline
        )
        if timed_out:
            return None, SkipReason("deadline", "deadline expired during deobf IP scan")
        deobf_b64_count, timed_out = _count_b64_blobs(deobf_text, deadline=deadline)
        if timed_out:
            return None, SkipReason("deadline", "deadline expired during deobf b64 scan")
        deobf_api_counts, timed_out = _count_api_clusters(deobf_text, deadline=deadline)
        if timed_out:
            return None, SkipReason("deadline", "deadline expired during deobf API scan")
        api_total_deobf = sum(deobf_api_counts)
    else:
        deobf_text = text
        deobf_entropy = raw_text_entropy
        deobf_url_count = raw_url_count
        deobf_ip_count = raw_ip_count
        deobf_b64_count = raw_b64_count
        deobf_api_counts = raw_api_counts
        api_total_deobf = api_total_raw

    feat[32] = 1.0 if deobf_changed else 0.0
    feat[33] = math.log1p(n_techs)
    feat[34] = 1.0 if deobf_limit_hit else 0.0
    feat[35] = math.log1p(len(deobf_text))
    feat[36] = min(20.0, float(len(deobf_text)) / float(n_chars))
    feat[37] = deobf_entropy
    feat[38] = deobf_entropy - raw_text_entropy
    feat[39] = _signed_log1p(deobf_url_count - raw_url_count)
    feat[40] = math.log1p(deobf_ip_count)
    feat[41] = math.log1p(deobf_b64_count)
    feat[42] = math.log1p(api_total_deobf)
    feat[43] = _signed_log1p(api_total_deobf - api_total_raw)

    # Block 4 [44..67]: log1p(max(raw, deobf)) — zero double counting when not deobf_changed
    for idx in range(24):
        feat[44 + idx] = math.log1p(max(raw_api_counts[idx], deobf_api_counts[idx]))

    # ------------------------------------------------------------------ #
    # Block 5 [68..159] (92 dims): Masked MurmurHash3 tokens & bigrams
    # ------------------------------------------------------------------ #
    if deobf_changed:
        if len(text) + 1 + len(deobf_text) <= SCRIPT_ML_WINDOW_BYTES:
            hash_source = f"{text}\n{deobf_text}"
        else:
            half_win = SCRIPT_ML_WINDOW_BYTES // 2
            hash_source = f"{deobf_text[:half_win]}\n{text[:half_win]}"
    else:
        hash_source = text[:SCRIPT_ML_WINDOW_BYTES]

    masked_text, timed_out = _mask_script_text_for_hashing(hash_source, deadline=deadline)
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during hash masking")

    tok_bins, bigram_bins, timed_out = _extract_hashed_blocks(
        masked_text.lower(), deadline=deadline
    )
    if timed_out:
        return None, SkipReason("deadline", "deadline expired during feature hashing")

    feat[68:128] = tok_bins
    feat[128:160] = bigram_bins

    if not np.all(np.isfinite(feat)):
        feat = np.nan_to_num(feat, nan=0.0, posinf=0.0, neginf=0.0)
    return feat.astype(np.float32, copy=False), None
