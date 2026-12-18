r"""RTF embedded-object extraction and static exploit triage (OLE payloads inside rich text).

RTF documents can embed OLE objects (``\objdata`` / ``\objemb`` / ``\objocx``),
remote templates (``{\*\template ...}``), active fields (``\fldinst``), and
trailing polyglot payloads after the closing ``}`` of the root RTF group.
Real-world malicious RTFs routinely obfuscate headers (``{\rt``), numeric
parameters (``\objdata123``), ``\objdata`` streams (missing whitespace, nested
``{\*\...}`` ignorable groups, inline control words, ``\binN`` binary runs),
and MS-OLEDS OLE1 ``ObjectHeader`` / ``Package`` wrappers.

This module:
* scans RTF sources linearly in O(N) for ``\objdata`` hex blobs (brace-aware,
  skipping ignorable groups, control words, and ``\binN`` raw bytes),
* unwraps MS-OLEDS OLE1 ``ObjectHeader`` (``01 05 00 00``) and ``Package``
  (``Ole10Native``) wrappers to reveal inner OLE CFB / ZIP / PDF / PE / script
  payloads, and
* exposes :func:`inspect_rtf_exploits` for static O(N) triage of obfuscated
  headers, Equation Editor / MSComctl / URL-Moniker exploits, ActiveX/HTML
  objects (``\objocx`` / ``\objhtml``), remote ``\template`` injection,
  external/DDE ``\fldinst`` fields, CVE-2023-21716 ``\fonttbl`` overflows,
  backslash-/``\binN``-aware trailing payloads, and completeness limits.

Security notes:
* pure static decoding -- nothing is ever executed or written to disk;
* every loop, slice, and length field is strictly bounded before decoding;
* every regex is linear O(N) with zero nested quantifiers.
"""

from __future__ import annotations

import binascii
import re
from collections.abc import Iterator
from dataclasses import dataclass

from .. import config
from .archive import BUDGET_STOP_PREFIX

_OBJDATA_START_RE = re.compile(
    rb"\\objdata(?![A-Za-z])"
    rb"(?:-[0-9]+[ \t\r\n]?|(?!01050000)[0-9]+(?:[ \t\r\n]|(?=[{\\]))|[ \t\r\n])?",
    re.IGNORECASE,
)
_OBJCLASS_EQ_RE = re.compile(
    rb"\\objclass[ \t\r\n{]{0,32}equation\.[23](?![A-Za-z0-9])",
    re.IGNORECASE,
)
_RTF_AUTO_OBJ_RE = re.compile(
    rb"\\(?:objupdate|objautlink|objlink)(?![A-Za-z])",
    re.IGNORECASE,
)
_RTF_ACTIVEX_OBJ_RE = re.compile(
    rb"\\(?:objocx|objhtml)(?![A-Za-z])",
    re.IGNORECASE,
)
_RTF_OBJ_DECL_RE = re.compile(
    rb"\\(?:object|objdata)(?![A-Za-z])",
    re.IGNORECASE,
)
_RTF_TEMPLATE_START_RE = re.compile(
    rb"\{[ \t\r\n]*(?:\\\*[ \t\r\n]*)?\\template(?![A-Za-z])(?:-?[0-9]+)?[ \t\r\n]?",
    re.IGNORECASE,
)
_RTF_FONTTBL_START_RE = re.compile(
    rb"\{[ \t\r\n]*(?:\\\*[ \t\r\n]*)?\\fonttbl(?![A-Za-z])(?:-?[0-9]+)?[ \t\r\n]?",
    re.IGNORECASE,
)
_RTF_FONT_ENTRY_RE = re.compile(
    rb"\\f-?[0-9]+(?![A-Za-z])",
    re.IGNORECASE,
)
_RTF_FLDINST_RE = re.compile(
    rb"\\fldinst(?![A-Za-z])(?:-?[0-9]+)?[ \t\r\n]?", re.IGNORECASE
)
_EXTERNAL_TARGET_RE = re.compile(
    r"(?:https?://|ftp://|file://|mhtml:|ms-msdt:|search-ms:"
    r"|\\\\(?![.?]\\)[A-Za-z0-9._-]{2,253}\\)",
    re.IGNORECASE,
)
_FLDINST_DDEAUTO_RE = re.compile(r"^ddeauto\b", re.IGNORECASE)
_FLDINST_DDE_RE = re.compile(r"^dde\b", re.IGNORECASE)
_DDE_EXEC_TARGETS_RE = re.compile(
    r"(?:\b(?:cmd|powershell|mshta|wscript|cscript|rundll32|regsvr32"
    r"|certutil|bitsadmin|excel|winword|word\.exe)\b|c:\\windows\\)",
    re.IGNORECASE,
)
_FLDINST_EXT_KW_RE = re.compile(
    r"^(?:includepicture|includetext|import|link)\b",
    re.IGNORECASE,
)
_PROGID_VERSION_SUFFIX_RE = re.compile(r"\.[0-9]+$")

# Equation Editor 3.0 CLSID {0002CE02-0000-0000-C000-000000000046} (little-endian).
_EQUATION_CLSID_LE = bytes.fromhex("02ce020000000000c000000000000046")
_EQUATION_NAMES = (b"equation.3", b"equation.2")

# Known exploit / active-moniker CLSIDs (little-endian 16-byte GUIDs):
# - URL Moniker {79EAC9E0-BAF9-11CE-8C82-00AA004BA90B} (CVE-2017-0199 / OLE2Link)
# - MSComctl ListView {BDD1F04B-858B-11D1-B16A-00C0F0283628} (CVE-2012-0158)
# - MSComctl TreeView {C74190B6-8589-11D1-B16A-00C0F0283628} (CVE-2012-0158)
# - MSComctl TabStrip {1EFB6596-857C-11D1-B16A-00C0F0283628} (MS12-060 / CVE-2012-1856)
_DANGEROUS_CLSIDS_LE = (
    bytes.fromhex("e0c9ea79f9bace118c8200aa004ba90b"),
    bytes.fromhex("4bf0d1bd8b85d111b16a00c0f0283628"),
    bytes.fromhex("b69041c78985d111b16a00c0f0283628"),
    bytes.fromhex("9665fb1e7c85d111b16a00c0f0283628"),
)

# Dangerous OLE1 ProgIDs (version suffix stripped via _PROGID_VERSION_SUFFIX_RE).
_DANGEROUS_OLE_CLASSES = frozenset(
    {
        "ole2link",
        "htmlfile",
        "mshtml",
        "scriptlet",
        "scriptlet.typelib",
        "mscomctllib.listviewctrl",
        "mscomctllib.treectrl",
        "mscomctllib.tabstrip",
    }
)

# Known container magics worth recursing into (>= 4 bytes, no false-positive
# magnets like "MZ"/"BM").
_CONTAINER_MAGICS = (
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"PK\x03\x04", "zip"),
    (b"%PDF-", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
)

# Closed allowlist of safe ASCII suffixes for extracted OLE1 Package streams.
_SAFE_PACKAGE_EXTS = frozenset(
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".lnk",
        ".vbs", ".vbe", ".js", ".jse", ".hta", ".bat", ".cmd",
        ".ps1", ".wsf", ".wsh", ".chm", ".sct", ".jar", ".zip",
        ".rar", ".7z", ".iso", ".img", ".pdf", ".doc", ".docx",
        ".xls", ".xlsx", ".rtf", ".html", ".htm", ".svg", ".txt",
        ".bin",
    }
)

_HEX_TABLE = frozenset(b"0123456789abcdefABCDEF")
_MAX_OBJECTS = config.MAX_ARCHIVE_ENTRIES
_MAX_TRAILING_WALK_BYTES = 16 * 1024 * 1024
_MAX_INSPECT_OBJECTS = 16
_MAX_OBJDATA_SCANS = 512
_MAX_TOTAL_INSPECT_HEX = 2 * 1024 * 1024
_MAX_TEMPLATE_SCANS = 32
_MAX_TEMPLATE_BYTES = 512
_MAX_FLDINST_BYTES = 1024
_MAX_FLDINST_TOTAL_BYTES = 256 * 1024
_MAX_FONTTBL_BLOCKS = 16
_MAX_FONTTBL_TOTAL_BYTES = 1024 * 1024
_FONTTBL_OVERFLOW_THRESHOLD = 2000
_BIN_32BIT_LIMIT = 2**31
_TRAILING_NON_WS_MIN = 256
_TRAILING_NON_ASCII_MIN = 128
_TRAILING_EXTRA_GROUPS_MIN = 2
_TRAILING_GROUP_MIN_BYTES = 16
_TRAILING_MAGIC_WINDOW = 65_536


@dataclass(frozen=True)
class RtfExploitFindings:
    """Static RTF exploit/obfuscation indicators (purely structural, O(N))."""

    obfuscated_header: bool = False
    equation_editor: bool = False
    auto_object: bool = False
    external_field: bool = False
    object_classes: tuple[str, ...] = ()
    activex_object: bool = False
    remote_template: bool = False
    linked_external: bool = False
    dangerous_ole_class: bool = False
    fonttbl_overflow: bool = False
    trailing_payload: bool = False
    inspect_truncated: bool = False


@dataclass(frozen=True)
class _Ole1Header:
    """Parsed MS-OLEDS OLE1 ObjectHeader (01 05 00 00)."""

    format_id: int
    class_name: str
    topic_name: str
    item_name: str
    network_name: str
    native_offset: int
    native_len: int
    malformed: bool = False


@dataclass(frozen=True)
class _RtfTrailingStats:
    """Result of the backslash-/\\binN-aware root-group walk."""

    root_close: int = -1
    non_ws: int = 0
    non_ascii: int = 0
    extra_groups: int = 0
    has_magic: bool = False
    bin_overflow: bool = False


def _is_unescaped_backslash(data: bytes, pos: int) -> bool:
    r"""Return True when the ``\`` at ``pos`` is NOT escaped by an odd run of ``\``."""
    count = 0
    i = pos - 1
    while i >= 0 and data[i] == ord("\\"):
        count += 1
        i -= 1
    return (count % 2) == 0


def _has_unescaped_match(rx: re.Pattern[bytes], data: bytes) -> bool:
    """Return True if ``rx`` has at least one match starting at an unescaped ``\\``."""
    return any(_is_unescaped_backslash(data, m.start()) for m in rx.finditer(data))


def _skip_rtf_control_checked(data: bytes, pos: int, end: int) -> tuple[int, bool]:
    r"""Advance past one RTF control word or symbol starting at ``\``.

    Returns ``(next_pos, bin_overflow)`` strictly adhering to MS-RTF §2.5.2:
    * ``\\``, ``\{``, ``\}`` and other non-alpha symbols consume 2 bytes.
    * ``\'hh`` consumes 2 hex digits ONLY when both bytes are valid ASCII hex.
    * ``\binN`` clamps negative N to 0, consumes at most one ``0x20`` delimiter
      space, and flags ``bin_overflow=True`` if ``N >= 2**31`` or ``N > end - i``.
    """
    i = pos + 1
    if i >= end:
        return end, False
    ch = data[i]
    if ch == ord("'"):
        i += 1
        if i + 1 < end and data[i] in _HEX_TABLE and data[i + 1] in _HEX_TABLE:
            i += 2
        return i, False
    if (65 <= ch <= 90) or (97 <= ch <= 122):
        word_start = i
        while i < end and ((65 <= data[i] <= 90) or (97 <= data[i] <= 122)):
            i += 1
        word_end = i
        neg = False
        if i < end and data[i] == ord("-"):
            neg = True
            i += 1
        num_start = i
        while i < end and (48 <= data[i] <= 57):
            i += 1
        num_end = i
        if i < end and data[i] == ord(" "):
            i += 1
        if (
            not neg
            and num_end > num_start
            and (word_end - word_start) == 3
            and data[word_start:word_end].lower() == b"bin"
        ):
            bin_digits = data[num_start:num_end].lstrip(b"0") or b"0"
            if len(bin_digits) > 10:
                return end, True
            try:
                skip_n = int(bin_digits)
            except ValueError:
                return end, True
            if skip_n >= _BIN_32BIT_LIMIT or skip_n > (end - i):
                return end, True
            if skip_n > 0:
                i += skip_n
        return i, False
    return i + 1, False


def _skip_rtf_control(data: bytes, pos: int, end: int) -> int:
    r"""Advance past one RTF control word or symbol starting at ``\``."""
    nxt, _ = _skip_rtf_control_checked(data, pos, end)
    return nxt


def _read_brace_group_bytes(
    data: bytes, start_pos: int, max_bytes: int
) -> tuple[bytes, int, bool]:
    r"""Read bytes inside an already-opened ``{`` group (``depth=1``) up to ``}``.

    Respects ``\\``, ``\{``, ``\}``, ``\'hh``, and ``\binN`` linearly in O(N).
    Returns ``(chunk, next_pos, truncated)``.
    """
    n = len(data)
    limit = min(n, start_pos + max_bytes)
    i = start_pos
    depth = 1
    while i < limit:
        b = data[i]
        if b == ord("\\"):
            nxt, overflow = _skip_rtf_control_checked(data, i, limit)
            if overflow:
                return data[start_pos:limit], limit, True
            i = nxt
            continue
        if b == ord("{"):
            depth += 1
            i += 1
            continue
        if b == ord("}"):
            depth -= 1
            if depth == 0:
                return data[start_pos:i], i + 1, False
            i += 1
            continue
        i += 1
    return data[start_pos:limit], limit, (limit < n)


def _decode_rtf_snippet(raw: bytes) -> str:
    r"""Single-pass O(N) RTF text unescaper for bounded field/template snippets.

    Handles ``\\`` -> ``\``, ``\{``/``\}``, ``\'hh`` (strictly 2 ASCII hex
    bytes -> raw byte, never re-processed as ``\\``!), ``\uN`` (signed 16-bit
    printable ASCII + skips 1 replacement char or ``\'hh``), and strips other
    control words and unescaped braces.
    """
    out = bytearray()
    n = len(raw)
    i = 0
    depth = 0
    ignore_depth = 0
    uc_stack: list[int] = [1]
    while i < n:
        b = raw[i]
        if b == ord("{"):
            depth += 1
            uc_stack.append(uc_stack[-1])
            j = i + 1
            while j < n and raw[j] in (9, 10, 13, 32):
                j += 1
            if (
                ignore_depth == 0
                and j + 1 < n
                and raw[j] == ord("\\")
                and raw[j + 1] == ord("*")
            ):
                ignore_depth = depth
                i = j + 2
                continue
            i += 1
            continue
        if b == ord("}"):
            if ignore_depth == depth and depth > 0:
                ignore_depth = 0
            if depth > 0:
                depth -= 1
            if len(uc_stack) > 1:
                uc_stack.pop()
            i += 1
            continue
        if ignore_depth > 0:
            if b == ord("\\"):
                i = _skip_rtf_control(raw, i, n)
            else:
                i += 1
            continue
        # MS-RTF ignores raw unescaped CR/LF bytes (source line wraps).
        if b in (10, 13):
            i += 1
            continue
        if b == ord("\\"):
            if i + 1 >= n:
                break
            nxt = raw[i + 1]
            if nxt in (10, 13):
                # Escaped \CR / \LF is a paragraph break (\par) per MS-RTF.
                out.append(ord(" "))
                i += 2
                continue
            if nxt in (ord("\\"), ord("{"), ord("}")):
                out.append(nxt)
                i += 2
                continue
            if nxt == ord("'"):
                if (
                    i + 3 < n
                    and raw[i + 2] in _HEX_TABLE
                    and raw[i + 3] in _HEX_TABLE
                ):
                    out.append(int(raw[i + 2 : i + 4], 16))
                    i += 4
                else:
                    i += 2
                continue
            if (65 <= nxt <= 90) or (97 <= nxt <= 122):
                j = i + 1
                while j < n and ((65 <= raw[j] <= 90) or (97 <= raw[j] <= 122)):
                    j += 1
                word = raw[i + 1 : j].lower()
                neg = False
                if j < n and raw[j] == ord("-"):
                    neg = True
                    j += 1
                num_start = j
                while j < n and (48 <= raw[j] <= 57):
                    j += 1
                num_end = j
                if j < n and raw[j] == ord(" "):
                    j += 1
                digits = (
                    raw[num_start:num_end].lstrip(b"0") or b"0"
                    if num_end > num_start
                    else b""
                )
                if word == b"uc" and not neg and digits:
                    if len(digits) <= 4:
                        uc_stack[-1] = min(16, int(digits))
                    else:
                        uc_stack[-1] = 16
                elif word == b"u" and digits and len(digits) <= 6:
                    try:
                        code = int(digits)
                    except ValueError:
                        code = -1
                    if neg:
                        code = (65536 - code) if code <= 65536 else -1
                    if 32 <= code <= 126:
                        out.append(code)
                    # Skip uc_stack[-1] ANSI replacement chars (or \'hh) after \uN,
                    # ignoring unescaped CR/LF bytes per MS-RTF.
                    for _ in range(uc_stack[-1]):
                        while j < n and raw[j] in (10, 13):
                            j += 1
                        if (
                            j + 3 < n
                            and raw[j] == ord("\\")
                            and raw[j + 1] == ord("'")
                            and raw[j + 2] in _HEX_TABLE
                            and raw[j + 3] in _HEX_TABLE
                        ):
                            j += 4
                        elif (
                            j + 1 < n
                            and raw[j] == ord("\\")
                            and raw[j + 1]
                            in (ord("\\"), ord("{"), ord("}"), ord("~"), ord("_"), ord("-"))
                        ):
                            j += 2
                        elif j < n and raw[j] not in (ord("{"), ord("}"), ord("\\")):
                            j += 1
                        else:
                            break
                elif word == b"bin" and not neg and digits:
                    if len(digits) > 10:
                        j = n
                    else:
                        skip_n = int(digits)
                        j = min(n, j + skip_n)
                elif word in (b"tab", b"line", b"par"):
                    out.append(ord(" "))
                i = j
                continue
            # Other escaped symbol (\*, \~, \_, \-, etc.)
            i += 2
            continue
        out.append(b)
        i += 1
    return out.decode("latin-1", errors="replace")


def _extract_objdata_hex(
    data: bytes, start_pos: int, max_hex_bytes: int
) -> tuple[bytes, int, bool]:
    r"""Extract hex nibbles of one ``\objdata`` group linearly in O(N).

    Tolerates missing whitespace after ``\objdata``, nested ``{\*\...}``
    ignorable groups, inline control words, ``\binN`` runs, and whitespace.
    Stops cleanly at the closing ``}`` of the enclosing group or at
    ``max_hex_bytes`` + 1.
    """
    n = len(data)
    i = start_pos
    depth = 0
    ignore_depth = 0
    hex_chars = bytearray()
    oversize = False

    while i < n:
        b = data[i]
        if b == ord("{"):
            depth += 1
            j = i + 1
            while j < n and data[j] in (10, 13):
                j += 1
            if (
                ignore_depth == 0
                and j + 1 < n
                and data[j] == ord("\\")
                and data[j + 1] == ord("*")
            ):
                ignore_depth = depth
                i = j + 2
                continue
            i = j
            continue
        if b == ord("}"):
            if depth == 0:
                return bytes(hex_chars), i + 1, oversize
            if ignore_depth == depth:
                ignore_depth = 0
            depth -= 1
            i += 1
            continue
        if b == ord("\\"):
            if ignore_depth == 0 and _OBJDATA_START_RE.match(data, i) is not None:
                return bytes(hex_chars), i, oversize
            i = _skip_rtf_control(data, i, n)
            continue
        if ignore_depth == 0 and b in _HEX_TABLE:
            hex_chars.append(b)
            if len(hex_chars) > max_hex_bytes:
                oversize = True
                return bytes(hex_chars), i + 1, oversize
        i += 1

    return bytes(hex_chars), n, oversize


def _looks_like_valid_pe(blob: bytes, offset: int) -> bool:
    r"""Validate MZ + e_lfanew -> PE\0\0 before treating embedded bytes as PE."""
    if offset < 0 or offset + 64 > len(blob):
        return False
    if blob[offset : offset + 2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(blob[offset + 60 : offset + 64], "little")
    if e_lfanew < 64 or e_lfanew > 4096 or offset + e_lfanew + 4 > len(blob):
        return False
    return blob[offset + e_lfanew : offset + e_lfanew + 4] == b"PE\x00\x00"


def _read_ole1_str(
    payload: bytes, pos: int, max_inspect: int = 4096
) -> tuple[str | None, int]:
    """Read one unsigned-32-bit-length-prefixed ANSI string from OLE1 header."""
    if pos + 4 > len(payload):
        return None, pos
    field_len = int.from_bytes(payload[pos : pos + 4], "little")
    pos += 4
    if field_len > len(payload) - pos:
        return None, pos
    if field_len == 0:
        return "", pos
    raw = payload[pos : pos + min(field_len, max_inspect)].split(b"\x00", 1)[0]
    return raw.decode("latin-1", errors="replace").strip(), pos + field_len


def _parse_ole1_header(payload: bytes) -> _Ole1Header | None:
    """Parse MS-OLEDS OLE1 ``ObjectHeader`` (``01 05 00 00``) with strict bounds."""
    if len(payload) < 16 or payload[:4] != b"\x01\x05\x00\x00":
        return None
    format_id = int.from_bytes(payload[4:8], "little")
    if format_id not in (1, 2):
        return None
    class_name, pos = _read_ole1_str(payload, 8, max_inspect=256)
    if class_name is None or not class_name:
        return None
    topic_name, pos = _read_ole1_str(payload, pos, max_inspect=4096)
    if topic_name is None:
        return _Ole1Header(format_id, class_name, "", "", "", 0, 0, malformed=True)
    item_name, pos = _read_ole1_str(payload, pos, max_inspect=4096)
    if item_name is None:
        return _Ole1Header(
            format_id, class_name, topic_name, "", "", 0, 0, malformed=True
        )
    if format_id == 1:
        # LinkedObject (MS-OLEDS §2.2.4): NetworkName (length-prefixed) follows.
        net_name, _ = _read_ole1_str(payload, pos, max_inspect=4096)
        return _Ole1Header(
            format_id=1,
            class_name=class_name,
            topic_name=topic_name,
            item_name=item_name,
            network_name=net_name or "",
            native_offset=0,
            native_len=0,
            malformed=False,
        )
    # EmbeddedObject (format_id == 2): NativeDataSize + NativeData.
    if pos + 4 > len(payload):
        return _Ole1Header(
            format_id, class_name, topic_name, item_name, "", 0, 0, malformed=True
        )
    native_len = int.from_bytes(payload[pos : pos + 4], "little")
    pos += 4
    if native_len == 0 or pos >= len(payload):
        return _Ole1Header(
            format_id, class_name, topic_name, item_name, "", 0, 0, malformed=True
        )
    actual_len = min(native_len, len(payload) - pos)
    return _Ole1Header(
        format_id=2,
        class_name=class_name,
        topic_name=topic_name,
        item_name=item_name,
        network_name="",
        native_offset=pos,
        native_len=actual_len,
        malformed=False,
    )


def _unwrap_ole1_object(payload: bytes) -> tuple[str, bytes | None]:
    """Parse MS-OLEDS OLE1 ``ObjectHeader`` (``01 05 00 00``) -> ``(class_name, native_data)``."""
    hdr = _parse_ole1_header(payload)
    if hdr is None:
        return "", None
    if hdr.format_id != 2 or hdr.native_len == 0:
        return hdr.class_name, None
    return hdr.class_name, payload[hdr.native_offset : hdr.native_offset + hdr.native_len]


def _read_cstr(buf: bytes, pos: int, max_len: int) -> tuple[str | None, int]:
    """Read a NUL-terminated ANSI string bounded by ``max_len``."""
    end = min(len(buf), pos + max_len)
    nul = buf.find(b"\x00", pos, end)
    if nul == -1:
        return None, pos
    return buf[pos:nul].decode("latin-1", errors="replace"), nul + 1


def _sanitize_package_ext(*candidates: str) -> str:
    """Derive a safe extension from Package paths (priority: temp -> org -> label)."""
    for cand in candidates:
        if not cand:
            continue
        cleaned = "".join(ch for ch in cand if 32 <= ord(ch) <= 126)
        leaf = cleaned.replace("\\", "/").rsplit("/", 1)[-1].rstrip(". ")
        if "." not in leaf:
            continue
        ext = "." + leaf.rsplit(".", 1)[-1].lower()
        if ext in _SAFE_PACKAGE_EXTS:
            return ext
    return ".bin"


def _extract_package_stream(
    native: bytes,
) -> tuple[str | None, bytes | None, str | None, bool]:
    """Parse MS-OLEDS ``Ole10Native`` / ``Package`` binary payload.

    Returns ``(safe_ext, file_bytes, error_msg, is_cmd_or_link)``.
    If ``native`` does not start with ``flags1 == 0x0002``, returns
    ``(None, None, None, False)`` so callers can fall back to container-magic
    probing.
    """
    if len(native) < 16 or native[:2] != b"\x02\x00":
        return None, None, None, False
    label, pos = _read_cstr(native, 2, 512)
    if label is None:
        return None, None, "Package-Header (Label) ungültig", False
    org_path, pos = _read_cstr(native, pos, 1024)
    if org_path is None or pos + 4 > len(native):
        return None, None, "Package-Header (Pfad/Typ) ungültig", False
    # flags2 (2 B, tolerated per packager.dll) + org_type (2 B LE)
    org_type = int.from_bytes(native[pos + 2 : pos + 4], "little")
    pos += 4
    if org_type == 0x0001:
        # Command-line Package (executes arbitrary command on activation).
        return None, None, None, True
    if org_type == 0x0002:
        # Linked Package: flag if label/org_path references external target.
        is_ext = bool(
            _EXTERNAL_TARGET_RE.search(label) or _EXTERNAL_TARGET_RE.search(org_path)
        )
        return None, None, None, is_ext
    if org_type != 0x0003:
        return None, None, None, False
    if pos + 4 > len(native):
        return None, None, "Package-Header (temp_path_len) abgeschnitten", False
    temp_len = int.from_bytes(native[pos : pos + 4], "little")
    pos += 4
    if temp_len > 4096 or temp_len > len(native) - pos:
        return None, None, "Package-Header (temp_path) ungültig", False
    temp_path = (
        native[pos : pos + temp_len].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
    )
    pos += temp_len
    if pos + 4 > len(native):
        return None, None, "Package-Header (data_len) abgeschnitten", False
    data_len = int.from_bytes(native[pos : pos + 4], "little")
    pos += 4
    remaining = len(native) - pos
    if (
        data_len == 0
        or data_len > remaining
        or data_len > config.MAX_EXTRACTED_FILE_SIZE
    ):
        return None, None, "Package-Stream ungültig oder abgeschnitten", False
    ext = _sanitize_package_ext(temp_path, org_path, label)
    return ext, native[pos : pos + data_len], None, False


def _extract_embedded_payload(
    payload: bytes,
) -> tuple[str, bytes, str | None] | None:
    r"""Resolve raw or OLE1-wrapped RTF ``\objdata`` bytes to ``(label, payload, ext)``."""
    direct = _container_label(payload)
    if direct is not None:
        return direct, payload, None
    class_name, native = _unwrap_ole1_object(payload)
    if not native:
        return None
    inner_label = _container_label(native)
    if inner_label is not None:
        return inner_label, native, None
    if _looks_like_valid_pe(native, 0):
        return "pe", native, ".exe"
    # OLE1 Package object: parse MS-OLEDS Ole10Native first so scripts (.vbs,
    # .js, .hta, .bat, .ps1, .lnk) are extracted cleanly; fall back to probing
    # native[:4096] for known container magics or validated PE headers.
    if class_name.lower() == "package":
        pkg_ext, pkg_bytes, pkg_err, _ = _extract_package_stream(native)
        if pkg_err is not None:
            return "pkg_error", b"", pkg_err
        if pkg_bytes is not None:
            return "pkg", pkg_bytes, pkg_ext or ".bin"
        window = native[:4096]
        for magic, label in _CONTAINER_MAGICS:
            idx = window.find(magic)
            if idx != -1:
                return label, native[idx:], None
        mz_pos = window.find(b"MZ")
        while mz_pos != -1:
            if _looks_like_valid_pe(native, mz_pos):
                return "pe", native[mz_pos:], ".exe"
            mz_pos = window.find(b"MZ", mz_pos + 2)
    return None


def iter_rtf_objects(data: bytes) -> Iterator[tuple[str, bytes, str | None]]:
    """Yield ``(name, payload, error)`` for every embedded RTF object.

    Handles both direct container hex blobs and MS-OLEDS OLE1-wrapped
    embedded objects (Equation Editor, Package, OLE CFB, ZIP, PDF, PE, scripts).
    Blobs larger than ``MAX_EXTRACTED_FILE_SIZE`` or malformed Package streams
    yield an explicit error entry. Tripped count or volume caps yield a
    name-less ``BUDGET_STOP_PREFIX`` note.
    """
    if not data:
        return
    per_object = config.MAX_EXTRACTED_FILE_SIZE
    max_hex_bytes = per_object * 2
    processed = 0
    total = 0
    pos = 0
    n = len(data)

    while pos < n:
        match = _OBJDATA_START_RE.search(data, pos)
        if match is None:
            break
        hex_blob, next_pos, oversize = _extract_objdata_hex(
            data, match.end(), max_hex_bytes
        )
        pos = max(next_pos, match.end())
        if oversize:
            if processed >= _MAX_OBJECTS:
                yield _object_limit_note()
                return
            processed += 1
            yield (
                f"objdata_{processed}.bin",
                b"",
                (
                    f"Eingebettetes Objekt zu groß "
                    f"({len(hex_blob) // 2} Bytes > {per_object})"
                ),
            )
            continue
        if len(hex_blob) < 8:
            continue
        if len(hex_blob) % 2 == 1:
            hex_blob = hex_blob[:-1]
        try:
            payload = binascii.unhexlify(hex_blob)
        except (binascii.Error, ValueError):
            continue
        if not payload:
            continue
        extracted = _extract_embedded_payload(payload)
        if extracted is None:
            continue
        label, inner_payload, ext_or_err = extracted
        if processed >= _MAX_OBJECTS:
            yield _object_limit_note()
            return
        if label == "pkg_error":
            processed += 1
            yield (
                f"embedded_pkg_{processed}.bin",
                b"",
                ext_or_err or "Package-Stream ungültig",
            )
            continue
        if total + len(inner_payload) > config.MAX_UNCOMPRESSED_SIZE:
            yield (
                "",
                b"",
                (
                    f"{BUDGET_STOP_PREFIX} Gesamtvolumen {config.MAX_UNCOMPRESSED_SIZE} "
                    "Bytes erreicht - weitere eingebettete Objekte wurden NICHT "
                    "analysiert."
                ),
            )
            return
        processed += 1
        total += len(inner_payload)
        suffix = ext_or_err if ext_or_err else (".exe" if label == "pe" else ".bin")
        yield (f"embedded_{label}_{processed}{suffix}", inner_payload, None)


def _scan_rtf_trailing(data: bytes) -> _RtfTrailingStats:
    r"""Backslash-/``\binN``-aware walk to detect payloads after the root ``}``."""
    n = len(data)
    if n == 0:
        return _RtfTrailingStats()
    # Anchor to the opening '{' of the RTF header (tolerates leading ws/NUL).
    start = 0
    while start < min(n, 64) and data[start] in (32, 9, 10, 13, 0):
        start += 1
    if start >= n or data[start] != ord("{"):
        return _RtfTrailingStats()

    depth = 0
    seen_open = False
    root_close = -1
    i = start
    while i < n:
        b = data[i]
        if b == ord("\\"):
            nxt, overflow = _skip_rtf_control_checked(data, i, n)
            if overflow:
                return _RtfTrailingStats(bin_overflow=True)
            i = nxt
            continue
        if b == ord("{"):
            depth += 1
            seen_open = True
            i += 1
            continue
        if b == ord("}"):
            if depth > 0:
                depth -= 1
            if seen_open and depth == 0:
                root_close = i
                break
            i += 1
            continue
        i += 1

    if root_close < 0 or root_close + 1 >= n:
        return _RtfTrailingStats(root_close=root_close)

    tail = data[root_close + 1 :]
    non_ws = 0
    non_ascii = 0
    for b in tail:
        if b not in (32, 9, 10, 13, 0):
            non_ws += 1
        if b != 0 and (b < 9 or (14 <= b < 32) or b > 126):
            non_ascii += 1

    if non_ws == 0:
        return _RtfTrailingStats(root_close=root_close)

    # Count extra top-level '{' groups in tail with >= _TRAILING_GROUP_MIN_BYTES
    # of content (also counts unclosed payload groups like '{\object\objdata...').
    extra_groups = 0
    tlen = len(tail)
    tdepth = 0
    group_start = -1
    j = 0
    while j < tlen:
        tb = tail[j]
        if tb == ord("\\"):
            nxt, tail_overflow = _skip_rtf_control_checked(tail, j, tlen)
            if tail_overflow:
                return _RtfTrailingStats(
                    root_close=root_close,
                    non_ws=non_ws,
                    non_ascii=non_ascii,
                    bin_overflow=True,
                )
            j = nxt
            continue
        if tb == ord("{"):
            if tdepth == 0:
                group_start = j
            tdepth += 1
            j += 1
            continue
        if tb == ord("}"):
            if tdepth > 0:
                tdepth -= 1
                if tdepth == 0 and group_start >= 0:
                    if (j - group_start) >= _TRAILING_GROUP_MIN_BYTES:
                        extra_groups += 1
                    group_start = -1
            j += 1
            continue
        j += 1
    if tdepth > 0 and group_start >= 0 and (tlen - group_start) >= _TRAILING_GROUP_MIN_BYTES:
        extra_groups += 1

    trimmed = tail.lstrip(b" \t\r\n\x00")[:_TRAILING_MAGIC_WINDOW]
    has_magic = False
    if trimmed:
        for magic, _lbl in _CONTAINER_MAGICS:
            if magic in trimmed:
                has_magic = True
                break
        if not has_magic:
            mz_pos = trimmed.find(b"MZ")
            while mz_pos != -1:
                if _looks_like_valid_pe(trimmed, mz_pos):
                    has_magic = True
                    break
                mz_pos = trimmed.find(b"MZ", mz_pos + 2)

    return _RtfTrailingStats(
        root_close=root_close,
        non_ws=non_ws,
        non_ascii=non_ascii,
        extra_groups=extra_groups,
        has_magic=has_magic,
        bin_overflow=False,
    )


def _normalize_ole_class(cls: str) -> str:
    """Lower-case and strip trailing numeric ProgID version suffixes (e.g. '.2')."""
    return _PROGID_VERSION_SUFFIX_RE.sub("", cls.strip().lower())


def inspect_rtf_exploits(data: bytes) -> RtfExploitFindings:
    """Static O(N) exploit/obfuscation triage for RTF documents."""
    if not data:
        return RtfExploitFindings()

    inspect_truncated = False
    obfuscated_header = not data[:6].startswith(b"{\\rtf")

    # Fast C-level regex scans run across the full in-memory buffer (bounded by
    # config.MAX_READ_SIZE) -- zero middle blind spot!
    equation_editor = bool(_OBJCLASS_EQ_RE.search(data))
    has_obj_decl = _has_unescaped_match(_RTF_OBJ_DECL_RE, data)
    auto_object = bool(has_obj_decl and _has_unescaped_match(_RTF_AUTO_OBJ_RE, data))
    activex_object = bool(
        has_obj_decl and _has_unescaped_match(_RTF_ACTIVEX_OBJ_RE, data)
    )

    # 1. Word-specific {\*\template ...} remote template injection (anchored to '{').
    remote_template = False
    tmpl_scans = 0
    for m in _RTF_TEMPLATE_START_RE.finditer(data):
        if not _is_unescaped_backslash(data, m.start()):
            # '{' itself cannot be escaped by an odd run of backslashes.
            continue
        tmpl_scans += 1
        if tmpl_scans > _MAX_TEMPLATE_SCANS:
            inspect_truncated = True
            break
        raw_grp, _, grp_trunc = _read_brace_group_bytes(
            data, m.end(), _MAX_TEMPLATE_BYTES
        )
        if grp_trunc:
            inspect_truncated = True
        decoded = _decode_rtf_snippet(raw_grp)
        if _EXTERNAL_TARGET_RE.search(decoded):
            remote_template = True
            break

    # 2. External / DDE \fldinst fields (disjoint O(N) scan with total byte budget).
    external_field = False
    fld_pos = 0
    fld_decoded_total = 0
    n = len(data)
    while fld_pos < n:
        fm = _RTF_FLDINST_RE.search(data, fld_pos)
        if fm is None:
            break
        if not _is_unescaped_backslash(data, fm.start()):
            fld_pos = fm.end()
            continue
        if fld_decoded_total >= _MAX_FLDINST_TOTAL_BYTES:
            inspect_truncated = True
            break
        raw_fld, _, fld_trunc = _read_brace_group_bytes(
            data, fm.end(), _MAX_FLDINST_BYTES
        )
        # Advance by fm.end() (not next_pos) so nested \fldinst fields
        # (e.g. QUOTE/IF wrapping DDEAUTO/INCLUDEPICTURE) are never skipped.
        fld_pos = fm.end()
        fld_decoded_total += max(16, len(raw_fld))
        decoded = _decode_rtf_snippet(raw_fld).strip()
        if not decoded:
            if fld_trunc:
                inspect_truncated = True
            continue
        if fld_trunc and not any(ch.isspace() for ch in decoded):
            # Leading field keyword was truncated before whitespace -> flag incomplete.
            inspect_truncated = True
        if _FLDINST_DDEAUTO_RE.search(decoded):
            external_field = True
            break
        if _FLDINST_DDE_RE.search(decoded):
            collapsed = " ".join(decoded.split())
            if _DDE_EXEC_TARGETS_RE.search(collapsed[:64]):
                external_field = True
                break
            if fld_trunc:
                inspect_truncated = True
        if _FLDINST_EXT_KW_RE.search(decoded):
            if _EXTERNAL_TARGET_RE.search(decoded):
                external_field = True
                break
            if fld_trunc:
                inspect_truncated = True

    # 3. CVE-2023-21716 \fonttbl overflow check across ALL {\fonttbl ...} groups.
    fonttbl_overflow = False
    ft_blocks = 0
    ft_bytes_total = 0
    ft_pos = 0
    while ft_pos < n:
        ftm = _RTF_FONTTBL_START_RE.search(data, ft_pos)
        if ftm is None:
            break
        if not _is_unescaped_backslash(data, ftm.start()):
            ft_pos = ftm.end()
            continue
        ft_blocks += 1
        if ft_blocks > _MAX_FONTTBL_BLOCKS or ft_bytes_total >= _MAX_FONTTBL_TOTAL_BYTES:
            inspect_truncated = True
            break
        remaining_budget = _MAX_FONTTBL_TOTAL_BYTES - ft_bytes_total
        raw_ft, next_pos, ft_trunc = _read_brace_group_bytes(
            data, ftm.end(), remaining_budget
        )
        ft_pos = max(next_pos, ftm.end())
        ft_bytes_total += len(raw_ft)
        font_count = len(_RTF_FONT_ENTRY_RE.findall(raw_ft))
        if font_count >= _FONTTBL_OVERFLOW_THRESHOLD:
            fonttbl_overflow = True
            break
        if ft_trunc:
            inspect_truncated = True

    # 4. Backslash- & \binN-aware root-close trailing payload check (up to 16 MiB).
    trailing_payload = False
    if n > _MAX_TRAILING_WALK_BYTES:
        inspect_truncated = True
    else:
        tr = _scan_rtf_trailing(data)
        if tr.bin_overflow:
            inspect_truncated = True
        elif (
            tr.root_close >= 0
            and tr.non_ws >= _TRAILING_NON_WS_MIN
            and (
                tr.extra_groups >= _TRAILING_EXTRA_GROUPS_MIN
                or tr.has_magic
                or (
                    tr.non_ascii >= _TRAILING_NON_ASCII_MIN
                    and (tr.non_ascii * 4) >= tr.non_ws
                )
            )
        ):
            trailing_payload = True

    # 5. Embedded \objdata OLE1 header / CLSID / Linked / Package triage.
    classes: list[str] = []
    linked_external = False
    dangerous_ole_class = False
    pos = 0
    seen_objs = 0
    scans = 0
    total_hex = 0
    while pos < n:
        match = _OBJDATA_START_RE.search(data, pos)
        if match is None:
            break
        if (
            seen_objs >= _MAX_INSPECT_OBJECTS
            or scans >= _MAX_OBJDATA_SCANS
            or total_hex >= _MAX_TOTAL_INSPECT_HEX
        ):
            inspect_truncated = True
            break
        scans += 1
        hex_blob, next_pos, _ = _extract_objdata_hex(data, match.end(), 131_072)
        pos = max(next_pos, match.end())
        total_hex += len(hex_blob)
        if len(hex_blob) < 16:
            continue
        if len(hex_blob) % 2 == 1:
            hex_blob = hex_blob[:-1]
        try:
            raw_obj = binascii.unhexlify(hex_blob)
        except (binascii.Error, ValueError):
            continue
        if raw_obj[:4] == b"\x01\x05\x00\x00" or len(raw_obj) >= 64:
            seen_objs += 1

        hdr = _parse_ole1_header(raw_obj)
        native: bytes | None = None
        if hdr is not None:
            cls = hdr.class_name
            if cls and cls not in classes and len(classes) < 8:
                classes.append(cls[:64])
            cls_low = cls.lower()
            if cls_low in ("equation.3", "equation.2"):
                equation_editor = True
            if _normalize_ole_class(cls) in _DANGEROUS_OLE_CLASSES:
                dangerous_ole_class = True
            if hdr.format_id == 1:
                for field_val in (hdr.topic_name, hdr.item_name, hdr.network_name):
                    if field_val and _EXTERNAL_TARGET_RE.search(field_val):
                        linked_external = True
                        break
            elif hdr.format_id == 2 and hdr.native_len > 0:
                native = raw_obj[hdr.native_offset : hdr.native_offset + hdr.native_len]
                if cls_low == "package":
                    _, _, _, is_cmd_or_link = _extract_package_stream(native)
                    if is_cmd_or_link:
                        linked_external = True

        if not equation_editor:
            low_obj = raw_obj[:4096].lower()
            if _EQUATION_CLSID_LE in raw_obj or any(
                name in low_obj for name in _EQUATION_NAMES
            ):
                equation_editor = True

        if not dangerous_ole_class and any(
            clsid in raw_obj for clsid in _DANGEROUS_CLSIDS_LE
        ):
            dangerous_ole_class = True

    return RtfExploitFindings(
        obfuscated_header=obfuscated_header,
        equation_editor=equation_editor,
        auto_object=auto_object,
        external_field=external_field,
        object_classes=tuple(classes),
        activex_object=activex_object,
        remote_template=remote_template,
        linked_external=linked_external,
        dangerous_ole_class=dangerous_ole_class,
        fonttbl_overflow=fonttbl_overflow,
        trailing_payload=trailing_payload,
        inspect_truncated=inspect_truncated,
    )


def _object_limit_note() -> tuple[str, bytes, str]:
    """The name-less container note for a tripped object cap.

    Same convention as ZIP/TAR/7z: the dispatcher turns it into a visible
    "archive not fully analysed" finding (ARCH_MEMBER_STOP, weight 25).
    """
    return (
        "",
        b"",
        (
            f"{BUDGET_STOP_PREFIX} Objekt-Limit {_MAX_OBJECTS} erreicht - weitere "
            "eingebettete Objekte wurden NICHT analysiert."
        ),
    )


def _container_label(payload: bytes) -> str | None:
    """Return the container label when ``payload`` starts with a known
    magic; ``None`` otherwise (payload is not worth recursing into)."""
    for magic, label in _CONTAINER_MAGICS:
        if payload.startswith(magic):
            return label
    return None
