r"""RTF embedded-object extraction and static exploit triage (OLE payloads inside rich text).

RTF documents can embed OLE objects (``\objdata`` / ``\objemb``), the
classic CVE-2017-11882 delivery vehicle: a malicious equation-editor object
whose payload is an OLE1-wrapped compound document, hex-encoded inside the RTF
source. Real-world malicious RTFs routinely obfuscate both the RTF header
(``{\rt`` without ``f``) and ``\objdata`` streams (missing whitespace,
nested ``{\*\...}`` ignorable groups, inline control words, and OLE1
``ObjectHeader`` wrappers).

This module:
* scans RTF sources linearly in O(N) for ``\objdata`` hex blobs (brace-aware,
  skipping ignorable groups and control words),
* unwraps MS-OLEDS OLE1 ``ObjectHeader`` (``01 05 00 00``) wrappers to reveal
  the inner OLE CFB / ZIP / PDF / Package payloads, and
* exposes :func:`inspect_rtf_exploits` for static triage of obfuscated RTF
  headers, Equation Editor exploits, auto-updating/linked objects, and
  external/DDE fields.

Security notes:
* pure static decoding of hex data -- nothing is ever executed or written to
  disk;
* blob size and scan length are strictly bounded before decoding;
* every regex is linear O(N) with zero nested quantifiers.
"""

from __future__ import annotations

import binascii
import re
from collections.abc import Iterator
from dataclasses import dataclass

from .. import config
from .archive import BUDGET_STOP_PREFIX

_OBJDATA_START_RE = re.compile(rb"\\objdata(?![A-Za-z])", re.IGNORECASE)
_OBJCLASS_EQ_RE = re.compile(
    rb"\\objclass[ \t\r\n{]{0,32}equation\.[23](?![A-Za-z0-9])",
    re.IGNORECASE,
)
_RTF_AUTO_OBJ_RE = re.compile(
    rb"\\(?:objupdate|objautlink|objlink)(?![A-Za-z])",
    re.IGNORECASE,
)
_RTF_OBJ_DECL_RE = re.compile(
    rb"\\(?:object|objdata)(?![A-Za-z])",
    re.IGNORECASE,
)
_RTF_FLDINST_RE = re.compile(rb"\\fldinst(?![A-Za-z])", re.IGNORECASE)
_RTF_EXT_FIELD_RE = re.compile(
    rb"(?:ddeauto\b|(?:includepicture|includetext|import|link)\b[^}]{0,256}(?:https?://|\\\\))",
    re.IGNORECASE,
)

# Equation Editor 3.0 CLSID {0002CE02-0000-0000-C000-000000000046} (little-endian).
_EQUATION_CLSID_LE = bytes.fromhex("02ce020000000000c000000000000046")
_EQUATION_NAMES = (b"equation.3", b"equation.2")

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

_HEX_TABLE = frozenset(b"0123456789abcdefABCDEF")
_MAX_OBJECTS = config.MAX_ARCHIVE_ENTRIES
_MAX_INSPECT_BYTES = 4 * 1024 * 1024
_MAX_INSPECT_OBJECTS = 16


@dataclass(frozen=True)
class RtfExploitFindings:
    """Static RTF exploit/obfuscation indicators (purely structural, O(N))."""

    obfuscated_header: bool = False
    equation_editor: bool = False
    auto_object: bool = False
    external_field: bool = False
    object_classes: tuple[str, ...] = ()


def _skip_rtf_control(data: bytes, pos: int, end: int) -> int:
    r"""Advance past one RTF control word or symbol starting at ``\``."""
    i = pos + 1
    if i >= end:
        return end
    ch = data[i]
    if ch == ord("'"):
        # Hex-escaped character: \'hh (skip 2 hex digits if present)
        i += 1
        for _ in range(2):
            if i < end and data[i] in _HEX_TABLE:
                i += 1
        return i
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
        # RTF \binN skips N raw binary bytes immediately following the control word.
        if (
            not neg
            and num_end > num_start
            and (word_end - word_start) == 3
            and data[word_start:word_end].lower() == b"bin"
        ):
            try:
                skip_n = int(data[num_start:num_end])
            except ValueError:
                skip_n = 0
            if skip_n > 0:
                i = min(end, i + skip_n)
        return i
    return i + 1


def _extract_objdata_hex(
    data: bytes, start_pos: int, max_hex_bytes: int
) -> tuple[bytes, int, bool]:
    r"""Extract hex nibbles of one ``\objdata`` group linearly in O(N).

    Tolerates missing whitespace after ``\objdata``, nested ``{\*\...}``
    ignorable groups, inline control words, and whitespace. Stops cleanly at
    the closing ``}`` of the enclosing group or at ``max_hex_bytes`` + 1.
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


def _unwrap_ole1_object(payload: bytes) -> tuple[str, bytes | None]:
    """Parse MS-OLEDS OLE1 ``ObjectHeader`` (``01 05 00 00``) -> ``(class_name, native_data)``."""
    if len(payload) < 16 or payload[:4] != b"\x01\x05\x00\x00":
        return "", None
    format_id = int.from_bytes(payload[4:8], "little")
    if format_id not in (1, 2):
        return "", None
    class_len = int.from_bytes(payload[8:12], "little")
    if class_len == 0 or class_len > 256 or 12 + class_len > len(payload):
        return "", None
    class_raw = payload[12 : 12 + class_len].rstrip(b"\x00")
    class_name = class_raw.decode("latin-1", errors="replace").strip()
    pos = 12 + class_len
    # TopicName + ItemName (each length-prefixed; 0 means absent)
    for _ in range(2):
        if pos + 4 > len(payload):
            return class_name, None
        field_len = int.from_bytes(payload[pos : pos + 4], "little")
        pos += 4
        if field_len > len(payload) - pos:
            return class_name, None
        pos += field_len
    if format_id != 2 or pos + 4 > len(payload):
        return class_name, None
    native_len = int.from_bytes(payload[pos : pos + 4], "little")
    pos += 4
    if native_len == 0 or pos >= len(payload):
        return class_name, None
    native = payload[pos : min(pos + native_len, len(payload))]
    return class_name, native


def _extract_embedded_payload(payload: bytes) -> tuple[str, bytes] | None:
    r"""Resolve raw or OLE1-wrapped RTF ``\objdata`` bytes to ``(label, payload)``."""
    direct = _container_label(payload)
    if direct is not None:
        return direct, payload
    class_name, native = _unwrap_ole1_object(payload)
    if not native:
        return None
    inner_label = _container_label(native)
    if inner_label is not None:
        return inner_label, native
    if _looks_like_valid_pe(native, 0):
        return "pe", native
    # OLE1 Package object: the embedded file starts after the Package header
    # (filename/temp path strings + 4-byte payload length). Probe the leading
    # 4 KiB for a known container magic or validated PE header.
    if class_name.lower() == "package":
        window = native[:4096]
        for magic, label in _CONTAINER_MAGICS:
            idx = window.find(magic)
            if idx != -1:
                return label, native[idx:]
        mz_pos = window.find(b"MZ")
        while mz_pos != -1:
            if _looks_like_valid_pe(native, mz_pos):
                return "pe", native[mz_pos:]
            mz_pos = window.find(b"MZ", mz_pos + 2)
    return None


def iter_rtf_objects(data: bytes) -> Iterator[tuple[str, bytes, str | None]]:
    """Yield ``(name, payload, error)`` for every embedded RTF object.

    Handles both direct container hex blobs and MS-OLEDS OLE1-wrapped
    embedded objects (Equation Editor, Package, OLE CFB, ZIP, PDF, PE).
    Blobs larger than ``MAX_EXTRACTED_FILE_SIZE`` yield an error entry.
    Tripped count or volume caps yield a name-less ``BUDGET_STOP_PREFIX`` note.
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
        if oversize or len(hex_blob) // 2 > per_object:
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
        label, inner_payload = extracted
        if processed >= _MAX_OBJECTS:
            yield _object_limit_note()
            return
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
        ext = "exe" if label == "pe" else "bin"
        yield (f"embedded_{label}_{processed}.{ext}", inner_payload, None)


def inspect_rtf_exploits(data: bytes) -> RtfExploitFindings:
    """Static O(N) exploit/obfuscation triage for RTF documents."""
    if not data:
        return RtfExploitFindings()
    sample = data[:_MAX_INSPECT_BYTES]
    obfuscated_header = not sample.startswith(b"{\\rtf")
    equation_editor = bool(_OBJCLASS_EQ_RE.search(sample))
    auto_object = bool(
        _RTF_AUTO_OBJ_RE.search(sample) and _RTF_OBJ_DECL_RE.search(sample)
    )
    external_field = False
    for m in _RTF_FLDINST_RE.finditer(sample):
        snippet = sample[m.end() : m.end() + 512]
        if _RTF_EXT_FIELD_RE.search(snippet):
            external_field = True
            break

    classes: list[str] = []
    pos = 0
    seen_objs = 0
    scans = 0
    total_hex = 0
    n = len(sample)
    # Inspect up to _MAX_INSPECT_OBJECTS substantive/OLE1 objects while remaining
    # strictly O(N) even when preceded by small decoy \objdata blobs.
    while (
        pos < n
        and seen_objs < _MAX_INSPECT_OBJECTS
        and scans < 512
        and total_hex < 2 * 1024 * 1024
    ):
        match = _OBJDATA_START_RE.search(sample, pos)
        if match is None:
            break
        scans += 1
        hex_blob, next_pos, _ = _extract_objdata_hex(sample, match.end(), 131_072)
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
        class_name, native = _unwrap_ole1_object(raw_obj)
        if class_name:
            if class_name not in classes and len(classes) < 8:
                classes.append(class_name[:64])
            if class_name.lower() in ("equation.3", "equation.2"):
                equation_editor = True
        if not equation_editor:
            low_obj = raw_obj[:4096].lower()
            if (
                _EQUATION_CLSID_LE in raw_obj
                or any(name in low_obj for name in _EQUATION_NAMES)
                or (native and _EQUATION_CLSID_LE in native)
            ):
                equation_editor = True

    return RtfExploitFindings(
        obfuscated_header=obfuscated_header,
        equation_editor=equation_editor,
        auto_object=auto_object,
        external_field=external_field,
        object_classes=tuple(classes),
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
