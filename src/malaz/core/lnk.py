"""Minimal Windows Shell Link (.lnk / MS-SHLLINK) parser.

Extracts the human-relevant strings (target paths from LinkTargetIDList,
LinkInfo, ExtraData EnvironmentVariableDataBlock, relative path, working
directory, command-line arguments, icon location) and the set LinkFlags.
This surfaces the classic LNK abuse patterns (shortcuts launching shells or
LOLBins via LocalBasePath, %comspec%, IDList, or whitespace-padded arguments)
without pulling in a heavy dependency. The parser is strictly bounded O(N)
and defensive: any structural problem yields whatever was collected so far.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_LNK_MAGIC = b"\x4c\x00\x00\x00"
_LNK_CLSID = (
    b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
)

_MAX_IDLIST_ITEMS = 64
_MAX_EXTRA_BLOCKS = 512
_MAX_FIELD_CHARS = 512

_EXTRA_ENV_BLOCK_SIG = 0xA0000001
_EXTRA_ENV_MIN_SIZE = 788  # 4 (size) + 4 (sig) + 260 (ANSI) + 520 (Unicode)

# MS-SHLLINK 0xBEEF0004 File Entry Extension Block: UTF-16LE long name offset
# from the start of the extension block, indexed by ext_version (u16 at +2).
_BEEF0004_NAME_OFFSETS: dict[int, int] = {
    0x0003: 20,
    0x0007: 38,
    0x0008: 42,
    0x0009: 46,
}

_FLAG_NAMES = {
    0: "HasLinkTargetIDList",
    1: "HasLinkInfo",
    2: "HasName",
    3: "HasRelativePath",
    4: "HasWorkingDir",
    5: "HasArguments",
    6: "HasIconLocation",
    7: "IsUnicode",
}

_C0_CLEAN = str.maketrans(
    "",
    "",
    "".join(chr(c) for c in range(0x20) if c not in (0x09, 0x0A, 0x0D)) + "\x7f",
)


@dataclass
class LnkInfo:
    valid: bool = False
    flags: int = 0
    flag_names: list[str] = field(default_factory=list)
    description: str = ""
    relative_path: str = ""
    working_dir: str = ""
    arguments: str = ""
    icon_location: str = ""
    local_base_path: str = ""
    network_share: str = ""
    env_target: str = ""
    idlist_target: str = ""
    extra_data_capped: bool = False

    @property
    def has_arguments(self) -> bool:
        return bool(self.arguments)

    def target_paths(self) -> tuple[str, ...]:
        """Return all non-empty target path candidates in priority order."""
        seen: list[str] = []
        for val in (
            self.relative_path,
            self.local_base_path,
            self.env_target,
            self.idlist_target,
            self.network_share,
        ):
            if val and val not in seen:
                seen.append(val)
        return tuple(seen)

    def interesting_strings(self) -> list[str]:
        out = []
        for label, value in (
            ("Ziel/Relativpfad", self.relative_path),
            ("Zielpfad", self.local_base_path),
            ("Umgebungsziel", self.env_target),
            ("IDList-Ziel", self.idlist_target),
            ("Netzwerkfreigabe", self.network_share),
            ("Arbeitsverzeichnis", self.working_dir),
            ("Argumente", self.arguments),
            ("Icon", self.icon_location),
            ("Beschreibung", self.description),
        ):
            if value:
                out.append(f"{label}: {value[:_MAX_FIELD_CHARS]}")
        return out


def _clean_path_field(text: str) -> str:
    """Strip NUL/C0 controls and cap parsed path fields (never used on arguments)."""
    cleaned = text.split("\x00", 1)[0].translate(_C0_CLEAN).strip()
    return cleaned[:_MAX_FIELD_CHARS]


def _read_cstr_ansi(buf: bytes, offset: int, limit: int = _MAX_FIELD_CHARS) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    max_end = min(len(buf), offset + limit * 2)
    end = buf.find(b"\x00", offset, max_end)
    raw = buf[offset:max_end] if end == -1 else buf[offset:end]
    return _clean_path_field(raw.decode("cp1252", errors="replace"))


def _read_cstr_utf16le(buf: bytes, offset: int, limit: int = _MAX_FIELD_CHARS) -> str:
    if offset < 0 or offset + 2 > len(buf):
        return ""
    max_end = min(len(buf), offset + limit * 2)
    cur = offset
    while cur + 2 <= max_end:
        if buf[cur] == 0 and buf[cur + 1] == 0:
            break
        cur += 2
    raw = buf[offset:cur]
    if len(raw) % 2:
        raw = raw[:-1]
    return _clean_path_field(raw.decode("utf-16-le", errors="replace"))


def _join_win_path(base: str, suffix: str) -> str:
    if not base:
        return suffix[:_MAX_FIELD_CHARS]
    if not suffix:
        return base[:_MAX_FIELD_CHARS]
    sep = "" if base.endswith(("\\", "/")) or suffix.startswith(("\\", "/")) else "\\"
    return (base + sep + suffix)[:_MAX_FIELD_CHARS]


def _read_string(data: bytes, pos: int, unicode: bool) -> tuple[str, int]:
    """Read one prefixed string; on truncation, stop at the buffer end.

    Returning ``len(data)`` as the position (instead of a mid-buffer offset)
    makes all FOLLOW-UP string reads empty -- a truncated LNK must never be
    parsed from shifted offsets, that would produce garbage strings.
    """
    if pos + 2 > len(data):
        return "", len(data)
    count = int.from_bytes(data[pos : pos + 2], "little")
    pos += 2
    if unicode:
        nbytes = count * 2
        if pos + nbytes > len(data):
            return "", len(data)
        text = data[pos : pos + nbytes].decode("utf-16-le", errors="replace")
    else:
        if pos + count > len(data):
            return "", len(data)
        text = data[pos : pos + count].decode("cp1252", errors="replace")
    pos += nbytes if unicode else count
    return text, min(pos, len(data))


def _parse_idlist(data: bytes, list_start: int, list_end: int) -> str:
    """Extract drive and file-entry path segments from a bounded LinkTargetIDList."""
    segments: list[str] = []
    cur = list_start
    for _ in range(_MAX_IDLIST_ITEMS):
        if cur + 2 > list_end:
            break
        item_size = int.from_bytes(data[cur : cur + 2], "little")
        if item_size < 2 or cur + item_size > list_end:
            break
        item = data[cur : cur + item_size]
        cur += item_size
        if len(item) < 4:
            continue
        type_byte = item[2]
        type_class = type_byte & 0x70
        if type_class == 0x20:
            # Drive item (e.g. 0x2F: "C:\\") starting at offset 3 from ItemID start.
            drive = _read_cstr_ansi(item, 3, 64)
            if drive:
                segments.append(drive)
        elif type_class == 0x30 and len(item) >= 15:
            # File Entry item (0x31/0x32 ANSI, 0x35/0x36 UTF-16LE primary name at +14).
            name = ""
            # Check optional 0xBEEF0004 extension block for long UTF-16LE filename.
            if len(item) >= 18:
                first_ext_off = int.from_bytes(item[-2:], "little")
                if 14 <= first_ext_off <= len(item) - 8:
                    sig = int.from_bytes(
                        item[first_ext_off + 4 : first_ext_off + 8], "little"
                    )
                    if sig == 0xBEEF0004:
                        ext_ver = int.from_bytes(
                            item[first_ext_off + 2 : first_ext_off + 4], "little"
                        )
                        rel_name_off = _BEEF0004_NAME_OFFSETS.get(ext_ver)
                        if (
                            rel_name_off is not None
                            and first_ext_off + rel_name_off + 2 <= len(item)
                        ):
                            name = _read_cstr_utf16le(
                                item, first_ext_off + rel_name_off, 260
                            )
            if not name:
                name = (
                    _read_cstr_utf16le(item, 14, 260)
                    if type_byte & 0x04
                    else _read_cstr_ansi(item, 14, 260)
                )
            if name:
                segments.append(name)

    if not segments:
        return ""
    joined = segments[0]
    for seg in segments[1:]:
        joined = _join_win_path(joined, seg)
        if len(joined) >= _MAX_FIELD_CHARS:
            break
    return joined[:_MAX_FIELD_CHARS]


def _parse_link_info(li: bytes) -> tuple[str, str]:
    """Parse MS-SHLLINK §2.3 LinkInfo into ``(local_base_path, network_share)``."""
    if len(li) < 28:
        return "", ""
    hdr_size = int.from_bytes(li[4:8], "little")
    if hdr_size < 28 or hdr_size > len(li):
        return "", ""
    li_flags = int.from_bytes(li[8:12], "little")

    # CommonPathSuffix (ANSI at +24; Unicode at +32 when hdr_size >= 0x24).
    common_suffix = ""
    if hdr_size >= 0x24 and len(li) >= 36:
        cps_u = int.from_bytes(li[32:36], "little")
        if hdr_size <= cps_u < len(li):
            common_suffix = _read_cstr_utf16le(li, cps_u)
    if not common_suffix:
        cps_a = int.from_bytes(li[24:28], "little")
        if hdr_size <= cps_a < len(li):
            common_suffix = _read_cstr_ansi(li, cps_a)

    # 1. VolumeIDAndLocalBasePath (LinkInfoFlags bit 0)
    local_base_path = ""
    if li_flags & 0x01:
        base = ""
        if hdr_size >= 0x24 and len(li) >= 32:
            lbp_u = int.from_bytes(li[28:32], "little")
            if hdr_size <= lbp_u < len(li):
                base = _read_cstr_utf16le(li, lbp_u)
        if not base:
            lbp_a = int.from_bytes(li[16:20], "little")
            if hdr_size <= lbp_a < len(li):
                base = _read_cstr_ansi(li, lbp_a)
        if base:
            local_base_path = _join_win_path(base, common_suffix)

    # 2. CommonNetworkRelativeLinkAndPathSuffix (LinkInfoFlags bit 1, MS-SHLLINK §2.3.2)
    network_share = ""
    if li_flags & 0x02:
        cnrl_off = int.from_bytes(li[20:24], "little")
        if hdr_size <= cnrl_off <= len(li) - 20:
            cnrl_size = int.from_bytes(li[cnrl_off : cnrl_off + 4], "little")
            if cnrl_size >= 20 and cnrl_off + cnrl_size <= len(li):
                cnrl = li[cnrl_off : cnrl_off + cnrl_size]
                net_name_off = int.from_bytes(cnrl[8:12], "little")
                net_name = ""
                # MS-SHLLINK §2.3.2: NetNameOffsetUnicode (+20) exists iff NetNameOffset > 0x14.
                if net_name_off > 0x14 and len(cnrl) >= 24:
                    net_name_off_u = int.from_bytes(cnrl[20:24], "little")
                    if 24 <= net_name_off_u < len(cnrl):
                        net_name = _read_cstr_utf16le(cnrl, net_name_off_u)
                if not net_name and 20 <= net_name_off < len(cnrl):
                    net_name = _read_cstr_ansi(cnrl, net_name_off)
                if net_name:
                    network_share = _join_win_path(net_name, common_suffix)

    return local_base_path, network_share


def _parse_extra_data(data: bytes, pos: int) -> tuple[str, bool]:
    """Parse bounded MS-SHLLINK §2.5 ExtraData blocks for EnvironmentVariableDataBlock."""
    env_target = ""
    blocks_seen = 0
    capped = False
    while pos + 4 <= len(data):
        block_size = int.from_bytes(data[pos : pos + 4], "little")
        if block_size < 4:
            # TerminalBlock (0x00000000) or corrupt tiny size: stop cleanly.
            break
        if blocks_seen >= _MAX_EXTRA_BLOCKS:
            capped = True
            break
        if pos + block_size > len(data):
            break
        blocks_seen += 1
        if block_size >= 8:
            sig = int.from_bytes(data[pos + 4 : pos + 8], "little")
            if sig == _EXTRA_ENV_BLOCK_SIG and block_size >= _EXTRA_ENV_MIN_SIZE and not env_target:
                block = data[pos : pos + block_size]
                env_target = _read_cstr_utf16le(block, 268, 260)
                if not env_target:
                    env_target = _read_cstr_ansi(block, 8, 260)
        pos += block_size
    return env_target, capped


def parse_lnk(data: bytes) -> LnkInfo:
    """Parse a .lnk blob. Returns a (possibly empty) :class:`LnkInfo`."""
    info = LnkInfo()
    if len(data) < 76 or data[:4] != _LNK_MAGIC or data[4:20] != _LNK_CLSID:
        return info
    info.valid = True
    info.flags = int.from_bytes(data[20:24], "little")
    info.flag_names = [
        name for bit, name in _FLAG_NAMES.items() if info.flags & (1 << bit)
    ]

    unicode = bool(info.flags & (1 << 7))
    pos = 76  # end of fixed header

    # Optional LinkTargetIDList: 2-byte size prefix, then that many bytes.
    # Always advance cursor to list_end regardless of item cap/truncation.
    if (info.flags & (1 << 0)) and pos + 2 <= len(data):
        size = int.from_bytes(data[pos : pos + 2], "little")
        list_start = pos + 2
        list_end = min(list_start + size, len(data))
        if size >= 2:
            info.idlist_target = _parse_idlist(data, list_start, list_end)
        pos = list_end

    # Optional LinkInfo: 4-byte size prefix, then that many bytes (inclusive).
    if (info.flags & (1 << 1)) and pos + 4 <= len(data):
        size = int.from_bytes(data[pos : pos + 4], "little")
        li_end = min(pos + size, len(data))
        if size >= 28 and pos + 28 <= len(data):
            info.local_base_path, info.network_share = _parse_link_info(
                data[pos:li_end]
            )
        pos = li_end

    # StringData in the documented order, gated by their flags.
    # Note: arguments preserves leading/internal whitespace for padding-evasion checks.
    order = (
        ("description", 2),
        ("relative_path", 3),
        ("working_dir", 4),
        ("arguments", 5),
        ("icon_location", 6),
    )
    for attr, bit in order:
        if info.flags & (1 << bit):
            text, pos = _read_string(data, pos, unicode)
            setattr(info, attr, text)

    # Optional ExtraData blocks (EnvironmentVariableDataBlock, etc.).
    if pos + 4 <= len(data):
        info.env_target, info.extra_data_capped = _parse_extra_data(data, pos)

    return info
