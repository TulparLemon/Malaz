"""Offline PE-ML feature extractor with bit-exact EMBER2024 (`thrember` v3) parity.

Apache-2.0 Attribution & Modification Notice (Section 4(b)/(d))
---------------------------------------------------------------
Derived from ``FutureComputing4AI/EMBER2024`` (``src/thrember/features.py`` and
``src/thrember/pefile_warnings.txt``, Apache License 2.0, pinned commit
``0ef753e81d98bf209f71b03cd331dfc190b5b54d``; Joyce et al., arXiv:2506.05074).
See ``rules/models/LICENSE-Apache-2.0-EMBER2024.txt`` for the full license text.

Substantive modifications for Malaz (GPL-3.0-or-later):
1. Removed ``AuthenticodeSignature`` (8 features) and ``DataDirectories[SECURITY]``
   (2 features) to eliminate Authenticode signature leakage (2,568 -> 2,558 dims).
2. Replaced ``scikit-learn`` ``FeatureHasher`` with a dependency-free pure-Python
   ``MurmurHash3_x86_32`` (seed=0, float64 accumulation, exact ``INT32_MIN``
   semantics) and removed the ``signify`` runtime dependency.
3. Embedded ``pefile_warnings.txt`` as the static tuple ``_EMBER_PEFILE_WARNINGS``
   and added deterministic masking (``_EMBER_MASKED_WARNING_INDICES``) shared by
   both training/eval JSONL vectorization and runtime extraction for warnings
   originating from excluded data directories (``RESOURCE``, ``EXCEPTION``,
   ``BASERELOC``).
4. Added two-stage SEC-019 / SEC-020 DoS protection: raw-header pre-validation
   (``NumberOfSections <= 256``) *before* ``pefile.PE()`` allocation, bounded
   directory-size caps, ``fast_load=True`` targeted directory parsing without
   ``RESOURCE``/``SECURITY``/``EXCEPTION``/``BASERELOC``, an O(1) relocation
   probe, and deadline enforcement.
"""

from __future__ import annotations

import re
import struct
import time
from collections import Counter, OrderedDict
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

import numpy as np
import pefile

PE_ML_FEATURE_DIM: int = 2_558
PE_ML_EMBER_UPSTREAM_COMMIT: str = "0ef753e81d98bf209f71b03cd331dfc190b5b54d"

_EMBER_MAX_SECTIONS: int = 256
_EMBER_MAX_DIR_BYTES: int = 16 * 1024 * 1024
_EMBER_MAX_SECTION_SCAN_BYTES: int = 64 * 1024 * 1024
_EMBER_STRING_CLIP: int = 10_000
_EMBER_ENTROPY_STEP: int = 1024
_EMBER_ENTROPY_WINDOW: int = 2048

# --------------------------------------------------------------------------- #
# Static tables from EMBER2024 (thrember v3)
# --------------------------------------------------------------------------- #

_EMBER_MACHINE_TYPES: tuple[str, ...] = (
    "IMAGE_FILE_MACHINE_UNKNOWN",
    "IMAGE_FILE_MACHINE_I386",
    "IMAGE_FILE_MACHINE_R3000",
    "IMAGE_FILE_MACHINE_R4000",
    "IMAGE_FILE_MACHINE_R10000",
    "IMAGE_FILE_MACHINE_WCEMIPSV2",
    "IMAGE_FILE_MACHINE_ALPHA",
    "IMAGE_FILE_MACHINE_SH3",
    "IMAGE_FILE_MACHINE_SH3DSP",
    "IMAGE_FILE_MACHINE_SH3E",
    "IMAGE_FILE_MACHINE_SH4",
    "IMAGE_FILE_MACHINE_SH5",
    "IMAGE_FILE_MACHINE_ARM",
    "IMAGE_FILE_MACHINE_THUMB",
    "IMAGE_FILE_MACHINE_ARMNT",
    "IMAGE_FILE_MACHINE_AM33",
    "IMAGE_FILE_MACHINE_POWERPC",
    "IMAGE_FILE_MACHINE_POWERPCFP",
    "IMAGE_FILE_MACHINE_IA64",
    "IMAGE_FILE_MACHINE_MIPS16",
    "IMAGE_FILE_MACHINE_ALPHA64",
    "IMAGE_FILE_MACHINE_AXP64",
    "IMAGE_FILE_MACHINE_MIPSFPU",
    "IMAGE_FILE_MACHINE_MIPSFPU16",
    "IMAGE_FILE_MACHINE_TRICORE",
    "IMAGE_FILE_MACHINE_CEF",
    "IMAGE_FILE_MACHINE_EBC",
    "IMAGE_FILE_MACHINE_RISCV32",
    "IMAGE_FILE_MACHINE_RISCV64",
    "IMAGE_FILE_MACHINE_RISCV128",
    "IMAGE_FILE_MACHINE_LOONGARCH32",
    "IMAGE_FILE_MACHINE_LOONGARCH64",
    "IMAGE_FILE_MACHINE_AMD64",
    "IMAGE_FILE_MACHINE_M32R",
    "IMAGE_FILE_MACHINE_ARM64",
    "IMAGE_FILE_MACHINE_CEE",
)
_EMBER_MACHINE_TYPES_DICT: dict[str, int] = {
    name: idx for idx, name in enumerate(_EMBER_MACHINE_TYPES)
}

_EMBER_SUBSYSTEM_TYPES: tuple[str, ...] = (
    "IMAGE_SUBSYSTEM_UNKNOWN",
    "IMAGE_SUBSYSTEM_NATIVE",
    "IMAGE_SUBSYSTEM_WINDOWS_GUI",
    "IMAGE_SUBSYSTEM_WINDOWS_CUI",
    "IMAGE_SUBSYSTEM_OS2_CUI",
    "IMAGE_SUBSYSTEM_POSIX_CUI",
    "IMAGE_SUBSYSTEM_NATIVE_WINDOWS",
    "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI",
    "IMAGE_SUBSYSTEM_EFI_APPLICATION",
    "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER",
    "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER",
    "IMAGE_SUBSYSTEM_EFI_ROM",
    "IMAGE_SUBSYSTEM_XBOX",
    "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION",
)
_EMBER_SUBSYSTEM_TYPES_DICT: dict[str, int] = {
    name: idx for idx, name in enumerate(_EMBER_SUBSYSTEM_TYPES)
}

_EMBER_IMAGE_CHARACTERISTICS: tuple[str, ...] = (
    "RELOCS_STRIPPED",
    "EXECUTABLE_IMAGE",
    "LINE_NUMS_STRIPPED",
    "LOCAL_SYMS_STRIPPED",
    "AGGRESIVE_WS_TRIM",
    "LARGE_ADDRESS_AWARE",
    "16BIT_MACHINE",
    "BYTES_REVERSED_LO",
    "32BIT_MACHINE",
    "DEBUG_STRIPPED",
    "REMOVABLE_RUN_FROM_SWAP",
    "NET_RUN_FROM_SWAP",
    "SYSTEM",
    "DLL",
    "UP_SYSTEM_ONLY",
    "BYTES_REVERSED_HI",
)

_EMBER_DLL_CHARACTERISTICS: tuple[str, ...] = (
    "HIGH_ENTROPY_VA",
    "DYNAMIC_BASE",
    "FORCE_INTEGRITY",
    "NX_COMPAT",
    "NO_ISOLATION",
    "NO_SEH",
    "NO_BIND",
    "APPCONTAINER",
    "WDM_DRIVER",
    "GUARD_CF",
    "TERMINAL_SERVER_AWARE",
)

_EMBER_DOS_MEMBERS: tuple[str, ...] = (
    "e_magic",
    "e_cblp",
    "e_cp",
    "e_crlc",
    "e_cparhdr",
    "e_minalloc",
    "e_maxalloc",
    "e_ss",
    "e_sp",
    "e_csum",
    "e_ip",
    "e_cs",
    "e_lfarlc",
    "e_ovno",
    "e_oemid",
    "e_oeminfo",
    "e_lfanew",
)

# 15 DataDirectories (SECURITY at original index 4 explicitly excluded -> 15*2 + 2 = 32 dims).
_EMBER_DATA_DIR_NAMES: tuple[str, ...] = (
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "BASERELOC",
    "DEBUG",
    "COPYRIGHT",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR",
    "RESERVED",
)
_EMBER_DATA_DIR_INDEX: dict[str, int] = {
    name: idx for idx, name in enumerate(_EMBER_DATA_DIR_NAMES)
}

# Embedded static list from FutureComputing4AI/EMBER2024 src/thrember/pefile_warnings.txt (87 entries).
_EMBER_PEFILE_WARNINGS: tuple[str, ...] = (
    "AddressOfEntryPoint lies outside the sections' boundaries...",
    "Bad RVA in relocation data...",
    "Byte 0x...",
    "Corrupt header...",
    "Damaged Import Table information...",
    "Don't know how to parse LOAD_CONFIG information for non-PE32...",
    "Error, too many imported symbols...",
    "Error parsing a resource directory data entry...",
    "Error parsing export directory at RVA...",
    "Error parsing resource of type RT_STRING at...",
    "Error parsing StringFileInfo/VarFileInfo struct...",
    "Error parsing the Delay import directory...",
    "Error parsing the Delay import directory at RVA...",
    "Error parsing the import directory at RVA...",
    "Error parsing the import directory. Invalid Import data at RVA...",
    "Error parsing the import table. Entries go beyond bounds...",
    "Error parsing the import table. AddressOfData overlaps with THUNK_DATA for THUNK at RVA...",
    "Error parsing the import table. Invalid data at RVA...",
    "Error parsing the resources directory. Excessively nested table depth...",
    "Error parsing the resources directory. The directory contains...",
    "Error parsing the resources directory. The file contains at least...",
    "Error parsing the resources directory. Entry...",
    "Error parsing the resources directory, attempting to read entry name. Entry names overlap...",
    (
        "Error parsing the resources directory, attempting to read entry name. "
        "Can't read unicode string at offset..."
    ),
    "Error parsing the version information, attempting to read OffsetToData with RVA...",
    "Error parsing the version information, attempting to read VS_VERSION_INFO string...",
    "Error parsing the version information, attempting to read VarFileInfo Var string...",
    "Error parsing the version information, attempting to read StringFileInfo string...",
    "Error parsing the version information, attempting to read StringTable string...",
    "Error parsing the version information, attempting to read StringTable Key string...",
    "Error parsing the version information, to read StringTable Value string...",
    "Excessive number of imports...",
    "Export directory contains more than 10 repeated entries...",
    "Failed parsing FunctionEntry of UNWIND_INFO at...",
    "Failed rendering pascal string, attempting to read from RVA 0x...",
    "Failed rendering unicode string, attempting to read from RVA 0x...",
    "Failed to process directory...",
    "FunctionEntry of UNWIND_INFO at...",
    "If SectionAlignment...",
    "If FileAlignment > 0x200 it should be a power of 2. Value...",
    "Imported symbols contain entries typical of packed executables...",
    "Invalid bdd dynamic relocation...",
    "Invalid bdd info...",
    "Invalid debug information...",
    "Invalid function override header...",
    "Invalid function override info...",
    "Invalid IMAGE_DYNAMIC_RELOCATION_TABLE information...",
    "Invalid LOAD_CONFIG information...",
    "Invalid relocation information. Can't read...",
    "Invalid relocation information. SizeOfBlock too large...",
    "Invalid relocation information. VirtualAddress outside...",
    "Invalid resources directory. Can't read...",
    "Invalid resources directory. Can't parse directory data at RVA...",
    "Invalid TLS information. Can't read...",
    "Invalid type 0x...",
    "Invalid VS_VERSION_INFO block...",
    "No parsing available for IMAGE_DYNAMIC_RELOCATION_TABLE...",
    "Overlapping offsets in relocation data...",
    "Possibly corrupt file. AddressOfEntryPoint lies outside the file...",
    "Relocating image but PE does not have (or pefile cannot parse) a DIRECTORY_ENTRY_BASERELOC...",
    "Resource size...",
    "Rich Header is malformed...",
    "Rich Header is not in Microsoft format, possibly malformed...",
    "RVA AddressOfFunctions in the export directory points to an invalid...",
    "RVA AddressOfNames in the export directory points to an invalid...",
    "RVA of IMAGE_BOUND_IMPORT_DESCRIPTOR points...",
    "SizeOfHeaders is smaller than AddressOfEntryPoint...",
    "Suspicious flags set for section...",
    "Suspicious NumberOfRvaAndSizes in the Optional Header...",
    "Suspicious value found parsing section...",
    "The Bound Imports directory exists but can't be parsed...",
    "Too many warnings parsing section. Aborting...",
    "Too many errors parsing the Delay import directory...",
    "Too many errors parsing the import directory...",
    "Too many sections...",
    "Unknown UNWIND_CODE at...",
    "Unsupported version of UNWIND_INFO...",
    "...Contents are null-bytes.",
    "...No data in the file (is this corkami's virtsectblXP?).",
    "...PointerToRawData points beyond the end of the file.",
    (
        "...PointerToRawData should normally be a multiple of FileAlignment, "
        "this might imply the file is trying to confuse tools which parse this incorrectly."
    ),
    "...SizeOfRawData is larger than file.",
    "...VirtualSize is extremely large > 256MiB",
    "...VirtualAddress is beyond 0x10000000",
    "...symbol entries. Assuming corrupt.",
    "...ordinal entries. Assuming corrupt.",
    "...Assuming corrupt.",
)

_EMBER_WARNING_IDS: dict[str, int] = {
    line: idx for idx, line in enumerate(_EMBER_PEFILE_WARNINGS)
}
_EMBER_WARNING_SUFFIXES: tuple[str, ...] = tuple(
    line[3:] for line in _EMBER_PEFILE_WARNINGS if line.startswith("...")
)
_EMBER_WARNING_PREFIXES: tuple[str, ...] = tuple(
    line[:-3] for line in _EMBER_PEFILE_WARNINGS if not line.startswith("...")
)

# Warnings emitted exclusively (or ambiguously) by directories skipped at runtime
# for SEC-019 DoS protection (RESOURCE=2, EXCEPTION=3, BASERELOC=5).
# Masked identically in BOTH vectorize_ember_jsonl_record() and extract_pe_ml_features().
_EMBER_MASKED_WARNING_INDICES: frozenset[int] = frozenset(
    {
        # BASERELOC
        1, 48, 49, 50, 57, 59,
        # RESOURCE & VERSIONINFO
        7, 9, 10, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 34, 35, 51, 52, 55, 60,
        # EXCEPTION / UNWIND_INFO
        33, 37, 75, 76,
        # Generic directory-parse failure wrapper
        36,
    }
)

# --------------------------------------------------------------------------- #
# StringExtractor patterns (76 keys, exact thrember parity, linear-time safe)
# --------------------------------------------------------------------------- #

_EMBER_ALLSTRINGS_RE = re.compile(rb"[\x20-\x7f]{5,}")

# 7 true regexes (strictly bounded / linear; covered by tests/test_regex_safety.py).
_EMBER_URL_RE = re.compile(
    r"\b(?:http|https|ftp)://[a-zA-Z0-9\-._~:?#\[\]@!$&'()*+,;=]+"
)
_EMBER_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
_EMBER_IPV6_RE = re.compile(
    r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b"
    r"|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b"
    r"|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b"
)
_EMBER_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b")
_EMBER_BTC_RE = re.compile(r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}")
_EMBER_FILEPATH_RE = re.compile(r"\bC:/")
_EMBER_REGKEY_RE = re.compile(r"\b(?:KHEY_|KHLM|HKCU)")
# Upstream thrember leaves '+' unescaped (matches '89+/') — preserve exact regex semantics.
_EMBER_BASE64STR_RE = re.compile(
    r"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

# Exact case-sensitive literal patterns (key -> substring).
_EMBER_STR_EXACT_CS: tuple[tuple[str, str], ...] = (
    ("dos_msg", "!This program "),
    ("/dev/", "/dev/"),
    ("/proc/", "/proc/"),
    ("/bin/", "/bin/"),
    ("/usr/", "/usr/"),
    ("/tmp/", "/tmp/"),  # noqa: S108  # nosec B108
    ("/URI", "/URI"),
    ("/FlateDecode", "/FlateDecode"),
    ("/EmbeddedFile", "/EmbeddedFile"),
    ("Invoke-Expression", "Invoke-Expression"),
    ("Invoke-Command", "Invoke-Command"),
    ("Start-process", "Start-process"),
    ("crypt", "crypt"),
)

# Case-insensitive literal patterns (key -> lowercase substring).
# Note: "onlick" intentionally preserves upstream thrember key spelling.
_EMBER_STR_EXACT_CI: tuple[tuple[str, str], ...] = (
    ("html", "html"),
    ("javascript", "javascript"),
    ("<script", "<script"),
    ("onlick", "onclick"),
    ("powershell", "powershell"),
    ("get", "get /"),
    ("post", "post /"),
    ("http", "http/"),
    ("http://", "http://"),
    ("https://", "https://"),
    ("ftp", "ftp:"),
    ("useragent", "user-agent"),
    ("cookie", "cookie"),
    ("internet", "internet"),
    ("download", "download"),
    ("connect", "connect"),
    ("base64", "base64"),
    ("encode", "encode"),
    ("decode", "decode"),
    ("cache", "cache"),
    ("certificate", "certificate"),
    ("clipboard", "clipboard"),
    ("command", "command"),
    ("create", "create"),
    ("debug", "debug"),
    ("delete", "delete"),
    ("desktop", "desktop"),
    ("directory", "directory"),
    ("disk", "disk"),
    ("environment", "environment"),
    ("enum", "enum"),
    ("exit", "exit"),
    ("file", "file"),
    ("hostname", "hostname"),
    ("install", "install"),
    ("hidden", "hidden"),
    ("keyboard", "keyboard"),
    ("memory", "memory"),
    ("module", "module"),
    ("mutex", "mutex"),
    ("password", "password"),
    ("privilege", "privilege"),
    ("process", "process"),
    ("remote", "remote"),
    ("resource", "resource"),
    ("security", "security"),
    ("service", "service"),
    ("shell", "shell"),
    ("snapshot", "snapshot"),
    ("system", "system"),
    ("thread", "thread"),
    ("token", "token"),
    ("wallet", "wallet"),
    ("window", "window"),
)

_EMBER_STRING_KEYS: tuple[str, ...] = tuple(
    sorted(
        [
            "url",
            "ipv4_addr",
            "ipv6_addr",
            "mac_addr",
            "email_addr",
            "btc_wallet",
            "file_path",
            "registry_key",
            "base64string",
            ".click(",
            *(k for k, _ in _EMBER_STR_EXACT_CS),
            *(k for k, _ in _EMBER_STR_EXACT_CI),
        ]
    )
)
_EMBER_STRING_KEY_INDEX: dict[str, int] = {
    key: idx for idx, key in enumerate(_EMBER_STRING_KEYS)
}

# --------------------------------------------------------------------------- #
# Pure-Python MurmurHash3_x86_32 + sklearn FeatureHasher parity
# --------------------------------------------------------------------------- #


def murmurhash3_x86_32(data: bytes, seed: int = 0) -> int:
    """Compute signed 32-bit MurmurHash3_x86_32 matching ``sklearn.utils.murmurhash``."""
    length = len(data)
    nblocks = length >> 2
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    if nblocks:
        for (k1,) in struct.iter_unpack("<I", memoryview(data)[: nblocks << 2]):
            k1 = (k1 * c1) & 0xFFFFFFFF
            k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
            k1 = (k1 * c2) & 0xFFFFFFFF
            h1 ^= k1
            h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
            h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_idx = nblocks << 2
    tail_len = length & 3
    if tail_len:
        k1 = 0
        if tail_len == 3:
            k1 ^= data[tail_idx + 2] << 16
        if tail_len >= 2:
            k1 ^= data[tail_idx + 1] << 8
        k1 ^= data[tail_idx]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def feature_hash_strings(
    items: list[str],
    n_features: int,
    *,
    alternate_sign: bool = True,
) -> np.ndarray:
    """Bit-exact equivalent of ``FeatureHasher(n_features, input_type='string').transform([items])``."""
    out = np.zeros(n_features, dtype=np.float64)
    for item in items:
        h = murmurhash3_x86_32(item.encode("utf-8"), 0)
        if h == -2147483648:
            # Exact sklearn _hashing_fast.pyx INT32_MIN rule: positive -> sign = +1.0
            h = 2147483647 - (n_features - 1)
        idx = abs(h) % n_features
        if alternate_sign and h < 0:
            out[idx] -= 1.0
        else:
            out[idx] += 1.0
    return out


def feature_hash_pairs(
    pairs: list[tuple[str, float | int]],
    n_features: int,
    *,
    alternate_sign: bool = True,
) -> np.ndarray:
    """Bit-exact equivalent of ``FeatureHasher(n_features, input_type='pair').transform([pairs])``."""
    out = np.zeros(n_features, dtype=np.float64)
    for key, val in pairs:
        fval = float(val)
        if fval == 0.0:
            continue
        h = murmurhash3_x86_32(key.encode("utf-8"), 0)
        if h == -2147483648:
            h = 2147483647 - (n_features - 1)
        idx = abs(h) % n_features
        if alternate_sign and h < 0:
            out[idx] -= fval
        else:
            out[idx] += fval
    return out


# --------------------------------------------------------------------------- #
# Bounded PE opener (SEC-019 / SEC-020 DoS Guard)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SkipReason:
    """Returned when feature extraction is intentionally skipped for safety/budget."""

    code: str  # "deadline" | "complex_pe"
    detail: str


_EMBER_CHECKED_DIRS: tuple[str, ...] = (
    "IMAGE_DIRECTORY_ENTRY_IMPORT",
    "IMAGE_DIRECTORY_ENTRY_EXPORT",
    "IMAGE_DIRECTORY_ENTRY_BASERELOC",
    "IMAGE_DIRECTORY_ENTRY_DEBUG",
    "IMAGE_DIRECTORY_ENTRY_TLS",
)

# Directories parsed at runtime: explicitly excludes RESOURCE (2), EXCEPTION (3),
# SECURITY (4), and BASERELOC (5) to prevent DoS bombs and signature leakage.
_EMBER_PARSE_DIRS: tuple[int, ...] = (
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
)


def _check_deadline(deadline: float | None) -> SkipReason | None:
    if deadline is not None and time.monotonic() > deadline:
        return SkipReason("deadline", "Zeitlimit fuer PE-ML-Merkmalsextraktion ueberschritten")
    return None


def _open_pe_bounded(
    data: bytes,
    deadline: float | None = None,
) -> tuple[pefile.PE | None, SkipReason | None]:
    """Open a PE buffer under strict SEC-019/SEC-020 DoS guards.

    Returns ``(pe, None)`` on success (``pe`` may be ``None`` for malformed/non-PE
    inputs just like ``thrember``), or ``(None, SkipReason)`` when the binary
    violates section/directory/deadline safety bounds.
    """
    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

    data_len = len(data)
    # Stage 0: raw-header pre-check BEFORE pefile.PE() allocates section objects.
    if data_len >= 0x40 and data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 <= data_len and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
            if num_sections > _EMBER_MAX_SECTIONS:
                return None, SkipReason(
                    "complex_pe",
                    f"PE hat {num_sections} Sektionen (Limit {_EMBER_MAX_SECTIONS})",
                )

    pe: pefile.PE | None = None
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except (pefile.PEFormatError, AttributeError):
        return None, None

    try:
        if len(pe.sections) > _EMBER_MAX_SECTIONS:
            pe.close()
            return None, SkipReason(
                "complex_pe",
                f"PE hat {len(pe.sections)} geparste Sektionen (Limit {_EMBER_MAX_SECTIONS})",
            )

        opt = getattr(pe, "OPTIONAL_HEADER", None)
        data_dirs = getattr(opt, "DATA_DIRECTORY", None) if opt is not None else None
        if data_dirs is not None:
            for dname in _EMBER_CHECKED_DIRS:
                d_idx = pefile.DIRECTORY_ENTRY[dname]
                if d_idx < len(data_dirs):
                    dd = data_dirs[d_idx]
                    if dd.VirtualAddress and (
                        dd.Size > _EMBER_MAX_DIR_BYTES or dd.Size > data_len
                    ):
                        pe.close()
                        return None, SkipReason(
                            "complex_pe",
                            f"DataDirectory {dname} ueberschreitet Groessenlimit ({dd.Size} Bytes)",
                        )

        skip = _check_deadline(deadline)
        if skip is not None:
            pe.close()
            return None, skip

        pe.parse_data_directories(directories=list(_EMBER_PARSE_DIRS))
        rich_hdr = pe.parse_rich_header()
        if rich_hdr:
            class _RichHeaderView:
                values: list[int] | None = None

            rh_obj = _RichHeaderView()
            rh_obj.values = rich_hdr.get("values")
            pe.RICH_HEADER = rh_obj
    except (pefile.PEFormatError, AttributeError):
        with suppress(Exception):
            pe.close()
        return None, None
    except Exception:
        with suppress(Exception):
            pe.close()
        raise

    return pe, None


def _fast_has_relocs(pe: pefile.PE) -> bool:
    """O(1) equivalent of ``pe.has_relocs()`` without parsing the full relocation table."""
    opt = getattr(pe, "OPTIONAL_HEADER", None)
    data_dirs = getattr(opt, "DATA_DIRECTORY", None) if opt is not None else None
    if opt is None or not data_dirs:
        return False
    dd_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
    if dd_idx >= len(data_dirs):
        return False
    dd = data_dirs[dd_idx]
    if not dd.VirtualAddress or not dd.Size:
        return False
    try:
        raw = pe.get_data(dd.VirtualAddress, 8)
    except pefile.PEFormatError:
        return False
    if not raw or len(raw) < 8:
        return False
    va, block_size = struct.unpack_from("<II", raw, 0)
    size_of_image = int(opt.SizeOfImage)
    return va <= size_of_image and block_size <= size_of_image


# --------------------------------------------------------------------------- #
# Shared raw -> vector processors (used by BOTH runtime and JSONL training/eval)
# --------------------------------------------------------------------------- #


def _shannon_entropy_from_counts(counts: np.ndarray, total: int) -> float:
    if total <= 0:
        return 0.0
    nz = counts[counts > 0].astype(np.float64)
    p = nz / float(total)
    return float(-np.sum(p * np.log2(p)))


def process_raw_general(raw_obj: dict[str, Any]) -> np.ndarray:
    start_bytes = raw_obj.get("start_bytes") or [0, 0, 0, 0]
    return np.hstack(
        [
            raw_obj.get("size", 0),
            raw_obj.get("entropy", 0.0),
            raw_obj.get("is_pe", 0),
            start_bytes,
        ],
        dtype=np.float32,
    )


def process_raw_histogram(raw_obj: list[int] | np.ndarray) -> np.ndarray:
    counts = np.asarray(raw_obj, dtype=np.float32)
    total = float(counts.sum())
    if total <= 0.0:
        return np.zeros(256, dtype=np.float32)
    return counts / total


def process_raw_byteentropy(raw_obj: list[int] | np.ndarray) -> np.ndarray:
    counts = np.asarray(raw_obj, dtype=np.float32)
    total = float(counts.sum())
    if total <= 0.0:
        return np.zeros(256, dtype=np.float32)
    return counts / total


def process_raw_strings(raw_obj: dict[str, Any]) -> np.ndarray:
    printables = raw_obj.get("printables", 0)
    hist_divisor = float(printables) if printables > 0 else 1.0
    string_counts = np.zeros(len(_EMBER_STRING_KEY_INDEX), dtype=np.float32)
    for key, count in (raw_obj.get("string_counts") or {}).items():
        idx = _EMBER_STRING_KEY_INDEX.get(key)
        if idx is not None:
            string_counts[idx] = count
    pdist = raw_obj.get("printabledist")
    pdist_arr = (
        np.asarray(pdist, dtype=np.float64) / hist_divisor
        if pdist is not None
        else np.zeros(96, dtype=np.float64)
    )
    return np.hstack(
        [
            raw_obj.get("numstrings", 0),
            raw_obj.get("avlength", 0.0),
            printables,
            pdist_arr,
            raw_obj.get("entropy", 0.0),
            string_counts,
        ]
    ).astype(np.float32)


def process_raw_header(raw_obj: dict[str, Any]) -> np.ndarray:
    if not raw_obj:
        return np.zeros(74, dtype=np.float32)
    coff = raw_obj["coff"]
    opt = raw_obj["optional"]
    dos = raw_obj["dos"]
    coff_chars = set(coff["characteristics"])
    dll_chars = set(opt["dll_characteristics"])
    return np.hstack(
        [
            coff["timestamp"],
            coff["number_of_sections"],
            coff["number_of_symbols"],
            coff["sizeof_optional_header"],
            coff["pointer_to_symbol_table"],
            _EMBER_MACHINE_TYPES_DICT.get(coff["machine"], 0),
            _EMBER_SUBSYSTEM_TYPES_DICT.get(opt["subsystem"], 0),
            opt["major_image_version"],
            opt["minor_image_version"],
            opt["major_linker_version"],
            opt["minor_linker_version"],
            opt["major_operating_system_version"],
            opt["minor_operating_system_version"],
            opt["major_subsystem_version"],
            opt["minor_subsystem_version"],
            opt["sizeof_code"],
            opt["sizeof_headers"],
            opt["sizeof_image"],
            opt["sizeof_initialized_data"],
            opt["sizeof_uninitialized_data"],
            opt["sizeof_stack_reserve"],
            opt["sizeof_stack_commit"],
            opt["sizeof_heap_reserve"],
            opt["sizeof_heap_commit"],
            opt["address_of_entrypoint"],
            opt["base_of_code"],
            opt["image_base"],
            opt["section_alignment"],
            opt["checksum"],
            opt["number_of_rvas_and_sizes"],
            [ch in coff_chars for ch in _EMBER_IMAGE_CHARACTERISTICS],
            [ch in dll_chars for ch in _EMBER_DLL_CHARACTERISTICS],
            [dos[member] for member in _EMBER_DOS_MEMBERS],
        ]
    ).astype(np.float32)


def process_raw_section(raw_obj: dict[str, Any]) -> np.ndarray:
    if not raw_obj:
        return np.zeros(224, dtype=np.float32)
    sections = raw_obj["sections"]
    overlay = raw_obj["overlay"]

    n_sections = len(sections)
    n_zero_size = sum(1 for s in sections if s["size"] == 0)
    n_empty_name = sum(1 for s in sections if s["name"] == "")
    n_rx = sum(
        1 for s in sections if "MEM_READ" in s["props"] and "MEM_EXECUTE" in s["props"]
    )
    n_w = sum(1 for s in sections if "MEM_WRITE" in s["props"])
    entropies = [s["entropy"] for s in sections] + [overlay["entropy"], 0]
    size_ratios = [s["size_ratio"] for s in sections] + [overlay["size_ratio"], 0]
    vsize_ratios = [s["vsize_ratio"] for s in sections] + [0]

    general = [
        n_sections,
        n_zero_size,
        n_empty_name,
        n_rx,
        n_w,
        max(entropies),
        min(entropies),
        max(size_ratios),
        min(size_ratios),
        max(vsize_ratios),
        min(vsize_ratios),
    ]

    section_sizes_h = feature_hash_pairs(
        [(s["name"], s["size"]) for s in sections], 50, alternate_sign=True
    )
    section_vsize_h = feature_hash_pairs(
        [(s["name"], s["vsize"]) for s in sections], 50, alternate_sign=True
    )
    section_entropy_h = feature_hash_pairs(
        [(s["name"], s["entropy"]) for s in sections], 50, alternate_sign=True
    )
    characteristics_h = feature_hash_strings(
        [f"{s['name']}:{p}" for s in sections for p in s["props"]],
        50,
        alternate_sign=True,
    )
    entry_name_h = feature_hash_strings([raw_obj["entry"]], 10, alternate_sign=True)

    return np.hstack(
        [
            general,
            section_sizes_h,
            section_vsize_h,
            section_entropy_h,
            characteristics_h,
            entry_name_h,
            overlay["size"],
            overlay["size_ratio"],
            overlay["entropy"],
        ]
    ).astype(np.float32)


def process_raw_imports(raw_obj: dict[str, list[str]]) -> np.ndarray:
    if not raw_obj:
        return np.zeros(1282, dtype=np.float32)
    libraries = list({lib.lower() for lib in raw_obj})
    libraries_h = feature_hash_strings(libraries, 256, alternate_sign=False)
    imports = [f"{lib.lower()}:{fn}" for lib, elist in raw_obj.items() for fn in elist]
    imports_h = feature_hash_strings(imports, 1024, alternate_sign=False)
    lengths = [len(imports), len(libraries)]
    return np.hstack([lengths, libraries_h, imports_h]).astype(np.float32)


def process_raw_exports(raw_obj: list[str]) -> np.ndarray:
    if not raw_obj:
        return np.zeros(129, dtype=np.float32)
    exports_h = feature_hash_strings(raw_obj, 128, alternate_sign=True)
    # Upstream thrember uses len(exports_hashed) == 128 whenever raw_obj is non-empty.
    return np.hstack(
        [np.array([len(exports_h)], dtype=np.float32), exports_h.astype(np.float32)]
    )


def process_raw_datadirectories(raw_obj: list[dict[str, Any]]) -> np.ndarray:
    # 15 directories (SECURITY excluded) * 2 + 2 reloc flags = 32 features.
    features = np.zeros(2 * len(_EMBER_DATA_DIR_NAMES) + 2, dtype=np.float32)
    if not raw_obj:
        return features
    # Upstream thrember iterates range(1, len(raw_obj) - 1), leaving final RESERVED=0.
    for i in range(1, len(raw_obj) - 1):
        entry = raw_obj[i]
        name = entry.get("name")
        if not isinstance(name, str) or name == "SECURITY":
            continue
        idx = _EMBER_DATA_DIR_INDEX.get(name)
        if idx is not None:
            features[2 * idx] = entry["size"]
            features[2 * idx + 1] = entry["virtual_address"]
    features[-2] = raw_obj[0]["has_relocs"]
    features[-1] = raw_obj[0]["has_dynamic_relocs"]
    return features


def process_raw_richheader(raw_obj: list[int]) -> np.ndarray:
    if not raw_obj:
        return np.zeros(33, dtype=np.float32)
    number_of_pairs = len(raw_obj) // 2
    paired_values: list[tuple[str, float | int]] = [
        (str(raw_obj[i]), raw_obj[i + 1]) for i in range(0, len(raw_obj) - 1, 2)
    ]
    paired_h = feature_hash_pairs(paired_values, 32, alternate_sign=True)
    return np.hstack([number_of_pairs, paired_h]).astype(np.float32)


def process_raw_pefilewarnings(raw_obj: list[str]) -> np.ndarray:
    dim = len(_EMBER_PEFILE_WARNINGS) + 1  # 88
    if not raw_obj:
        return np.zeros(dim, dtype=np.float32)
    ids = np.zeros(dim, dtype=np.float32)
    active_count = 0
    for warning_norm in raw_obj:
        idx = _EMBER_WARNING_IDS.get(warning_norm)
        if idx is None or idx in _EMBER_MASKED_WARNING_INDICES:
            continue
        if ids[idx] == 0.0:
            ids[idx] = 1.0
            active_count += 1
    ids[dim - 1] = float(active_count)
    return ids


def vectorize_ember_jsonl_record(raw_obj: dict[str, Any]) -> np.ndarray:
    """Vectorize a parsed EMBER2024 JSONL record into the 2,558-dim float32 vector."""
    hist_raw = raw_obj.get("histogram")
    be_raw = raw_obj.get("byteentropy")
    vec = np.hstack(
        [
            process_raw_general(raw_obj.get("general") or {}),
            process_raw_histogram(hist_raw if hist_raw is not None else []),
            process_raw_byteentropy(be_raw if be_raw is not None else []),
            process_raw_strings(raw_obj.get("strings") or {}),
            process_raw_header(raw_obj.get("header") or {}),
            process_raw_section(raw_obj.get("section") or {}),
            process_raw_imports(raw_obj.get("imports") or {}),
            process_raw_exports(raw_obj.get("exports") or []),
            process_raw_datadirectories(raw_obj.get("datadirectories") or []),
            process_raw_richheader(raw_obj.get("richheader") or []),
            process_raw_pefilewarnings(raw_obj.get("pefilewarnings") or []),
        ]
    ).astype(np.float32, copy=False)
    return vec


# --------------------------------------------------------------------------- #
# Raw feature extraction from PE bytes (runtime)
# --------------------------------------------------------------------------- #


def _raw_byte_entropy(
    data: bytes,
    *,
    deadline: float | None = None,
) -> tuple[np.ndarray | None, SkipReason | None]:
    output = np.zeros((16, 16), dtype=np.int32)
    a = np.frombuffer(data, dtype=np.uint8)
    n = a.shape[0]
    if n == 0:
        return output.flatten(), None

    window = _EMBER_ENTROPY_WINDOW
    step = _EMBER_ENTROPY_STEP
    inv_window = np.float32(1.0 / window)

    if n < window:
        c = np.bincount(a >> 4, minlength=16)
        p = c.astype(np.float32) * inv_window
        nz = p[c > 0]
        h_val = float(np.sum(-nz * np.log2(nz)) * 2.0)
        h_bin = min(int(h_val * 2.0), 15)
        output[h_bin, :] += c
        return output.flatten(), None

    shape = (n - window + 1, window)
    strides = (a.strides[0], a.strides[0])
    blocks = np.lib.stride_tricks.as_strided(a, shape=shape, strides=strides)[::step, :]
    shifted = blocks >> 4
    # Process blocks in chunks to keep RAM bounded and honor deadline on large PEs.
    chunk_size = 512
    for chunk_idx, start in enumerate(range(0, shifted.shape[0], chunk_size)):
        if deadline is not None and (chunk_idx & 3) == 0:
            skip = _check_deadline(deadline)
            if skip is not None:
                return None, skip
        chunk = shifted[start : start + chunk_size]
        # Compute 16-bin histogram per block in vectorized C loops.
        counts = np.zeros((chunk.shape[0], 16), dtype=np.int32)
        for b in range(16):
            counts[:, b] = np.count_nonzero(chunk == b, axis=1)
        p = counts.astype(np.float32) * inv_window
        with np.errstate(divide="ignore", invalid="ignore"):
            log_p = np.where(counts > 0, np.log2(np.where(counts > 0, p, np.float32(1.0))), np.float32(0.0))
        h_vals = np.sum(-p * log_p, axis=1) * np.float32(2.0)
        h_bins = np.minimum((h_vals * np.float32(2.0)).astype(np.int32), 15)
        np.add.at(output, h_bins, counts)

    return output.flatten(), None


def _raw_strings(
    data: bytes,
    *,
    deadline: float | None = None,
) -> tuple[dict[str, Any] | None, SkipReason | None]:
    allstrings = _EMBER_ALLSTRINGS_RE.findall(data)
    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

    if allstrings:
        total_len = sum(len(s) for s in allstrings)
        avlength = total_len / len(allstrings)
        joined = b"".join(allstrings)
        shifted = np.frombuffer(joined, dtype=np.uint8) - np.uint8(0x20)
        c = np.bincount(shifted, minlength=96)
        csum_np = c.sum()
        p = c.astype(np.float32) / csum_np
        wh = np.where(c)[0]
        h_val = float(np.sum(-p[wh] * np.log2(p[wh])))
        csum = int(csum_np)
    else:
        avlength = 0.0
        c = np.zeros(96, dtype=np.int64)
        h_val = 0.0
        csum = 0

    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

    # Deduplicate identical strings (bit-exact count scaling, defeats repeated-string DoS).
    unique_counts = Counter(allstrings)
    counts: dict[str, int] = {}
    for idx_s, (raw_s, freq) in enumerate(unique_counts.items()):
        if deadline is not None and (idx_s & 4095) == 0:
            skip = _check_deadline(deadline)
            if skip is not None:
                return None, skip
        s = raw_s.decode("ascii")
        s_low = s.lower()

        if "://" in s and _EMBER_URL_RE.search(s):
            counts["url"] = counts.get("url", 0) + freq
        if "." in s and _EMBER_IPV4_RE.search(s):
            counts["ipv4_addr"] = counts.get("ipv4_addr", 0) + freq
        if ":" in s and _EMBER_IPV6_RE.search(s):
            counts["ipv6_addr"] = counts.get("ipv6_addr", 0) + freq
        if (":" in s or "-" in s) and _EMBER_MAC_RE.search(s):
            counts["mac_addr"] = counts.get("mac_addr", 0) + freq
            counts["email_addr"] = counts.get("email_addr", 0) + freq
        if ("1" in s or "3" in s) and _EMBER_BTC_RE.search(s):
            counts["btc_wallet"] = counts.get("btc_wallet", 0) + freq
        if "C:/" in s and _EMBER_FILEPATH_RE.search(s):
            counts["file_path"] = counts.get("file_path", 0) + freq
        if ("KHEY_" in s or "KHLM" in s or "HKCU" in s) and _EMBER_REGKEY_RE.search(s):
            counts["registry_key"] = counts.get("registry_key", 0) + freq
        if (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" in s
            and _EMBER_BASE64STR_RE.search(s)
        ):
            counts["base64string"] = counts.get("base64string", 0) + freq
        if "click" in s_low[1:]:
            counts[".click("] = counts.get(".click(", 0) + freq

        for key, needle in _EMBER_STR_EXACT_CS:
            if needle in s:
                counts[key] = counts.get(key, 0) + freq
        for key, needle in _EMBER_STR_EXACT_CI:
            if needle in s_low:
                counts[key] = counts.get(key, 0) + freq

    return {
        "numstrings": len(allstrings),
        "avlength": avlength,
        "printabledist": c.tolist(),
        "printables": csum,
        "entropy": h_val,
        "string_counts": OrderedDict(sorted(counts.items())),
    }, None


def _raw_header(pe: pefile.PE | None) -> dict[str, Any]:
    if pe is None:
        return {}
    dos_dict = pe.DOS_HEADER.dump_dict()
    dos = {
        member: (dos_dict[member]["Value"] if dos_dict[member].get("Value") is not None else 0)
        for member in _EMBER_DOS_MEMBERS
    }
    return {
        "coff": {
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "machine": pefile.MACHINE_TYPE.get(
                pe.FILE_HEADER.Machine, "IMAGE_FILE_MACHINE_UNKNOWN"
            ),
            "number_of_sections": pe.FILE_HEADER.NumberOfSections,
            "number_of_symbols": pe.FILE_HEADER.NumberOfSymbols,
            "sizeof_optional_header": pe.FILE_HEADER.SizeOfOptionalHeader,
            "pointer_to_symbol_table": pe.FILE_HEADER.PointerToSymbolTable,
            "characteristics": [
                k[11:]
                for k, v in pe.FILE_HEADER.__dict__.items()
                if k.startswith("IMAGE_FILE_") and v
            ],
        },
        "optional": {
            "magic": pe.OPTIONAL_HEADER.Magic,
            "subsystem": pefile.SUBSYSTEM_TYPE.get(
                pe.OPTIONAL_HEADER.Subsystem, "IMAGE_SUBSYSTEM_UNKNOWN"
            ),
            "major_image_version": pe.OPTIONAL_HEADER.MajorImageVersion,
            "minor_image_version": pe.OPTIONAL_HEADER.MinorImageVersion,
            "major_linker_version": pe.OPTIONAL_HEADER.MajorLinkerVersion,
            "minor_linker_version": pe.OPTIONAL_HEADER.MinorLinkerVersion,
            "major_operating_system_version": pe.OPTIONAL_HEADER.MajorOperatingSystemVersion,
            "minor_operating_system_version": pe.OPTIONAL_HEADER.MinorOperatingSystemVersion,
            "major_subsystem_version": pe.OPTIONAL_HEADER.MajorSubsystemVersion,
            "minor_subsystem_version": pe.OPTIONAL_HEADER.MinorSubsystemVersion,
            "sizeof_code": pe.OPTIONAL_HEADER.SizeOfCode,
            "sizeof_headers": pe.OPTIONAL_HEADER.SizeOfHeaders,
            "sizeof_image": pe.OPTIONAL_HEADER.SizeOfImage,
            "sizeof_initialized_data": pe.OPTIONAL_HEADER.SizeOfInitializedData,
            "sizeof_uninitialized_data": pe.OPTIONAL_HEADER.SizeOfUninitializedData,
            "sizeof_stack_reserve": pe.OPTIONAL_HEADER.SizeOfStackReserve,
            "sizeof_stack_commit": pe.OPTIONAL_HEADER.SizeOfStackCommit,
            "sizeof_heap_reserve": pe.OPTIONAL_HEADER.SizeOfHeapReserve,
            "sizeof_heap_commit": pe.OPTIONAL_HEADER.SizeOfHeapCommit,
            "address_of_entrypoint": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
            "base_of_code": pe.OPTIONAL_HEADER.BaseOfCode,
            "base_of_data": 0,
            "image_base": pe.OPTIONAL_HEADER.ImageBase,
            "section_alignment": pe.OPTIONAL_HEADER.SectionAlignment,
            "checksum": pe.OPTIONAL_HEADER.CheckSum,
            "number_of_rvas_and_sizes": pe.OPTIONAL_HEADER.NumberOfRvaAndSizes,
            "dll_characteristics": [
                k[25:]
                for k, v in pe.OPTIONAL_HEADER.__dict__.items()
                if k.startswith("IMAGE_DLLCHARACTERISTICS_") and v
            ],
        },
        "dos": dos,
    }


def _section_raw_span(section: pefile.SectionStructure, buf_len: int) -> tuple[int, int]:
    """Return clamped ``(start, end)`` matching ``pefile.SectionStructure.get_data()``."""
    offset = section.get_PointerToRawData_adj()
    if offset is None:
        return 0, 0
    raw_size = section.SizeOfRawData
    end = offset + raw_size if raw_size is not None else offset
    if section.PointerToRawData is not None and raw_size is not None:
        raw_limit = section.PointerToRawData + raw_size
        if end > raw_limit:
            end = raw_limit
    if offset < 0 or end <= offset:
        return 0, 0
    start_c = min(offset, buf_len)
    end_c = min(end, buf_len)
    if end_c <= start_c:
        return 0, 0
    return start_c, end_c


def _raw_section(
    data: bytes,
    pe: pefile.PE | None,
    *,
    deadline: float | None = None,
) -> tuple[dict[str, Any] | None, SkipReason | None]:
    if pe is None:
        return {}, None
    buf_len = len(data)
    data_len = max(buf_len, 1)
    entry_section = ""
    aoep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    for section in pe.sections:
        if section.contains_rva(aoep):
            entry_section = section.Name.strip(b"\x00").decode(errors="ignore").lower()
    isection = 0
    while entry_section == "" and isection < len(pe.sections):
        if pe.sections[isection].Characteristics & 0x20000000 > 0:
            entry_section = (
                pe.sections[isection].Name.strip(b"\x00").decode(errors="ignore").lower()
            )
        isection += 1

    # Guard against overlapping-section entropy amplification bombs (e.g. 256 x 64 MiB).
    # Legitimate non-overlapping PEs have sum(section_bytes) <= buf_len.
    max_scan_bytes = min(max(4 * buf_len, 4 * 1024 * 1024), _EMBER_MAX_SECTION_SCAN_BYTES)
    scanned_bytes = 0
    entropy_cache: dict[tuple[int, int], float] = {}
    data_mv = memoryview(data)

    sections: list[dict[str, Any]] = []
    for section in pe.sections:
        skip = _check_deadline(deadline)
        if skip is not None:
            return None, skip
        span = _section_raw_span(section, buf_len)
        ent = entropy_cache.get(span)
        if ent is None:
            span_len = span[1] - span[0]
            if scanned_bytes + span_len > max_scan_bytes:
                return None, SkipReason(
                    "complex_pe",
                    f"Ueberlappende PE-Sektionen ueberschreiten Scan-Limit ({max_scan_bytes} Bytes)",
                )
            if span_len > 0:
                sec_counts = np.bincount(
                    np.frombuffer(data_mv[span[0] : span[1]], dtype=np.uint8),
                    minlength=256,
                )
                ent = _shannon_entropy_from_counts(sec_counts, span_len)
                scanned_bytes += span_len
            else:
                ent = 0.0
            entropy_cache[span] = ent

        sections.append(
            {
                "name": section.Name.strip(b"\x00").decode(errors="ignore").lower(),
                "size": section.SizeOfRawData,
                "entropy": ent,
                "vsize": section.Misc_VirtualSize,
                "size_ratio": section.SizeOfRawData / data_len,
                "vsize_ratio": section.SizeOfRawData / max(section.Misc_VirtualSize, 1),
                "props": [
                    sc[10:]
                    for sc, _ in pefile.section_characteristics
                    if section.__dict__.get(sc)
                ],
            }
        )

    overlay_info: dict[str, Any] = {"size": 0, "size_ratio": 0, "entropy": 0}
    overlay = pe.get_overlay()
    if overlay is not None and len(overlay) > 0:
        ov_counts = np.bincount(np.frombuffer(overlay, dtype=np.uint8), minlength=256)
        ov_size = len(overlay)
        overlay_info = {
            "size": ov_size,
            "size_ratio": ov_size / data_len,
            "entropy": _shannon_entropy_from_counts(ov_counts, ov_size),
        }

    return {"entry": entry_section, "sections": sections, "overlay": overlay_info}, None


def _raw_imports(pe: pefile.PE | None) -> dict[str, list[str]]:
    imports: dict[str, list[str]] = {}
    if pe is None or "DIRECTORY_ENTRY_IMPORT" not in pe.__dict__:
        return imports
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = (entry.dll or b"").decode("utf-8", errors="replace")
        fn_list: list[str] = []
        imports[dll_name] = fn_list
        for lib in entry.imports:
            if lib.name is not None and len(lib.name):
                fn_list.append(lib.name.decode("utf-8", errors="replace")[:_EMBER_STRING_CLIP])
            elif lib.ordinal is not None:
                fn_list.append(f"{dll_name}:ordinal{lib.ordinal}")
    return imports


def _raw_exports(pe: pefile.PE | None) -> list[str]:
    if pe is None or "DIRECTORY_ENTRY_EXPORT" not in pe.__dict__:
        return []
    clipped: list[str] = []
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name is not None and len(exp.name):
            clipped.append(exp.name.decode("utf-8", errors="replace")[:_EMBER_STRING_CLIP])
        elif exp.ordinal is not None:
            clipped.append(f"ordinal{exp.ordinal}")
    return clipped


def _raw_datadirectories(pe: pefile.PE | None) -> list[dict[str, Any]]:
    if pe is None:
        return []
    output: list[dict[str, Any]] = [
        {
            "has_relocs": int(_fast_has_relocs(pe)),
            "has_dynamic_relocs": int(pe.has_dynamic_relocs()),
        }
    ]
    for dd in pe.OPTIONAL_HEADER.DATA_DIRECTORY:
        output.append(
            {
                "name": str(dd.name).replace("IMAGE_DIRECTORY_ENTRY_", ""),
                "size": dd.Size,
                "virtual_address": dd.VirtualAddress,
            }
        )
    return output


def _raw_richheader(pe: pefile.PE | None) -> list[int]:
    if pe is not None:
        rh = getattr(pe, "RICH_HEADER", None)
        if rh is not None and getattr(rh, "values", None):
            return list(rh.values)
    return []


def _raw_pefilewarnings(
    pe: pefile.PE | None,
    byte_counts: np.ndarray,
    data_len: int,
) -> list[str]:
    if pe is None:
        return []
    warnings_norm: set[str] = set()
    for warning in set(pe.get_warnings()):
        matched = False
        for suf in _EMBER_WARNING_SUFFIXES:
            if warning.endswith(suf):
                warnings_norm.add("..." + suf)
                matched = True
                break
        if matched:
            continue
        for pre in _EMBER_WARNING_PREFIXES:
            if warning.startswith(pre):
                warnings_norm.add(pre + "...")
                break

    # Reproduce pefile.__parse__'s dominant-byte warning skipped under fast_load=True.
    if data_len > 0 and (
        (byte_counts[0] / data_len > 0.5)
        or bool(np.any(byte_counts[1:] / data_len > 0.15))
    ):
        warnings_norm.add("Byte 0x...")

    return sorted(warnings_norm)


def extract_pe_ml_features(
    data: bytes,
    *,
    deadline: float | None = None,
) -> tuple[np.ndarray | None, SkipReason | None]:
    """Extract the 2,558-dim float32 EMBER2024 feature vector from raw PE bytes.

    Returns ``(vector, None)`` on success or ``(None, SkipReason)`` when the
    deadline or SEC-019/SEC-020 DoS limits are exceeded.
    """
    pe, skip = _open_pe_bounded(data, deadline=deadline)
    if skip is not None:
        return None, skip

    try:
        data_len = len(data)
        byte_counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        file_entropy = _shannon_entropy_from_counts(byte_counts, data_len)
        start_bytes = [
            int(data[0]) if data_len >= 1 else 0,
            int(data[1]) if data_len >= 2 else 0,
            int(data[2]) if data_len >= 3 else 0,
            int(data[3]) if data_len >= 4 else 0,
        ]
        raw_general = {
            "size": data_len,
            "entropy": file_entropy,
            "is_pe": 0 if pe is None else 1,
            "start_bytes": start_bytes,
        }

        skip = _check_deadline(deadline)
        if skip is not None:
            return None, skip

        raw_byte_ent, skip = _raw_byte_entropy(data, deadline=deadline)
        if skip is not None or raw_byte_ent is None:
            return None, skip

        raw_str, skip = _raw_strings(data, deadline=deadline)
        if skip is not None or raw_str is None:
            return None, skip

        raw_sec, skip = _raw_section(data, pe, deadline=deadline)
        if skip is not None or raw_sec is None:
            return None, skip

        raw_obj: dict[str, Any] = {
            "general": raw_general,
            "histogram": byte_counts,
            "byteentropy": raw_byte_ent,
            "strings": raw_str,
            "header": _raw_header(pe),
            "section": raw_sec,
            "imports": _raw_imports(pe),
            "exports": _raw_exports(pe),
            "datadirectories": _raw_datadirectories(pe),
            "richheader": _raw_richheader(pe),
            "pefilewarnings": _raw_pefilewarnings(pe, byte_counts, data_len),
        }
        return vectorize_ember_jsonl_record(raw_obj), None
    finally:
        if pe is not None:
            with suppress(Exception):
                pe.close()
