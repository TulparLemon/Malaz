"""Format-agnostic EMBER2024 (``thrember`` v3) non-PE feature extractor (696 dims).

Layer 2 module (zero ``pefile``/``gui``/``workers``/``PySide6``/``lightgbm``/
``scipy`` dependencies).

Apache-2.0 Attribution & Modification Notice (Section 4(a)-(d))
---------------------------------------------------------------
Derived from ``FutureComputing4AI/EMBER2024`` (``src/thrember/features.py``,
Apache License 2.0, pinned commit ``0ef753e81d98bf209f71b03cd331dfc190b5b54d``;
Joyce et al., arXiv:2506.05074).
See ``rules/models/LICENSE-Apache-2.0-EMBER2024.txt`` for the full license text.

Substantive modifications for Malaz (GPL-3.0-or-later):
1. Extracted the 4 format-agnostic feature groups (``GeneralFileInfo``=7,
   ``ByteHistogram``=256, ``ByteEntropyHistogram``=256, ``StringExtractor``=177;
   total = 696 float32 dimensions) with zero ``pefile`` dependency.
2. Replaced ``scikit-learn`` ``FeatureHasher`` with a dependency-free pure-Python
   ``MurmurHash3_x86_32`` (seed=0, float64 accumulation, exact ``INT32_MIN``
   semantics).
3. Hardened for 64 MiB untrusted inputs against DoS/OOM: chunked 2 MiB-stride
   ``ByteEntropyHistogram`` with per-chunk deadline checks, streaming
   ``re.finditer`` in ``StringExtractor`` (no 800 MiB ``re.findall`` list
   allocation) with deadline checks every 4,096 matches and hard resource caps
   (``MAX_RAW_STRING_MATCHES=2_000_000``, ``MAX_UNIQUE_STRINGS=500_000``).
"""

from __future__ import annotations

import re
import struct
import time
from collections import Counter, OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from itertools import islice
from operator import methodcaller
from typing import Any

import numpy as np

EMBER_NON_PE_FEATURE_DIM: int = 696
EMBER_UPSTREAM_COMMIT: str = "0ef753e81d98bf209f71b03cd331dfc190b5b54d"

_EMBER_ENTROPY_STEP: int = 1024
_EMBER_ENTROPY_WINDOW: int = 2048
_EMBER_ENTROPY_CHUNK_WINDOWS: int = 2048  # 2048 * 1024 step = 2 MiB input per chunk

MAX_RAW_STRING_MATCHES: int = 2_000_000
MAX_UNIQUE_STRINGS: int = 500_000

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
# Upstream thrember leaves '+' unescaped (matches '89+/') -- preserve exact regex semantics.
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


@dataclass(frozen=True)
class SkipReason:
    """Returned when feature extraction is intentionally skipped for safety/budget."""

    code: str  # "deadline" | "complex_pe" | "empty" | "oversize" | "resource_cap"
    detail: str


def _check_deadline(
    deadline: float | None,
    *,
    label: str = "ML-Merkmalsextraktion",
) -> SkipReason | None:
    if deadline is not None and time.monotonic() > deadline:
        return SkipReason("deadline", f"Zeitlimit fuer {label} ueberschritten")
    return None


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
    hash_fn: Callable[[bytes, int], int] | None = None,
) -> np.ndarray:
    """Bit-exact equivalent of ``FeatureHasher(n_features, input_type='string').transform([items])``."""
    h_fn = murmurhash3_x86_32 if hash_fn is None else hash_fn
    out = np.zeros(n_features, dtype=np.float64)
    for item in items:
        h = h_fn(item.encode("utf-8"), 0)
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
    hash_fn: Callable[[bytes, int], int] | None = None,
) -> np.ndarray:
    """Bit-exact equivalent of ``FeatureHasher(n_features, input_type='pair').transform([pairs])``."""
    h_fn = murmurhash3_x86_32 if hash_fn is None else hash_fn
    out = np.zeros(n_features, dtype=np.float64)
    for key, val in pairs:
        fval = float(val)
        if fval == 0.0:
            continue
        h = h_fn(key.encode("utf-8"), 0)
        if h == -2147483648:
            h = 2147483647 - (n_features - 1)
        idx = abs(h) % n_features
        if alternate_sign and h < 0:
            out[idx] -= fval
        else:
            out[idx] += fval
    return out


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


def vectorize_ember_non_pe_record(raw_obj: dict[str, Any]) -> np.ndarray:
    """Vectorize a parsed EMBER2024 non-PE JSONL record into a 696-dim float32 vector."""
    hist_raw = raw_obj.get("histogram")
    be_raw = raw_obj.get("byteentropy")
    return np.hstack(
        [
            process_raw_general(raw_obj.get("general") or {}),
            process_raw_histogram(hist_raw if hist_raw is not None else []),
            process_raw_byteentropy(be_raw if be_raw is not None else []),
            process_raw_strings(raw_obj.get("strings") or {}),
        ]
    ).astype(np.float32, copy=False)


# --------------------------------------------------------------------------- #
# Hardened raw extractors (chunked byte-entropy + streaming string scanner)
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
    n_blocks = blocks.shape[0]
    chunk_size = _EMBER_ENTROPY_CHUNK_WINDOWS

    for start in range(0, n_blocks, chunk_size):
        skip = _check_deadline(deadline)
        if skip is not None:
            return None, skip
        # Shift ONLY the active 2 MiB slice instead of materialising a 128 MiB full copy.
        chunk = blocks[start : start + chunk_size] >> 4
        n_rows = chunk.shape[0]
        row_offsets = (np.arange(n_rows, dtype=np.int32) << 4)[:, None]
        counts = np.bincount(
            (row_offsets + chunk).ravel(), minlength=n_rows * 16
        ).reshape(n_rows, 16)
        p = counts.astype(np.float32) * inv_window
        with np.errstate(divide="ignore", invalid="ignore"):
            log_p = np.where(
                counts > 0,
                np.log2(np.where(counts > 0, p, np.float32(1.0))),
                np.float32(0.0),
            )
        h_vals = np.sum(-p * log_p, axis=1) * np.float32(2.0)
        h_bins = np.minimum((h_vals * np.float32(2.0)).astype(np.int32), 15)
        np.add.at(output, h_bins, counts)

    return output.flatten(), None


def _raw_strings(
    data: bytes,
    *,
    deadline: float | None = None,
    max_matches: int = MAX_RAW_STRING_MATCHES,
    max_unique: int = MAX_UNIQUE_STRINGS,
) -> tuple[dict[str, Any] | None, SkipReason | None]:
    """Streaming, OOM/DoS-safe equivalent of ``thrember.StringExtractor.raw_features``."""
    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

    numstrings = 0
    unique_counts: Counter[bytes] = Counter()
    match_iter = _EMBER_ALLSTRINGS_RE.finditer(data)
    get_match_bytes = methodcaller("group", 0)
    batch_size = 4096

    while True:
        batch = list(map(get_match_bytes, islice(match_iter, batch_size)))
        if not batch:
            break
        numstrings += len(batch)
        if numstrings > max_matches:
            return None, SkipReason(
                "resource_cap",
                f"String-Anzahl ueberschreitet Sicherheitslimit ({max_matches})",
            )
        unique_counts.update(batch)
        if len(unique_counts) > max_unique:
            return None, SkipReason(
                "resource_cap",
                f"Anzahl eindeutiger Strings ueberschreitet Limit ({max_unique})",
            )
        skip = _check_deadline(deadline)
        if skip is not None:
            return None, skip

    total_len = sum(len(raw_s) * freq for raw_s, freq in unique_counts.items())

    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

    c = np.zeros(96, dtype=np.int64)
    large_str_threshold = 262_144
    large_hist_chunk = 2 * 1024 * 1024
    if numstrings:
        avlength = total_len / numstrings
        single_buf = bytearray()
        single_flush_limit = large_str_threshold
        for idx_c, (raw_s, freq) in enumerate(unique_counts.items()):
            if deadline is not None and (idx_c & 4095) == 0:
                skip = _check_deadline(deadline)
                if skip is not None:
                    return None, skip
            if len(raw_s) > large_str_threshold:
                mv = memoryview(raw_s)
                for off in range(0, len(raw_s), large_hist_chunk):
                    skip = _check_deadline(deadline)
                    if skip is not None:
                        return None, skip
                    shifted = np.frombuffer(
                        mv[off : off + large_hist_chunk], dtype=np.uint8
                    ) - np.uint8(0x20)
                    c += np.bincount(shifted, minlength=96) * freq
            elif freq == 1:
                single_buf += raw_s
                if len(single_buf) >= single_flush_limit:
                    shifted = np.frombuffer(single_buf, dtype=np.uint8) - np.uint8(0x20)
                    c += np.bincount(shifted, minlength=96)
                    single_buf.clear()
            else:
                shifted = np.frombuffer(raw_s, dtype=np.uint8) - np.uint8(0x20)
                c += np.bincount(shifted, minlength=96) * freq
        if single_buf:
            shifted = np.frombuffer(single_buf, dtype=np.uint8) - np.uint8(0x20)
            c += np.bincount(shifted, minlength=96)
            single_buf.clear()
        csum_np = c.sum()
        p = c.astype(np.float32) / csum_np
        wh = np.where(c)[0]
        h_val = float(np.sum(-p[wh] * np.log2(p[wh])))
        csum = int(csum_np)
    else:
        avlength = 0.0
        h_val = 0.0
        csum = 0

    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

    def _chunk_regex_hit(
        rx: re.Pattern[str],
        chunk_s: str,
        *,
        clip_left: bool,
        clip_right: bool,
    ) -> bool:
        clen = len(chunk_s)
        pos = 0
        while pos < clen:
            m = rx.search(chunk_s, pos)
            if m is None:
                return False
            if clip_left and m.start() == 0:
                pos = 1
                continue
            return not (clip_right and m.end() == clen)
        return False

    counts: dict[str, int] = {}
    scan_step = 524_288
    scan_overlap = 128
    for idx_s, (raw_s, freq) in enumerate(unique_counts.items()):
        if deadline is not None and (idx_s & 4095) == 0:
            skip = _check_deadline(deadline)
            if skip is not None:
                return None, skip
        if len(raw_s) <= large_str_threshold:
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
            continue

        # Chunked streaming scan for giant printable strings (>256 KiB):
        # preserves bit-exact thrember parity while bounding peak RAM and
        # enforcing per-chunk deadline checks against 64 MiB single-string DoS.
        raw_len = len(raw_s)
        mv_s = memoryview(raw_s)
        matched: set[str] = set()
        for c_start in range(0, raw_len, scan_step):
            skip = _check_deadline(deadline)
            if skip is not None:
                return None, skip
            c_end = min(raw_len, c_start + scan_step + scan_overlap)
            clip_l = c_start > 0
            clip_r = c_end < raw_len
            chunk_s = mv_s[c_start:c_end].tobytes().decode("ascii")
            chunk_low = chunk_s.lower()

            if (
                "url" not in matched
                and "://" in chunk_s
                and _chunk_regex_hit(_EMBER_URL_RE, chunk_s, clip_left=clip_l, clip_right=False)
            ):
                matched.add("url")
            if (
                "ipv4_addr" not in matched
                and "." in chunk_s
                and _chunk_regex_hit(_EMBER_IPV4_RE, chunk_s, clip_left=clip_l, clip_right=clip_r)
            ):
                matched.add("ipv4_addr")
            if (
                "ipv6_addr" not in matched
                and ":" in chunk_s
                and _chunk_regex_hit(_EMBER_IPV6_RE, chunk_s, clip_left=clip_l, clip_right=clip_r)
            ):
                matched.add("ipv6_addr")
            if (
                "mac_addr" not in matched
                and (":" in chunk_s or "-" in chunk_s)
                and _chunk_regex_hit(_EMBER_MAC_RE, chunk_s, clip_left=clip_l, clip_right=clip_r)
            ):
                matched.add("mac_addr")
                matched.add("email_addr")
            if (
                "btc_wallet" not in matched
                and ("1" in chunk_s or "3" in chunk_s)
                and _EMBER_BTC_RE.search(chunk_s)
            ):
                matched.add("btc_wallet")
            if (
                "file_path" not in matched
                and "C:/" in chunk_s
                and _chunk_regex_hit(
                    _EMBER_FILEPATH_RE, chunk_s, clip_left=clip_l, clip_right=False
                )
            ):
                matched.add("file_path")
            if (
                "registry_key" not in matched
                and ("KHEY_" in chunk_s or "KHLM" in chunk_s or "HKCU" in chunk_s)
                and _chunk_regex_hit(
                    _EMBER_REGKEY_RE, chunk_s, clip_left=clip_l, clip_right=False
                )
            ):
                matched.add("registry_key")
            if (
                "base64string" not in matched
                and "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" in chunk_s
                and _EMBER_BASE64STR_RE.search(chunk_s)
            ):
                matched.add("base64string")
            if ".click(" not in matched and (
                (c_start == 0 and "click" in chunk_low[1:])
                or (c_start > 0 and "click" in chunk_low)
            ):
                matched.add(".click(")

            for key, needle in _EMBER_STR_EXACT_CS:
                if key not in matched and needle in chunk_s:
                    matched.add(key)
            for key, needle in _EMBER_STR_EXACT_CI:
                if key not in matched and needle in chunk_low:
                    matched.add(key)
            if c_end >= raw_len:
                break

        for key in matched:
            counts[key] = counts.get(key, 0) + freq

    return {
        "numstrings": numstrings,
        "avlength": avlength,
        "printabledist": c.tolist(),
        "printables": csum,
        "entropy": h_val,
        "string_counts": OrderedDict(sorted(counts.items())),
    }, None


def extract_ember_non_pe_features(
    data: bytes,
    *,
    max_bytes: int | None = None,
    deadline: float | None = None,
) -> tuple[np.ndarray | None, SkipReason | None]:
    """Extract the 696-dim float32 EMBER2024 non-PE feature vector from raw bytes.

    Returns ``(vector, None)`` on success or ``(None, SkipReason)`` when input
    is empty, exceeds ``max_bytes``, exceeds resource caps, or hits ``deadline``.
    ``is_pe`` is derived from ``data[:2] == b"MZ"`` for PE/PDF-polyglot parity
    with upstream ``thrember`` v3 without importing ``pefile``.
    """
    data_len = len(data)
    if data_len == 0:
        return None, SkipReason("empty", "Leere Datei fuer EMBER-Merkmalsextraktion")
    if max_bytes is not None and data_len > max_bytes:
        return None, SkipReason(
            "oversize",
            f"Dateigroesse {data_len} ueberschreitet Limit ({max_bytes} Bytes)",
        )

    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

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
        "is_pe": 1 if data[:2] == b"MZ" else 0,
        "start_bytes": start_bytes,
    }

    skip = _check_deadline(deadline)
    if skip is not None:
        return None, skip

    raw_str, skip = _raw_strings(data, deadline=deadline)
    if skip is not None or raw_str is None:
        return None, skip

    raw_byte_ent, skip = _raw_byte_entropy(data, deadline=deadline)
    if skip is not None or raw_byte_ent is None:
        return None, skip

    raw_obj: dict[str, Any] = {
        "general": raw_general,
        "histogram": byte_counts,
        "byteentropy": raw_byte_ent,
        "strings": raw_str,
    }
    return vectorize_ember_non_pe_record(raw_obj), None
