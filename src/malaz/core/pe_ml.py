"""Pure-NumPy GBDT inference and integrity-pinned model loader for Offline PE-ML.

Layer 2 module (zero ``gui``/``workers``/``PySide6``/``lightgbm``/``scipy``
dependencies). Delegates to the shared hardened engine in
:mod:`malaz.core.gbdt_ml` while preserving 100% backward compatibility with
PE-ML constants, exception types, and loader functions.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .. import config
from .gbdt_ml import (
    GbdtModel,
    GbdtModelCache,
    GbdtModelError,
    load_gbdt_npz,
)
from .pe_ml_features import PE_ML_FEATURE_DIM

PE_ML_SCHEMA_VERSION: int = 1
PE_ML_MODEL_MAX_BYTES: int = 3 * 1024 * 1024
PE_ML_MODEL_MAX_UNCOMPRESSED_BYTES: int = 32 * 1024 * 1024
PE_ML_MODEL_MAX_DEPTH: int = 32

# Pinned SHA-256 of rules/models/pe_ember2024_v1.npz (updated upon model export).
# Fail-closed: an empty or mismatched pin always raises PeMlModelError -> PE_ML_UNAVAILABLE.
PE_ML_MODEL_SHA256: str = "a724b207989019fef69671c4b51a91edfbbdc068223a501291a537af6a40a2a6"


class PeMlModelError(GbdtModelError):
    """Raised whenever the PE-ML model is missing, untrusted, corrupt, or invalid."""


PeMlModel = GbdtModel

_CACHE = GbdtModelCache()


def load_pe_ml_model(
    model_path: Path,
    *,
    expected_sha256: str,
    rules_root: Path | None = None,
) -> PeMlModel:
    """TOCTOU-hardened, integrity-pinned loader for a ``pe_ember2024_*.npz`` model."""
    root = rules_root if rules_root is not None else config.RULES_DIR
    return load_gbdt_npz(
        rules_root=root,
        model_path=model_path,
        expected_sha256=expected_sha256,
        expected_feature_dim=PE_ML_FEATURE_DIM,
        max_zip_bytes=PE_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PE_ML_MODEL_MAX_UNCOMPRESSED_BYTES,
        max_depth=PE_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PE_ML_SCHEMA_VERSION,
        error_cls=PeMlModelError,
        label="PE-ML",
    )


def clear_pe_ml_model_cache() -> None:
    """Clear the process-wide cached PE-ML model (for tests)."""
    _CACHE.clear()


clear_pe_ml_cache = clear_pe_ml_model_cache


def get_pe_ml_model(
    model_path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
) -> PeMlModel:
    """Thread-safe, once-per-process cached loader for the bundled PE-ML model."""
    target = model_path if model_path is not None else config.PE_ML_MODEL_PATH
    pin = (
        expected_sha256 if expected_sha256 is not None else PE_ML_MODEL_SHA256
    ).strip().lower()
    root = rules_root if rules_root is not None else config.RULES_DIR
    return _CACHE.get_or_load(
        rules_root=root,
        model_path=target,
        expected_sha256=pin,
        expected_feature_dim=PE_ML_FEATURE_DIM,
        max_zip_bytes=PE_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PE_ML_MODEL_MAX_UNCOMPRESSED_BYTES,
        max_depth=PE_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PE_ML_SCHEMA_VERSION,
        error_cls=PeMlModelError,
        label="PE-ML",
    )


# Per-architecture thresholds calibrated strictly on EMBER2024 val_shards
# (W47-52, 109,778 unsigned benign PEs) and verified on EMBER2024 *_test.zip
# (total FPR_u <= 0.041% <= 0.05%, +3.84 pp overall TPR_u, 0/359 real benign
# hits with 30x-100x margin). Pinned strictly to PE_ML_MODEL_SHA256.
PE_ML_PER_ARCH_THRESHOLDS: dict[str, tuple[float, float]] = {
    "Win32": (0.975267, 0.994500),
    "Win64": (0.991119, 0.995465),
    "Dot_Net": (0.994433, 0.997899),
}


def _rva_to_file_offset(
    data: bytes, sec_off: int, num_sections: int, rva: int, need_bytes: int = 1
) -> int | None:
    """Resolve an RVA to a raw file offset bounded by section raw_size and EOF."""
    n = len(data)
    if need_bytes <= 0:
        return None
    limit = min(num_sections, 256)
    for idx in range(limit):
        entry = sec_off + idx * 40
        if entry + 40 > n:
            return None
        virt_size = struct.unpack_from("<I", data, entry + 8)[0]
        virt_addr = struct.unpack_from("<I", data, entry + 12)[0]
        raw_size = struct.unpack_from("<I", data, entry + 16)[0]
        raw_ptr = struct.unpack_from("<I", data, entry + 20)[0]
        span = max(virt_size, raw_size)
        if span == 0:
            continue
        if virt_addr <= rva < virt_addr + span:
            rel = rva - virt_addr
            if rel + need_bytes > raw_size:
                return None
            file_off = raw_ptr + rel
            return file_off if file_off >= 0 and file_off + need_bytes <= n else None
    return None


def _has_valid_cor20_header(
    data: bytes, sec_off: int, num_sections: int, clr_rva: int, clr_size: int
) -> bool:
    """Return True iff COM_DESCRIPTOR points to a backed COR20 + BSJB metadata."""
    if clr_rva <= 0 or clr_size < 72:
        return False
    file_off = _rva_to_file_offset(data, sec_off, num_sections, clr_rva, need_bytes=72)
    if file_off is None:
        return False
    cb = struct.unpack_from("<I", data, file_off)[0]
    metadata_rva, metadata_size = struct.unpack_from("<II", data, file_off + 8)
    # ECMA-335 II.25.3.3: IMAGE_COR20_HEADER.cb is exactly 72 bytes; II.24.2.1:
    # metadata root starts with "BSJB" and requires at least 16 bytes.
    if cb != 72 or metadata_rva <= 0 or metadata_size < 16:
        return False
    meta_off = _rva_to_file_offset(
        data, sec_off, num_sections, metadata_rva, need_bytes=16
    )
    if meta_off is None:
        return False
    return data[meta_off : meta_off + 4] == b"BSJB"


def detect_pe_arch(data: bytes) -> str:
    """Classify PE header as ``Win32``, ``Win64``, ``Dot_Net``, or ``unknown``.

    Pure bounds-checked header inspection without pefile. Enforces strict
    ``(magic, machine)`` pairing (mismatch fails closed to ``unknown``) and
    requires a section-backed ``IMAGE_COR20_HEADER`` (``cb >= 72`` plus
    non-zero metadata RVA/size) before selecting ``Dot_Net`` thresholds, so an
    8-byte forged ``DataDirectory[14]`` cannot downgrade native Win32/Win64 PEs.
    """
    n = len(data)
    if n < 64 or data[:2] != b"MZ":
        return "unknown"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off < 64 or pe_off + 24 > n:
        return "unknown"
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return "unknown"
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_size < 2 or opt_off + opt_size > n:
        return "unknown"
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x010B and machine == 0x014C and opt_size >= 96:
        base_arch = "Win32"
        num_dirs = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    elif magic == 0x020B and machine in (0x8664, 0xAA64) and opt_size >= 112:
        base_arch = "Win64"
        num_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        return "unknown"
    if num_dirs > 14 and dd_off + 15 * 8 <= opt_off + opt_size:
        clr_rva, clr_size = struct.unpack_from("<II", data, dd_off + 14 * 8)
        sec_off = opt_off + opt_size
        if _has_valid_cor20_header(data, sec_off, num_sections, clr_rva, clr_size):
            return "Dot_Net"
    return base_arch


def resolve_pe_ml_thresholds(
    data: bytes, model: PeMlModel
) -> tuple[float, float, str]:
    """Return ``(t_med, t_high, arch)`` for the given PE bytes and model.

    Per-architecture thresholds apply exclusively to the pinned bundled
    EMBER2024 model (``PE_ML_MODEL_SHA256``); synthetic/custom test models
    always fall back to ``(model.t_med, model.t_high, "global")``.
    """
    if (model.sha256 or "").strip().lower() != PE_ML_MODEL_SHA256.strip().lower():
        return model.t_med, model.t_high, "global"
    arch = detect_pe_arch(data)
    pair = PE_ML_PER_ARCH_THRESHOLDS.get(arch)
    if pair is None:
        return model.t_med, model.t_high, "global"
    return pair[0], pair[1], arch
