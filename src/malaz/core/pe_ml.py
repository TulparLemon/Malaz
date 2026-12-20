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


def detect_pe_arch(data: bytes) -> str:
    """Classify PE header as ``Win32``, ``Win64``, ``Dot_Net``, or ``unknown``.

    Pure bounds-checked header inspection without pefile. A PE32/PE32+ header
    cannot execute as a different machine type under Windows, so per-arch
    thresholds are immune to cross-architecture spoofing. For ``Dot_Net`` the
    CLR data directory entry must declare at least a 72-byte COR20 header.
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
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_size < 2 or opt_off + opt_size > n:
        return "unknown"
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x010B and opt_size >= 96 and opt_off + 96 <= n:
        num_dirs = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    elif magic == 0x020B and opt_size >= 112 and opt_off + 112 <= n:
        num_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        return "unknown"
    if num_dirs > 14 and dd_off + 15 * 8 <= opt_off + opt_size:
        clr_rva, clr_size = struct.unpack_from("<II", data, dd_off + 14 * 8)
        if clr_rva > 0 and clr_size >= 72:
            return "Dot_Net"
    if machine in (0x8664, 0xAA64):
        return "Win64"
    if machine == 0x014C:
        return "Win32"
    return "unknown"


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
