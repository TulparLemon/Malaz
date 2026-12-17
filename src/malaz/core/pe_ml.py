"""Pure-NumPy GBDT inference and integrity-pinned model loader for Offline PE-ML.

Layer 2 module (zero ``gui``/``workers``/``PySide6``/``lightgbm``/``scipy``
dependencies). Delegates to the shared hardened engine in
:mod:`malaz.core.gbdt_ml` while preserving 100% backward compatibility with
PE-ML constants, exception types, and loader functions.
"""

from __future__ import annotations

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
