"""Pure-NumPy GBDT inference and integrity-pinned model loader for Offline PDF-ML.

Layer 2 module (zero ``gui``/``workers``/``PySide6``/``pefile``/``lightgbm``/
``scipy`` dependencies). Loads ``rules/models/pdf_ember2024_v1.npz`` via the
shared hardened engine in :mod:`malaz.core.gbdt_ml` and extracts 696 format-
agnostic EMBER2024 features via :mod:`malaz.core.ember_common_features`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .. import config
from .ember_common_features import (
    EMBER_NON_PE_FEATURE_DIM,
    extract_ember_non_pe_features,
)
from .gbdt_ml import (
    GbdtModel,
    GbdtModelCache,
    GbdtModelError,
    load_gbdt_npz,
)

PDF_ML_SCHEMA_VERSION: int = 1
PDF_ML_FEATURE_DIM: int = EMBER_NON_PE_FEATURE_DIM
PDF_ML_MODEL_MAX_BYTES: int = 2 * 1024 * 1024
PDF_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES: int = 16 * 1024 * 1024
PDF_ML_MODEL_MAX_DEPTH: int = 32
PDF_ML_DEADLINE_SECONDS: float = 2.5

# Pinned SHA-256 of rules/models/pdf_ember2024_v1.npz (updated upon model export).
# Fail-closed: an empty or mismatched pin always raises PdfMlModelError -> PDF_ML_UNAVAILABLE.
PDF_ML_MODEL_SHA256: str = "83ff133df2bdfff01b11fa25e925897494709e7faf1744c85a25ec34b4e9b21c"

if PDF_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES >= config.PDF_ML_INPUT_MAX_BYTES:
    raise RuntimeError(
        "PDF_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES must be strictly less than "
        "config.PDF_ML_INPUT_MAX_BYTES"
    )


class PdfMlModelError(GbdtModelError):
    """Raised whenever the PDF-ML model is missing, untrusted, corrupt, or invalid."""


PdfMlModel = GbdtModel


@dataclass(frozen=True)
class PdfMlOutcome:
    """Result of scoring raw PDF bytes with the offline PDF-ML model."""

    status: Literal["ok", "skipped", "unavailable"]
    probability: float | None
    band: Literal["clean", "medium", "high"] | None
    skip_reason: str | None
    model_version: str | None
    threshold: float | None = None


_CACHE = GbdtModelCache()


def load_pdf_ml_model(
    model_path: Path,
    *,
    expected_sha256: str,
    rules_root: Path | None = None,
) -> PdfMlModel:
    """TOCTOU-hardened, integrity-pinned loader for a ``pdf_ember2024_*.npz`` model."""
    root = rules_root if rules_root is not None else config.RULES_DIR
    return load_gbdt_npz(
        rules_root=root,
        model_path=model_path,
        expected_sha256=expected_sha256,
        expected_feature_dim=PDF_ML_FEATURE_DIM,
        max_zip_bytes=PDF_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PDF_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=PDF_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PDF_ML_SCHEMA_VERSION,
        error_cls=PdfMlModelError,
        label="PDF-ML",
    )


def clear_pdf_ml_cache() -> None:
    """Clear the process-wide cached PDF-ML model (for tests)."""
    _CACHE.clear()


clear_pdf_ml_model_cache = clear_pdf_ml_cache


def get_pdf_ml_model(
    model_path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
) -> PdfMlModel:
    """Thread-safe, once-per-process cached loader for the bundled PDF-ML model."""
    target = model_path if model_path is not None else config.PDF_ML_MODEL_PATH
    pin = (
        expected_sha256 if expected_sha256 is not None else PDF_ML_MODEL_SHA256
    ).strip().lower()
    root = rules_root if rules_root is not None else config.RULES_DIR
    return _CACHE.get_or_load(
        rules_root=root,
        model_path=target,
        expected_sha256=pin,
        expected_feature_dim=PDF_ML_FEATURE_DIM,
        max_zip_bytes=PDF_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PDF_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=PDF_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PDF_ML_SCHEMA_VERSION,
        error_cls=PdfMlModelError,
        label="PDF-ML",
    )


def score_pdf_bytes(
    data: bytes,
    *,
    model_path: Path | None = None,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
    deadline: float | None = None,
) -> PdfMlOutcome:
    """Extract 696 EMBER2024 features from raw PDF bytes and score with Pure-NumPy GBDT."""
    if not data:
        return PdfMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason="empty",
            model_version=None,
        )
    if len(data) > config.PDF_ML_INPUT_MAX_BYTES:
        return PdfMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason="oversize",
            model_version=None,
        )
    if deadline is not None and time.monotonic() >= deadline:
        return PdfMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason="deadline",
            model_version=None,
        )

    try:
        model = get_pdf_ml_model(
            model_path=model_path,
            expected_sha256=expected_sha256,
            rules_root=rules_root,
        )
    except PdfMlModelError as exc:
        return PdfMlOutcome(
            status="unavailable",
            probability=None,
            band=None,
            skip_reason=str(exc),
            model_version=None,
        )

    features, skip = extract_ember_non_pe_features(
        data,
        max_bytes=config.PDF_ML_INPUT_MAX_BYTES,
        deadline=deadline,
    )
    if skip is not None or features is None:
        return PdfMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason=skip.code if skip is not None else "extract_failed",
            model_version=model.model_version or None,
        )

    try:
        prob = model.predict_proba(features)
    except PdfMlModelError as exc:
        return PdfMlOutcome(
            status="unavailable",
            probability=None,
            band=None,
            skip_reason=str(exc),
            model_version=model.model_version or None,
        )

    band: Literal["clean", "medium", "high"]
    threshold: float | None
    if prob >= model.t_high:
        band = "high"
        threshold = model.t_high
    elif prob >= model.t_med:
        band = "medium"
        threshold = model.t_med
    else:
        band = "clean"
        threshold = None

    return PdfMlOutcome(
        status="ok",
        probability=prob,
        band=band,
        skip_reason=None,
        model_version=model.model_version or None,
        threshold=threshold,
    )
