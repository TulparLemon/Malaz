"""Pure-NumPy GBDT inference for Offline Decompressed /FlateDecode PDF-ML (DET-009a).

Layer 2 module (zero ``gui``/``workers``/``PySide6``/``pikepdf``/``lightgbm``/
``scipy`` dependencies). Loads and verifies ``pdf_decomp_ml_v1.npz`` via the
shared hardened engine in :mod:`malaz.core.gbdt_ml` and scores pre-extracted
64-dim ``float32`` feature vectors produced by
:mod:`malaz.pipelines.pdf_decomp_ml_features`.

Tri-State ``NaN`` values (used for encrypted/unparseable/budget-exceeded PDF
blocks) are routed through LightGBM's learned ``default_left`` directions;
only ``+/-inf`` inputs are rejected as invalid.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import numpy as np

from .. import config
from .gbdt_ml import (
    GbdtModel,
    GbdtModelCache,
    GbdtModelError,
    load_gbdt_npz,
)

PDF_DECOMP_ML_SCHEMA_VERSION: int = 1
PDF_DECOMP_ML_FEATURE_DIM: int = 64
PDF_DECOMP_ML_MODEL_MAX_BYTES: int = 512 * 1024
PDF_DECOMP_ML_ZIP_MAX_UNCOMPRESSED_BYTES: int = 4 * 1024 * 1024
PDF_DECOMP_ML_MODEL_MAX_DEPTH: int = 16
PDF_DECOMP_ML_DEADLINE_SECONDS: float = 2.0

# Pinned SHA-256 of rules/models/pdf_decomp_ml_v1.npz (updated upon training).
# Fail-closed: empty or mismatched pin raises PdfDecompMlModelError.
PDF_DECOMP_ML_MODEL_SHA256: str = "91b90673f6b0dc909ec00a57f26320612c5bca7c40b5f0d522fc9f476a1a49ba"


class PdfDecompMlModelError(GbdtModelError):
    """Raised when the PDF-Decomp-ML model is missing, untrusted, or invalid."""


PdfDecompMlModel = GbdtModel


@dataclass(frozen=True)
class PdfDecompMlOutcome:
    """Result of scoring a 64-dim decompressed PDF feature vector."""

    status: Literal["ok", "skipped", "unavailable"]
    probability: float | None
    band: Literal["clean", "medium", "high"] | None
    skip_reason: str | None
    model_version: str | None
    threshold: float | None = None


_CACHE = GbdtModelCache()


def load_pdf_decomp_ml_model(
    model_path: Path,
    *,
    expected_sha256: str,
    rules_root: Path | None = None,
) -> PdfDecompMlModel:
    """TOCTOU-hardened, integrity-pinned loader for ``pdf_decomp_ml_*.npz``."""
    root = rules_root if rules_root is not None else config.RULES_DIR
    return load_gbdt_npz(
        rules_root=root,
        model_path=model_path,
        expected_sha256=expected_sha256,
        expected_feature_dim=PDF_DECOMP_ML_FEATURE_DIM,
        max_zip_bytes=PDF_DECOMP_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PDF_DECOMP_ML_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=PDF_DECOMP_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PDF_DECOMP_ML_SCHEMA_VERSION,
        error_cls=PdfDecompMlModelError,
        label="PDF-Decomp-ML",
    )


def clear_pdf_decomp_ml_cache() -> None:
    """Clear the process-wide cached PDF-Decomp-ML model (for tests)."""
    _CACHE.clear()


def get_pdf_decomp_ml_model(
    model_path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
) -> PdfDecompMlModel:
    """Thread-safe, once-per-process cached loader for the bundled model."""
    target = model_path if model_path is not None else config.PDF_DECOMP_ML_MODEL_PATH
    pin = (
        expected_sha256 if expected_sha256 is not None else PDF_DECOMP_ML_MODEL_SHA256
    ).strip().lower()
    root = rules_root if rules_root is not None else config.RULES_DIR
    return _CACHE.get_or_load(
        rules_root=root,
        model_path=target,
        expected_sha256=pin,
        expected_feature_dim=PDF_DECOMP_ML_FEATURE_DIM,
        max_zip_bytes=PDF_DECOMP_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PDF_DECOMP_ML_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=PDF_DECOMP_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PDF_DECOMP_ML_SCHEMA_VERSION,
        error_cls=PdfDecompMlModelError,
        label="PDF-Decomp-ML",
    )


def score_pdf_decomp_features(
    features: np.ndarray,
    *,
    model_path: Path | None = None,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
    deadline: float | None = None,
) -> PdfDecompMlOutcome:
    """Score a pre-extracted 64-dim ``float32`` vector (``NaN`` allowed, ``inf`` rejected)."""
    if deadline is not None and time.monotonic() >= deadline:
        return PdfDecompMlOutcome("skipped", None, None, "deadline", None)

    vec = np.asarray(features, dtype=np.float32)
    if vec.shape != (PDF_DECOMP_ML_FEATURE_DIM,):
        return PdfDecompMlOutcome("skipped", None, None, "invalid_shape", None)
    if bool(np.any(np.isinf(vec))):
        return PdfDecompMlOutcome("skipped", None, None, "invalid_inf", None)

    try:
        model = get_pdf_decomp_ml_model(
            model_path=model_path,
            expected_sha256=expected_sha256,
            rules_root=rules_root,
        )
    except PdfDecompMlModelError as exc:
        return PdfDecompMlOutcome("unavailable", None, None, str(exc), None)

    try:
        prob = model.predict_proba(vec)
    except (PdfDecompMlModelError, ValueError) as exc:
        return PdfDecompMlOutcome(
            "unavailable", None, None, str(exc), model.model_version or None
        )

    if not math.isfinite(prob):
        return PdfDecompMlOutcome(
            "unavailable", None, None, "non_finite_probability", model.model_version or None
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

    return PdfDecompMlOutcome(
        status="ok",
        probability=prob,
        band=band,
        skip_reason=None,
        model_version=model.model_version or None,
        threshold=threshold,
    )
