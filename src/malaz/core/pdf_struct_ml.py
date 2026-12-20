"""Pure-NumPy GBDT inference for Offline PDF Structural Keyword ML (DET-008b).

Layer 2 module (zero ``gui``/``workers``/``PySide6``/``pikepdf``/``lightgbm``/
``scipy`` dependencies). Counts 29 clean-room PDF structural/keyword byte
tokens (matching the MIT-licensed ``RIT-PDFMal-2026`` feature definitions
without copying any GPL-2.0 extractor code) and scores them with the shared
hardened engine in :mod:`malaz.core.gbdt_ml`.
"""

from __future__ import annotations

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

PDF_STRUCT_ML_SCHEMA_VERSION: int = 1
PDF_STRUCT_ML_MODEL_MAX_BYTES: int = 512 * 1024
PDF_STRUCT_ML_ZIP_MAX_UNCOMPRESSED_BYTES: int = 4 * 1024 * 1024
PDF_STRUCT_ML_MODEL_MAX_DEPTH: int = 16
PDF_STRUCT_ML_DEADLINE_SECONDS: float = 1.5

# Exact ordered 29 clean-room byte tokens (dataset column name, ASCII token).
# Excludes dataset/crawler-bias fields (pdfsize, metadata size, title length,
# pdf_ver, www, server) and pikepdf-dependent fields for zero parser skew.
PDF_STRUCT_KEYWORD_SPECS: tuple[tuple[str, bytes], ...] = (
    ("obj", b"obj"),
    ("endobj", b"endobj"),
    ("stream", b"stream"),
    ("endstream", b"endstream"),
    ("trailer", b"trailer"),
    ("xref", b"xref"),
    ("startxref", b"startxref"),
    ("page_command", b"/Page"),
    ("Encrypt", b"/Encrypt"),
    ("ObjStm", b"/ObjStm"),
    ("JS", b"/JS"),
    ("JavaScript", b"/JavaScript"),
    ("AA", b"/AA"),
    ("OpenAction", b"/OpenAction"),
    ("Acroform", b"/AcroForm"),
    ("JBIG2Decode", b"/JBIG2Decode"),
    ("RichMedia", b"/RichMedia"),
    ("Launch", b"/Launch"),
    ("EmbeddedFile", b"/EmbeddedFile"),
    ("XFA", b"/XFA"),
    ("Colors", b"/Colors > 2^24"),
    ("URI", b"/URI"),
    ("BaseEncoding", b"/BaseEncoding"),
    ("Encoding", b"/Encoding"),
    ("ProcSet", b"/ProcSet"),
    ("Registry", b"/Registry"),
    ("Resources", b"/Resources"),
    ("Root", b"/Root"),
    ("BitsPerComponent", b"/BitsPerComponent"),
)

PDF_STRUCT_ML_FEATURE_DIM: int = len(PDF_STRUCT_KEYWORD_SPECS)

# Pinned SHA-256 of rules/models/pdf_struct_ml_v1.npz (updated upon export).
# Fail-closed: empty or mismatched pin raises PdfStructMlModelError.
PDF_STRUCT_ML_MODEL_SHA256: str = "1ee881db0258a1fb44d32bd6808dfdb090520262b2cd66d807841d37b8980dee"


class PdfStructMlModelError(GbdtModelError):
    """Raised when the PDF-Struct-ML model is missing, untrusted, or invalid."""


PdfStructMlModel = GbdtModel


@dataclass(frozen=True)
class PdfStructMlOutcome:
    """Result of scoring raw PDF bytes with the offline PDF-Struct-ML model."""

    status: Literal["ok", "skipped", "unavailable"]
    probability: float | None
    band: Literal["clean", "medium", "high"] | None
    skip_reason: str | None
    model_version: str | None
    threshold: float | None = None


_CACHE = GbdtModelCache()


def extract_pdf_struct_keywords(
    data: bytes,
    *,
    max_bytes: int | None = None,
    deadline: float | None = None,
) -> tuple[np.ndarray | None, str | None]:
    """Count the 29 PDF structural byte tokens in bounded linear C-speed."""
    cap = max_bytes if max_bytes is not None else config.PDF_ML_INPUT_MAX_BYTES
    if not data:
        return None, "empty"
    if len(data) > cap:
        return None, "oversize"
    if deadline is not None and time.monotonic() >= deadline:
        return None, "deadline"
    vec = np.empty(PDF_STRUCT_ML_FEATURE_DIM, dtype=np.float32)
    for idx, (_name, token) in enumerate(PDF_STRUCT_KEYWORD_SPECS):
        if deadline is not None and time.monotonic() >= deadline:
            return None, "deadline"
        vec[idx] = float(data.count(token))
    return vec, None


def load_pdf_struct_ml_model(
    model_path: Path,
    *,
    expected_sha256: str,
    rules_root: Path | None = None,
) -> PdfStructMlModel:
    """TOCTOU-hardened, integrity-pinned loader for ``pdf_struct_ml_*.npz``."""
    root = rules_root if rules_root is not None else config.RULES_DIR
    return load_gbdt_npz(
        rules_root=root,
        model_path=model_path,
        expected_sha256=expected_sha256,
        expected_feature_dim=PDF_STRUCT_ML_FEATURE_DIM,
        max_zip_bytes=PDF_STRUCT_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PDF_STRUCT_ML_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=PDF_STRUCT_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PDF_STRUCT_ML_SCHEMA_VERSION,
        error_cls=PdfStructMlModelError,
        label="PDF-Struct-ML",
    )


def clear_pdf_struct_ml_cache() -> None:
    """Clear the process-wide cached PDF-Struct-ML model (for tests)."""
    _CACHE.clear()


def get_pdf_struct_ml_model(
    model_path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
) -> PdfStructMlModel:
    """Thread-safe, once-per-process cached loader for the bundled model."""
    target = model_path if model_path is not None else config.PDF_STRUCT_ML_MODEL_PATH
    pin = (
        expected_sha256 if expected_sha256 is not None else PDF_STRUCT_ML_MODEL_SHA256
    ).strip().lower()
    root = rules_root if rules_root is not None else config.RULES_DIR
    return _CACHE.get_or_load(
        rules_root=root,
        model_path=target,
        expected_sha256=pin,
        expected_feature_dim=PDF_STRUCT_ML_FEATURE_DIM,
        max_zip_bytes=PDF_STRUCT_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=PDF_STRUCT_ML_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=PDF_STRUCT_ML_MODEL_MAX_DEPTH,
        expected_schema_version=PDF_STRUCT_ML_SCHEMA_VERSION,
        error_cls=PdfStructMlModelError,
        label="PDF-Struct-ML",
    )


def score_pdf_struct_bytes(
    data: bytes,
    *,
    model_path: Path | None = None,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
    deadline: float | None = None,
) -> PdfStructMlOutcome:
    """Extract 29 clean-room keyword counts and score with Pure-NumPy GBDT."""
    if not data:
        return PdfStructMlOutcome("skipped", None, None, "empty", None)
    if len(data) > config.PDF_ML_INPUT_MAX_BYTES:
        return PdfStructMlOutcome("skipped", None, None, "oversize", None)
    if deadline is not None and time.monotonic() >= deadline:
        return PdfStructMlOutcome("skipped", None, None, "deadline", None)

    try:
        model = get_pdf_struct_ml_model(
            model_path=model_path,
            expected_sha256=expected_sha256,
            rules_root=rules_root,
        )
    except PdfStructMlModelError as exc:
        return PdfStructMlOutcome("unavailable", None, None, str(exc), None)

    features, skip_reason = extract_pdf_struct_keywords(
        data,
        max_bytes=config.PDF_ML_INPUT_MAX_BYTES,
        deadline=deadline,
    )
    if skip_reason is not None or features is None:
        return PdfStructMlOutcome(
            "skipped", None, None, skip_reason or "extract_failed", model.model_version or None
        )

    try:
        prob = model.predict_proba(features)
    except (PdfStructMlModelError, ValueError) as exc:
        return PdfStructMlOutcome(
            "unavailable", None, None, str(exc), model.model_version or None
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

    return PdfStructMlOutcome(
        status="ok",
        probability=prob,
        band=band,
        skip_reason=None,
        model_version=model.model_version or None,
        threshold=threshold,
    )
