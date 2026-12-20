"""Pure-NumPy GBDT inference and integrity-pinned model loader for Offline Script-ML.

Layer 2 module (regex-free; zero ``gui``/``workers``/``PySide6``/``pefile``/
``lightgbm``/``scipy`` dependencies). Loads ``rules/models/script_ml_v2.npz``
via the shared hardened engine in :mod:`malaz.core.gbdt_ml` and extracts 160
deterministic script/HTML/SVG features via :mod:`malaz.core.script_ml_features`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .. import config
from .gbdt_ml import (
    GbdtModel,
    GbdtModelCache,
    GbdtModelError,
    load_gbdt_npz,
)
from .script_ml_features import (
    SCRIPT_ML_FEATURE_DIM,
    extract_script_ml_features,
)

SCRIPT_ML_SCHEMA_VERSION: int = 1
SCRIPT_ML_MODEL_MAX_BYTES: int = 2 * 1024 * 1024
SCRIPT_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES: int = 16 * 1024 * 1024
SCRIPT_ML_MODEL_MAX_DEPTH: int = 32

# Pinned SHA-256 of rules/models/script_ml_v2.npz (pinned after training & export).
# Fail-closed: an empty or mismatched pin always raises ScriptMlModelError ->
# SCRIPT_ML_UNAVAILABLE.
SCRIPT_ML_MODEL_SHA256: str = (
    "88836e743463e54e35dfb10576a08109d02005d184ca88e4259dc8ca023341d1"
)

if SCRIPT_ML_MODEL_MAX_BYTES >= SCRIPT_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES:
    raise RuntimeError(
        "Script-ML compressed model cap must be strictly less than "
        "uncompressed ZIP cap"
    )


class ScriptMlModelError(GbdtModelError):
    """Raised whenever the Script-ML model is missing, untrusted, corrupt, or invalid."""


ScriptMlModel = GbdtModel


@dataclass(frozen=True)
class ScriptMlOutcome:
    """Result of scoring raw script/HTML/SVG bytes with the offline Script-ML model."""

    status: Literal["ok", "skipped", "unavailable"]
    probability: float | None = None
    band: Literal["clean", "medium", "high"] | None = None
    skip_reason: str | None = None
    model_version: str | None = None
    threshold: float | None = None


_CACHE = GbdtModelCache()


def load_script_ml_model(
    model_path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
) -> ScriptMlModel:
    """TOCTOU-hardened, integrity-pinned loader for ``script_ml_*.npz``."""
    target = model_path if model_path is not None else config.SCRIPT_ML_MODEL_PATH
    pin = (
        expected_sha256 if expected_sha256 is not None else SCRIPT_ML_MODEL_SHA256
    ).strip().lower()
    root = rules_root if rules_root is not None else config.RULES_DIR
    return load_gbdt_npz(
        rules_root=root,
        model_path=target,
        expected_sha256=pin,
        expected_feature_dim=SCRIPT_ML_FEATURE_DIM,
        max_zip_bytes=SCRIPT_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=SCRIPT_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=SCRIPT_ML_MODEL_MAX_DEPTH,
        expected_schema_version=SCRIPT_ML_SCHEMA_VERSION,
        error_cls=ScriptMlModelError,
        label="Script-ML",
    )


def clear_script_ml_cache() -> None:
    """Clear the process-wide cached Script-ML model (for tests)."""
    _CACHE.clear()


def get_script_ml_model(
    model_path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
) -> ScriptMlModel:
    """Thread-safe, once-per-process cached loader for the bundled Script-ML model."""
    target = model_path if model_path is not None else config.SCRIPT_ML_MODEL_PATH
    pin = (
        expected_sha256 if expected_sha256 is not None else SCRIPT_ML_MODEL_SHA256
    ).strip().lower()
    root = rules_root if rules_root is not None else config.RULES_DIR
    return _CACHE.get_or_load(
        rules_root=root,
        model_path=target,
        expected_sha256=pin,
        expected_feature_dim=SCRIPT_ML_FEATURE_DIM,
        max_zip_bytes=SCRIPT_ML_MODEL_MAX_BYTES,
        max_uncompressed_bytes=SCRIPT_ML_MODEL_ZIP_MAX_UNCOMPRESSED_BYTES,
        max_depth=SCRIPT_ML_MODEL_MAX_DEPTH,
        expected_schema_version=SCRIPT_ML_SCHEMA_VERSION,
        error_cls=ScriptMlModelError,
        label="Script-ML",
    )


def score_script_bytes(
    data: bytes,
    *,
    file_type: str,
    model_path: Path | None = None,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
    deadline: float | None = None,
) -> ScriptMlOutcome:
    """Extract 160 script/HTML/SVG features and score with Pure-NumPy GBDT.

    Never accepts a ``pre_deobf_text`` shortcut so training and serving remain
    100 % bit-exact.
    """
    if not data:
        return ScriptMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason="empty",
            model_version=None,
        )
    if len(data) > config.SCRIPT_ML_INPUT_MAX_BYTES:
        return ScriptMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason="oversize",
            model_version=None,
        )
    if deadline is not None and time.monotonic() >= deadline:
        return ScriptMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason="deadline",
            model_version=None,
        )

    try:
        model = get_script_ml_model(
            model_path=model_path,
            expected_sha256=expected_sha256,
            rules_root=rules_root,
        )
    except ScriptMlModelError as exc:
        return ScriptMlOutcome(
            status="unavailable",
            probability=None,
            band=None,
            skip_reason=str(exc),
            model_version=None,
        )

    features, skip = extract_script_ml_features(
        data,
        file_type=file_type,
        max_bytes=config.SCRIPT_ML_INPUT_MAX_BYTES,
        deadline=deadline,
    )
    if skip is not None or features is None:
        return ScriptMlOutcome(
            status="skipped",
            probability=None,
            band=None,
            skip_reason=skip.code if skip is not None else "extract_failed",
            model_version=model.model_version or "script_ml_v1",
        )

    prob = model.predict_proba(features)
    if prob >= model.t_high:
        band: Literal["clean", "medium", "high"] = "high"
        thr = model.t_high
    elif prob >= model.t_med:
        band = "medium"
        thr = model.t_med
    else:
        band = "clean"
        thr = model.t_med

    return ScriptMlOutcome(
        status="ok",
        probability=prob,
        band=band,
        skip_reason=None,
        model_version=model.model_version or "script_ml_v1",
        threshold=thr,
    )
