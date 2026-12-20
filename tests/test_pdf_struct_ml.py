"""Unit & integration tests for offline PDF structural keyword ML (DET-008b, MIT)."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import numpy as np
import pytest

from malaz import config
from malaz.core import pdf_struct_ml
from malaz.core.scoring import compute_score
from malaz.i18n_catalog import (
    INCOMPLETE_REASON_EN,
    RULE_EN_DETAILS,
    RULE_EN_TITLES,
)
from malaz.i18n_catalog_tr import (
    INCOMPLETE_REASON_TR,
    RULE_TR_DETAILS,
    RULE_TR_TITLES,
)
from malaz.models import AnalysisContext, Indicator, RiskLevel, Severity
from malaz.pipelines.pdf_pipeline import PdfPipeline


def _make_ctx(data: bytes, *, size: int | None = None, deadline: float | None = None) -> AnalysisContext:
    return AnalysisContext(
        path=Path("sample.pdf"),
        data=data,
        size=len(data) if size is None else size,
        detected_type="pdf",
        deadline=deadline,
    )


def test_extract_pdf_struct_keywords_counts_and_guards() -> None:
    assert len(pdf_struct_ml.PDF_STRUCT_KEYWORD_SPECS) == 29
    raw = (
        b"%PDF-1.7 1 0 obj << /Type /Page /Pages 2 0 R /Root 2 0 R "
        b"/AA << >> /AAPL:AKExtras 0 /OpenAction << /S /JS /JS (x) >> >> "
        b"endobj stream endstream xref startxref /URI /URI /Colors > 2^24"
    )
    vec, reason = pdf_struct_ml.extract_pdf_struct_keywords(raw)
    assert reason is None
    assert vec is not None
    assert vec.shape == (29,)
    assert vec.dtype == np.float32
    by_name = {name: float(vec[i]) for i, (name, _tok) in enumerate(pdf_struct_ml.PDF_STRUCT_KEYWORD_SPECS)}
    assert by_name["obj"] == 1.0  # disjoint: excludes endobj
    assert by_name["endobj"] == 1.0
    assert by_name["stream"] == 1.0  # disjoint: excludes endstream
    assert by_name["endstream"] == 1.0
    assert by_name["xref"] == 1.0  # disjoint: excludes startxref
    assert by_name["startxref"] == 1.0
    assert by_name["page_command"] == 1.0  # excludes /Pages
    assert by_name["AA"] == 1.0  # excludes /AAPL:
    assert by_name["Colors"] == 0.0
    assert by_name["OpenAction"] == 1.0
    assert by_name["JS"] == 2.0
    assert by_name["URI"] == 2.0

    assert pdf_struct_ml.extract_pdf_struct_keywords(b"") == (None, "empty")
    assert pdf_struct_ml.extract_pdf_struct_keywords(b"x" * 20, max_bytes=10) == (None, "oversize")
    assert pdf_struct_ml.extract_pdf_struct_keywords(raw, deadline=time.monotonic() - 1.0) == (
        None,
        "deadline",
    )


def test_bundled_model_loads_matches_pin_and_scores_clean_benign_pdf() -> None:
    model_path = config.PDF_STRUCT_ML_MODEL_PATH
    assert model_path.is_file()
    raw = model_path.read_bytes()
    assert len(raw) <= pdf_struct_ml.PDF_STRUCT_ML_MODEL_MAX_BYTES
    assert hashlib.sha256(raw).hexdigest() == pdf_struct_ml.PDF_STRUCT_ML_MODEL_SHA256

    model = pdf_struct_ml.get_pdf_struct_ml_model()
    assert model.feature_dim == 29
    assert 0.0 < model.t_med <= model.t_high < 1.0

    benign_pdf = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Resources << /ProcSet [/PDF /Text] >> "
        b"/MediaBox [0 0 612 792] >> endobj\n"
        b"xref\n0 4\n0000000000 65535 f \ntrailer << /Size 4 /Root 1 0 R >>\nstartxref\n200\n%%EOF\n"
    )
    outcome = pdf_struct_ml.score_pdf_struct_bytes(benign_pdf)
    assert outcome.status == "ok"
    assert outcome.band == "clean"
    assert outcome.probability is not None and outcome.probability < model.t_med


def test_bundled_model_rejects_tampered_sha256(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    models_dir = rules_dir / "models"
    models_dir.mkdir(parents=True)
    fake_model = models_dir / "pdf_struct_ml_v1.npz"
    fake_model.write_bytes(config.PDF_STRUCT_ML_MODEL_PATH.read_bytes() + b"tamper")

    with pytest.raises(pdf_struct_ml.PdfStructMlModelError):
        pdf_struct_ml.load_pdf_struct_ml_model(
            fake_model,
            expected_sha256=pdf_struct_ml.PDF_STRUCT_ML_MODEL_SHA256,
            rules_root=rules_dir,
        )

    outcome = pdf_struct_ml.score_pdf_struct_bytes(
        b"%PDF-1.7 1 0 obj endobj",
        model_path=fake_model,
        expected_sha256=pdf_struct_ml.PDF_STRUCT_ML_MODEL_SHA256,
        rules_root=rules_dir,
    )
    assert outcome.status == "unavailable"


@pytest.mark.parametrize(
    ("byte_band", "struct_band", "expected_struct_weight", "expected_total"),
    [
        ("high", "high", 0, 35),
        ("medium", "high", 15, 35),
        ("medium", "medium", 15, 35),
        ("clean", "high", 25, 25),
        ("clean", "medium", 15, 15),
    ],
)
def test_double_ml_anti_fp_cap_high_and_solo(
    monkeypatch: pytest.MonkeyPatch,
    byte_band: str,
    struct_band: str,
    expected_struct_weight: int,
    expected_total: int,
) -> None:
    from malaz.core.pdf_ml import PdfMlOutcome
    from malaz.pipelines import pdf_pipeline as pp

    monkeypatch.setattr(
        pp,
        "score_pdf_bytes",
        lambda _data, deadline=None: PdfMlOutcome("ok", 0.95, byte_band, None, "v1", 0.88),
    )
    monkeypatch.setattr(
        pp,
        "score_pdf_struct_bytes",
        lambda _data, deadline=None: pdf_struct_ml.PdfStructMlOutcome(
            "ok", 0.99, struct_band, None, "v1", 0.98
        ),
    )

    pipe = PdfPipeline()
    ctx = _make_ctx(b"%PDF-1.7 minimal")
    byte_inds = pipe._pdf_ml(ctx)
    byte_weight = max(
        (
            i.weight
            for i in byte_inds
            if i.rule_id in ("PDF_ML_HIGH", "PDF_ML_SUSPICIOUS") and i.weight is not None
        ),
        default=0,
    )
    struct_inds = pipe._pdf_struct_ml(ctx, byte_ml_weight=byte_weight)
    assert len(struct_inds) == 1
    assert struct_inds[0].weight == expected_struct_weight
    expected_rule = "PDF_STRUCT_ML_HIGH" if struct_band == "high" else "PDF_STRUCT_ML_SUSPICIOUS"
    assert struct_inds[0].rule_id == expected_rule

    breakdown = compute_score(byte_inds + struct_inds)
    assert breakdown.score == expected_total
    assert breakdown.score <= 35
    assert breakdown.risk_level != RiskLevel.RED


def test_pipeline_skip_and_unavailable_incomplete_semantics(monkeypatch: pytest.MonkeyPatch) -> None:
    from malaz.pipelines import pdf_pipeline as pp

    pipe = PdfPipeline()
    # Truncated input -> PDF_STRUCT_ML_SKIPPED
    trunc = pipe._pdf_struct_ml(_make_ctx(b"%PDF-1.7", size=100))
    assert [i.rule_id for i in trunc] == ["PDF_STRUCT_ML_SKIPPED"]
    assert trunc[0].weight == 0

    # Exhausted deadline -> PDF_STRUCT_ML_SKIPPED
    expired = pipe._pdf_struct_ml(_make_ctx(b"%PDF-1.7", deadline=time.monotonic() - 1.0))
    assert [i.rule_id for i in expired] == ["PDF_STRUCT_ML_SKIPPED"]

    # Unexpected exception -> PDF_STRUCT_ML_UNAVAILABLE
    def _boom(_data: bytes, deadline=None):
        raise RuntimeError("broken")

    monkeypatch.setattr(pp, "score_pdf_struct_bytes", _boom)
    unavail = pipe._pdf_struct_ml(_make_ctx(b"%PDF-1.7"))
    assert [i.rule_id for i in unavail] == ["PDF_STRUCT_ML_UNAVAILABLE"]
    assert unavail[0].weight == 0
    assert unavail[0].severity == Severity.INFO


def test_i18n_parity_for_pdf_struct_ml() -> None:
    for rule_id in (
        "PDF_STRUCT_ML_HIGH",
        "PDF_STRUCT_ML_SUSPICIOUS",
        "PDF_STRUCT_ML_SKIPPED",
        "PDF_STRUCT_ML_UNAVAILABLE",
    ):
        assert rule_id in RULE_EN_TITLES and rule_id in RULE_EN_DETAILS
        assert rule_id in RULE_TR_TITLES and rule_id in RULE_TR_DETAILS
    for title in (
        "Offline-PDF-Struktur-ML übersprungen",
        "Offline-PDF-Struktur-ML nicht verfügbar",
    ):
        assert title in INCOMPLETE_REASON_EN
        assert title in INCOMPLETE_REASON_TR


def test_double_ml_pipeline_analyze_calls_struct_stage(monkeypatch: pytest.MonkeyPatch) -> None:
    from malaz.core.pdf_ml import PdfMlOutcome
    from malaz.pipelines import pdf_pipeline as pp

    monkeypatch.setattr(
        pp,
        "score_pdf_bytes",
        lambda _data, deadline=None: PdfMlOutcome("ok", 0.99, "high", None, "v1", 0.88),
    )
    monkeypatch.setattr(
        pp,
        "score_pdf_struct_bytes",
        lambda _data, deadline=None: pdf_struct_ml.PdfStructMlOutcome(
            "ok", 0.99, "high", None, "v1", 0.98
        ),
    )
    pipe = PdfPipeline()
    # Encrypted/broken bytes skip pikepdf parsing; both ML stages still run on raw bytes.
    inds = pipe.analyze(_make_ctx(b"%PDF-1.7 broken"))
    ids = {i.rule_id for i in inds}
    assert "PDF_ML_HIGH" in ids
    assert "PDF_STRUCT_ML_HIGH" in ids
    assert isinstance(next(i for i in inds if i.rule_id == "PDF_STRUCT_ML_HIGH"), Indicator)
    assert next(i for i in inds if i.rule_id == "PDF_STRUCT_ML_HIGH").weight == 0

    # Defense-in-depth: even if callers bypass PdfPipeline, compute_score caps combined PDF ML at 35.
    direct = compute_score(
        [
            Indicator("PDF_ML_HIGH", "hi", "d", Severity.HIGH, "str", weight=35),
            Indicator("PDF_STRUCT_ML_HIGH", "sh", "d", Severity.MEDIUM, "str", weight=25),
        ]
    )
    assert direct.score == 35
    assert direct.risk_level != RiskLevel.RED
