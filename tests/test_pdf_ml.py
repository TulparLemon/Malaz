"""Tests for Offline PDF-ML (Spec 023), ember_common_features, and PDF_LURE_IMAGE_LINK."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import time
from pathlib import Path

import numpy as np
import pikepdf
import pytest

from malaz import config
from malaz.core import pdf_ml
from malaz.core.ember_common_features import (
    EMBER_NON_PE_FEATURE_DIM,
    extract_ember_non_pe_features,
)
from malaz.core.pdf_ml import (
    PDF_ML_FEATURE_DIM,
    PDF_ML_MODEL_MAX_BYTES,
    PDF_ML_MODEL_SHA256,
    PDF_ML_SCHEMA_VERSION,
    PdfMlOutcome,
    clear_pdf_ml_cache,
    get_pdf_ml_model,
    score_pdf_bytes,
)
from malaz.core.scoring import compute_score
from malaz.core.unchecked import is_unchecked_rule
from malaz.models import (
    _INCOMPLETE_RULES,
    CAT_CONTENT,
    AnalysisContext,
    Indicator,
    RiskLevel,
    Severity,
)
from malaz.pipelines.pdf_pipeline import PdfPipeline


def _write_synthetic_pdf_npz(
    path: Path,
    *,
    leaf_value: float = 2.0,
    t_med: float = 0.65,
    t_high: float = 0.85,
) -> str:
    meta = {
        "schema_version": PDF_ML_SCHEMA_VERSION,
        "feature_dim": PDF_ML_FEATURE_DIM,
        "n_trees": 1,
        "model_version": "pdf_test_v1",
    }
    meta_bytes = np.frombuffer(json.dumps(meta).encode("utf-8"), dtype=np.uint8)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        path,
        left_child=np.asarray([-1], dtype=np.int32),
        right_child=np.asarray([-1], dtype=np.int32),
        split_feature=np.asarray([0], dtype=np.uint16),
        threshold=np.asarray([0.0], dtype=np.float64),
        leaf_value=np.asarray([leaf_value], dtype=np.float64),
        default_left=np.asarray([0], dtype=np.uint8),
        tree_offsets=np.asarray([0], dtype=np.int32),
        base_score=np.asarray([0.0], dtype=np.float64),
        thresholds=np.asarray([t_med, t_high], dtype=np.float64),
        meta_json=meta_bytes,
    )
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_pdf_bytes(
    *,
    num_pages: int = 1,
    content_stream: bytes = b"q 400 0 0 400 50 200 cm /Im1 Do Q",
    image_size: tuple[int, int] | None = (400, 400),
    uri: str | None = "https://lure-target.example/verify",
    annot_rect: list[int] | None = None,
    add_dummy_font: bool = False,
    form_stream: bytes | None = None,
    encrypt_user_pw: str | None = None,
) -> bytes:
    pdf = pikepdf.new()
    for p_idx in range(num_pages):
        xobjs = pikepdf.Dictionary()
        if image_size is not None and p_idx == 0:
            w, h = image_size
            img = pdf.make_stream(b"\x00" * 16)
            img[pikepdf.Name.Type] = pikepdf.Name.XObject
            img[pikepdf.Name.Subtype] = pikepdf.Name.Image
            img[pikepdf.Name.Width] = w
            img[pikepdf.Name.Height] = h
            img[pikepdf.Name.ColorSpace] = pikepdf.Name.DeviceGray
            img[pikepdf.Name.BitsPerComponent] = 8
            xobjs[pikepdf.Name("/Im1")] = img
        if form_stream is not None and p_idx == 0:
            frm = pdf.make_stream(form_stream)
            frm[pikepdf.Name.Type] = pikepdf.Name.XObject
            frm[pikepdf.Name.Subtype] = pikepdf.Name.Form
            frm[pikepdf.Name.BBox] = pikepdf.Array([0, 0, 612, 792])
            xobjs[pikepdf.Name("/Fm1")] = frm

        resources = pikepdf.Dictionary()
        if len(xobjs) > 0:
            resources[pikepdf.Name.XObject] = xobjs
        if add_dummy_font:
            # Unused /Font dictionary (evasion attempt against naive /Font presence checks)
            resources[pikepdf.Name.Font] = pikepdf.Dictionary(
                F1=pikepdf.Dictionary(
                    Type=pikepdf.Name.Font,
                    Subtype=pikepdf.Name.Type1,
                    BaseFont=pikepdf.Name.Helvetica,
                )
            )

        page_dict = pikepdf.Dictionary(
            Type=pikepdf.Name.Page,
            MediaBox=pikepdf.Array([0, 0, 612, 792]),
            Resources=resources,
            Contents=pdf.make_stream(content_stream),
        )
        if uri is not None and p_idx == 0:
            rect = annot_rect if annot_rect is not None else [50, 200, 450, 600]
            annot = pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Link,
                Rect=pikepdf.Array(rect),
                A=pikepdf.Dictionary(
                    S=pikepdf.Name.URI,
                    URI=pikepdf.String(uri),
                ),
            )
            page_dict[pikepdf.Name.Annots] = pikepdf.Array([annot])
        pdf.pages.append(pikepdf.Page(page_dict))

    buf = io.BytesIO()
    if encrypt_user_pw is not None:
        pdf.save(
            buf,
            encryption=pikepdf.Encryption(user=encrypt_user_pw, owner="owner-pw", R=4),
        )
    else:
        pdf.save(buf, deterministic_id=True)
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# Paket B: ember_common_features (0 pefile imports, polyglot, 64 MiB DoS)
# --------------------------------------------------------------------------- #


def test_ember_common_features_zero_pefile_and_polyglot() -> None:
    mod_path = (
        Path(__file__).resolve().parent.parent
        / "src"
        / "malaz"
        / "core"
        / "ember_common_features.py"
    )
    tree = ast.parse(mod_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "pefile" not in imported
    assert "lightgbm" not in imported
    assert "PySide6" not in imported

    # Empty -> SkipReason("empty")
    vec_empty, sk_empty = extract_ember_non_pe_features(b"")
    assert vec_empty is None and sk_empty is not None and sk_empty.code == "empty"

    # Oversize -> SkipReason("oversize")
    vec_over, sk_over = extract_ember_non_pe_features(b"%PDF-1.7\n", max_bytes=4)
    assert vec_over is None and sk_over is not None and sk_over.code == "oversize"

    # PE/PDF polyglot sets is_pe=1.0; regular PDF sets is_pe=0.0
    poly = b"MZ\x90\x00%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF"
    v_poly, sk_p = extract_ember_non_pe_features(poly)
    assert sk_p is None and v_poly is not None
    assert v_poly.shape == (EMBER_NON_PE_FEATURE_DIM,) == (696,)
    assert v_poly[2] == 1.0

    v_pdf, sk_d = extract_ember_non_pe_features(b"%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF")
    assert sk_d is None and v_pdf is not None and v_pdf[2] == 0.0


def test_pdf_ml_64mib_adversarial_string_bomb_skips_fast(tmp_path: Path) -> None:
    """Spec 023 DoS guard: 64 MiB b'aaaaa\\x00' bomb skips < 2.5s with PDF_ML_SKIPPED."""
    bomb = b"aaaaa\x00" * 10_600_000  # ~63.6 MiB <= 64 MiB
    t0 = time.perf_counter()
    ctx = AnalysisContext(
        path=tmp_path / "bomb.pdf",
        data=bomb,
        detected_type="pdf",
        size=len(bomb),
    )
    inds = PdfPipeline()._pdf_ml(ctx)
    dt = time.perf_counter() - t0
    assert dt < 2.5, f"64 MiB adversarial string bomb took {dt:.3f}s >= 2.5s"
    assert [i.rule_id for i in inds] == ["PDF_ML_SKIPPED"]
    assert inds[0].weight == 0


def test_bundled_pdf_ml_model_loads_and_scores_clean_pdf() -> None:
    assert len(PDF_ML_MODEL_SHA256) == 64
    assert config.PDF_ML_MODEL_PATH.is_file()
    assert config.PDF_ML_MODEL_PATH.stat().st_size <= PDF_ML_MODEL_MAX_BYTES
    model = get_pdf_ml_model()
    assert model.feature_dim == 696
    assert 0.0 < model.t_med <= model.t_high < 1.0
    assert model.sha256 == PDF_ML_MODEL_SHA256

    benign_pdf = _make_pdf_bytes(
        content_stream=b"BT /F1 12 Tf 72 720 Td (Hello benign invoice 2026) Tj ET",
        image_size=None,
        uri=None,
    )
    outcome = score_pdf_bytes(benign_pdf)
    assert outcome.status == "ok"
    assert outcome.probability is not None
    assert 0.0 <= outcome.probability <= 1.0


# --------------------------------------------------------------------------- #
# Paket C & E: Mutation targets #65, #66, #67, #68 & Scoring Truth Table
# --------------------------------------------------------------------------- #


def test_pdf_ml_tampered_sha256_returns_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #65 target: disabling PDF-ML SHA-256 pin must fail this test."""
    clear_pdf_ml_cache()
    rules_dir = tmp_path / "rules"
    model_path = rules_dir / "models" / "pdf_ember2024_v1.npz"
    valid_sha = _write_synthetic_pdf_npz(model_path, leaf_value=3.0)
    # Tamper with model bytes while keeping the original pinned SHA-256
    _write_synthetic_pdf_npz(model_path, leaf_value=-3.0)

    monkeypatch.setattr(config, "RULES_DIR", rules_dir)
    monkeypatch.setattr(config, "PDF_ML_MODEL_PATH", model_path)
    monkeypatch.setattr(pdf_ml, "PDF_ML_MODEL_SHA256", valid_sha)

    sample = _make_pdf_bytes(image_size=None, uri=None)
    ctx = AnalysisContext(path=tmp_path / "a.pdf", data=sample, detected_type="pdf", size=len(sample))
    res = PdfPipeline()._pdf_ml(ctx)
    assert [i.rule_id for i in res] == ["PDF_ML_UNAVAILABLE"]
    assert res[0].weight == 0
    assert "PDF_ML_UNAVAILABLE" in _INCOMPLETE_RULES
    assert "PDF_ML_UNAVAILABLE" in config.ENGINE_STATUS_RULE_IDS
    clear_pdf_ml_cache()


def test_pdf_ml_incomplete_rules_registered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #67 target: PDF_ML_SKIPPED / PDF_ML_UNAVAILABLE in _INCOMPLETE_RULES."""
    assert "PDF_ML_SKIPPED" in _INCOMPLETE_RULES
    assert "PDF_ML_UNAVAILABLE" in _INCOMPLETE_RULES
    assert is_unchecked_rule("PDF_ML_SKIPPED")
    assert "PDF_ML_UNAVAILABLE" in config.ENGINE_STATUS_RULE_IDS

    sample = b"%PDF-1.7\n%%EOF\n"
    # Truncated input -> PDF_ML_SKIPPED
    ctx_trunc = AnalysisContext(
        path=tmp_path / "big.pdf",
        data=sample,
        detected_type="pdf",
        size=config.MAX_READ_SIZE + 1024,
    )
    res_trunc = PdfPipeline()._pdf_ml(ctx_trunc)
    assert [i.rule_id for i in res_trunc] == ["PDF_ML_SKIPPED"]
    assert res_trunc[0].weight == 0

    # Expired deadline -> PDF_ML_SKIPPED
    ctx_dl = AnalysisContext(
        path=tmp_path / "late.pdf",
        data=sample,
        detected_type="pdf",
        size=len(sample),
        deadline=time.monotonic() - 1.0,
    )
    assert [i.rule_id for i in PdfPipeline()._pdf_ml(ctx_dl)] == ["PDF_ML_SKIPPED"]

    # Unexpected runtime exception inside score_pdf_bytes -> fail-closed PDF_ML_UNAVAILABLE
    monkeypatch.setattr(
        "malaz.pipelines.pdf_pipeline.score_pdf_bytes",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    ctx_ok = AnalysisContext(path=tmp_path / "x.pdf", data=sample, detected_type="pdf", size=len(sample))
    res_err = PdfPipeline()._pdf_ml(ctx_ok)
    assert [i.rule_id for i in res_err] == ["PDF_ML_UNAVAILABLE"]

    # Deliberate opt-out PDF_ML_ENABLED = False -> []
    monkeypatch.setattr(config, "PDF_ML_ENABLED", False)
    assert PdfPipeline()._pdf_ml(ctx_ok) == []


def test_pdf_ml_pipeline_high_and_scoring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #66 target + Spec 023 Paket C scoring truth table + encrypted PDF independence."""
    sample = _make_pdf_bytes(image_size=None, uri=None)
    ctx = AnalysisContext(path=tmp_path / "m.pdf", data=sample, detected_type="pdf", size=len(sample))

    # HIGH -> PDF_ML_HIGH (HIGH, weight=35)
    monkeypatch.setattr(
        "malaz.pipelines.pdf_pipeline.score_pdf_bytes",
        lambda *_a, **_kw: PdfMlOutcome("ok", 0.99, "high", None, "pdf_ember2024_v1", 0.88),
    )
    res_high = PdfPipeline()._pdf_ml(ctx)
    assert [i.rule_id for i in res_high] == ["PDF_ML_HIGH"]
    assert res_high[0].severity == Severity.HIGH
    assert res_high[0].weight == 35

    # SUSPICIOUS -> PDF_ML_SUSPICIOUS (MEDIUM, weight=20)
    monkeypatch.setattr(
        "malaz.pipelines.pdf_pipeline.score_pdf_bytes",
        lambda *_a, **_kw: PdfMlOutcome("ok", 0.89, "medium", None, "pdf_ember2024_v1", 0.88),
    )
    res_med = PdfPipeline()._pdf_ml(ctx)
    assert [i.rule_id for i in res_med] == ["PDF_ML_SUSPICIOUS"]
    assert res_med[0].severity == Severity.MEDIUM
    assert res_med[0].weight == 20

    # Clean -> []
    monkeypatch.setattr(
        "malaz.pipelines.pdf_pipeline.score_pdf_bytes",
        lambda *_a, **_kw: PdfMlOutcome("ok", 0.12, "clean", None, "pdf_ember2024_v1", None),
    )
    assert PdfPipeline()._pdf_ml(ctx) == []

    # Spec 023 Paket C scoring truth table
    av_clean_2 = [
        Indicator("AV_CLEAN", "Defender clean", severity=Severity.INFO, weight=0),
        Indicator("CLAMAV_CLEAN", "ClamAV clean", severity=Severity.INFO, weight=0),
    ]
    lure = Indicator(
        "PDF_LURE_IMAGE_LINK",
        "Textloses Bild-PDF mit externem Link",
        severity=Severity.MEDIUM,
        category=CAT_CONTENT,
        weight=25,
    )

    # PDF_ML_HIGH alone -> 35 YELLOW / 27 YELLOW with 2x AV_CLEAN (never solo RED, never drops to GREEN)
    assert compute_score(res_high).score == 35
    assert compute_score(res_high).risk_level == RiskLevel.YELLOW
    assert compute_score(res_high + av_clean_2).score == 27
    assert compute_score(res_high + av_clean_2).risk_level == RiskLevel.YELLOW

    # PDF_ML_HIGH (35) + PDF_LURE_IMAGE_LINK (25) -> 60 RED / 52 RED with 2x AV_CLEAN
    assert compute_score([*res_high, lure]).score == 60
    assert compute_score([*res_high, lure]).risk_level == RiskLevel.RED
    assert compute_score([*res_high, lure, *av_clean_2]).score == 52
    assert compute_score([*res_high, lure, *av_clean_2]).risk_level == RiskLevel.RED

    # PDF_ML_SUSPICIOUS (20) + PDF_LURE_IMAGE_LINK (25) -> 45 YELLOW / 37 YELLOW (never escalates to RED)
    assert compute_score([*res_med, lure]).score == 45
    assert compute_score([*res_med, lure]).risk_level == RiskLevel.YELLOW
    assert compute_score([*res_med, lure, *av_clean_2]).score == 37
    assert compute_score([*res_med, lure, *av_clean_2]).risk_level == RiskLevel.YELLOW

    # PDF_ML runs independently of _open_pdf (even on user-password-encrypted PDFs!)
    monkeypatch.setattr(
        "malaz.pipelines.pdf_pipeline.score_pdf_bytes",
        lambda *_a, **_kw: PdfMlOutcome("ok", 0.99, "high", None, "pdf_ember2024_v1", 0.88),
    )
    enc_pdf = _make_pdf_bytes(encrypt_user_pw="secret123")
    ctx_enc = AnalysisContext(
        path=tmp_path / "enc.pdf", data=enc_pdf, detected_type="pdf", size=len(enc_pdf)
    )
    all_ids = {i.rule_id for i in PdfPipeline().analyze(ctx_enc)}
    assert "PDF_ML_HIGH" in all_ids
    assert "PDF_LURE_IMAGE_LINK" not in all_ids  # Encrypted -> lure NEVER fires!


def test_pdf_lure_image_link_positive_and_evasion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #68 target: PDF_LURE_IMAGE_LINK positive, dummy-/Font evasion & anti-FP guards."""
    monkeypatch.setattr(config, "PDF_ML_ENABLED", False)
    pipe = PdfPipeline()

    def _rule_ids(pdf_bytes: bytes) -> set[str]:
        ctx = AnalysisContext(
            path=tmp_path / "probe.pdf",
            data=pdf_bytes,
            detected_type="pdf",
            size=len(pdf_bytes),
        )
        return {i.rule_id for i in pipe.analyze(ctx)}

    # 1. Positive: 1-page large image (400x400 >= 40_000) + external link + 0 text ops
    lure_1p = _make_pdf_bytes(num_pages=1, image_size=(400, 400), uri="https://phish.example/doc")
    assert "PDF_LURE_IMAGE_LINK" in _rule_ids(lure_1p)

    # 2. Positive: 2-page lure PDF
    lure_2p = _make_pdf_bytes(num_pages=2, image_size=(300, 200), uri="https://phish.example/doc")
    assert "PDF_LURE_IMAGE_LINK" in _rule_ids(lure_2p)

    # 3. Positive: Dummy-/Font evasion (unused /Font in /Resources, still 0 text ops)
    lure_dummy_font = _make_pdf_bytes(
        num_pages=1,
        image_size=(400, 400),
        uri="https://phish.example/doc",
        add_dummy_font=True,
    )
    assert "PDF_LURE_IMAGE_LINK" in _rule_ids(lure_dummy_font)

    # 4. Positive: Inline image (BI ... ID ... EI) without /Image XObject
    lure_inline = _make_pdf_bytes(
        num_pages=1,
        image_size=None,
        content_stream=b"q 400 0 0 400 50 200 cm BI /W 2 /H 2 /CS /G /BPC 8 ID \x00\xff\xff\x00 EI Q",
        uri="https://phish.example/doc",
    )
    assert "PDF_LURE_IMAGE_LINK" in _rule_ids(lure_inline)

    # 5. Mutual exclusivity with PDF_FULLPAGE_PHISHING_LINK (suspicious IP-literal full-page link)
    fullpage_ip = _make_pdf_bytes(
        num_pages=1,
        image_size=(400, 400),
        uri="http://198.51.100.77/login",
        annot_rect=[0, 0, 600, 780],
    )
    fp_ids = _rule_ids(fullpage_ip)
    assert "PDF_FULLPAGE_PHISHING_LINK" in fp_ids
    assert "PDF_LURE_IMAGE_LINK" not in fp_ids

    # 6. Anti-FP: rendered text invoice (even with large image + external link) -> NO fire
    text_invoice = _make_pdf_bytes(
        num_pages=1,
        image_size=(400, 400),
        content_stream=b"q 400 0 0 400 50 200 cm /Im1 Do Q BT /F1 12 Tf (Invoice #42) Tj ET",
        uri="https://vendor.example/pay",
    )
    assert "PDF_LURE_IMAGE_LINK" not in _rule_ids(text_invoice)

    # 7. Anti-FP: LaTeX/ReportLab /Form XObject with text operators -> NO fire
    latex_form = _make_pdf_bytes(
        num_pages=1,
        image_size=(400, 400),
        content_stream=b"q /Im1 Do /Fm1 Do Q",
        form_stream=b"BT /F1 10 Tf (LaTeX pdfpages text) Tj ET",
        uri="https://arxiv.example/abs/1234",
    )
    assert "PDF_LURE_IMAGE_LINK" not in _rule_ids(latex_form)

    # 8. Anti-FP: Outlined-font vector flyer (no image) & 1x1 tracking pixel (< 40_000) -> NO fire
    vector_flyer = _make_pdf_bytes(
        num_pages=1,
        image_size=None,
        content_stream=b"q 0 0 m 100 100 l S Q",
        uri="https://flyer.example/info",
    )
    assert "PDF_LURE_IMAGE_LINK" not in _rule_ids(vector_flyer)

    tiny_pixel = _make_pdf_bytes(
        num_pages=1,
        image_size=(10, 10),  # 100 px < 40_000
        uri="https://tracker.example/open",
    )
    assert "PDF_LURE_IMAGE_LINK" not in _rule_ids(tiny_pixel)

    # 9. Anti-FP: Scanned invoice/fax without external link -> NO fire
    scanned_fax = _make_pdf_bytes(num_pages=1, image_size=(800, 1000), uri=None)
    assert "PDF_LURE_IMAGE_LINK" not in _rule_ids(scanned_fax)

    # 10. Anti-FP: Namespace-only URI (w3.org) or > 2 pages -> NO fire
    ns_only = _make_pdf_bytes(
        num_pages=1, image_size=(400, 400), uri="http://www.w3.org/1999/xhtml"
    )
    assert "PDF_LURE_IMAGE_LINK" not in _rule_ids(ns_only)

    three_pages = _make_pdf_bytes(
        num_pages=3, image_size=(400, 400), uri="https://catalog.example/more"
    )
    assert "PDF_LURE_IMAGE_LINK" not in _rule_ids(three_pages)


def test_pdf_inline_image_linear_time_and_compact_delimiter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """has_pdf_inline_image must be strictly O(N) and detect compact ]ID syntax."""
    from malaz.pipelines.pdf_streams import has_pdf_inline_image

    monkeypatch.setattr(config, "PDF_ML_ENABLED", False)

    # Adversarial streams that would be O(N^2) under naive BI->EI re-scanning
    bomb_ei_first = b"EI " + b" BI ID " * 35_000
    t0 = time.monotonic()
    assert has_pdf_inline_image(bomb_ei_first) is False
    assert (time.monotonic() - t0) < 0.5

    bomb_bi_many = b" BI" * 80_000 + b" EI"
    t1 = time.monotonic()
    assert has_pdf_inline_image(bomb_bi_many) is False
    assert (time.monotonic() - t1) < 0.5

    # Valid compact inline image where ID directly follows ']' delimiter
    compact_stream = b"q 200 0 0 200 0 0 cm BI/W 200/H 200/CS/G/BPC 8/F[/Fl]ID \x00\x01 EI Q"
    assert has_pdf_inline_image(compact_stream) is True
    compact_pdf = _make_pdf_bytes(
        num_pages=1,
        image_size=None,
        content_stream=compact_stream,
        uri="https://lure-compact.example/login",
    )
    ctx = AnalysisContext(
        path=Path("compact_inline.pdf"),
        size=len(compact_pdf),
        data=compact_pdf,
        detected_type="pdf",
    )
    inds = PdfPipeline().analyze(ctx)
    assert "PDF_LURE_IMAGE_LINK" in {i.rule_id for i in inds}


def test_ember_large_single_string_deadline_and_chunk_boundary_parity() -> None:
    """64 MiB single printable string respects deadline; >512 KiB chunk boundaries are exact."""
    from malaz.core.ember_common_features import _raw_strings

    # 64 MiB single-string bomb with ':' triggers IPv6/MAC regexes; must abort at deadline
    bomb = b"http://a" * (8 * 1024 * 1024)
    t0 = time.monotonic()
    vec, skip = extract_ember_non_pe_features(
        bomb, max_bytes=64 * 1024 * 1024, deadline=t0 + 0.5
    )
    elapsed = time.monotonic() - t0
    assert vec is None
    assert skip is not None and skip.code == "deadline"
    assert elapsed < 2.0, f"64 MiB single-string bomb overshot 0.5s deadline: {elapsed:.2f}s"

    # Chunk-straddling patterns at 512 KiB boundary + artificial left-boundary trap
    step = 524_288
    straddle = (
        b"a" * (step - 5)
        + b" 192.168.1.10 http://evil.example/a 00:11:22:33:44:55 Invoke-Expression Click "
        + b"z" * 1000
    )
    raw, skip2 = _raw_strings(straddle)
    assert skip2 is None and raw is not None
    sc = raw["string_counts"]
    assert sc.get("ipv4_addr") == 1
    assert sc.get("url") == 1
    assert sc.get("mac_addr") == 1
    assert sc.get("Invoke-Expression") == 1
    assert sc.get(".click(") == 1

    # Non-word-boundary at exact chunk boundary must NOT create a false match
    trap = b"a" * step + b"192.168.1.10 " + b"z" * 1000
    raw_trap, skip3 = _raw_strings(trap)
    assert skip3 is None and raw_trap is not None
    assert "ipv4_addr" not in raw_trap["string_counts"]
