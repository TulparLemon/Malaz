"""Tests for DET-009a (Spec 029): Decompressed /FlateDecode PDF-ML."""

from __future__ import annotations

import hashlib
import io
import json
import math
import time
import zipfile
import zlib
from pathlib import Path

import numpy as np

from malaz.core.pdf_decomp_ml import (
    PDF_DECOMP_ML_FEATURE_DIM,
    PDF_DECOMP_ML_SCHEMA_VERSION,
    clear_pdf_decomp_ml_cache,
    score_pdf_decomp_features,
)
from malaz.core.scoring import compute_score
from malaz.lab.pdf_decomp_ml_extract import (
    AIRGAP_PDF_DECOMP_REQUIRED_MEMBERS,
    extract_pdf_decomp_features_corpus,
)
from malaz.models import CAT_STRUCTURE, Indicator, RiskLevel, Severity
from malaz.pipelines.pdf_decomp_ml_features import extract_pdf_decomp_features


def _make_flate_pdf(
    *,
    content_bytes: bytes = b"BT /F1 12 Tf (Hello) Tj ET",
    extra_obj: bytes = b"",
    uri: bytes | None = None,
    js: bytes | None = None,
    encrypt: bool = False,
) -> bytes:
    """Build a compact valid PDF with FlateDecode content stream."""
    compressed = zlib.compress(content_bytes)
    objs: list[bytes] = []
    open_action = b" /OpenAction 6 0 R" if js is not None else b""
    objs.append(f"<< /Type /Catalog /Pages 2 0 R{open_action.decode()} >>".encode("ascii"))
    objs.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    annots = b" /Annots [5 0 R]" if uri is not None else b""
    objs.append(
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 << /Type /Font "
        b"/Subtype /Type1 /BaseFont /Helvetica >> >> >>"
        + annots
        + b" >>"
    )
    objs.append(
        f"<< /Filter /FlateDecode /Length {len(compressed)} >>\nstream\n".encode("ascii")
        + compressed
        + b"\nendstream"
    )
    if uri is not None:
        objs.append(
            b"<< /Type /Annot /Subtype /Link /Rect [0 0 612 792] "
            b"/A << /S /URI /URI (" + uri + b") >> >>"
        )
    if js is not None:
        if uri is None:
            objs.append(b"<< >>")
        objs.append(b"<< /S /JavaScript /JS (" + js + b") >>")
    if extra_obj:
        objs.append(extra_obj)

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for i, body in enumerate(objs, 1):
        offsets.append(buf.tell())
        buf.write(f"{i} 0 obj\n".encode("ascii"))
        buf.write(body)
        buf.write(b"\nendobj\n")
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    trailer = f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R"
    if encrypt:
        trailer += (
            " /Encrypt << /Filter /Standard /V 1 /R 2 "
            "/O (0123456789abcdef0123456789abcdef) "
            "/U (0123456789abcdef0123456789abcdef) /P -4 >>"
        )
    trailer += f" >>\nstartxref\n{xref_pos}\n%%EOF\n"
    buf.write(trailer.encode("ascii"))
    return buf.getvalue()


def _write_dummy_model(path: Path, *, t_med: float = 0.4, t_high: float = 0.8) -> str:
    """Create a tiny valid 1-tree pure-NumPy GBDT .npz splitting on dim 22 (uri_total)."""
    meta = {
        "schema_version": PDF_DECOMP_ML_SCHEMA_VERSION,
        "feature_dim": PDF_DECOMP_ML_FEATURE_DIM,
        "model_version": "test_pdf_decomp_v1",
        "n_trees": 1,
        "total_nodes": 3,
        "max_depth": 1,
    }
    meta_bytes = np.frombuffer(json.dumps(meta, sort_keys=True).encode("utf-8"), dtype=np.uint8)
    np.savez_compressed(
        path,
        tree_offsets=np.array([0], dtype=np.int32),
        split_feature=np.array([22, 0, 0], dtype=np.uint16),
        threshold=np.array([0.5, 0.0, 0.0], dtype=np.float64),
        left_child=np.array([1, -1, -1], dtype=np.int32),
        right_child=np.array([2, -1, -1], dtype=np.int32),
        leaf_value=np.array([0.0, -3.0, 3.0], dtype=np.float64),
        default_left=np.array([1, 0, 0], dtype=np.uint8),
        base_score=np.array([0.0], dtype=np.float64),
        thresholds=np.array([t_med, t_high], dtype=np.float64),
        meta_json=meta_bytes,
    )
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_extract_flatedecode_uri_js_and_layout() -> None:
    pdf_bytes = _make_flate_pdf(
        content_bytes=(
            b"1 1 1 rg BT /F1 12 Tf 3 Tr (hidden) Tj ET "
            b"https://bit.ly/evil123 http://1.2.3.4/payload"
        ),
        uri=b"https://xn--phish-9qa.cfd/login",
        js=b"eval(unescape('abc')); app.launchURL('http://1.2.3.4/x');",
    )
    vec, skip = extract_pdf_decomp_features(pdf_bytes)
    assert skip is None
    assert vec.shape == (PDF_DECOMP_ML_FEATURE_DIM,)
    assert vec.dtype == np.float32
    assert bool(np.all(np.isfinite(vec)))
    assert vec[1] >= math.log1p(1.0)  # /FlateDecode
    assert vec[16] > 0.0  # total_decomp_bytes
    assert vec[22] >= math.log1p(3.0)  # uri_total (annot + 2 stream URIs)
    assert vec[25] >= math.log1p(1.0)  # uri_ip_literal
    assert vec[26] >= math.log1p(1.0)  # uri_shortener (bit.ly)
    assert vec[27] >= math.log1p(1.0)  # uri_punycode (xn--)
    assert vec[28] >= math.log1p(1.0)  # uri_risky_tld (.cfd)
    assert vec[35] >= math.log1p(1.0)  # act_js
    assert vec[37] == 1.0  # has_text_ops
    assert vec[41] == 1.0  # has_invisible_text_tr3
    assert vec[42] == 1.0  # has_color_on_color
    assert vec[43] >= 0.99  # full-page link rect ratio
    assert vec[52] >= math.log1p(1.0)  # eval
    assert vec[53] >= math.log1p(1.0)  # unescape
    assert vec[55] >= math.log1p(1.0)  # launchURL


def test_extract_tri_state_nan_on_encrypted_and_invalid() -> None:
    enc_bytes = _make_flate_pdf(encrypt=True)
    vec, skip = extract_pdf_decomp_features(enc_bytes)
    assert skip in ("encrypted", "parse_error")
    assert bool(np.all(np.isnan(vec[0:44])))
    assert bool(np.all(np.isnan(vec[48:64])))

    empty_vec, empty_skip = extract_pdf_decomp_features(b"")
    assert empty_skip == "empty"
    assert bool(np.all(np.isnan(empty_vec)))

    dl_vec, dl_skip = extract_pdf_decomp_features(
        _make_flate_pdf(), deadline=time.monotonic() - 1.0
    )
    assert dl_skip == "deadline"
    assert bool(np.all(np.isnan(dl_vec)))


def test_score_accepts_nan_and_rejects_inf(tmp_path: Path) -> None:
    clear_pdf_decomp_ml_cache()
    model_path = tmp_path / "pdf_decomp_ml_v1.npz"
    pin = _write_dummy_model(model_path)

    nan_vec = np.full(PDF_DECOMP_ML_FEATURE_DIM, np.nan, dtype=np.float32)
    out_nan = score_pdf_decomp_features(
        nan_vec, model_path=model_path, expected_sha256=pin, rules_root=tmp_path
    )
    assert out_nan.status == "ok"
    assert out_nan.band == "clean"

    inf_vec = np.zeros(PDF_DECOMP_ML_FEATURE_DIM, dtype=np.float32)
    inf_vec[0] = np.inf
    out_inf = score_pdf_decomp_features(
        inf_vec, model_path=model_path, expected_sha256=pin, rules_root=tmp_path
    )
    assert out_inf.status == "skipped"
    assert out_inf.skip_reason == "invalid_inf"

    high_vec = np.zeros(PDF_DECOMP_ML_FEATURE_DIM, dtype=np.float32)
    high_vec[22] = 2.0
    out_high = score_pdf_decomp_features(
        high_vec, model_path=model_path, expected_sha256=pin, rules_root=tmp_path
    )
    assert out_high.status == "ok"
    assert out_high.band == "high"
    clear_pdf_decomp_ml_cache()


def _ind(rid: str, weight: int) -> Indicator:
    return Indicator(
        source="pdf",
        category=CAT_STRUCTURE,
        rule_id=rid,
        title=rid,
        detail="",
        severity=Severity.MEDIUM,
        weight=weight,
    )


def test_single_source_multi_ml_cap_spec_029() -> None:
    b1 = compute_score([
        _ind("PDF_ML_HIGH", 35),
        _ind("PDF_STRUCT_ML_HIGH", 25),
        _ind("PDF_DECOMP_ML_HIGH", 25),
    ])
    assert b1.score == 35
    assert b1.risk_level == RiskLevel.YELLOW

    b2 = compute_score([
        _ind("PDF_ML_HIGH", 35),
        _ind("PDF_STRUCT_ML_HIGH", 25),
        _ind("PDF_DECOMP_ML_SUSPICIOUS", 15),
    ])
    assert b2.score == 35
    assert b2.risk_level == RiskLevel.YELLOW

    b3 = compute_score([
        _ind("PDF_ML_SUSPICIOUS", 20),
        _ind("PDF_STRUCT_ML_SUSPICIOUS", 15),
        _ind("PDF_DECOMP_ML_SUSPICIOUS", 15),
    ])
    assert b3.score == 35
    assert b3.risk_level == RiskLevel.YELLOW

    b4 = compute_score([
        _ind("PDF_DECOMP_ML_HIGH", 35),
        _ind("PDF_JS_SUSPICIOUS", 15),
    ])
    assert b4.score == 50
    assert b4.risk_level == RiskLevel.RED


def test_airgap_extractor_schema_and_split_gate(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    mal_dir = corpus / "malicious"
    mal_dir.mkdir(parents=True)
    pdf_ok = _make_flate_pdf(uri=b"https://example.top/a")
    pdf_test = _make_flate_pdf(uri=b"https://example.xyz/b")
    (mal_dir / "dev_sample.pdf").write_bytes(pdf_ok)
    (mal_dir / "test_sample.pdf").write_bytes(pdf_test)

    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "filename": "dev_sample.pdf",
                        "label": "malicious",
                        "split": "dev",
                        "family": "phish",
                        "sha256": hashlib.sha256(pdf_ok).hexdigest(),
                    },
                    {
                        "filename": "test_sample.pdf",
                        "label": "malicious",
                        "split": "test",
                        "family": "phish",
                        "sha256": hashlib.sha256(pdf_test).hexdigest(),
                    },
                    {
                        "filename": "clean.pdf",
                        "label": "benign",
                        "split": "dev",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    out_npz = tmp_path / "out_pdf_decomp.npz"
    summary = extract_pdf_decomp_features_corpus(corpus, manifest, out_npz)
    assert summary.extracted_count == 1
    assert summary.skipped_test_or_benign == 2

    with zipfile.ZipFile(out_npz, "r") as zf:
        assert set(zf.namelist()) == AIRGAP_PDF_DECOMP_REQUIRED_MEMBERS
        assert zf.comment == b""
    with np.load(out_npz, allow_pickle=False) as d:
        assert d["X"].shape == (1, PDF_DECOMP_ML_FEATURE_DIM)
        assert d["X"].dtype == np.float32
        assert d["y"].tolist() == [1]
        assert d["schema_version"].tolist() == [1]


def test_bundled_model_loads_matches_pin() -> None:
    clear_pdf_decomp_ml_cache()
    clean_pdf = _make_flate_pdf(content_bytes=b"BT /F1 12 Tf (Invoice 2026) Tj ET")
    vec, skip = extract_pdf_decomp_features(clean_pdf)
    assert skip is None
    out = score_pdf_decomp_features(vec)
    assert out.status == "ok"
    assert out.band == "clean"
    assert out.model_version == "pdf_decomp_ml_v1"


def test_pdf_pipeline_emits_skipped_and_caps_multi_ml(monkeypatch) -> None:
    from malaz import config
    from malaz.core import magic
    from malaz.core.pdf_decomp_ml import PdfDecompMlOutcome
    from malaz.models import AnalysisContext
    from malaz.pipelines import pdf_pipeline as pp_mod

    monkeypatch.setattr(config, "PDF_DECOMP_ML_ENABLED", True)
    monkeypatch.setattr(config, "PDF_ML_ENABLED", False)
    monkeypatch.setattr(config, "PDF_STRUCT_ML_ENABLED", False)
    pdf_ok = _make_flate_pdf(content_bytes=b"BT /F1 12 Tf (Hello) Tj ET")

    # 1. Incomplete extraction MUST emit PDF_DECOMP_ML_SKIPPED
    monkeypatch.setattr(
        pp_mod,
        "extract_pdf_decomp_features",
        lambda *a, **kw: (np.full(PDF_DECOMP_ML_FEATURE_DIM, np.nan, dtype=np.float32), "max_streams"),
    )
    monkeypatch.setattr(
        pp_mod,
        "score_pdf_decomp_features",
        lambda *a, **kw: PdfDecompMlOutcome("ok", 0.1, "clean", None, "pdf_decomp_ml_v1"),
    )
    ctx = AnalysisContext(
        path=Path("sample.pdf"), data=pdf_ok, size=len(pdf_ok), detected_type=magic.detect(pdf_ok)
    )
    inds = pp_mod.PdfPipeline().analyze(ctx)
    assert any(i.rule_id == "PDF_DECOMP_ML_SKIPPED" for i in inds)

    # 2. Encrypted PDF MUST emit PDF_DECOMP_ML_SKIPPED without crashing
    enc = _make_flate_pdf(encrypt=True)
    ctx_enc = AnalysisContext(
        path=Path("enc.pdf"), data=enc, size=len(enc), detected_type=magic.detect(enc)
    )
    inds_enc = pp_mod.PdfPipeline().analyze(ctx_enc)
    assert any(i.rule_id == "PDF_DECOMP_ML_SKIPPED" for i in inds_enc)

    # 3. High decomp ML + existing prior ML weight 35 -> weight capped to 0 (<= 35 total)
    monkeypatch.setattr(
        pp_mod,
        "extract_pdf_decomp_features",
        lambda *a, **kw: (np.zeros(PDF_DECOMP_ML_FEATURE_DIM, dtype=np.float32), None),
    )
    monkeypatch.setattr(
        pp_mod,
        "score_pdf_decomp_features",
        lambda *a, **kw: PdfDecompMlOutcome("ok", 0.99, "high", None, "pdf_decomp_ml_v1", 0.96),
    )
    capped = pp_mod.PdfPipeline()._pdf_decomp_ml(ctx, pdf=None, prior_ml_weight=35)
    high_inds = [i for i in capped if i.rule_id == "PDF_DECOMP_ML_HIGH"]
    assert len(high_inds) == 1
    assert high_inds[0].weight == 0


def test_limit_guards_set_skip_reason_and_nan(monkeypatch) -> None:
    from malaz.pipelines import pdf_decomp_ml_features as fmod

    pdf_bytes = _make_flate_pdf(
        content_bytes=b"BT /F1 12 Tf (Hello) Tj ET",
        uri=b"https://example.top/a",
    )
    # MAX_OBJECTS = 1 -> Block A & B MUST be NaN and skip_reason == 'max_objects'
    monkeypatch.setattr(fmod, "MAX_OBJECTS", 1)
    vec_obj, skip_obj = fmod.extract_pdf_decomp_features(pdf_bytes)
    assert skip_obj == "max_objects"
    assert bool(np.all(np.isnan(vec_obj[0:16])))
    assert bool(np.all(np.isnan(vec_obj[16:36])))

    # MAX_PAGES = 0 -> Block C MUST be NaN and skip_reason == 'max_pages'
    monkeypatch.setattr(fmod, "MAX_OBJECTS", 10_000)
    monkeypatch.setattr(fmod, "MAX_PAGES", 0)
    vec_pg, skip_pg = fmod.extract_pdf_decomp_features(pdf_bytes)
    assert skip_pg == "max_pages"
    assert bool(np.all(np.isnan(vec_pg[36:44])))
    assert math.isnan(float(vec_pg[47]))

    # MAX_STREAMS = 0 -> Block B MUST be NaN and skip_reason == 'max_streams'
    monkeypatch.setattr(fmod, "MAX_PAGES", 500)
    monkeypatch.setattr(fmod, "MAX_STREAMS", 0)
    vec_st, skip_st = fmod.extract_pdf_decomp_features(pdf_bytes)
    assert skip_st == "max_streams"
    assert bool(np.all(np.isnan(vec_st[16:36])))


def test_airgap_extractor_rejects_traversal_and_sha_mismatch(tmp_path: Path) -> None:
    import pytest

    corpus = tmp_path / "corpus"
    mal_dir = corpus / "malicious"
    mal_dir.mkdir(parents=True)
    pdf_ok = _make_flate_pdf()
    (mal_dir / "dev.pdf").write_bytes(pdf_ok)

    # Path traversal entry is skipped safely
    mf_trav = tmp_path / "mf_trav.json"
    mf_trav.write_text(
        json.dumps({"files": [{"name": "../evil.pdf", "label": "malicious", "split": "dev"}]}),
        encoding="utf-8",
    )
    out1 = tmp_path / "out1.npz"
    res = extract_pdf_decomp_features_corpus(corpus, mf_trav, out1)
    assert res.extracted_count == 0
    assert res.skipped_missing_or_oversize == 1

    # SHA mismatch fails closed
    mf_bad = tmp_path / "mf_bad.json"
    mf_bad.write_text(
        json.dumps(
            {
                "files": [
                    {
                        "name": "dev.pdf",
                        "label": "malicious",
                        "split": "dev",
                        "sha256": "0" * 64,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="SHA-256"):
        extract_pdf_decomp_features_corpus(corpus, mf_bad, tmp_path / "out2.npz")


def test_block_b_uri_cap_block_c_bomb_and_neginf(monkeypatch) -> None:
    from malaz.pipelines import pdf_decomp_ml_features as fmod

    # -inf rejected just like +inf
    clear_pdf_decomp_ml_cache()
    neg_inf = np.zeros(PDF_DECOMP_ML_FEATURE_DIM, dtype=np.float32)
    neg_inf[5] = -np.inf
    out_neg = score_pdf_decomp_features(neg_inf)
    assert out_neg.status == "skipped"
    assert out_neg.skip_reason == "invalid_inf"

    # Stream > 512_000 B sets skip_reason='max_uri_scan_bytes' and NaN in Block B
    import random
    big_pdf = _make_flate_pdf(content_bytes=b"BT /F1 12 Tf (A) Tj ET " + random.Random(0).randbytes(520_000))
    vec_big, skip_big = fmod.extract_pdf_decomp_features(big_pdf)
    assert skip_big == "max_uri_scan_bytes"
    assert bool(np.all(np.isnan(vec_big[16:36])))

    # Block C warn_is_bomb(warn) triggers even when payload is NOT None
    small_pdf = _make_flate_pdf(content_bytes=b"BT /F1 12 Tf (ok) Tj ET")
    orig_read = fmod.read_stream_bounded
    calls = {"n": 0}

    def _fake_read(stream, pikepdf, *, max_stream_bytes=None):
        calls["n"] += 1
        if calls["n"] >= 2:
            return b"BT (trunc) Tj ET", "entpackter Stream > Limit (Dekompressionsbombe-Verdacht)"
        return orig_read(stream, pikepdf, max_stream_bytes=max_stream_bytes)

    monkeypatch.setattr(fmod, "read_stream_bounded", _fake_read)
    vec_c, skip_c = fmod.extract_pdf_decomp_features(small_pdf)
    assert skip_c == "stream_bomb"
    assert bool(np.all(np.isnan(vec_c[36:44])))
