"""Tests for Offline PE-ML feature extraction, Pure-NumPy inference, and PePipeline (Spec 021b)."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import time
import zipfile
from pathlib import Path

import numpy as np
import pytest

from malaz import config
from malaz.core import pe_ml, pe_ml_features
from malaz.core.pe_ml import (
    PE_ML_MODEL_MAX_BYTES,
    PE_ML_SCHEMA_VERSION,
    PeMlModel,
    PeMlModelError,
    clear_pe_ml_model_cache,
    load_pe_ml_model,
)
from malaz.core.pe_ml_features import (
    _EMBER_DATA_DIR_NAMES,
    _EMBER_MASKED_WARNING_INDICES,
    _EMBER_PEFILE_WARNINGS,
    PE_ML_FEATURE_DIM,
    extract_pe_ml_features,
    feature_hash_pairs,
    feature_hash_strings,
    murmurhash3_x86_32,
    process_raw_datadirectories,
    process_raw_pefilewarnings,
)
from malaz.core.scoring import compute_score
from malaz.core.unchecked import is_unchecked_rule
from malaz.models import (
    _INCOMPLETE_RULES,
    AnalysisContext,
    Indicator,
    RiskLevel,
    Severity,
)
from malaz.pipelines.pe_pipeline import PePipeline


def _make_minimal_pe(
    *,
    num_sections: int = 1,
    security_va: int = 0,
    security_size: int = 0,
    import_va: int = 0,
    import_size: int = 0,
    basereloc_va: int = 0,
    basereloc_size: int = 0,
    extra_tail: bytes = b"",
) -> bytes:
    """Build a minimal valid PE32 binary in memory for deterministic unit/DoS tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    # COFF header (20 bytes): Machine=0x014c (i386), NumberOfSections, TimeDateStamp, ..., OptHdrSize=224
    coff = struct.pack(
        "<HHIIIHH",
        0x014C,
        num_sections,
        1_700_000_000,
        0,
        0,
        224,
        0x0102,
    )
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x010B)  # PE32
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", opt, 56, 0x4000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)  # Subsystem CUI
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes
    # Data directories start at offset 96 in PE32 Optional Header
    struct.pack_into("<II", opt, 96 + 1 * 8, import_va, import_size)
    struct.pack_into("<II", opt, 96 + 4 * 8, security_va, security_size)
    struct.pack_into("<II", opt, 96 + 5 * 8, basereloc_va, basereloc_size)

    # One .text section header (40 bytes)
    sec = bytearray(40)
    sec[0:5] = b".text"
    struct.pack_into("<IIII", sec, 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", sec, 36, 0x60000020)

    hdr = bytes(dos) + pe_sig + coff + bytes(opt) + bytes(sec)
    if len(hdr) < 0x200:
        hdr += b"\x00" * (0x200 - len(hdr))
    body = b"\x90" * 0x200
    return hdr + body + extra_tail


def _write_synthetic_npz(
    path: Path,
    *,
    left_child: list[int],
    right_child: list[int],
    split_feature: list[int],
    threshold: list[float],
    leaf_value: list[float],
    default_left: list[int],
    tree_offsets: list[int],
    base_score: float = 0.0,
    t_med: float = 0.70,
    t_high: float = 0.90,
    meta_override: dict | None = None,
) -> str:
    meta = {
        "schema_version": PE_ML_SCHEMA_VERSION,
        "feature_dim": PE_ML_FEATURE_DIM,
        "n_trees": len(tree_offsets),
        "max_depth": 4,
        "model_version": "test_v1",
        "ember_commit": "test",
        "calibration_summary": {},
    }
    if meta_override:
        meta.update(meta_override)
    meta_bytes = np.frombuffer(json.dumps(meta).encode("utf-8"), dtype=np.uint8)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        path,
        left_child=np.asarray(left_child, dtype=np.int32),
        right_child=np.asarray(right_child, dtype=np.int32),
        split_feature=np.asarray(split_feature, dtype=np.uint16),
        threshold=np.asarray(threshold, dtype=np.float64),
        leaf_value=np.asarray(leaf_value, dtype=np.float64),
        default_left=np.asarray(default_left, dtype=np.uint8),
        tree_offsets=np.asarray(tree_offsets, dtype=np.int32),
        base_score=np.asarray([base_score], dtype=np.float64),
        thresholds=np.asarray([t_med, t_high], dtype=np.float64),
        meta_json=meta_bytes,
    )
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_constant_model(prob: float, *, t_med: float = 0.70, t_high: float = 0.90) -> PeMlModel:
    """Create a 1-node tree model returning an exact probability."""
    logit = float(np.log(prob / (1.0 - prob)))
    return PeMlModel(
        left_child=np.asarray([-1], dtype=np.int32),
        right_child=np.asarray([-1], dtype=np.int32),
        split_feature=np.asarray([0], dtype=np.uint16),
        threshold=np.asarray([0.0], dtype=np.float64),
        leaf_value=np.asarray([logit], dtype=np.float64),
        default_left=np.asarray([0], dtype=np.uint8),
        tree_offsets=np.asarray([0], dtype=np.int32),
        base_score=0.0,
        t_med=t_med,
        t_high=t_high,
        max_depth=0,
        meta={"schema_version": 1, "feature_dim": PE_ML_FEATURE_DIM},
        sha256="0" * 64,
    )


# --------------------------------------------------------------------------- #
# Paket A: Feature extractor, hashing, anti-leakage & DoS guards
# --------------------------------------------------------------------------- #


def test_murmurhash3_and_feature_hasher_int32_min(monkeypatch: pytest.MonkeyPatch) -> None:
    # Deterministic known MurmurHash3_x86_32 values (seed=0)
    assert murmurhash3_x86_32(b"", 0) == 0
    assert isinstance(murmurhash3_x86_32(b"kernel32.dll:CreateFileW", 0), int)
    assert -2147483648 <= murmurhash3_x86_32(b"test", 0) <= 2147483647

    # Exact sklearn _hashing_fast.pyx INT32_MIN rule: h=-2147483648 -> h=2147483647-(nf-1) (positive -> +1.0)
    monkeypatch.setattr(pe_ml_features, "murmurhash3_x86_32", lambda _b, _s=0: -2147483648)
    for nf in (10, 32, 50, 128):
        expected_idx = (2147483647 - (nf - 1)) % nf
        vec_str = feature_hash_strings(["boom"], nf, alternate_sign=True)
        assert vec_str[expected_idx] == 1.0
        assert float(np.sum(np.abs(vec_str))) == 1.0
        vec_pair = feature_hash_pairs([("boom", 3.5)], nf, alternate_sign=True)
        assert vec_pair[expected_idx] == 3.5


def test_pe_ml_feature_dim_and_security_dir_excluded() -> None:
    assert PE_ML_FEATURE_DIM == 2_558
    assert "SECURITY" not in _EMBER_DATA_DIR_NAMES
    assert len(_EMBER_DATA_DIR_NAMES) == 15

    # DataDirectories vector must be strictly 32 dims and ignore SECURITY completely
    dd_with_sec = [
        {"has_relocs": 1, "has_dynamic_relocs": 0},
        {"name": "EXPORT", "size": 100, "virtual_address": 4096},
        {"name": "SECURITY", "size": 99999, "virtual_address": 88888},
        {"name": "RESERVED", "size": 0, "virtual_address": 0},
    ]
    dd_without_sec = [
        {"has_relocs": 1, "has_dynamic_relocs": 0},
        {"name": "EXPORT", "size": 100, "virtual_address": 4096},
        {"name": "RESERVED", "size": 0, "virtual_address": 0},
    ]
    v1 = process_raw_datadirectories(dd_with_sec)
    v2 = process_raw_datadirectories(dd_without_sec)
    assert v1.shape == (32,)
    assert np.array_equal(v1, v2)

    # Full extraction on a minimal PE must yield exactly 2,558 float32 features,
    # and mutating DataDirectories[SECURITY] in-place must NOT change any DataDirectory feature.
    pe_a = _make_minimal_pe(security_va=0, security_size=0)
    pe_b = _make_minimal_pe(security_va=0x200, security_size=0x100)
    fa, sk_a = extract_pe_ml_features(pe_a)
    fb, sk_b = extract_pe_ml_features(pe_b)
    assert sk_a is None and sk_b is None
    assert fa is not None and fb is not None
    assert fa.shape == (PE_ML_FEATURE_DIM,) and fa.dtype == np.float32
    # DataDirectories slice is [2405:2437] — must be 100% identical despite SECURITY change!
    assert np.array_equal(fa[2405:2437], fb[2405:2437])


def test_pe_ml_warning_masking_parity() -> None:
    assert len(_EMBER_PEFILE_WARNINGS) == 87
    # Masked RESOURCE/EXCEPTION/BASERELOC warnings must be zeroed and excluded from ids[87]
    masked_sample = [_EMBER_PEFILE_WARNINGS[idx] for idx in sorted(_EMBER_MASKED_WARNING_INDICES)[:3]]
    unmasked_idx = next(i for i in range(87) if i not in _EMBER_MASKED_WARNING_INDICES)
    unmasked_warn = _EMBER_PEFILE_WARNINGS[unmasked_idx]

    vec = process_raw_pefilewarnings([*masked_sample, unmasked_warn])
    assert vec.shape == (88,)
    for idx in _EMBER_MASKED_WARNING_INDICES:
        assert vec[idx] == 0.0
    assert vec[unmasked_idx] == 1.0
    assert vec[87] == 1.0


def test_pe_ml_dos_guards_fast() -> None:
    # 1. 0xFFFF section bomb blocked in Stage 0 BEFORE pefile.PE() allocates
    sec_bomb = _make_minimal_pe(num_sections=0xFFFF)
    t0 = time.perf_counter()
    vec, skip = extract_pe_ml_features(sec_bomb)
    dt = time.perf_counter() - t0
    assert vec is None and skip is not None and skip.code == "complex_pe"
    assert dt < 0.5

    # 2. Directory size bomb (IMPORT Size = 32 MiB) blocked in Stage 1
    dir_bomb = _make_minimal_pe(import_va=0x1000, import_size=32 * 1024 * 1024)
    t0 = time.perf_counter()
    vec, skip = extract_pe_ml_features(dir_bomb)
    assert vec is None and skip is not None and skip.code == "complex_pe"
    assert time.perf_counter() - t0 < 0.5

    # 3. Reloc bomb (256 KiB of minimal 8-byte reloc blocks) stays O(1) via _fast_has_relocs
    reloc_blocks = struct.pack("<II", 0x1000, 8) * (32 * 1024)
    reloc_bomb = _make_minimal_pe(
        basereloc_va=0x1000, basereloc_size=len(reloc_blocks), extra_tail=reloc_blocks
    )
    t0 = time.perf_counter()
    vec, skip = extract_pe_ml_features(reloc_bomb)
    assert time.perf_counter() - t0 < 1.0

    # 4. Expired deadline immediately returns SkipReason("deadline")
    valid_pe = _make_minimal_pe()
    vec, skip = extract_pe_ml_features(valid_pe, deadline=time.monotonic() - 1.0)
    assert vec is None and skip is not None and skip.code == "deadline"

    # 5. Overlapping-section entropy bomb (256 staggered sections x 512 KiB) blocked < 1s
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x014C, 256, 1_700_000_000, 0, 0, 224, 0x0102)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<I", opt, 56, 0x200000)
    struct.pack_into("<I", opt, 60, 0x4000)
    struct.pack_into("<I", opt, 92, 16)
    staggered_secs = b"".join(
        b"s%03d\x00\x00\x00\x00" % i
        + struct.pack("<IIII", 512 * 1024, 0x1000 + i * 0x1000, 512 * 1024, i * 0x200)
        + b"\x00" * 12
        + struct.pack("<I", 0x60000020)
        for i in range(256)
    )
    hdr = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + staggered_secs
    hdr += b"\x00" * max(0, 0x4000 - len(hdr))
    overlap_bomb = hdr + b"\x41" * (600 * 1024)
    t0 = time.perf_counter()
    vec, skip = extract_pe_ml_features(overlap_bomb, deadline=time.monotonic() + 2.0)
    assert time.perf_counter() - t0 < 1.0
    assert vec is None and skip is not None and skip.code == "complex_pe"

    # 6. Degenerate repeated-string bomb (1M short strings = 6 MiB) stays < 1s
    rep_str_pe = _make_minimal_pe(extra_tail=b"aaaaa\x00" * 1_000_000)
    t0 = time.perf_counter()
    vec, skip = extract_pe_ml_features(rep_str_pe, deadline=time.monotonic() + 2.0)
    assert time.perf_counter() - t0 < 1.0
    assert skip is None and vec is not None and vec.shape == (PE_ML_FEATURE_DIM,)

    # 7. Distinct-string flood honors tight deadline promptly inside _raw_strings
    distinct_tail = b"".join(f"x{i:05x}\x00".encode("ascii") for i in range(400_000))
    distinct_pe = _make_minimal_pe(extra_tail=distinct_tail)
    t0 = time.perf_counter()
    vec, skip = extract_pe_ml_features(distinct_pe, deadline=time.monotonic() + 0.15)
    assert time.perf_counter() - t0 < 1.0
    assert vec is None and skip is not None and skip.code == "deadline"


# --------------------------------------------------------------------------- #
# Paket B: Pure-NumPy inference, NaN/float64 precision & loader security
# --------------------------------------------------------------------------- #


def test_pe_ml_model_loader_and_inference_edge_cases(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    model_path = rules_dir / "models" / "test_model.npz"

    # Two trees:
    # Tree 0 (root=0): split on feat 696 (coff.timestamp) <= 1735689599.5, default_left=0 (NaN -> right)
    #   left=1 (leaf -1.0), right=2 (leaf +2.0)
    # Tree 1 (root=3): split on feat 10 <= -5.0, default_left=1 (NaN -> left)
    #   left=4 (leaf +0.5), right=5 (leaf -0.5)
    # Tree 2 (root=6): single-node leaf (+0.25)
    sha = _write_synthetic_npz(
        model_path,
        left_child=[1, -1, -1, 4, -1, -1, -1],
        right_child=[2, -1, -1, 5, -1, -1, -1],
        split_feature=[696, 0, 0, 10, 0, 0, 0],
        threshold=[1_735_689_599.5, 0.0, 0.0, -5.0, 0.0, 0.0, 0.0],
        leaf_value=[0.0, -1.0, 2.0, 0.0, 0.5, -0.5, 0.25],
        default_left=[0, 0, 0, 1, 0, 0, 0],
        tree_offsets=[0, 3, 6],
        base_score=0.0,
        t_med=0.60,
        t_high=0.85,
    )

    model = load_pe_ml_model(model_path, expected_sha256=sha, rules_root=rules_dir)
    assert model.max_depth == 1

    # Case 1: NaN on BOTH features (feat 696 -> right +2.0; feat 10 neg thresh -> left +0.5; tree2 +0.25)
    x_nan = np.zeros(PE_ML_FEATURE_DIM, dtype=np.float32)
    x_nan[696] = np.nan
    x_nan[10] = np.nan
    expected_margin = 2.0 + 0.5 + 0.25
    assert abs(model.predict_margin(x_nan) - expected_margin) < 1e-12
    expected_p = 1.0 / (1.0 + np.exp(-expected_margin))
    assert abs(model.predict_proba(x_nan) - expected_p) < 1e-12

    # Case 2: float64 threshold precision & batch == single parity
    x_hi = np.zeros(PE_ML_FEATURE_DIM, dtype=np.float32)
    x_hi[696] = np.float32(1_735_689_728.0)  # > 1_735_689_599.5 -> right (+2.0)
    x_hi[10] = np.float32(-1.0)  # > -5.0 -> right (-0.5)
    batch = np.vstack([x_nan, x_hi])
    p_batch = model.predict_proba_batch(batch)
    assert abs(p_batch[0] - model.predict_proba(x_nan)) < 1e-12
    assert abs(p_batch[1] - model.predict_proba(x_hi)) < 1e-12

    # Case 3: extreme margins must not raise OverflowError in sigmoid
    extreme_pos = _make_constant_model(0.5)
    object.__setattr__(extreme_pos, "base_score", 2000.0)
    assert extreme_pos.predict_proba(x_hi) == 1.0
    extreme_neg = _make_constant_model(0.5)
    object.__setattr__(extreme_neg, "base_score", -2000.0)
    assert extreme_neg.predict_proba(x_hi) == 0.0


def test_pe_ml_model_loader_rejects_malicious_inputs(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    outside = tmp_path / "outside.npz"
    sha_out = _write_synthetic_npz(
        outside,
        left_child=[-1],
        right_child=[-1],
        split_feature=[0],
        threshold=[0.0],
        leaf_value=[0.0],
        default_left=[0],
        tree_offsets=[0],
    )
    # 1. Path escape outside RULES_DIR
    with pytest.raises(PeMlModelError, match="escapes"):
        load_pe_ml_model(outside, expected_sha256=sha_out, rules_root=rules_dir)

    # 2. Empty / wrong SHA-256 pin
    inside = rules_dir / "models" / "m.npz"
    sha_in = _write_synthetic_npz(
        inside,
        left_child=[-1],
        right_child=[-1],
        split_feature=[0],
        threshold=[0.0],
        leaf_value=[0.0],
        default_left=[0],
        tree_offsets=[0],
    )
    with pytest.raises(PeMlModelError, match="pin"):
        load_pe_ml_model(inside, expected_sha256="", rules_root=rules_dir)
    with pytest.raises(PeMlModelError, match="SHA-256"):
        load_pe_ml_model(inside, expected_sha256="a" * 64, rules_root=rules_dir)

    # 3. Cyclic decision tree graph
    cyc = rules_dir / "models" / "cyc.npz"
    sha_cyc = _write_synthetic_npz(
        cyc,
        left_child=[1, 0],
        right_child=[1, 0],
        split_feature=[0, 1],
        threshold=[0.0, 0.0],
        leaf_value=[0.0, 0.0],
        default_left=[0, 0],
        tree_offsets=[0],
    )
    with pytest.raises(PeMlModelError, match="Cycle"):
        load_pe_ml_model(cyc, expected_sha256=sha_cyc, rules_root=rules_dir)

    # 4. Out-of-bounds split_feature >= 2558
    oob = rules_dir / "models" / "oob.npz"
    sha_oob = _write_synthetic_npz(
        oob,
        left_child=[1, -1, -1],
        right_child=[2, -1, -1],
        split_feature=[PE_ML_FEATURE_DIM, 0, 0],
        threshold=[0.0, 0.0, 0.0],
        leaf_value=[0.0, 0.1, 0.2],
        default_left=[0, 0, 0],
        tree_offsets=[0],
    )
    with pytest.raises(PeMlModelError, match="split_feature"):
        load_pe_ml_model(oob, expected_sha256=sha_oob, rules_root=rules_dir)

    # 5. ZIP bomb (> 32 MiB uncompressed inside <= 3 MiB compressed)
    bomb_path = rules_dir / "models" / "bomb.npz"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.npy", b"\x00" * (33 * 1024 * 1024))
    raw_bomb = buf.getvalue()
    assert len(raw_bomb) <= PE_ML_MODEL_MAX_BYTES
    bomb_path.write_bytes(raw_bomb)
    sha_bomb = hashlib.sha256(raw_bomb).hexdigest()
    with pytest.raises(PeMlModelError, match="uncompressed"):
        load_pe_ml_model(bomb_path, expected_sha256=sha_bomb, rules_root=rules_dir)

    # 5b. Spoofed-header ZIP bomb (header claims 16 bytes, actual deflate stream is 36 MiB)
    spoof_block = bytes((i * 73 + 17) & 0xFF for i in range(4096)) + b"\x00" * 61440
    spoof_payload = spoof_block * 576  # 36 MiB uncompressed, ~330 KiB compressed
    spoof_buf = io.BytesIO()
    with zipfile.ZipFile(spoof_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
        zf.writestr("zeros.npy", spoof_payload)
    spoof_path = rules_dir / "models" / "spoof_bomb.npz"
    spoof_raw = bytearray(spoof_buf.getvalue()).replace(
        struct.pack("<I", len(spoof_payload)),
        struct.pack("<I", 16),
    )
    spoof_path.write_bytes(bytes(spoof_raw))
    sha_spoof = hashlib.sha256(bytes(spoof_raw)).hexdigest()
    with pytest.raises(PeMlModelError, match=r"uncompressed|valid NPZ/ZIP"):
        load_pe_ml_model(spoof_path, expected_sha256=sha_spoof, rules_root=rules_dir)

    # 5c. Path nested > 16 directories deep must fail closed instead of skipping ancestor checks
    deep_dir = rules_dir
    for i in range(18):
        deep_dir = deep_dir / f"d{i}"
    deep_dir.mkdir(parents=True)
    deep_model = deep_dir / "deep.npz"
    sha_deep = _write_synthetic_npz(
        deep_model,
        left_child=[-1],
        right_child=[-1],
        split_feature=[0],
        threshold=[0.0],
        leaf_value=[0.0],
        default_left=[0],
        tree_offsets=[0],
    )
    with pytest.raises(PeMlModelError, match="depth"):
        load_pe_ml_model(deep_model, expected_sha256=sha_deep, rules_root=rules_dir)

    # 6. Invalid thresholds (t_med > t_high)
    bad_thr = rules_dir / "models" / "bad_thr.npz"
    sha_thr = _write_synthetic_npz(
        bad_thr,
        left_child=[-1],
        right_child=[-1],
        split_feature=[0],
        threshold=[0.0],
        leaf_value=[0.0],
        default_left=[0],
        tree_offsets=[0],
        t_med=0.95,
        t_high=0.80,
    )
    with pytest.raises(PeMlModelError, match="thresholds"):
        load_pe_ml_model(bad_thr, expected_sha256=sha_thr, rules_root=rules_dir)

    # Suppress unused warning
    assert len(sha_in) == 64


# --------------------------------------------------------------------------- #
# Paket C: PePipeline._pe_ml, Completeness §3.1, Scoring Truth Table & Mutations
# --------------------------------------------------------------------------- #


def test_pe_ml_tampered_sha256_returns_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #58 target: disabling SHA-256 pinning must fail this test."""
    clear_pe_ml_model_cache()
    rules_dir = tmp_path / "rules"
    model_path = rules_dir / "models" / "pe_ember2024_v1.npz"
    valid_sha = _write_synthetic_npz(
        model_path,
        left_child=[-1],
        right_child=[-1],
        split_feature=[0],
        threshold=[0.0],
        leaf_value=[3.0],
        default_left=[0],
        tree_offsets=[0],
    )
    # Tamper with model bytes while keeping the original pinned SHA-256
    _write_synthetic_npz(
        model_path,
        left_child=[-1],
        right_child=[-1],
        split_feature=[0],
        threshold=[0.0],
        leaf_value=[-3.0],
        default_left=[0],
        tree_offsets=[0],
    )
    monkeypatch.setattr(config, "RULES_DIR", rules_dir)
    monkeypatch.setattr(config, "PE_ML_MODEL_PATH", model_path)
    monkeypatch.setattr(pe_ml, "PE_ML_MODEL_SHA256", valid_sha)
    monkeypatch.setattr("malaz.pipelines.pe_pipeline.authenticode_status", lambda _ctx: "NotSigned")

    pe_bytes = _make_minimal_pe()
    ctx = AnalysisContext(path=tmp_path / "a.exe", data=pe_bytes, detected_type="pe", size=len(pe_bytes))
    res = PePipeline()._pe_ml(ctx)
    assert [i.rule_id for i in res] == ["PE_ML_UNAVAILABLE"]
    assert res[0].weight == 0
    assert "PE_ML_UNAVAILABLE" in _INCOMPLETE_RULES
    assert "PE_ML_UNAVAILABLE" in config.ENGINE_STATUS_RULE_IDS
    clear_pe_ml_model_cache()


def test_pe_ml_signed_valid_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #57 target: disabling PE_ML_SKIP_SIGNED must fail this test."""
    high_model = _make_constant_model(0.99, t_med=0.70, t_high=0.90)
    monkeypatch.setattr("malaz.pipelines.pe_pipeline.get_pe_ml_model", lambda: high_model)

    pe_bytes = _make_minimal_pe()
    ctx = AnalysisContext(path=tmp_path / "signed.exe", data=pe_bytes, detected_type="pe", size=len(pe_bytes))

    # Valid signature -> skipped completely (0 findings)
    monkeypatch.setattr("malaz.pipelines.pe_pipeline.authenticode_status", lambda _ctx: "Valid")
    assert PePipeline()._pe_ml(ctx) == []

    # None (archive member or Auth timeout) -> MUST NOT skip (§3.1 completeness!)
    monkeypatch.setattr("malaz.pipelines.pe_pipeline.authenticode_status", lambda _ctx: None)
    res_none = PePipeline()._pe_ml(ctx)
    assert [i.rule_id for i in res_none] == ["PE_ML_HIGH"]


def test_pe_ml_truncated_and_oversize_emit_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #59 target: disabling truncation / PE_ML_MAX_BYTES check must fail this test."""
    high_model = _make_constant_model(0.99, t_med=0.70, t_high=0.90)
    monkeypatch.setattr("malaz.pipelines.pe_pipeline.get_pe_ml_model", lambda: high_model)
    monkeypatch.setattr("malaz.pipelines.pe_pipeline.authenticode_status", lambda _ctx: "NotSigned")

    pe_bytes = _make_minimal_pe()
    # 1. Truncated file (> 64 MiB on disk, ctx.data is prefix): len(ctx.data) < ctx.size
    ctx_trunc = AnalysisContext(
        path=tmp_path / "big.exe",
        data=pe_bytes,
        detected_type="pe",
        size=config.MAX_READ_SIZE + 4096,
    )
    res_trunc = PePipeline()._pe_ml(ctx_trunc)
    assert [i.rule_id for i in res_trunc] == ["PE_ML_SKIPPED"]
    assert res_trunc[0].weight == 0
    assert "PE_ML_SKIPPED" in _INCOMPLETE_RULES
    assert is_unchecked_rule("PE_ML_SKIPPED")

    # 2. Exceeds PE_ML_MAX_BYTES
    monkeypatch.setattr(config, "PE_ML_MAX_BYTES", len(pe_bytes) - 1)
    ctx_over = AnalysisContext(
        path=tmp_path / "over.exe", data=pe_bytes, detected_type="pe", size=len(pe_bytes)
    )
    res_over = PePipeline()._pe_ml(ctx_over)
    assert [i.rule_id for i in res_over] == ["PE_ML_SKIPPED"]


def test_pe_ml_pipeline_high_and_scoring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation #56 target + full Spec 021b AV_CLEAN x PE_ML scoring truth table."""
    monkeypatch.setattr("malaz.pipelines.pe_pipeline.authenticode_status", lambda _ctx: "NotSigned")
    pe_bytes = _make_minimal_pe()
    ctx = AnalysisContext(path=tmp_path / "u.exe", data=pe_bytes, detected_type="pe", size=len(pe_bytes))

    # HIGH (>= t_high) -> PE_ML_HIGH weight 25 MEDIUM
    monkeypatch.setattr(
        "malaz.pipelines.pe_pipeline.get_pe_ml_model",
        lambda: _make_constant_model(0.98, t_med=0.70, t_high=0.90),
    )
    res_high = PePipeline()._pe_ml(ctx)
    assert [i.rule_id for i in res_high] == ["PE_ML_HIGH"]
    assert res_high[0].weight == 25
    assert res_high[0].severity == Severity.MEDIUM

    # SUSPICIOUS (t_med <= prob < t_high) -> PE_ML_SUSPICIOUS weight 15 LOW
    monkeypatch.setattr(
        "malaz.pipelines.pe_pipeline.get_pe_ml_model",
        lambda: _make_constant_model(0.80, t_med=0.70, t_high=0.90),
    )
    res_med = PePipeline()._pe_ml(ctx)
    assert [i.rule_id for i in res_med] == ["PE_ML_SUSPICIOUS"]
    assert res_med[0].weight == 15
    assert res_med[0].severity == Severity.LOW

    # Clean (< t_med) -> []
    monkeypatch.setattr(
        "malaz.pipelines.pe_pipeline.get_pe_ml_model",
        lambda: _make_constant_model(0.10, t_med=0.70, t_high=0.90),
    )
    assert PePipeline()._pe_ml(ctx) == []

    # Verify full AV_CLEAN x PE_ML scoring truth table (Spec 021b §3 Paket C)
    av_clean_2 = [
        Indicator("AV_CLEAN", "Defender clean", severity=Severity.INFO, weight=0),
        Indicator("CLAMAV_CLEAN", "ClamAV clean", severity=Severity.INFO, weight=0),
    ]
    pe_unsigned = Indicator("PE_UNSIGNED", "unsigned", severity=Severity.LOW, weight=5)
    pe_rwx = Indicator("PE_RWX_SECTION", "rwx", severity=Severity.MEDIUM, weight=20)

    # Row 1: clean + PE_UNSIGNED -> 5 / 0 GREEN
    assert compute_score([pe_unsigned]).score == 5
    assert compute_score([pe_unsigned, *av_clean_2]).score == 0

    # Row 2: PE_ML_SUSPICIOUS alone -> 15 / 7 GREEN
    assert compute_score(res_med).score == 15
    assert compute_score(res_med + av_clean_2).score == 7
    assert compute_score(res_med + av_clean_2).risk_level == RiskLevel.GREEN

    # Row 3: PE_ML_SUSPICIOUS + PE_UNSIGNED -> 20 / 20 YELLOW (clamp)
    assert compute_score([*res_med, pe_unsigned]).score == 20
    assert compute_score([*res_med, pe_unsigned, *av_clean_2]).score == 20
    assert compute_score([*res_med, pe_unsigned, *av_clean_2]).risk_level == RiskLevel.YELLOW

    # Row 4: PE_ML_HIGH alone -> 25 / 20 YELLOW (clamp)
    assert compute_score(res_high).score == 25
    assert compute_score(res_high + av_clean_2).score == 20
    assert compute_score(res_high + av_clean_2).risk_level == RiskLevel.YELLOW

    # Row 5: PE_ML_HIGH + PE_UNSIGNED -> 30 / 22 YELLOW (never solo RED)
    assert compute_score([*res_high, pe_unsigned]).score == 30
    assert compute_score([*res_high, pe_unsigned, *av_clean_2]).score == 22
    assert compute_score([*res_high, pe_unsigned]).risk_level == RiskLevel.YELLOW

    # Row 6: PE_ML_HIGH + PE_UNSIGNED + structure(20) -> 50 RED (static_only) / 42 YELLOW (with_av)
    assert compute_score([*res_high, pe_unsigned, pe_rwx]).score == 50
    assert compute_score([*res_high, pe_unsigned, pe_rwx]).risk_level == RiskLevel.RED
    assert compute_score([*res_high, pe_unsigned, pe_rwx, *av_clean_2]).score == 42


def _make_stub_pe(
    machine: int,
    *,
    magic: int = 0x010B,
    clr_rva: int = 0,
    clr_size: int = 0,
    with_backed_cor20: bool = False,
    cor20_cb: int = 72,
    cor20_meta_rva: int = 0x2100,
    cor20_meta_size: int = 0x100,
    num_dirs: int = 16,
    opt_size_override: int | None = None,
) -> bytes:
    import struct

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    opt_size = (0xE0 if magic == 0x010B else 0xF0) if opt_size_override is None else opt_size_override
    num_sections = 1 if with_backed_cor20 else 0
    coff = struct.pack("<HHIIIHH", machine, num_sections, 0, 0, 0, opt_size, 0x0102)
    opt = bytearray(max(opt_size, 0))
    if opt_size >= 2:
        struct.pack_into("<H", opt, 0, magic)
    if magic == 0x010B and opt_size >= 96:
        struct.pack_into("<I", opt, 92, num_dirs)
        dd_off = 96
    elif magic == 0x020B and opt_size >= 112:
        struct.pack_into("<I", opt, 108, num_dirs)
        dd_off = 112
    else:
        dd_off = None
    if dd_off is not None and (clr_rva or clr_size) and dd_off + 15 * 8 <= opt_size:
        struct.pack_into("<II", opt, dd_off + 14 * 8, clr_rva, clr_size)

    if not with_backed_cor20:
        return bytes(dos) + b"PE\x00\x00" + coff + bytes(opt)

    sec_rva = 0x2000
    sec_raw_size = 0x200
    raw_ptr = 0x200
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        sec_raw_size,
        sec_rva,
        sec_raw_size,
        raw_ptr,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    header = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sec_hdr).ljust(raw_ptr, b"\x00")
    sec_data = bytearray(sec_raw_size)
    struct.pack_into("<I", sec_data, 0, cor20_cb)
    struct.pack_into("<II", sec_data, 8, cor20_meta_rva, cor20_meta_size)
    if cor20_meta_rva >= sec_rva and cor20_meta_rva - sec_rva + 16 <= sec_raw_size:
        sec_data[cor20_meta_rva - sec_rva : cor20_meta_rva - sec_rva + 4] = b"BSJB"
    return header + bytes(sec_data)


def test_detect_pe_arch_and_bounds() -> None:
    """detect_pe_arch enforces magic/machine pairing, backed COR20, and bounds."""
    import struct

    from malaz.core.pe_ml import detect_pe_arch

    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B)) == "Win32"
    assert detect_pe_arch(_make_stub_pe(0x8664, magic=0x020B)) == "Win64"
    assert detect_pe_arch(_make_stub_pe(0xAA64, magic=0x020B)) == "Win64"

    # Real section-backed COR20 header -> Dot_Net
    assert (
        detect_pe_arch(
            _make_stub_pe(0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72, with_backed_cor20=True)
        )
        == "Dot_Net"
    )
    assert (
        detect_pe_arch(
            _make_stub_pe(0x8664, magic=0x020B, clr_rva=0x2000, clr_size=80, with_backed_cor20=True)
        )
        == "Dot_Net"
    )

    # M1: forged unbacked COM_DESCRIPTOR (no section / no COR20) MUST NOT downgrade Win32/Win64
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72)) == "Win32"
    assert detect_pe_arch(_make_stub_pe(0x8664, magic=0x020B, clr_rva=0x2000, clr_size=72)) == "Win64"
    # Backed section but invalid cb < 72 or zero metadata -> stays native Win32
    assert (
        detect_pe_arch(
            _make_stub_pe(
                0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72, with_backed_cor20=True, cor20_cb=40
            )
        )
        == "Win32"
    )
    assert (
        detect_pe_arch(
            _make_stub_pe(
                0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72, with_backed_cor20=True, cor20_meta_size=0
            )
        )
        == "Win32"
    )
    # Short clr_size < 72 or clr_rva == 0 -> stays native Win32
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B, clr_rva=0x2000, clr_size=71)) == "Win32"
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B, clr_rva=0, clr_size=72)) == "Win32"

    # R2-M1: forged DataDirectory[14] pointing at native x86 opcodes (cb=0x83EC8B55, no BSJB)
    native_opcodes_pe = bytearray(
        _make_stub_pe(0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72, with_backed_cor20=True)
    )
    native_opcodes_pe[0x200 : 0x200 + 16] = bytes.fromhex(
        "558BEC83EC205356578B450885C07410"
    )
    assert detect_pe_arch(bytes(native_opcodes_pe)) == "Win32"

    # R2-M1: COR20 header with cb==72 and valid metadata RVA/size, but missing BSJB magic -> Win32
    no_bsjb_pe = bytearray(
        _make_stub_pe(0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72, with_backed_cor20=True)
    )
    no_bsjb_pe[0x300:0x304] = b"XXXX"
    assert detect_pe_arch(bytes(no_bsjb_pe)) == "Win32"

    # R2-M1: clr_rva near end of section where rel + 72 > raw_size -> stays Win32
    assert (
        detect_pe_arch(
            _make_stub_pe(0x014C, magic=0x010B, clr_rva=0x21D0, clr_size=72, with_backed_cor20=True)
        )
        == "Win32"
    )

    # N1: magic/machine mismatch fails closed to unknown
    assert detect_pe_arch(_make_stub_pe(0x8664, magic=0x010B)) == "unknown"
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x020B)) == "unknown"
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x0107)) == "unknown"
    assert detect_pe_arch(_make_stub_pe(0x01C0, magic=0x010B)) == "unknown"

    # M3: strict bounds edge cases
    assert detect_pe_arch(b"") == "unknown"
    assert detect_pe_arch(b"MZ" + b"\x00" * 61) == "unknown"
    bad_lfanew_low = bytearray(128)
    bad_lfanew_low[0:2] = b"MZ"
    struct.pack_into("<I", bad_lfanew_low, 0x3C, 0x20)
    assert detect_pe_arch(bytes(bad_lfanew_low)) == "unknown"
    bad_lfanew_hi = bytearray(128)
    bad_lfanew_hi[0:2] = b"MZ"
    struct.pack_into("<I", bad_lfanew_hi, 0x3C, 0x1000)
    assert detect_pe_arch(bytes(bad_lfanew_hi)) == "unknown"
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B, opt_size_override=1)) == "unknown"
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B, opt_size_override=95)) == "unknown"
    assert detect_pe_arch(_make_stub_pe(0x8664, magic=0x020B, opt_size_override=111)) == "unknown"
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B, num_dirs=14)) == "Win32"
    assert detect_pe_arch(_make_stub_pe(0x014C, magic=0x010B, num_dirs=0xFFFFFFFF)) == "Win32"
    assert detect_pe_arch(b"not a pe") == "unknown"
    assert detect_pe_arch(b"MZ" + b"\x00" * 100) == "unknown"


def test_resolve_pe_ml_thresholds_per_arch_and_pinning() -> None:
    """Per-arch thresholds apply only to the pinned EMBER2024 model SHA-256."""
    from dataclasses import replace

    from malaz.core.pe_ml import (
        PE_ML_MODEL_SHA256,
        PE_ML_PER_ARCH_THRESHOLDS,
        get_pe_ml_model,
        resolve_pe_ml_thresholds,
    )

    model = get_pe_ml_model()
    assert model.sha256.lower() == PE_ML_MODEL_SHA256.lower()

    t_med_32, t_high_32, arch_32 = resolve_pe_ml_thresholds(_make_stub_pe(0x014C, magic=0x010B), model)
    assert arch_32 == "Win32"
    assert (t_med_32, t_high_32) == PE_ML_PER_ARCH_THRESHOLDS["Win32"]

    t_med_64, t_high_64, arch_64 = resolve_pe_ml_thresholds(_make_stub_pe(0x8664, magic=0x020B), model)
    assert arch_64 == "Win64"
    assert (t_med_64, t_high_64) == PE_ML_PER_ARCH_THRESHOLDS["Win64"]

    t_med_dn, t_high_dn, arch_dn = resolve_pe_ml_thresholds(
        _make_stub_pe(0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72, with_backed_cor20=True), model
    )
    assert arch_dn == "Dot_Net"
    assert (t_med_dn, t_high_dn) == PE_ML_PER_ARCH_THRESHOLDS["Dot_Net"]

    # Unknown arch falls back safely to model's global thresholds
    t_med_u, t_high_u, arch_u = resolve_pe_ml_thresholds(b"not a pe", model)
    assert arch_u == "global"
    assert (t_med_u, t_high_u) == (model.t_med, model.t_high)

    # Unpinned / synthetic model SHA-256 falls back safely to model's own thresholds
    other = replace(model, sha256="0" * 64)
    t_med_o, t_high_o, arch_o = resolve_pe_ml_thresholds(_make_stub_pe(0x014C, magic=0x010B), other)
    assert arch_o == "global"
    assert (t_med_o, t_high_o) == (other.t_med, other.t_high)


def test_pe_pipeline_uses_per_arch_thresholds_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    """M3: PePipeline._pe_ml must actually wire resolve_pe_ml_thresholds()."""
    from pathlib import Path

    import numpy as np

    import malaz.pipelines.pe_pipeline as pe_mod
    from malaz.core.pe_ml import PE_ML_MODEL_SHA256
    from malaz.pipelines.base import AnalysisContext

    class _FakeModel:
        sha256 = PE_ML_MODEL_SHA256
        t_med = 0.995464
        t_high = 0.997757

        def predict_proba(self, _f: object) -> float:
            return 0.994600

    fake_model = _FakeModel()
    monkeypatch.setattr(pe_mod, "get_pe_ml_model", lambda: fake_model)
    monkeypatch.setattr(pe_mod, "authenticode_status", lambda _ctx: "Unsigned")
    monkeypatch.setattr(
        pe_mod,
        "extract_pe_ml_features",
        lambda _data, deadline=None: (np.zeros(2558, dtype=np.float32), None),
    )

    win32 = _make_stub_pe(0x014C, magic=0x010B)
    ctx_32 = AnalysisContext(path=Path("x32.exe"), data=win32, size=len(win32), detected_type="pe")
    ids_32 = [ind.rule_id for ind in pe_mod.PePipeline()._pe_ml(ctx_32)]
    assert ids_32 == ["PE_ML_HIGH"]

    dotnet = _make_stub_pe(0x014C, magic=0x010B, clr_rva=0x2000, clr_size=72, with_backed_cor20=True)
    ctx_dn = AnalysisContext(path=Path("dn.exe"), data=dotnet, size=len(dotnet), detected_type="pe")
    ids_dn = [ind.rule_id for ind in pe_mod.PePipeline()._pe_ml(ctx_dn)]
    assert ids_dn == ["PE_ML_SUSPICIOUS"]
