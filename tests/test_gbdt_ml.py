"""Unit tests for the shared Pure-NumPy GBDT engine (src/malaz/core/gbdt_ml.py)."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import zipfile
from pathlib import Path

import numpy as np
import pytest

from malaz.core.gbdt_ml import (
    GbdtModel,
    GbdtModelCache,
    GbdtModelError,
    load_gbdt_npz,
)


def _write_gbdt_npz(
    path: Path,
    *,
    feature_dim: int = 8,
    left_child: list[int] | None = None,
    right_child: list[int] | None = None,
    split_feature: list[int] | None = None,
    threshold: list[float] | None = None,
    leaf_value: list[float] | None = None,
    default_left: list[int] | None = None,
    tree_offsets: list[int] | None = None,
    base_score: float = 0.0,
    t_med: float = 0.60,
    t_high: float = 0.85,
    meta_override: dict | None = None,
    extra_members: dict[str, bytes] | None = None,
) -> str:
    lc = left_child if left_child is not None else [1, -1, -1]
    rc = right_child if right_child is not None else [2, -1, -1]
    sf = split_feature if split_feature is not None else [0, 0, 0]
    th = threshold if threshold is not None else [0.5, 0.0, 0.0]
    lv = leaf_value if leaf_value is not None else [0.0, -1.0, 2.0]
    dl = default_left if default_left is not None else [1, 0, 0]
    to = tree_offsets if tree_offsets is not None else [0]

    meta = {
        "schema_version": 1,
        "feature_dim": feature_dim,
        "n_trees": len(to),
        "model_version": "unit_gbdt_v1",
    }
    if meta_override:
        meta.update(meta_override)
    meta_bytes = np.frombuffer(json.dumps(meta).encode("utf-8"), dtype=np.uint8)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        path,
        left_child=np.asarray(lc, dtype=np.int32),
        right_child=np.asarray(rc, dtype=np.int32),
        split_feature=np.asarray(sf, dtype=np.uint16),
        threshold=np.asarray(th, dtype=np.float64),
        leaf_value=np.asarray(lv, dtype=np.float64),
        default_left=np.asarray(dl, dtype=np.uint8),
        tree_offsets=np.asarray(to, dtype=np.int32),
        base_score=np.asarray([base_score], dtype=np.float64),
        thresholds=np.asarray([t_med, t_high], dtype=np.float64),
        meta_json=meta_bytes,
    )
    if extra_members:
        with zipfile.ZipFile(path, "a", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, payload in extra_members.items():
                zf.writestr(name, payload)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_gbdt_model_inference_nan_batch_and_overflow(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    mp = rules / "models" / "m.npz"
    sha = _write_gbdt_npz(
        mp,
        feature_dim=8,
        left_child=[1, -1, -1, 4, -1, -1],
        right_child=[2, -1, -1, 5, -1, -1],
        split_feature=[0, 0, 0, 3, 0, 0],
        threshold=[0.5, 0.0, 0.0, -2.0, 0.0, 0.0],
        leaf_value=[0.0, -1.5, 2.5, 0.0, 0.75, -0.25],
        default_left=[1, 0, 0, 0, 0, 0],
        tree_offsets=[0, 3],
        base_score=0.1,
    )
    model = load_gbdt_npz(
        rules_root=rules,
        model_path=mp,
        expected_sha256=sha,
        expected_feature_dim=8,
        max_zip_bytes=1024 * 1024,
        max_uncompressed_bytes=4 * 1024 * 1024,
    )
    assert isinstance(model, GbdtModel)
    assert model.feature_dim == 8
    assert model.schema_version == 1
    assert model.model_version == "unit_gbdt_v1"

    # NaN routing: tree0 default_left=1 (-1.5), tree1 default_left=0 (-0.25), base=0.1
    x_nan = np.zeros(8, dtype=np.float32)
    x_nan[0] = np.nan
    x_nan[3] = np.nan
    assert abs(model.predict_margin(x_nan) - (0.1 - 1.5 - 0.25)) < 1e-12

    # Normal values: tree0 right (2.5), tree1 left (0.75), base=0.1
    x_ok = np.zeros(8, dtype=np.float32)
    x_ok[0] = 1.0
    x_ok[3] = -5.0
    batch = np.vstack([x_nan, x_ok])
    p_batch = model.predict_proba_batch(batch)
    assert abs(p_batch[0] - model.predict_proba(x_nan)) < 1e-12
    assert abs(p_batch[1] - model.predict_proba(x_ok)) < 1e-12
    assert model.predict_proba_batch(np.empty((0, 8), dtype=np.float32)).shape == (0,)

    # Dimension validation
    with pytest.raises(ValueError, match="length 8"):
        model.predict_proba(np.zeros(4, dtype=np.float32))
    with pytest.raises(ValueError, match="2D matrix"):
        model.predict_proba_batch(np.zeros((2, 4), dtype=np.float32))


def test_gbdt_loader_security_bounds_and_custom_error(tmp_path: Path) -> None:
    class CustomErr(GbdtModelError):
        pass

    rules = tmp_path / "rules"
    models = rules / "models"
    models.mkdir(parents=True)

    # 1. Path escape
    outside = tmp_path / "outside.npz"
    sha_out = _write_gbdt_npz(outside)
    with pytest.raises(CustomErr, match="escapes"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=outside,
            expected_sha256=sha_out,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
            error_cls=CustomErr,
        )

    # 2. Extra unexpected archive member rejected (strict allowlist)
    extra_p = models / "extra.npz"
    sha_extra = _write_gbdt_npz(extra_p, extra_members={"evil.txt": b"nope"})
    with pytest.raises(CustomErr, match="unexpected archive members"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=extra_p,
            expected_sha256=sha_extra,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
            error_cls=CustomErr,
        )

    # 3. max_nodes and max_trees limits enforced
    m_p = models / "limits.npz"
    sha_m = _write_gbdt_npz(m_p)
    with pytest.raises(CustomErr, match="node count"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=m_p,
            expected_sha256=sha_m,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
            max_nodes=2,
            error_cls=CustomErr,
        )
    with pytest.raises(CustomErr, match="tree count"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=m_p,
            expected_sha256=sha_m,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
            max_trees=0,
            error_cls=CustomErr,
        )

    # 4. Spoofed-header ZIP bomb blocked before decompression OOM
    spoof_block = bytes((i * 41 + 9) & 0xFF for i in range(4096)) + b"\x00" * 61440
    spoof_payload = spoof_block * 64  # 4 MiB uncompressed
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
        zf.writestr("zeros.npy", spoof_payload)
    spoof_raw = bytearray(buf.getvalue()).replace(
        struct.pack("<I", len(spoof_payload)),
        struct.pack("<I", 16),
    )
    spoof_p = models / "spoof.npz"
    spoof_p.write_bytes(bytes(spoof_raw))
    sha_spoof = hashlib.sha256(bytes(spoof_raw)).hexdigest()
    with pytest.raises(CustomErr, match=r"uncompressed|valid NPZ/ZIP"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=spoof_p,
            expected_sha256=sha_spoof,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=1024 * 1024,
            error_cls=CustomErr,
        )


def test_gbdt_model_cache_positive_and_negative(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    mp = rules / "models" / "cached.npz"
    sha = _write_gbdt_npz(mp)

    cache = GbdtModelCache()
    m1 = cache.get_or_load(
        rules_root=rules,
        model_path=mp,
        expected_sha256=sha,
        expected_feature_dim=8,
        max_zip_bytes=1024 * 1024,
        max_uncompressed_bytes=4 * 1024 * 1024,
    )
    m2 = cache.get_or_load(
        rules_root=rules,
        model_path=mp,
        expected_sha256=sha,
        expected_feature_dim=8,
        max_zip_bytes=1024 * 1024,
        max_uncompressed_bytes=4 * 1024 * 1024,
    )
    assert m1 is m2

    # Wrong pin -> raises and negative-caches the exact error instance
    bad_pin = "b" * 64
    with pytest.raises(GbdtModelError, match="SHA-256") as exc1:
        cache.get_or_load(
            rules_root=rules,
            model_path=mp,
            expected_sha256=bad_pin,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
        )
    with pytest.raises(GbdtModelError, match="SHA-256") as exc2:
        cache.get_or_load(
            rules_root=rules,
            model_path=mp,
            expected_sha256=bad_pin,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
        )
    assert exc1.value is exc2.value

    cache.clear()
    m3 = cache.get_or_load(
        rules_root=rules,
        model_path=mp,
        expected_sha256=sha,
        expected_feature_dim=8,
        max_zip_bytes=1024 * 1024,
        max_uncompressed_bytes=4 * 1024 * 1024,
    )
    assert m3 is not m1


def test_gbdt_model_cache_avoids_repeated_disk_stats_and_rejects_bool_meta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing/valid cache hits must not re-stat disk; JSON bool schema_version rejected."""
    from malaz.core import gbdt_ml

    rules = tmp_path / "rules"
    valid_path = rules / "models" / "valid.npz"
    missing_path = rules / "models" / "missing.npz"
    sha = _write_gbdt_npz(valid_path)

    calls = [0]
    orig_check = gbdt_ml.check_model_path_safety

    def _counting_check(*args: object, **kwargs: object) -> Path:
        calls[0] += 1
        return orig_check(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(gbdt_ml, "check_model_path_safety", _counting_check)
    cache = GbdtModelCache()

    # 10 missing-model lookups -> exactly 1 disk safety check, identical cached error
    errs: list[GbdtModelError] = []
    for _ in range(10):
        with pytest.raises(GbdtModelError) as exc_info:
            cache.get_or_load(
                rules_root=rules,
                model_path=missing_path,
                expected_sha256=sha,
                expected_feature_dim=8,
                max_zip_bytes=1024 * 1024,
                max_uncompressed_bytes=4 * 1024 * 1024,
            )
        errs.append(exc_info.value)
    assert calls[0] == 1
    assert all(e is errs[0] for e in errs)

    # 10 valid-model lookups -> exactly 1 disk safety check, identical cached model
    calls[0] = 0
    models = [
        cache.get_or_load(
            rules_root=rules,
            model_path=valid_path,
            expected_sha256=sha,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
        )
        for _ in range(10)
    ]
    assert calls[0] == 1
    assert all(m is models[0] for m in models)

    # JSON bool schema_version (True == 1 in Python) must be rejected
    bool_path = rules / "models" / "bool_sv.npz"
    bool_sha = _write_gbdt_npz(
        bool_path,
        meta_override={"schema_version": True},
    )
    with pytest.raises(GbdtModelError, match="schema_version"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=bool_path,
            expected_sha256=bool_sha,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
        )


def test_gbdt_rejects_float_meta_and_cache_key_includes_caps(tmp_path: Path) -> None:
    """N2: Float schema_version/feature_dim rejected; cache key distinguishes cap bounds."""
    rules = tmp_path / "rules"

    float_sv_path = rules / "models" / "float_sv.npz"
    float_sv_sha = _write_gbdt_npz(float_sv_path, meta_override={"schema_version": 1.0})
    with pytest.raises(GbdtModelError, match="schema_version"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=float_sv_path,
            expected_sha256=float_sv_sha,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
        )

    float_fd_path = rules / "models" / "float_fd.npz"
    float_fd_sha = _write_gbdt_npz(float_fd_path, meta_override={"feature_dim": 8.0})
    with pytest.raises(GbdtModelError, match="feature_dim"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=float_fd_path,
            expected_sha256=float_fd_sha,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=4 * 1024 * 1024,
        )

    valid_path = rules / "models" / "caps.npz"
    valid_sha = _write_gbdt_npz(valid_path)
    cache = GbdtModelCache()
    loaded = cache.get_or_load(
        rules_root=rules,
        model_path=valid_path,
        expected_sha256=valid_sha,
        expected_feature_dim=8,
        max_zip_bytes=1024 * 1024,
        max_uncompressed_bytes=4 * 1024 * 1024,
        max_depth=32,
        max_trees=4096,
        max_nodes=250_000,
    )
    assert len(loaded.tree_offsets) >= 1

    # Each tightened cap must miss the permissive cache entry and fail closed.
    for cap_kwargs in (
        {"max_zip_bytes": 16},
        {"max_uncompressed_bytes": 16},
        {"max_depth": 0},
        {"max_trees": 0},
        {"max_nodes": 1},
    ):
        kwargs = {
            "rules_root": rules,
            "model_path": valid_path,
            "expected_sha256": valid_sha,
            "expected_feature_dim": 8,
            "max_zip_bytes": 1024 * 1024,
            "max_uncompressed_bytes": 4 * 1024 * 1024,
            "max_depth": 32,
            "max_trees": 4096,
            "max_nodes": 250_000,
            **cap_kwargs,
        }
        with pytest.raises(GbdtModelError):
            cache.get_or_load(**kwargs)


def test_gbdt_rejects_spoofed_zip_header_forged_crc_bomb(tmp_path: Path) -> None:
    """Spoofed ZIP file_size + forged prefix CRC cannot bypass load_gbdt_npz cap."""
    import hashlib
    import io
    import struct
    import zipfile
    import zlib

    rules = tmp_path / "rules"
    models = rules / "models"
    models.mkdir(parents=True)

    def _npy_bytes(arr: np.ndarray) -> bytes:
        buf = io.BytesIO()
        np.save(buf, arr, allow_pickle=False)
        return buf.getvalue()

    def _patch_entry(
        zip_path: Path, entry_name: str, new_size: int, *, new_crc: int | None = None
    ) -> None:
        raw = bytearray(zip_path.read_bytes())
        target = entry_name.encode("utf-8")
        for sig, flen_off, name_off, crc_off, sz_off in (
            (b"PK\x03\x04", 26, 30, 14, 22),
            (b"PK\x01\x02", 28, 46, 16, 24),
        ):
            pos = raw.find(sig)
            patched = False
            while pos != -1:
                flen = struct.unpack_from("<H", raw, pos + flen_off)[0]
                if raw[pos + name_off : pos + name_off + flen] == target:
                    if new_crc is not None:
                        struct.pack_into("<I", raw, pos + crc_off, new_crc)
                    struct.pack_into("<I", raw, pos + sz_off, new_size)
                    patched = True
                    break
                pos = raw.find(sig, pos + 4)
            assert patched
        zip_path.write_bytes(bytes(raw))

    valid_left = _npy_bytes(np.array([-1], dtype=np.int32))
    other_members = {
        "right_child.npy": _npy_bytes(np.array([-1], dtype=np.int32)),
        "split_feature.npy": _npy_bytes(np.array([0], dtype=np.uint16)),
        "threshold.npy": _npy_bytes(np.array([0.0], dtype=np.float64)),
        "leaf_value.npy": _npy_bytes(np.array([0.0], dtype=np.float64)),
        "default_left.npy": _npy_bytes(np.array([0], dtype=np.uint8)),
        "tree_offsets.npy": _npy_bytes(np.array([0], dtype=np.int32)),
        "base_score.npy": _npy_bytes(np.array([0.0], dtype=np.float64)),
        "thresholds.npy": _npy_bytes(np.array([0.5, 0.8], dtype=np.float64)),
        "meta_json.npy": _npy_bytes(
            np.frombuffer(b'{"schema_version":1,"feature_dim":8}', dtype=np.uint8)
        ),
    }

    # Case 1: Valid prefix + 2 MiB hidden deflate bomb with forged size & CRC.
    bomb_path = models / "forged_bomb.npz"
    with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("left_child.npy", valid_left + b"\x00" * (2 * 1024 * 1024))
        for mname, mdata in other_members.items():
            zf.writestr(mname, mdata)
    _patch_entry(
        bomb_path,
        "left_child.npy",
        len(valid_left),
        new_crc=zlib.crc32(valid_left) & 0xFFFFFFFF,
    )
    bomb_sha = hashlib.sha256(bomb_path.read_bytes()).hexdigest()
    with pytest.raises(GbdtModelError, match="uncompressed payload exceeds safety cap"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=bomb_path,
            expected_sha256=bomb_sha,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=512 * 1024,
        )

    # Case 2: Spoofed file_size header on an in-cap member fails closed.
    hdr_path = models / "header_mismatch.npz"
    with zipfile.ZipFile(hdr_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("left_child.npy", valid_left)
        for mname, mdata in other_members.items():
            zf.writestr(mname, mdata)
    _patch_entry(hdr_path, "left_child.npy", len(valid_left) - 4)
    hdr_sha = hashlib.sha256(hdr_path.read_bytes()).hexdigest()
    with pytest.raises(GbdtModelError, match="header mismatch"):
        load_gbdt_npz(
            rules_root=rules,
            model_path=hdr_path,
            expected_sha256=hdr_sha,
            expected_feature_dim=8,
            max_zip_bytes=1024 * 1024,
            max_uncompressed_bytes=512 * 1024,
        )
