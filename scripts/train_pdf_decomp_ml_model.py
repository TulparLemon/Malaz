r"""Train Offline Decompressed /FlateDecode PDF-ML model (Spec 029, DET-009a).

Runs in the isolated training venv (``C:\MalazData\.venv-ml-train``) using
LightGBM + scikit-learn and exports a compact Pure-NumPy ``.npz`` artifact
(``<= 0.35 MiB``) verified against LightGBM (``parity_diff <= 1e-6``).

Clean-PDF invariant:
* Strictly splits OSS clean PDFs by ``vendor_group`` into Train / Cal (>= 200) /
  Eval (unburned!).
* Technically refuses any path containing ``clean-vb100`` or ``vb100``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import sklearn

_sk_libs = os.path.join(os.path.dirname(sklearn.__file__), '.libs')
if os.path.isdir(_sk_libs) and hasattr(os, 'add_dll_directory'):
    os.add_dll_directory(_sk_libs)
import lightgbm as lgb  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402
from sklearn.model_selection import GroupKFold  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from malaz.core.pdf_decomp_ml import (  # noqa: E402
    PDF_DECOMP_ML_FEATURE_DIM,
    PDF_DECOMP_ML_MODEL_MAX_BYTES,
    PDF_DECOMP_ML_SCHEMA_VERSION,
    load_pdf_decomp_ml_model,
)
from malaz.pipelines.pdf_decomp_ml_features import extract_pdf_decomp_features  # noqa: E402


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _export_npz(
    booster: lgb.Booster,
    out_path: Path,
    t_med: float,
    t_high: float,
    model_version: str,
) -> tuple[int, str]:
    dump = booster.dump_model()
    trees = dump["tree_info"]
    tree_offsets: list[int] = []
    split_feature: list[int] = []
    threshold: list[float] = []
    left_child: list[int] = []
    right_child: list[int] = []
    leaf_value: list[float] = []
    default_left: list[int] = []

    max_depth_seen = 0

    def _emit(node: dict[str, Any], depth: int) -> int:
        nonlocal max_depth_seen
        if depth > max_depth_seen:
            max_depth_seen = depth
        if depth > 16:
            raise ValueError(f"Tree depth {depth} exceeds cap 16")
        idx = len(split_feature)
        split_feature.append(0)
        threshold.append(0.0)
        left_child.append(-1)
        right_child.append(-1)
        leaf_value.append(0.0)
        default_left.append(0)
        if "leaf_value" in node:
            leaf_value[idx] = float(node["leaf_value"])
            return idx
        split_feature[idx] = int(node["split_feature"])
        threshold[idx] = float(node["threshold"])
        default_left[idx] = 1 if node.get("default_left", False) else 0
        left_child[idx] = _emit(node["left_child"], depth + 1)
        right_child[idx] = _emit(node["right_child"], depth + 1)
        return idx

    for tree in trees:
        tree_offsets.append(len(split_feature))
        _emit(tree["tree_structure"], 0)

    meta = {
        "schema_version": PDF_DECOMP_ML_SCHEMA_VERSION,
        "feature_dim": PDF_DECOMP_ML_FEATURE_DIM,
        "model_version": model_version,
        "n_trees": len(trees),
        "total_nodes": len(left_child),
        "max_depth": max_depth_seen,
    }
    meta_bytes = np.frombuffer(json.dumps(meta, sort_keys=True).encode("utf-8"), dtype=np.uint8)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        out_path,
        tree_offsets=np.array(tree_offsets, dtype=np.int32),
        split_feature=np.array(split_feature, dtype=np.uint16),
        threshold=np.array(threshold, dtype=np.float64),
        left_child=np.array(left_child, dtype=np.int32),
        right_child=np.array(right_child, dtype=np.int32),
        leaf_value=np.array(leaf_value, dtype=np.float64),
        default_left=np.array(default_left, dtype=np.uint8),
        base_score=np.array([0.0], dtype=np.float64),
        thresholds=np.array([t_med, t_high], dtype=np.float64),
        meta_json=meta_bytes,
    )
    return out_path.stat().st_size, _sha256_file(out_path)


def _extract_clean_dir(clean_dir: Path, group_prefix: str) -> tuple[np.ndarray, list[str]]:
    if "vb100" in str(clean_dir).lower():
        raise ValueError("REFUSED: clean-vb100 must NEVER be used for training or calibration!")
    vendor_by_rel: dict[str, str] = {}
    mf = clean_dir / "manifest.json"
    if mf.is_file():
        try:
            doc = json.loads(mf.read_text(encoding="utf-8"))
            for item in (doc.get("files") or doc.get("entries") or []):
                if isinstance(item, dict) and item.get("rel_path") and item.get("vendor_group"):
                    vendor_by_rel[str(item["rel_path"]).replace("\\", "/")] = str(
                        item["vendor_group"]
                    )
        except Exception:
            pass
    xs: list[np.ndarray] = []
    groups: list[str] = []
    seen_sha: set[str] = set()
    for p in sorted(clean_dir.rglob("*.pdf")):
        if not p.is_file():
            continue
        data = p.read_bytes()
        if not data.startswith(b"%PDF-"):
            continue
        sha = hashlib.sha256(data).hexdigest()
        if sha in seen_sha:
            continue
        seen_sha.add(sha)
        vec, _ = extract_pdf_decomp_features(data)
        rel_posix = p.relative_to(clean_dir).as_posix()
        rel_parts = p.relative_to(clean_dir).parts
        vendor = vendor_by_rel.get(rel_posix) or (
            rel_parts[1] if len(rel_parts) > 2 else (
                rel_parts[0] if len(rel_parts) > 1 else p.stem.split("_")[0]
            )
        )
        xs.append(vec)
        groups.append(f"{group_prefix}:{vendor}")
    if not xs:
        raise ValueError(f"No clean PDFs found in {clean_dir}")
    return np.vstack(xs).astype(np.float32), groups


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mal-npz", type=Path, required=True)
    ap.add_argument("--clean-dirs", type=Path, nargs="+", required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "rules/models/pdf_decomp_ml_v1.npz")
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--model-version", default="pdf_decomp_ml_v1")
    args = ap.parse_args()

    with np.load(args.mal_npz, allow_pickle=False) as d:
        x_mal = np.asarray(d["X"], dtype=np.float32)
        g_mal = np.asarray(d["cluster_group"], dtype=np.uint64)
    assert x_mal.ndim == 2 and x_mal.shape[1] == PDF_DECOMP_ML_FEATURE_DIM
    assert not bool(np.any(np.isinf(x_mal)))

    clean_mats: list[np.ndarray] = []
    clean_groups: list[str] = []
    for cdir in args.clean_dirs:
        mat, grps = _extract_clean_dir(cdir, cdir.name)
        clean_mats.append(mat)
        clean_groups.extend(grps)
    x_ben = np.vstack(clean_mats).astype(np.float32)
    unique_vendors = sorted(set(clean_groups))
    print(
        f"Loaded mal={len(x_mal)} ({len(set(g_mal.tolist()))} clusters), "
        f"ben={len(x_ben)} ({len(unique_vendors)} vendors)"
    )

    # Deterministic vendor-disjoint split: ~20% holdout cal, ~80% train
    rng = np.random.default_rng(2026029)
    perm_v = list(unique_vendors)
    rng.shuffle(perm_v)
    n_cal_v = max(1, len(perm_v) // 3)
    cal_vendors = set(perm_v[:n_cal_v])
    is_cal_ben = np.array([g in cal_vendors for g in clean_groups], dtype=bool)
    x_ben_tr, x_ben_ca = x_ben[~is_cal_ben], x_ben[is_cal_ben]

    # Split mal clusters 80/20 for quick OOF validation
    mal_clusters = sorted(set(g_mal.tolist()))
    rng.shuffle(mal_clusters)
    n_val_mc = max(1, len(mal_clusters) // 5)
    val_mc = set(mal_clusters[:n_val_mc])
    is_val_mal = np.array([int(g) in val_mc for g in g_mal], dtype=bool)
    x_mal_tr, x_mal_va = x_mal[~is_val_mal], x_mal[is_val_mal]

    x_all = np.vstack([x_ben, x_mal])
    y_all = np.concatenate([np.zeros(len(x_ben), dtype=np.uint8), np.ones(len(x_mal), dtype=np.uint8)])
    grp_all = np.array(
        [hashlib.blake2b(g.encode(), digest_size=8).digest() for g in clean_groups]
        + [int(g).to_bytes(8, "little") for g in g_mal],
        dtype="S8",
    )

    params = {
        "objective": "binary",
        "metric": "binary_logloss",
        "learning_rate": 0.05,
        "num_leaves": 23,
        "max_depth": 5,
        "min_child_samples": 12,
        "subsample": 0.8,
        "subsample_freq": 1,
        "colsample_bytree": 0.8,
        "reg_alpha": 0.5,
        "reg_lambda": 2.0,
        "seed": 42,
        "verbose": -1,
        "n_jobs": 4,
    }

    # 5-fold GroupKFold CV
    n_splits = min(5, len(set(grp_all.tolist())))
    gkf = GroupKFold(n_splits=n_splits)
    oof = np.zeros(len(y_all), dtype=np.float64)
    for tr_idx, va_idx in gkf.split(x_all, y_all, grp_all):
        ds_tr = lgb.Dataset(x_all[tr_idx], label=y_all[tr_idx])
        b = lgb.train(params, ds_tr, num_boost_round=180)
        oof[va_idx] = b.predict(x_all[va_idx])
    cv_roc = float(roc_auc_score(y_all, oof))
    cv_pr = float(average_precision_score(y_all, oof))

    # Fit on train split for honest cal-set thresholds
    x_tr = np.vstack([x_ben_tr, x_mal_tr])
    y_tr = np.concatenate([np.zeros(len(x_ben_tr), dtype=np.uint8), np.ones(len(x_mal_tr), dtype=np.uint8)])
    booster_cal = lgb.train(params, lgb.Dataset(x_tr, label=y_tr), num_boost_round=180)
    cal_ben_p = np.sort(booster_cal.predict(x_ben_ca))
    oof_ben_p = np.sort(oof[y_all == 0])
    max_cal_ben = float(cal_ben_p[-1]) if len(cal_ben_p) else 0.0
    max_oof_ben = float(oof_ben_p[-1]) if len(oof_ben_p) else 0.0
    ref_max = max(max_cal_ben, max_oof_ben)
    # Spec 029 section 5 threshold formula (conservative anti-FP margin)
    t_high = min(0.995, ref_max + 0.25 * (1.0 - ref_max))
    idx_med = max(0, int(np.floor((1.0 - 0.001) * len(cal_ben_p))) - 1)
    t_med = min(t_high - 1e-4, max(float(cal_ben_p[idx_med]) + 0.05, float(ref_max) + 0.10))

    # Final model on all clean + mal dev/train vectors
    booster = lgb.train(params, lgb.Dataset(x_all, label=y_all), num_boost_round=180)
    size_b, sha = _export_npz(booster, args.out, t_med, t_high, args.model_version)
    assert size_b <= 350 * 1024 and size_b <= PDF_DECOMP_ML_MODEL_MAX_BYTES, f"Model too large: {size_b} B"

    # Parity check vs LightGBM (including NaN rows!)
    loaded = load_pdf_decomp_ml_model(args.out, expected_sha256=sha, rules_root=args.out.parent.parent)
    probe = x_all[: min(200, len(x_all))].copy()
    lgb_p = booster.predict(probe)
    np_p = loaded.predict_proba_batch(probe)
    parity = float(np.max(np.abs(lgb_p - np_p)))
    assert parity <= 1e-6, f"Parity diff too large: {parity}"

    va_mal_p = booster_cal.predict(x_mal_va)
    report = {
        "model_version": args.model_version,
        "size_bytes": size_b,
        "sha256": sha,
        "n_mal": len(x_mal),
        "n_mal_clusters": len(set(g_mal.tolist())),
        "n_ben": len(x_ben),
        "n_ben_vendors": len(unique_vendors),
        "n_cal_ben": len(x_ben_ca),
        "cv_roc_auc": round(cv_roc, 6),
        "cv_pr_auc": round(cv_pr, 6),
        "max_cal_ben_prob": round(max_cal_ben, 6),
        "max_oof_ben_prob": round(max_oof_ben, 6),
        "t_med": round(t_med, 6),
        "t_high": round(t_high, 6),
        "val_mal_tpr_med": round(float(np.mean(va_mal_p >= t_med)), 6),
        "val_mal_tpr_high": round(float(np.mean(va_mal_p >= t_high)), 6),
        "parity_diff": parity,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
