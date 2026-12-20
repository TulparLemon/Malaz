#!/usr/bin/env python3
r"""Reproducible offline training for Malaz PDF-Struct-ML v1 (DET-008b, MIT data).

Run strictly inside the separate training venv ``C:\MalazData\.venv-ml-train``.
Trains a tiny Pure-NumPy GBDT (29 clean-room byte-keyword counts) on the
strictly deduplicated MIT-licensed ``RIT-PDFMal-2026`` CSV dataset and verifies:
  * 5-fold stratified CV on deduplicated rows
  * Zero-FP threshold calibration (<= 0.00% on calibration split + real clean-cal-v1
    & corpus_v2 benign PDFs with safety margin; NEVER calibrates on clean-vb100-v2!)
  * LightGBM vs Pure-NumPy max abs diff <= 1e-6
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import numpy as np

# Ensure Windows finds vcomp140.dll / msvcp140.dll bundled in scikit-learn.
try:
    import sklearn  # type: ignore[import-untyped]

    _sk_libs = os.path.join(os.path.dirname(sklearn.__file__), ".libs")
    if os.path.isdir(_sk_libs) and hasattr(os, "add_dll_directory"):
        os.add_dll_directory(_sk_libs)
except Exception:
    pass

import lightgbm as lgb
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, train_test_split

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from malaz.core.pdf_struct_ml import (  # noqa: E402
    PDF_STRUCT_KEYWORD_SPECS,
    PDF_STRUCT_ML_FEATURE_DIM,
    PDF_STRUCT_ML_MODEL_MAX_BYTES,
    PDF_STRUCT_ML_SCHEMA_VERSION,
    extract_pdf_struct_keywords,
    load_pdf_struct_ml_model,
)

SEED = 42


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def _export_npz(
    booster: lgb.Booster,
    output_path: Path,
    *,
    t_med: float,
    t_high: float,
    meta_extra: dict[str, Any],
    parity_x: np.ndarray,
) -> tuple[str, int, int, float]:
    dump = booster.dump_model(num_iteration=booster.best_iteration)
    left_child: list[int] = []
    right_child: list[int] = []
    split_feature: list[int] = []
    threshold: list[float] = []
    leaf_value: list[float] = []
    default_left: list[int] = []
    tree_offsets: list[int] = []
    max_depth_seen = 0

    def _emit(node: dict[str, Any], depth: int) -> int:
        nonlocal max_depth_seen
        max_depth_seen = max(max_depth_seen, depth)
        idx = len(left_child)
        left_child.append(-1)
        right_child.append(-1)
        split_feature.append(0)
        threshold.append(0.0)
        leaf_value.append(0.0)
        default_left.append(0)
        if "leaf_value" in node:
            leaf_value[idx] = float(node["leaf_value"])
            return idx
        if node.get("decision_type") != "<=":
            raise ValueError(f"Unsupported decision_type: {node.get('decision_type')}")
        mtype = str(node.get("missing_type", "None"))
        if mtype == "None":
            dl = 1 if float(node["threshold"]) >= 0.0 else 0
        elif mtype == "NaN":
            dl = 1 if node.get("default_left", False) else 0
        else:
            raise ValueError(f"Unsupported missing_type: {mtype}")
        fid = int(node["split_feature"])
        if not (0 <= fid < PDF_STRUCT_ML_FEATURE_DIM):
            raise ValueError(f"split_feature out of range: {fid}")
        split_feature[idx] = fid
        threshold[idx] = float(node["threshold"])
        default_left[idx] = dl
        lc = _emit(node["left_child"], depth + 1)
        rc = _emit(node["right_child"], depth + 1)
        left_child[idx] = lc
        right_child[idx] = rc
        return idx

    for ti in dump["tree_info"]:
        tree_offsets.append(_emit(ti["tree_structure"], 0))

    meta_payload = {
        "schema_version": PDF_STRUCT_ML_SCHEMA_VERSION,
        "feature_dim": PDF_STRUCT_ML_FEATURE_DIM,
        "n_trees": len(tree_offsets),
        "total_nodes": len(left_child),
        "max_depth": max_depth_seen,
        "model_version": "pdf_struct_ml_v1",
        "dataset": "Mo-Alani/RIT-PDFMal-2026 (MIT, 29 clean-room keyword counts)",
        "calibration_summary": meta_extra,
    }
    meta_bytes = np.frombuffer(
        json.dumps(meta_payload, sort_keys=True).encode("utf-8"), dtype=np.uint8
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        output_path,
        left_child=np.array(left_child, dtype=np.int32),
        right_child=np.array(right_child, dtype=np.int32),
        split_feature=np.array(split_feature, dtype=np.uint16),
        threshold=np.array(threshold, dtype=np.float64),
        leaf_value=np.array(leaf_value, dtype=np.float64),
        default_left=np.array(default_left, dtype=np.uint8),
        tree_offsets=np.array(tree_offsets, dtype=np.int32),
        base_score=np.array([0.0], dtype=np.float64),
        thresholds=np.array([t_med, t_high], dtype=np.float64),
        meta_json=meta_bytes,
    )
    size = output_path.stat().st_size
    if size > PDF_STRUCT_ML_MODEL_MAX_BYTES:
        raise RuntimeError(f"Export exceeds cap: {size} > {PDF_STRUCT_ML_MODEL_MAX_BYTES}")
    sha_hex = _sha256_file(output_path)
    loaded = load_pdf_struct_ml_model(
        output_path, expected_sha256=sha_hex, rules_root=output_path.parent.parent
    )
    lgb_probs = np.asarray(
        booster.predict(parity_x, num_iteration=booster.best_iteration), dtype=np.float64
    )
    np_probs = np.asarray([loaded.predict_proba(parity_x[i]) for i in range(len(parity_x))])
    max_diff = float(np.max(np.abs(lgb_probs - np_probs)))
    if max_diff > 1e-6:
        raise RuntimeError(f"LightGBM vs NumPy parity failed: {max_diff:.3e}")
    print(
        f"EXPORTED {output_path} size={size}B ({size/1024:.1f} KiB) "
        f"trees={len(tree_offsets)} sha256={sha_hex} parity_diff={max_diff:.3e}"
    )
    return sha_hex, len(tree_offsets), len(left_child), max_diff


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--csv",
        type=Path,
        default=Path(r"C:\MalazData\rit_pdfmal_2026\rit-pdfmal-2026.csv"),
    )
    ap.add_argument(
        "--clean-cal-dir",
        type=Path,
        default=Path(r"C:\MalazData\clean_sets_v1\clean-cal-v1"),
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=ROOT / "rules/models/pdf_struct_ml_v1.npz",
    )
    ap.add_argument(
        "--report",
        type=Path,
        default=Path(r"C:\MalazData\rit_pdfmal_2026\training_report.json"),
    )
    args = ap.parse_args()

    with args.csv.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        cols = [c.strip() for c in next(reader)]
        rows = [r for r in reader if len(r) == len(cols)]

    col_idx = {c: i for i, c in enumerate(cols)}
    keep_idx = [col_idx[name] for name, _ in PDF_STRUCT_KEYWORD_SPECS]
    X_raw = np.asarray(
        [[float(r[i].strip()) for i in keep_idx] for r in rows], dtype=np.float32
    )
    y_raw = np.asarray([int(r[col_idx["Label"]].strip()) for r in rows], dtype=np.int32)

    # Deterministic, order-independent deduplication: drop vectors with conflicting labels.
    by_key: dict[bytes, tuple[int, set[int]]] = {}
    for i, row in enumerate(X_raw):
        k = row.tobytes()
        entry = by_key.get(k)
        if entry is None:
            by_key[k] = (i, {int(y_raw[i])})
        else:
            entry[1].add(int(y_raw[i]))

    uniq_idx: list[int] = []
    conflict_count = 0
    for idx_first, labels in by_key.values():
        if len(labels) > 1:
            conflict_count += 1
            continue
        uniq_idx.append(idx_first)
    uniq_idx.sort()
    Xu, yu = X_raw[uniq_idx], y_raw[uniq_idx]
    print(
        f"Unique rows: {len(yu)} (benign={int((yu==0).sum())}, "
        f"malicious={int(yu.sum())}, dropped_conflicts={conflict_count})"
    )

    params: dict[str, Any] = {
        "objective": "binary",
        "metric": "auc",
        "deterministic": True,
        "force_col_wise": True,
        "learning_rate": 0.05,
        "num_leaves": 31,
        "max_depth": 7,
        "min_child_samples": 30,
        "subsample": 0.8,
        "subsample_freq": 1,
        "colsample_bytree": 0.8,
        "reg_lambda": 5.0,
        "seed": SEED,
        "bagging_seed": SEED,
        "feature_fraction_seed": SEED,
        "verbose": -1,
    }

    # 1) 5-fold stratified CV on deduplicated rows
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    oof = np.zeros(len(yu), dtype=np.float64)
    for tr, va in skf.split(Xu, yu):
        dtr = lgb.Dataset(Xu[tr], label=yu[tr])
        dva = lgb.Dataset(Xu[va], label=yu[va], reference=dtr)
        bst = lgb.train(
            params,
            dtr,
            num_boost_round=1000,
            valid_sets=[dva],
            callbacks=[lgb.early_stopping(50, verbose=False)],
        )
        oof[va] = bst.predict(Xu[va], num_iteration=bst.best_iteration)
    cv_auc = float(roc_auc_score(yu, oof))
    cv_pr = float(average_precision_score(yu, oof))
    print(f"5-fold deduped CV: ROC-AUC={cv_auc:.5f} PR-AUC={cv_pr:.5f}")

    # 2) Strict 60/20/20 split: train / cal / test
    X_trva, X_te, y_trva, y_te = train_test_split(
        Xu, yu, test_size=0.2, stratify=yu, random_state=SEED
    )
    X_tr, X_ca, y_tr, y_ca = train_test_split(
        X_trva, y_trva, test_size=0.25, stratify=y_trva, random_state=SEED
    )
    dtr = lgb.Dataset(X_tr, label=y_tr)
    dca = lgb.Dataset(X_ca, label=y_ca, reference=dtr)
    final_bst = lgb.train(
        params,
        dtr,
        num_boost_round=1000,
        valid_sets=[dca],
        callbacks=[lgb.early_stopping(50, verbose=False)],
    )

    p_ca = final_bst.predict(X_ca, num_iteration=final_bst.best_iteration)
    ben_ca = np.sort(p_ca[y_ca == 0])

    # Real local benign calibration check (ONLY clean-cal-v1 + corpus_v2 benign!)
    local_probs: list[float] = []
    for d in (args.clean_cal_dir, ROOT / "tests/data/benign", ROOT / "tests/data/corpus_v2"):
        if not d.is_dir():
            continue
        for fp in d.rglob("*.pdf"):
            if d.name == "corpus_v2" and not fp.name.startswith("benign_"):
                continue
            vec, sk = extract_pdf_struct_keywords(fp.read_bytes())
            if sk is None and vec is not None:
                local_probs.append(
                    float(final_bst.predict(vec.reshape(1, -1), num_iteration=final_bst.best_iteration)[0])
                )
    local_max = max(local_probs) if local_probs else 0.0

    # Conservative thresholds: 0 FP on cal + wide margin above real clean-cal-v1 PDFs
    t_high_raw = float(ben_ca[-1]) + 1e-4
    t_high = min(0.995, max(t_high_raw, local_max + 0.20))
    idx_med = max(0, len(ben_ca) - max(1, int(len(ben_ca) * 0.001)) - 1)
    t_med = min(t_high - 1e-4, max(float(ben_ca[idx_med]) + 1e-4, local_max + 0.10))

    # One-shot evaluation on held-out 20% test split
    p_te = final_bst.predict(X_te, num_iteration=final_bst.best_iteration)
    te_ben = p_te[y_te == 0]
    te_mal = p_te[y_te == 1]
    meta_extra = {
        "cv_roc_auc": round(cv_auc, 6),
        "cv_pr_auc": round(cv_pr, 6),
        "local_cal_benign_n": len(local_probs),
        "local_cal_benign_max": round(local_max, 6),
        "t_med": round(t_med, 6),
        "t_high": round(t_high, 6),
        "test_roc_auc": round(float(roc_auc_score(y_te, p_te)), 6),
        "test_fp_high": int(np.sum(te_ben >= t_high)),
        "test_n_ben": len(te_ben),
        "test_tpr_high": round(float(np.mean(te_mal >= t_high)), 6),
        "test_fp_med": int(np.sum(te_ben >= t_med)),
        "test_tpr_med": round(float(np.mean(te_mal >= t_med)), 6),
        "n_unique": len(yu),
        "conflict_count": conflict_count,
    }
    print("CALIBRATION:", json.dumps(meta_extra, indent=2))
    sha, n_trees, total_nodes, parity_diff = _export_npz(
        final_bst,
        args.out,
        t_med=t_med,
        t_high=t_high,
        meta_extra=meta_extra,
        parity_x=X_te[:250],
    )
    meta_extra["sha256"] = sha
    meta_extra["n_trees"] = n_trees
    meta_extra["total_nodes"] = total_nodes
    meta_extra["parity_diff"] = float(f"{parity_diff:.3e}")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(meta_extra, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
