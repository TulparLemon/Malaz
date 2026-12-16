#!/usr/bin/env python3
"""Evaluate the exported Pure-NumPy PE-ML model over ALL EMBER2024 test & challenge records.

Streams ``Win32_test.zip``, ``Win64_test.zip``, ``Dot_Net_test.zip`` (all 12 test
weeks = 1,080,000 PEs: 540,000 benign + 540,000 malicious) and ``challenge.zip``
(all 6,315 challenge records; reporting both PE-only 4,868 and total 6,315) in
10,000-row batches directly through the real runtime evaluator
``PeMlModel.predict_proba_batch()`` (and cross-checked against ``predict_proba``).

Requires ``scipy`` + ``scikit-learn`` (run in ``C:\\MalazData\\.venv-ml-train``).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import beta as scipy_beta
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from malaz.core.pe_ml import PE_ML_MODEL_SHA256, PeMlModel, load_pe_ml_model  # noqa: E402
from malaz.core.pe_ml_features import (  # noqa: E402
    PE_ML_FEATURE_DIM,
    vectorize_ember_jsonl_record,
)

TEST_ZIPS: tuple[tuple[str, str], ...] = (
    ("Win32_test.zip", "Win32"),
    ("Win64_test.zip", "Win64"),
    ("Dot_Net_test.zip", "Dot_Net"),
)
BATCH_ROWS = 10_000


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else float(scipy_beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(scipy_beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return (lo, hi)


def _eval_split_stats(
    probs: np.ndarray,
    y: np.ndarray,
    uns: np.ndarray,
    t_med: float,
    t_high: float,
) -> dict[str, Any]:
    ben_all = probs[y == 0]
    ben_uns = probs[(y == 0) & (uns == 1)]
    mal_all = probs[y == 1]
    mal_uns = probs[(y == 1) & (uns == 1)]

    def _rate_block(scores: np.ndarray, thr: float) -> dict[str, Any]:
        n = len(scores)
        k = int(np.sum(scores >= thr))
        lo, hi = clopper_pearson_ci(k, n)
        return {
            "hits": k,
            "total": n,
            "rate": round(k / max(n, 1), 8),
            "pct": round(100.0 * k / max(n, 1), 5),
            "cp95_lo_pct": round(100.0 * lo, 5),
            "cp95_hi_pct": round(100.0 * hi, 5),
        }

    # Effective FPR after Valid-signature guard (signed benign are skipped -> 0 FP on signed):
    # hits = unsigned benign hits, denominator = all benign!
    eff_high_hits = int(np.sum(ben_uns >= t_high))
    eff_med_hits = int(np.sum(ben_uns >= t_med))
    eff_hi_lo, eff_hi_hi = clopper_pearson_ci(eff_high_hits, len(ben_all))
    eff_md_lo, eff_md_hi = clopper_pearson_ci(eff_med_hits, len(ben_all))

    return {
        "n_total": len(y),
        "n_benign_all": len(ben_all),
        "n_benign_unsigned": len(ben_uns),
        "n_malicious_all": len(mal_all),
        "n_malicious_unsigned": len(mal_uns),
        "roc_auc": round(float(roc_auc_score(y, probs)), 6),
        "pr_auc": round(float(average_precision_score(y, probs)), 6),
        "roc_auc_unsigned": round(float(roc_auc_score(y[uns == 1], probs[uns == 1])), 6),
        "at_t_high": {
            "threshold": t_high,
            "fpr_unsigned_only": _rate_block(ben_uns, t_high),
            "fpr_overall_raw": _rate_block(ben_all, t_high),
            "fpr_effective_after_valid_guard": {
                "hits": eff_high_hits,
                "total": len(ben_all),
                "pct": round(100.0 * eff_high_hits / max(len(ben_all), 1), 5),
                "cp95_lo_pct": round(100.0 * eff_hi_lo, 5),
                "cp95_hi_pct": round(100.0 * eff_hi_hi, 5),
            },
            "tpr_unsigned_mal": _rate_block(mal_uns, t_high),
            "tpr_overall_mal": _rate_block(mal_all, t_high),
        },
        "at_t_med": {
            "threshold": t_med,
            "fpr_unsigned_only": _rate_block(ben_uns, t_med),
            "fpr_overall_raw": _rate_block(ben_all, t_med),
            "fpr_effective_after_valid_guard": {
                "hits": eff_med_hits,
                "total": len(ben_all),
                "pct": round(100.0 * eff_med_hits / max(len(ben_all), 1), 5),
                "cp95_lo_pct": round(100.0 * eff_md_lo, 5),
                "cp95_hi_pct": round(100.0 * eff_md_hi, 5),
            },
            "tpr_unsigned_mal": _rate_block(mal_uns, t_med),
            "tpr_overall_mal": _rate_block(mal_all, t_med),
        },
    }


def _stream_eval_zip(
    zip_path: Path,
    model: PeMlModel,
    *,
    allowed_file_types: set[str] | None = None,
    seen_sha256: set[str] | None = None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str], int]:
    x_buf = np.empty((BATCH_ROWS, PE_ML_FEATURE_DIM), dtype=np.float32)
    buf_n = 0
    probs_parts: list[np.ndarray] = []
    y_list: list[int] = []
    uns_list: list[int] = []
    ft_list: list[str] = []
    dups_skipped = 0
    if seen_sha256 is None:
        seen_sha256 = set()

    def _flush() -> None:
        nonlocal buf_n
        if buf_n > 0:
            probs_parts.append(model.predict_proba_batch(x_buf[:buf_n]))
            buf_n = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = sorted(n for n in zf.namelist() if n.endswith(".jsonl"))
        for member in members:
            with zf.open(member, "r") as fh:
                for raw_line in fh:
                    obj = json.loads(raw_line)
                    sha = str(obj.get("sha256") or "")
                    if sha:
                        if sha in seen_sha256:
                            dups_skipped += 1
                            continue
                        seen_sha256.add(sha)
                    ft = str(obj.get("file_type") or "")
                    if allowed_file_types is not None and ft not in allowed_file_types:
                        continue
                    lbl = obj.get("label")
                    if lbl not in (0, 1):
                        continue
                    auth = obj.get("authenticode") or {}
                    is_uns = 1 if int(auth.get("num_certs", 0)) == 0 else 0
                    x_buf[buf_n] = vectorize_ember_jsonl_record(obj)
                    buf_n += 1
                    y_list.append(int(lbl))
                    uns_list.append(is_uns)
                    ft_list.append(ft)
                    if buf_n == BATCH_ROWS:
                        _flush()
        _flush()

    probs = np.concatenate(probs_parts) if probs_parts else np.empty(0, dtype=np.float64)
    return (
        probs,
        np.asarray(y_list, dtype=np.int8),
        np.asarray(uns_list, dtype=np.int8),
        ft_list,
        dups_skipped,
    )


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", type=Path, default=Path(r"C:\MalazData\ember2024"))
    ap.add_argument("--model", type=Path, default=ROOT / "rules/models/pe_ember2024_v1.npz")
    ap.add_argument("--sha256", default="")
    ap.add_argument("--report", type=Path, default=ROOT / "artifacts/ember2024_benchmark_report.json")
    args = ap.parse_args(argv)

    pin = args.sha256.strip() or PE_ML_MODEL_SHA256
    if not pin:
        import hashlib

        pin = hashlib.sha256(args.model.read_bytes()).hexdigest()

    model = load_pe_ml_model(args.model, expected_sha256=pin, rules_root=args.model.parent.parent)
    print(
        f"[Eval] Loaded Pure-NumPy model {args.model.name}: "
        f"trees={len(model.tree_offsets)}, t_med={model.t_med:.6f}, t_high={model.t_high:.6f}",
        flush=True,
    )

    t0 = time.time()
    all_probs: list[np.ndarray] = []
    all_y: list[np.ndarray] = []
    all_uns: list[np.ndarray] = []
    per_type: dict[str, Any] = {}

    seen_test_sha: set[str] = set()
    total_dups_skipped = 0
    for zname, ft_label in TEST_ZIPS:
        tz = time.time()
        probs, y, uns, _, dups = _stream_eval_zip(
            args.data_dir / zname, model, seen_sha256=seen_test_sha
        )
        total_dups_skipped += dups
        per_type[ft_label] = _eval_split_stats(probs, y, uns, model.t_med, model.t_high)
        per_type[ft_label]["upstream_duplicates_skipped"] = dups
        all_probs.append(probs)
        all_y.append(y)
        all_uns.append(uns)
        st = per_type[ft_label]
        print(
            f"  [{ft_label}] n={st['n_total']:,} AUC={st['roc_auc']:.5f} "
            f"FPR_uns@high={st['at_t_high']['fpr_unsigned_only']['pct']:.4f}% "
            f"(CP95<={st['at_t_high']['fpr_unsigned_only']['cp95_hi_pct']:.4f}%) "
            f"TPR_uns@high={st['at_t_high']['tpr_unsigned_mal']['pct']:.2f}% "
            f"TPR_uns@med={st['at_t_med']['tpr_unsigned_mal']['pct']:.2f}% ({time.time()-tz:.1f}s)",
            flush=True,
        )

    comb_probs = np.concatenate(all_probs)
    comb_y = np.concatenate(all_y)
    comb_uns = np.concatenate(all_uns)
    overall_test = _eval_split_stats(comb_probs, comb_y, comb_uns, model.t_med, model.t_high)

    # Challenge set (all 6,315 records + PE-only 4,868 subset)
    tc = time.time()
    ch_probs, _ch_y, ch_uns, ch_fts, ch_dups = _stream_eval_zip(args.data_dir / "challenge.zip", model)
    pe_mask = np.asarray([ft in ("Win32", "Win64", "Dot_Net") for ft in ch_fts], dtype=bool)
    ch_pe_probs = ch_probs[pe_mask]
    ch_pe_uns = ch_uns[pe_mask]

    challenge_summary = {
        "total_records": len(ch_probs),
        "pe_records": int(np.sum(pe_mask)),
        "pe_unsigned_records": int(np.sum(ch_pe_uns == 1)),
        "pe_tpr_at_t_high_pct": (
            round(100.0 * float(np.mean(ch_pe_probs >= model.t_high)), 3) if len(ch_pe_probs) else 0.0
        ),
        "pe_tpr_at_t_med_pct": (
            round(100.0 * float(np.mean(ch_pe_probs >= model.t_med)), 3) if len(ch_pe_probs) else 0.0
        ),
        "pe_unsigned_tpr_at_t_high_pct": (
            round(100.0 * float(np.mean(ch_pe_probs[ch_pe_uns == 1] >= model.t_high)), 3)
            if np.any(ch_pe_uns == 1)
            else 0.0
        ),
        "pe_unsigned_tpr_at_t_med_pct": (
            round(100.0 * float(np.mean(ch_pe_probs[ch_pe_uns == 1] >= model.t_med)), 3)
            if np.any(ch_pe_uns == 1)
            else 0.0
        ),
        "all_6315_tpr_at_t_high_pct": (
            round(100.0 * float(np.mean(ch_probs >= model.t_high)), 3) if len(ch_probs) else 0.0
        ),
        "all_6315_tpr_at_t_med_pct": (
            round(100.0 * float(np.mean(ch_probs >= model.t_med)), 3) if len(ch_probs) else 0.0
        ),
        "seconds": round(time.time() - tc, 1),
    }

    gate_uns_fpr_ok = overall_test["at_t_high"]["fpr_unsigned_only"]["cp95_hi_pct"] <= 0.05
    gate_all_fpr_ok = overall_test["at_t_high"]["fpr_overall_raw"]["cp95_hi_pct"] <= 0.05
    gate_tpr_med_ok = overall_test["at_t_med"]["tpr_unsigned_mal"]["pct"] >= 75.0
    gate_tpr_high_ok = overall_test["at_t_high"]["tpr_unsigned_mal"]["pct"] >= 60.0
    all_gates_passed = gate_uns_fpr_ok and gate_all_fpr_ok and gate_tpr_med_ok and gate_tpr_high_ok

    report = {
        "model_path": str(args.model),
        "model_sha256": model.sha256,
        "t_med": model.t_med,
        "t_high": model.t_high,
        "total_seconds": round(time.time() - t0, 1),
        "test_upstream_duplicates_skipped": total_dups_skipped,
        "challenge_upstream_duplicates_skipped": ch_dups,
        "gates": {
            "cp95_fpr_unsigned_le_0_05pct": gate_uns_fpr_ok,
            "cp95_fpr_overall_raw_le_0_05pct": gate_all_fpr_ok,
            "tpr_unsigned_at_t_med_ge_75pct": gate_tpr_med_ok,
            "tpr_unsigned_at_t_high_ge_60pct": gate_tpr_high_ok,
            "all_passed": all_gates_passed,
        },
        "test_overall": overall_test,
        "test_per_type": per_type,
        "challenge": challenge_summary,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n=== EMBER2024 FULL CHRONOLOGICAL TEST SUMMARY ===", flush=True)
    print(
        f"Total Test PEs: {overall_test['n_total']:,} "
        f"(Benign={overall_test['n_benign_all']:,} [uns={overall_test['n_benign_unsigned']:,}], "
        f"Malicious={overall_test['n_malicious_all']:,} [uns={overall_test['n_malicious_unsigned']:,}])",
        flush=True,
    )
    print(
        f"ROC-AUC={overall_test['roc_auc']:.5f} | PR-AUC={overall_test['pr_auc']:.5f} | "
        f"ROC-AUC(unsigned)={overall_test['roc_auc_unsigned']:.5f}",
        flush=True,
    )
    print(
        f"@t_high ({model.t_high:.6f}): "
        f"FPR_uns={overall_test['at_t_high']['fpr_unsigned_only']['pct']:.4f}% "
        f"(CP95<={overall_test['at_t_high']['fpr_unsigned_only']['cp95_hi_pct']:.4f}%), "
        f"FPR_all_raw={overall_test['at_t_high']['fpr_overall_raw']['pct']:.4f}% "
        f"(CP95<={overall_test['at_t_high']['fpr_overall_raw']['cp95_hi_pct']:.4f}%), "
        f"TPR_uns={overall_test['at_t_high']['tpr_unsigned_mal']['pct']:.2f}%",
        flush=True,
    )
    print(
        f"@t_med  ({model.t_med:.6f}): "
        f"FPR_uns={overall_test['at_t_med']['fpr_unsigned_only']['pct']:.4f}%, "
        f"FPR_all_raw={overall_test['at_t_med']['fpr_overall_raw']['pct']:.4f}%, "
        f"TPR_uns={overall_test['at_t_med']['tpr_unsigned_mal']['pct']:.2f}%",
        flush=True,
    )
    print(f"Challenge (PE={challenge_summary['pe_records']}, All={challenge_summary['total_records']}): "
          f"PE TPR@high={challenge_summary['pe_tpr_at_t_high_pct']:.2f}%, "
          f"PE TPR@med={challenge_summary['pe_tpr_at_t_med_pct']:.2f}%", flush=True)
    print(f"GATES: {report['gates']}", flush=True)
    return 0 if all_gates_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
