#!/usr/bin/env python3
"""Reproducible, zero-leakage offline training for Malaz Script & HTML ML (Spec 024 Rev. 2).

Run exclusively inside the separate training venv ``C:\\MalazData\\.venv-ml-train``
(``scripts/requirements-ml-train.txt``). NEVER install training packages into
``C:\\Malaz\\.venv``.

Pipeline summary:
1. Strict fail-closed Air-Gap ``.npz`` schema validation (``allow_pickle=False``,
   exact 5 numeric members, 0 ZIP comments, bounded uncompressed cap, all finite).
2. 100 % SPDX-clean Hard-Benign dataset loading with deterministic
   ``vendor_group``-disjoint 60 % train / 25 % calibration / 15 % holdout split
   (+ ``clean-cal-v1`` & ``corpus_v2`` benign scripts exclusively in calibration).
3. Per-type ``sample_weight`` normalization across all 7 script/HTML/SVG types.
4. Mandatory 5-fold group-disjoint CV stability check (``std(ROC-AUC) <= 0.05``)
   and Block 1-4 (68 dims) vs Block 1-5 (160 dims) ablation study.
5. Quantified calibration of ``(t_med, t_high)`` with per-type FPR audit & TPR
   floor check (>= 50 %).
6. Export to ``rules/models/script_ml_v1.npz`` (<= 0.8 MiB), LightGBM-vs-NumPy
   parity check (<= 1e-6), single unburned Hard-Benign holdout evaluation, and
   JSON report written to ``C:\\MalazData\\script_ml_training_report.json``.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import threading
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
import psutil
from numpy.lib import format as np_format
from scipy.stats import beta as scipy_beta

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
from sklearn.model_selection import GroupKFold

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from malaz import config  # noqa: E402
from malaz.core import magic  # noqa: E402
from malaz.core.scoring import compute_score  # noqa: E402
from malaz.core.script_ml import (  # noqa: E402
    SCRIPT_ML_SCHEMA_VERSION,
    load_script_ml_model,
)
from malaz.core.script_ml_features import (  # noqa: E402
    SCRIPT_ML_FEATURE_DIM,
    SCRIPT_ML_TYPE_TO_ID,
    SCRIPT_ML_TYPES,
    extract_script_ml_features,
    resolve_script_ml_route,
)
from malaz.core.toolpath import is_path_reparse_or_symlink  # noqa: E402
from malaz.core.yara_engine import is_contained  # noqa: E402
from malaz.lab.script_ml_extract import (  # noqa: E402
    AIRGAP_NPZ_MAX_UNCOMPRESSED_BYTES,
    AIRGAP_NPZ_REQUIRED_MEMBERS,
    AIRGAP_NPZ_SCHEMA_VERSION,
)
from malaz.models import (  # noqa: E402
    CAT_CONTENT,
    AnalysisContext,
    Indicator,
    RiskLevel,
    Severity,
)
from malaz.pipelines.generic_pipeline import GenericPipeline  # noqa: E402
from malaz.pipelines.web_pipeline import WebContentPipeline  # noqa: E402

ALLOWED_SPDX_LICENSES: frozenset[str] = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0"}
)
EXPORT_MAX_BYTES: int = int(0.8 * 1024 * 1024)  # Spec 024 hard target <= 0.8 MiB
RAM_LIMIT_BYTES: int = int(3.5 * 1024 * 1024 * 1024)
SEED: int = 42


class PeakRamGuard:
    """Background psutil RSS watchdog enforcing < 3.5 GB peak RAM fail-closed."""

    def __init__(self, limit_bytes: int = RAM_LIMIT_BYTES, interval: float = 0.5) -> None:
        self.limit_bytes = limit_bytes
        self.interval = interval
        self.peak_rss: int = 0
        self.exceeded: bool = False
        self._proc = psutil.Process()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self.sample()
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)

    def sample(self) -> int:
        rss = int(self._proc.memory_info().rss)
        if rss > self.peak_rss:
            self.peak_rss = rss
        if rss > self.limit_bytes:
            self.exceeded = True
        return rss

    def check(self, stage: str) -> None:
        rss = self.sample()
        if self.exceeded or rss > self.limit_bytes:
            raise MemoryError(
                f"psutil RAM guard tripped during {stage}: "
                f"RSS={rss / (1024**3):.2f} GB > {self.limit_bytes / (1024**3):.2f} GB"
            )

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.sample()


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact two-sided (1 - alpha) Clopper-Pearson confidence interval."""
    if n <= 0:
        return 0.0, 1.0
    lo = 0.0 if k <= 0 else float(scipy_beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k >= n else float(scipy_beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return lo, hi


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# Fail-Closed Air-Gap .npz Schema Validator (Spec 024 §D.1 / §D.3)
# --------------------------------------------------------------------------- #


def load_and_validate_airgap_npz(
    npz_path: Path,
    *,
    max_uncompressed_bytes: int = AIRGAP_NPZ_MAX_UNCOMPRESSED_BYTES,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Strictly validate and load an anonymous numeric Air-Gap ``.npz`` export.

    Fail-closed checks:
    * Archive comment and every member comment must be empty.
    * Member set must equal ``AIRGAP_NPZ_REQUIRED_MEMBERS`` (no extras, no dupes).
    * Streamed uncompressed bytes must match ZIP headers and stay <= 32 MiB.
    * Every member is parsed with ``allow_pickle=False``.
    * Strict dtypes, shapes, finite floats, ``file_type_id < 7``, ``schema_version == 1``.
    """
    if not npz_path.is_file():
        raise ValueError(f"Air-Gap NPZ not found: {npz_path}")

    loaded: dict[str, np.ndarray] = {}
    total_uncompressed = 0

    with zipfile.ZipFile(npz_path, "r") as zf:
        if zf.comment:
            raise ValueError(f"Air-Gap NPZ has non-empty ZIP archive comment: {npz_path}")
        infos = zf.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)):
            raise ValueError("Air-Gap NPZ contains duplicate ZIP member names")
        if set(names) != AIRGAP_NPZ_REQUIRED_MEMBERS:
            raise ValueError(
                f"Air-Gap NPZ member mismatch: got {sorted(names)}, "
                f"expected {sorted(AIRGAP_NPZ_REQUIRED_MEMBERS)}"
            )

        for info in infos:
            if info.comment:
                raise ValueError(
                    f"Air-Gap NPZ member {info.filename!r} has non-empty ZIP comment"
                )
            if info.file_size < 0 or info.file_size > max_uncompressed_bytes:
                raise ValueError(
                    f"Air-Gap NPZ member {info.filename!r} exceeds uncompressed limit"
                )
            remaining = max_uncompressed_bytes - total_uncompressed
            chunks: list[bytes] = []
            read_total = 0
            with zf.open(info, "r") as fh:
                while True:
                    chunk = fh.read(min(65536, remaining - read_total + 1))
                    if not chunk:
                        break
                    read_total += len(chunk)
                    if read_total > remaining:
                        raise ValueError("Air-Gap NPZ exceeds total uncompressed 32 MiB cap")
                    chunks.append(chunk)
            if read_total != info.file_size:
                raise ValueError(
                    f"Air-Gap NPZ spoofed ZIP size on {info.filename!r}: "
                    f"header={info.file_size}, actual={read_total}"
                )
            total_uncompressed += read_total
            arr = np_format.read_array(io.BytesIO(b"".join(chunks)), allow_pickle=False)
            loaded[info.filename] = arr

    sv = loaded["schema_version.npy"]
    if sv.dtype != np.int32 or sv.shape != (1,) or int(sv[0]) != AIRGAP_NPZ_SCHEMA_VERSION:
        raise ValueError(f"Invalid Air-Gap schema_version: dtype={sv.dtype}, shape={sv.shape}, val={sv}")

    x_mat = loaded["X.npy"]
    y_vec = loaded["y.npy"]
    t_ids = loaded["file_type_id.npy"]
    c_grp = loaded["cluster_group.npy"]

    if x_mat.dtype != np.float32 or x_mat.ndim != 2 or x_mat.shape[1] != SCRIPT_ML_FEATURE_DIM:
        raise ValueError(f"Invalid X array: dtype={x_mat.dtype}, shape={x_mat.shape}")
    if not bool(np.all(np.isfinite(x_mat))):
        raise ValueError("Non-finite values detected in Air-Gap X matrix")

    n = int(x_mat.shape[0])
    if y_vec.dtype != np.uint8 or y_vec.shape != (n,):
        raise ValueError(f"Invalid y array: dtype={y_vec.dtype}, shape={y_vec.shape}")
    if not bool(np.all((y_vec == 0) | (y_vec == 1))):
        raise ValueError("Air-Gap y array contains values outside {0, 1}")

    if t_ids.dtype != np.uint8 or t_ids.shape != (n,):
        raise ValueError(f"Invalid file_type_id array: dtype={t_ids.dtype}, shape={t_ids.shape}")
    if n > 0 and int(np.max(t_ids)) >= len(SCRIPT_ML_TYPES):
        raise ValueError(f"file_type_id out of range [0..{len(SCRIPT_ML_TYPES) - 1}]")

    if c_grp.dtype != np.uint64 or c_grp.shape != (n,):
        raise ValueError(f"Invalid cluster_group array: dtype={c_grp.dtype}, shape={c_grp.shape}")

    return x_mat, y_vec, t_ids, c_grp


# --------------------------------------------------------------------------- #
# Hard-Benign Dataset Loading & Vendor-Disjoint 60/25/15 Split
# --------------------------------------------------------------------------- #


def _vendor_group_to_u64(vendor_group: str) -> int:
    digest = hashlib.sha256(f"benign_vg:{vendor_group.lower()}".encode()).digest()
    # Set top bit = 0 (benign namespace) vs malicious random uint64 (masked separately)
    return int.from_bytes(digest[:8], "little") & ((1 << 63) - 1)


def _bucket_ratio(key: str, seed: int = SEED) -> float:
    digest = hashlib.sha256(f"{seed}:{key}".encode()).digest()
    return int.from_bytes(digest[:4], "big") / float(1 << 32)


def assign_balanced_group_splits(
    group_keys: list[str],
    type_ids: np.ndarray,
    target_fracs: tuple[float, ...],
    *,
    seed: int = SEED,
) -> np.ndarray:
    """Deterministically assign whole groups to splits matching ``target_fracs``.

    Guarantees 100 % group disjointness across splits, balances total counts
    closely around ``target_fracs`` (preventing starved holdouts on uneven
    vendor/cluster sizes), and prefers covering missing file types per split.
    """
    n = len(group_keys)
    n_splits = len(target_fracs)
    if n == 0:
        return np.zeros(0, dtype=np.int8)

    by_group: dict[str, list[int]] = {}
    for idx, key in enumerate(group_keys):
        by_group.setdefault(key, []).append(idx)

    # Sort largest groups first with deterministic SHA-256 tie-breaker.
    ordered_groups = sorted(
        by_group.items(),
        key=lambda kv: (-len(kv[1]), hashlib.sha256(f"{seed}:{kv[0]}".encode()).hexdigest()),
    )

    counts = [0] * n_splits
    type_counts: list[Counter[int]] = [Counter() for _ in range(n_splits)]
    splits = np.zeros(n, dtype=np.int8)
    total = float(n)

    for _key, indices in ordered_groups:
        grp_types = {int(type_ids[i]) for i in indices}
        best_s = 0
        best_score = -1e18
        for s in range(n_splits):
            deficit = target_fracs[s] - (counts[s] / total)
            # Small coverage bonus if split s is missing any file_type in this group
            # and has not already overshot its target quota.
            missing_bonus = 0.0
            if counts[s] <= target_fracs[s] * total * 1.05:
                missing_types = sum(1 for t in grp_types if type_counts[s][t] == 0)
                missing_bonus = 0.03 * missing_types
            score = deficit + missing_bonus
            if score > best_score:
                best_score = score
                best_s = s
        for i in indices:
            splits[i] = best_s
            type_counts[best_s][int(type_ids[i])] += 1
        counts[best_s] += len(indices)

    return splits


def load_hard_benign_dataset(
    benign_dir: Path,
    ram_guard: PeakRamGuard,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str], list[str], list[Path]]:
    """Extract 160-dim features for all SPDX-verified files in ``script_ml_benign_v1``."""
    benign_root = benign_dir.resolve()
    manifest_path = benign_root / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError(f"Hard-Benign manifest missing: {manifest_path}")
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = doc.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("Hard-Benign manifest has empty files list")

    xs: list[np.ndarray] = []
    tids: list[int] = []
    vgs: list[str] = []
    shas: list[str] = []
    groups: list[int] = []
    paths: list[Path] = []

    for idx, entry in enumerate(files):
        spdx = str(entry.get("spdx_license", ""))
        if spdx not in ALLOWED_SPDX_LICENSES:
            raise ValueError(f"Forbidden SPDX license in Hard-Benign manifest: {spdx!r}")
        ftype = str(entry.get("file_type", "")).lower()
        if ftype not in SCRIPT_ML_TYPE_TO_ID:
            continue
        rel = str(entry.get("rel_path", ""))
        fpath = benign_root / rel
        if not is_contained(benign_root, fpath) or is_path_reparse_or_symlink(fpath):
            raise ValueError(f"Unsafe Hard-Benign path: {rel!r}")
        if not fpath.is_file():
            raise ValueError(f"Missing Hard-Benign file: {fpath}")
        data = fpath.read_bytes()
        expected_sha = str(entry.get("sha256", "")).strip().lower()
        if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
            raise ValueError(f"Hard-Benign SHA-256 mismatch: {rel!r}")
        vec, skip = extract_script_ml_features(
            data, file_type=ftype, max_bytes=config.SCRIPT_ML_INPUT_MAX_BYTES
        )
        if skip is not None or vec is None:
            continue
        vg = str(entry.get("vendor_group", "unknown")).strip().lower()
        xs.append(vec)
        tids.append(SCRIPT_ML_TYPE_TO_ID[ftype])
        vgs.append(vg)
        shas.append(expected_sha)
        groups.append(_vendor_group_to_u64(vg))
        paths.append(fpath)
        if (idx + 1) % 500 == 0:
            ram_guard.check("load_hard_benign")

    x_mat = np.vstack(xs).astype(np.float32, copy=False)
    tid_arr = np.array(tids, dtype=np.uint8)
    grp_arr = np.array(groups, dtype=np.uint64)
    return x_mat, tid_arr, grp_arr, vgs, shas, paths


def _extract_benign_dir_scripts(
    root_dir: Path, *, max_files: int = 2000
) -> tuple[np.ndarray, np.ndarray, list[Path]]:
    """Extract 160-dim features from benign script/HTML/SVG files in a calibration folder."""
    empty = (
        np.zeros((0, SCRIPT_ML_FEATURE_DIM), dtype=np.float32),
        np.zeros(0, dtype=np.uint8),
        [],
    )
    if not root_dir.is_dir():
        return empty
    xs: list[np.ndarray] = []
    tids: list[int] = []
    paths: list[Path] = []
    for path in sorted(root_dir.rglob("*")):
        if len(xs) >= max_files:
            break
        if not path.is_file():
            continue
        try:
            st = path.stat()
            if st.st_size <= 0 or st.st_size > config.SCRIPT_ML_INPUT_MAX_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        suffix = path.suffix.lower()
        ft = magic.detect(data)
        ft = magic.refine_text_type(ft, suffix)
        ft = magic.refine_script_content(ft, data)
        is_svg = False
        if ft.type in ("xml", "html", "text", "unknown") or suffix == ".svg":
            probe = data[:65536]
            dec = magic.decode_utf16_if_detected(probe) or probe.decode("utf-8", errors="replace")
            is_svg = magic.is_svg_root(dec)
        route, kind = resolve_script_ml_route(ft.type, suffix, is_svg=is_svg)
        if route is None or kind is None:
            continue
        vec, skip = extract_script_ml_features(
            data, file_type=kind, max_bytes=config.SCRIPT_ML_INPUT_MAX_BYTES
        )
        if skip is None and vec is not None:
            xs.append(vec)
            tids.append(SCRIPT_ML_TYPE_TO_ID[kind])
            paths.append(path)
    if not xs:
        return empty
    return np.vstack(xs).astype(np.float32, copy=False), np.array(tids, dtype=np.uint8), paths


def _extract_corpus_v2_benign_scripts() -> tuple[np.ndarray, np.ndarray, list[Path]]:
    """Extract strictly benign script/HTML/SVG fixtures from tests/data/corpus_v2."""
    empty = (
        np.zeros((0, SCRIPT_ML_FEATURE_DIM), dtype=np.float32),
        np.zeros(0, dtype=np.uint8),
        [],
    )
    manifest_p = ROOT / "tests" / "data" / "corpus_v2_manifest.json"
    corpus_dir = ROOT / "tests" / "data" / "corpus_v2"
    if not manifest_p.is_file() or not corpus_dir.is_dir():
        return empty
    doc = json.loads(manifest_p.read_text(encoding="utf-8"))
    entries = (doc.get("fixtures") or doc.get("files")) if isinstance(doc, dict) else []
    xs: list[np.ndarray] = []
    tids: list[int] = []
    paths: list[Path] = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        kind_or_label = str(entry.get("kind") or entry.get("label") or "").strip().lower()
        if kind_or_label != "benign":
            continue
        rel = entry.get("rel_path") or entry.get("name") or ""
        fpath = corpus_dir / str(rel)
        if not fpath.is_file():
            continue
        data = fpath.read_bytes()
        if not data or len(data) > config.SCRIPT_ML_INPUT_MAX_BYTES:
            continue
        suffix = fpath.suffix.lower()
        ft = magic.detect(data)
        ft = magic.refine_text_type(ft, suffix)
        ft = magic.refine_script_content(ft, data)
        is_svg = False
        if ft.type in ("xml", "html", "text", "unknown") or suffix == ".svg":
            probe = data[:65536]
            dec = magic.decode_utf16_if_detected(probe) or probe.decode("utf-8", errors="replace")
            is_svg = magic.is_svg_root(dec)
        route, kind = resolve_script_ml_route(ft.type, suffix, is_svg=is_svg)
        if route is None or kind is None:
            continue
        vec, skip = extract_script_ml_features(
            data, file_type=kind, max_bytes=config.SCRIPT_ML_INPUT_MAX_BYTES
        )
        if skip is None and vec is not None:
            xs.append(vec)
            tids.append(SCRIPT_ML_TYPE_TO_ID[kind])
            paths.append(fpath)
    if not xs:
        return empty
    return np.vstack(xs).astype(np.float32, copy=False), np.array(tids, dtype=np.uint8), paths


def _check_t_med_pipeline_red_escalation(
    cal_ben_paths: list[Path],
    cal_ben_probs: np.ndarray,
    t_med: float,
    t_high: float,
) -> tuple[float, int, int]:
    """Ensure ``t_med`` causes 0 combined RED-FP escalations in static pipeline scoring.

    Implements Spec 024 §D.3: evaluates every calibration benign file scoring
    ``>= t_med`` through GenericPipeline/WebContentPipeline + SCRIPT_ML_SUSPICIOUS
    (weight 15). If any file escalates to RED, raises ``t_med`` above the highest
    escalating score (capped at ``t_high``).
    """
    flagged_indices = np.where(cal_ben_probs >= t_med)[0].tolist()
    if not flagged_indices:
        return t_med, 0, 0

    generic_pipe = GenericPipeline()
    web_pipe = WebContentPipeline()
    prev_enabled = config.SCRIPT_ML_ENABLED
    escalating_probs: list[float] = []
    try:
        config.SCRIPT_ML_ENABLED = False
        for idx in flagged_indices:
            fpath = cal_ben_paths[idx]
            try:
                data = fpath.read_bytes()
            except OSError:
                continue
            suffix = fpath.suffix.lower()
            ft = magic.detect(data)
            ft = magic.refine_text_type(ft, suffix)
            ft = magic.refine_script_content(ft, data)
            ctx = AnalysisContext(
                path=fpath,
                data=data,
                size=len(data),
                detected_type=ft.type,
            )
            inds: list[Indicator] = generic_pipe.analyze(ctx)
            if (
                ft.type in ("html", "xml")
                or suffix in (".html", ".htm", ".shtml", ".xhtml", ".xht", ".hta", ".mht", ".mhtml", ".svg")
            ):
                inds.extend(web_pipe.analyze(ctx))
            base_score = compute_score(inds)
            with_ml = compute_score(
                [
                    *inds,
                    Indicator(
                        rule_id="SCRIPT_ML_SUSPICIOUS",
                        title="Offline-Skript-ML: Auffällig",
                        detail="Calibration RED-FP escalation guard",
                        severity=Severity.LOW,
                        category=CAT_CONTENT,
                        weight=15,
                        source="script_ml_cal",
                    ),
                ]
            )
            if with_ml.risk_level == RiskLevel.RED and base_score.risk_level != RiskLevel.RED:
                escalating_probs.append(float(cal_ben_probs[idx]))
    finally:
        config.SCRIPT_ML_ENABLED = prev_enabled

    if not escalating_probs:
        return t_med, 0, 0

    raised = min(t_high, max(escalating_probs) + 1e-6)
    remaining = sum(1 for pr in escalating_probs if pr >= raised)
    return raised, len(escalating_probs), remaining


# --------------------------------------------------------------------------- #
# Per-Type Sample Weighting & Model Training
# --------------------------------------------------------------------------- #


def compute_per_type_sample_weights(y: np.ndarray, type_ids: np.ndarray) -> np.ndarray:
    """Equalize P(malicious | file_type) to the global class prior across all 7 types.

    Equalizing each file type to ``p_global = mean(y)`` (rather than inflating
    rare-positive types to 0.50 with 30x spikes) eliminates ``file_type`` prior
    shortcuts while preserving well-calibrated base-rate probabilities.
    """
    n = len(y)
    weights = np.ones(n, dtype=np.float64)
    if n == 0:
        return weights
    p_global = float(np.mean(y == 1))
    if not (0.0 < p_global < 1.0):
        return weights
    for tid in range(len(SCRIPT_ML_TYPES)):
        mask_t = type_ids == tid
        if not np.any(mask_t):
            continue
        pos_mask = mask_t & (y == 1)
        neg_mask = mask_t & (y == 0)
        n_pos = int(np.sum(pos_mask))
        n_neg = int(np.sum(neg_mask))
        if n_pos > 0 and n_neg > 0:
            type_total = float(n_pos + n_neg)
            w_pos = min(10.0, (type_total * p_global) / float(n_pos))
            w_neg = min(10.0, (type_total * (1.0 - p_global)) / float(n_neg))
            weights[pos_mask] = w_pos
            weights[neg_mask] = w_neg
    mean_w = float(np.mean(weights))
    if mean_w > 0.0:
        weights /= mean_w
    return weights


def _lgb_params() -> dict[str, Any]:
    return {
        "objective": "binary",
        "metric": "binary_logloss",
        "boosting_type": "gbdt",
        "max_depth": 5,
        "num_leaves": 23,
        "min_child_samples": 40,
        "colsample_bytree": 0.6,
        "subsample": 0.8,
        "subsample_freq": 1,
        "reg_lambda": 10.0,
        "reg_alpha": 2.0,
        "learning_rate": 0.07,
        "deterministic": True,
        "force_col_wise": True,
        "seed": SEED,
        "feature_fraction_seed": SEED,
        "bagging_seed": SEED,
        "data_random_seed": SEED,
        "verbose": -1,
        "n_jobs": 4,
    }


def _train_booster(
    x_tr: np.ndarray,
    y_tr: np.ndarray,
    w_tr: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    w_val: np.ndarray,
    *,
    num_boost_round: int = 250,
) -> tuple[lgb.Booster, int]:
    dtrain = lgb.Dataset(x_tr, label=y_tr, weight=w_tr, free_raw_data=False)
    dval = lgb.Dataset(x_val, label=y_val, weight=w_val, reference=dtrain, free_raw_data=False)
    booster = lgb.train(
        _lgb_params(),
        dtrain,
        num_boost_round=num_boost_round,
        valid_sets=[dval],
        callbacks=[lgb.early_stopping(stopping_rounds=25, verbose=False)],
    )
    best_iter = int(booster.best_iteration) if booster.best_iteration else num_boost_round
    return booster, best_iter


def run_group_kfold_cv(
    x_all: np.ndarray,
    y_all: np.ndarray,
    t_all: np.ndarray,
    groups: np.ndarray,
    *,
    n_splits: int = 5,
    feature_slice: int | None = None,
) -> dict[str, Any]:
    """Run 5-fold group-disjoint CV (cluster_group + vendor_group)."""
    x_use = x_all if feature_slice is None else x_all[:, :feature_slice]
    gkf = GroupKFold(n_splits=n_splits)
    roc_aucs: list[float] = []
    pr_aucs: list[float] = []

    for tr_idx, val_idx in gkf.split(x_use, y_all, groups):
        y_tr, y_val = y_all[tr_idx], y_all[val_idx]
        if len(np.unique(y_tr)) < 2 or len(np.unique(y_val)) < 2:
            continue
        w_tr = compute_per_type_sample_weights(y_tr, t_all[tr_idx])
        w_val = compute_per_type_sample_weights(y_val, t_all[val_idx])
        booster, best_it = _train_booster(
            x_use[tr_idx], y_tr, w_tr, x_use[val_idx], y_val, w_val
        )
        preds = np.asarray(booster.predict(x_use[val_idx], num_iteration=best_it), dtype=np.float64)
        roc_aucs.append(float(roc_auc_score(y_val, preds)))
        pr_aucs.append(float(average_precision_score(y_val, preds)))

    if len(roc_aucs) < 3:
        raise RuntimeError(f"Insufficient valid CV folds ({len(roc_aucs)})")
    return {
        "n_folds": len(roc_aucs),
        "feature_dims": int(x_use.shape[1]),
        "fold_roc_aucs": [round(v, 6) for v in roc_aucs],
        "roc_auc_mean": round(float(np.mean(roc_aucs)), 6),
        "roc_auc_std": round(float(np.std(roc_aucs)), 6),
        "pr_auc_mean": round(float(np.mean(pr_aucs)), 6),
        "pr_auc_std": round(float(np.std(pr_aucs)), 6),
    }


# --------------------------------------------------------------------------- #
# Pure-NumPy NPZ Export & Parity Verification (Spec 024 §D.3)
# --------------------------------------------------------------------------- #


def export_lightgbm_to_npz(
    booster: lgb.Booster,
    output_path: Path,
    *,
    best_iteration: int,
    t_med: float,
    t_high: float,
    meta_extra: dict[str, Any],
    val_parity_x: np.ndarray,
) -> tuple[str, int, float, int]:
    """Export LightGBM booster to Pure-NumPy .npz (<= 0.8 MiB) and enforce <= 1e-6 parity."""
    dump = booster.dump_model(num_iteration=best_iteration)
    objective = str(dump.get("objective", ""))
    if not objective.startswith("binary"):
        raise ValueError(f"Unsupported LightGBM objective: {objective}")
    if dump.get("average_output", False):
        raise ValueError("average_output=True is not supported")
    if float(dump.get("base_score", 0.0)) != 0.0:
        raise ValueError(f"Unsupported non-zero base_score: {dump.get('base_score')}")

    left_child: list[int] = []
    right_child: list[int] = []
    split_feature: list[int] = []
    threshold: list[float] = []
    leaf_value: list[float] = []
    default_left: list[int] = []
    tree_offsets: list[int] = []
    max_depth_seen = 0

    def _emit_node(node: dict[str, Any], depth: int) -> int:
        nonlocal max_depth_seen
        if depth > max_depth_seen:
            max_depth_seen = depth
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
            dl = 1 if (float(node["threshold"]) >= 0.0) else 0
        elif mtype == "NaN":
            dl = 1 if node.get("default_left", False) else 0
        else:
            raise ValueError(f"Unsupported missing_type: {mtype}")

        feat_id = int(node["split_feature"])
        if not (0 <= feat_id < SCRIPT_ML_FEATURE_DIM):
            raise ValueError(f"split_feature out of range: {feat_id}")

        split_feature[idx] = feat_id
        threshold[idx] = float(node["threshold"])
        default_left[idx] = dl
        lc = _emit_node(node["left_child"], depth + 1)
        rc = _emit_node(node["right_child"], depth + 1)
        left_child[idx] = lc
        right_child[idx] = rc
        return idx

    for ti in dump["tree_info"]:
        tree_offsets.append(_emit_node(ti["tree_structure"], 0))

    meta_payload = {
        "schema_version": SCRIPT_ML_SCHEMA_VERSION,
        "feature_dim": SCRIPT_ML_FEATURE_DIM,
        "n_trees": len(tree_offsets),
        "total_nodes": len(left_child),
        "max_depth": max_depth_seen,
        "model_version": "script_ml_v1",
        "types": list(SCRIPT_ML_TYPES),
        "calibration_summary": meta_extra,
    }
    meta_bytes = np.frombuffer(
        json.dumps(meta_payload, sort_keys=True).encode("utf-8"),
        dtype=np.uint8,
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

    model_size = output_path.stat().st_size
    if model_size > EXPORT_MAX_BYTES:
        raise RuntimeError(
            f"Exported model exceeds Spec 024 cap: {model_size} > {EXPORT_MAX_BYTES} bytes"
        )

    sha_hex = sha256_file(output_path)
    loaded = load_script_ml_model(
        output_path,
        expected_sha256=sha_hex,
        rules_root=output_path.parent.parent,
    )
    lgb_probs = np.asarray(
        booster.predict(val_parity_x, num_iteration=best_iteration), dtype=np.float64
    )
    np_probs = loaded.predict_proba_batch(val_parity_x)
    max_diff = float(np.max(np.abs(lgb_probs - np_probs))) if len(val_parity_x) else 0.0
    if max_diff > 1e-6:
        raise RuntimeError(f"LightGBM vs Pure-NumPy parity violation: {max_diff:.3e} > 1e-6")
    return sha_hex, model_size, max_diff, len(tree_offsets)


# --------------------------------------------------------------------------- #
# Main Training Entrypoint
# --------------------------------------------------------------------------- #


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--malicious-npz",
        type=Path,
        nargs="+",
        required=True,
        help="One or more Air-Gap extracted malicious .npz files from VM 202",
    )
    parser.add_argument(
        "--benign-dir",
        type=Path,
        default=Path(r"C:\MalazData\script_ml_benign_v1"),
        help="SPDX-clean Hard-Benign script dataset directory",
    )
    parser.add_argument(
        "--clean-cal-dir",
        type=Path,
        default=Path(r"C:\MalazData\clean_sets_v1\clean-cal-v1"),
        help="Additional clean-cal-v1 benign calibration directory",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "rules" / "models" / "script_ml_v1.npz",
        help="Output path for trained Pure-NumPy GBDT .npz model",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path(r"C:\MalazData\script_ml_training_report.json"),
        help="Output JSON training & ablation report",
    )
    args = parser.parse_args(argv)

    t_start = time.time()
    ram_guard = PeakRamGuard()
    ram_guard.start()

    try:
        # 1. Load & strictly validate all Air-Gap malicious .npz inputs
        mal_xs: list[np.ndarray] = []
        mal_ts: list[np.ndarray] = []
        mal_gs: list[np.ndarray] = []
        mal_npz_hashes: dict[str, str] = {}
        for idx, npz_p in enumerate(args.malicious_npz):
            x_m, y_m, t_m, g_m = load_and_validate_airgap_npz(npz_p)
            if not bool(np.all(y_m == 1)):
                raise ValueError(f"Malicious NPZ {npz_p} contains non-malicious labels")
            # Namespace cluster_group per file (top bit = 1 for malicious)
            tag_mask = np.uint64((1 << 63) | ((idx & 0xFF) << 55))
            g_tagged = (g_m & np.uint64((1 << 55) - 1)) | tag_mask
            mal_xs.append(x_m)
            mal_ts.append(t_m)
            mal_gs.append(g_tagged)
            mal_npz_hashes[npz_p.name] = sha256_file(npz_p)

        x_mal = np.vstack(mal_xs).astype(np.float32, copy=False)
        t_mal = np.concatenate(mal_ts).astype(np.uint8, copy=False)
        g_mal = np.concatenate(mal_gs).astype(np.uint64, copy=False)
        y_mal = np.ones(len(x_mal), dtype=np.uint8)
        ram_guard.check("load_malicious_npz")
        print(
            f"[Malicious] Loaded {len(x_mal)} anonymous vectors across "
            f"{len(np.unique(g_mal))} clusters: "
            + ", ".join(
                f"{kind}={int(np.sum(t_mal == i))}"
                for i, kind in enumerate(SCRIPT_ML_TYPES)
            ),
            flush=True,
        )

        # 2. Load SPDX-clean Hard-Benign dataset & vendor-disjoint 60/25/15 split
        x_ben, t_ben, g_ben, vgs_ben, _shas_ben, paths_ben = load_hard_benign_dataset(
            args.benign_dir, ram_guard
        )
        ram_guard.check("after_load_hard_benign")

        ben_split = assign_balanced_group_splits(
            vgs_ben, t_ben, (0.60, 0.25, 0.15), seed=SEED
        )
        # Assert strict vendor_group disjointness across train/cal/holdout.
        vg_sets = [
            {vgs_ben[i] for i in range(len(vgs_ben)) if ben_split[i] == s}
            for s in (0, 1, 2)
        ]
        if (vg_sets[0] & vg_sets[1]) or (vg_sets[0] & vg_sets[2]) or (vg_sets[1] & vg_sets[2]):
            raise RuntimeError("Vendor-group disjointness violation in Hard-Benign split")

        # Group-disjoint malicious split: 80% train/CV, 20% calibration
        mal_split = assign_balanced_group_splits(
            [f"mal:{grp}" for grp in g_mal.tolist()],
            t_mal,
            (0.80, 0.20),
            seed=SEED,
        )

        # Extra calibration benign scripts (clean-cal-v1 + corpus_v2 benign)
        x_cal_extra_1, t_cal_extra_1, p_cal_extra_1 = _extract_benign_dir_scripts(
            args.clean_cal_dir
        )
        x_cal_extra_2, t_cal_extra_2, p_cal_extra_2 = _extract_corpus_v2_benign_scripts()

        # Combine train sets
        tr_ben_mask = ben_split == 0
        cal_ben_mask = ben_split == 1
        ho_ben_mask = ben_split == 2

        tr_mal_mask = mal_split == 0
        cal_mal_mask = mal_split == 1

        x_tr_all = np.vstack([x_mal[tr_mal_mask], x_ben[tr_ben_mask]])
        y_tr_all = np.concatenate([y_mal[tr_mal_mask], np.zeros(int(np.sum(tr_ben_mask)), dtype=np.uint8)])
        t_tr_all = np.concatenate([t_mal[tr_mal_mask], t_ben[tr_ben_mask]])
        g_tr_all = np.concatenate([g_mal[tr_mal_mask], g_ben[tr_ben_mask]])

        # 3. Mandatory 5-fold group-disjoint CV + Ablation (Block 1-4 vs Block 1-5)
        print("[CV] Running 5-fold group-disjoint CV (160 dims)...", flush=True)
        cv_full = run_group_kfold_cv(x_tr_all, y_tr_all, t_tr_all, g_tr_all, n_splits=5)
        print(
            f"[CV 160-dim] ROC-AUC = {cv_full['roc_auc_mean']:.5f} "
            f"+/- {cv_full['roc_auc_std']:.5f}",
            flush=True,
        )
        if cv_full["roc_auc_std"] > 0.05:
            raise RuntimeError(
                f"CV stability gate failed: std(ROC-AUC)={cv_full['roc_auc_std']:.5f} > 0.05"
            )

        print("[Ablation] Running 5-fold group-disjoint CV (Block 1-4: 68 dims)...", flush=True)
        cv_b14 = run_group_kfold_cv(
            x_tr_all, y_tr_all, t_tr_all, g_tr_all, n_splits=5, feature_slice=68
        )
        print(
            f"[Ablation 68-dim] ROC-AUC = {cv_b14['roc_auc_mean']:.5f} "
            f"+/- {cv_b14['roc_auc_std']:.5f}",
            flush=True,
        )
        ram_guard.check("after_cv_and_ablation")

        # 4. Final train with internal group-disjoint early-stopping validation (85/15 of train)
        # Split malicious and benign groups separately so both classes are guaranteed in es_mask.
        es_mask = np.zeros(len(y_tr_all), dtype=bool)
        for cls_val in (0, 1):
            cls_idx = np.where(y_tr_all == cls_val)[0]
            cls_splits = assign_balanced_group_splits(
                [f"es:{cls_val}:{int(g_tr_all[i])}" for i in cls_idx.tolist()],
                t_tr_all[cls_idx],
                (0.85, 0.15),
                seed=SEED + 1,
            )
            es_mask[cls_idx] = cls_splits == 1
        fit_mask = ~es_mask
        w_fit = compute_per_type_sample_weights(y_tr_all[fit_mask], t_tr_all[fit_mask])
        w_es = compute_per_type_sample_weights(y_tr_all[es_mask], t_tr_all[es_mask])
        booster, best_iter = _train_booster(
            x_tr_all[fit_mask],
            y_tr_all[fit_mask],
            w_fit,
            x_tr_all[es_mask],
            y_tr_all[es_mask],
            w_es,
        )
        print(f"[Train] Final booster trained: best_iteration={best_iter}", flush=True)

        # 5. Quantified Threshold Calibration on strictly disjoint calibration split
        cal_ben_parts = [x_ben[cal_ben_mask]]
        cal_ben_t_parts = [t_ben[cal_ben_mask]]
        cal_ben_paths: list[Path] = [
            paths_ben[i] for i in range(len(paths_ben)) if cal_ben_mask[i]
        ]
        if len(x_cal_extra_1):
            cal_ben_parts.append(x_cal_extra_1)
            cal_ben_t_parts.append(t_cal_extra_1)
            cal_ben_paths.extend(p_cal_extra_1)
        if len(x_cal_extra_2):
            cal_ben_parts.append(x_cal_extra_2)
            cal_ben_t_parts.append(t_cal_extra_2)
            cal_ben_paths.extend(p_cal_extra_2)

        x_cal_ben = np.vstack(cal_ben_parts)
        t_cal_ben = np.concatenate(cal_ben_t_parts)
        x_cal_mal = x_mal[cal_mal_mask]
        t_cal_mal = t_mal[cal_mal_mask]

        cal_ben_probs = np.asarray(
            booster.predict(x_cal_ben, num_iteration=best_iter), dtype=np.float64
        )
        cal_mal_probs = np.asarray(
            booster.predict(x_cal_mal, num_iteration=best_iter), dtype=np.float64
        )

        max_cal_ben_prob = float(np.max(cal_ben_probs))
        t_high = min(0.995, max_cal_ben_prob + 0.25 * (1.0 - max_cal_ben_prob))
        t_med_raw_p995 = max(1e-6, min(t_high, float(np.percentile(cal_ben_probs, 99.5))))
        # Enforce 0 benign calibration FP + 20% tail safety margin (matching PE-ML/PDF-ML
        # zero-noise benign calibration policy so clean scripts/HTML/SVG stay score=0).
        t_med_floor = min(t_high, max_cal_ben_prob + 0.20 * (1.0 - max_cal_ben_prob))
        t_med_candidate = max(t_med_raw_p995, t_med_floor)
        t_med, red_esc_before, red_esc_after = _check_t_med_pipeline_red_escalation(
            cal_ben_paths, cal_ben_probs, t_med_candidate, t_high
        )

        cal_ben_fp_high = int(np.sum(cal_ben_probs >= t_high))
        cal_ben_fp_med = int(np.sum(cal_ben_probs >= t_med))
        cal_mal_tpr_high = float(np.mean(cal_mal_probs >= t_high)) if len(cal_mal_probs) else 0.0
        cal_mal_tpr_med = float(np.mean(cal_mal_probs >= t_med)) if len(cal_mal_probs) else 0.0

        cal_y = np.concatenate(
            [np.ones(len(cal_mal_probs), dtype=np.uint8), np.zeros(len(cal_ben_probs), dtype=np.uint8)]
        )
        cal_p = np.concatenate([cal_mal_probs, cal_ben_probs])
        cal_roc = float(roc_auc_score(cal_y, cal_p))

        per_type_cal: dict[str, dict[str, Any]] = {}
        for tid, kind in enumerate(SCRIPT_ML_TYPES):
            bm = t_cal_ben == tid
            mm = t_cal_mal == tid
            per_type_cal[kind] = {
                "n_benign": int(np.sum(bm)),
                "fp_high": int(np.sum(cal_ben_probs[bm] >= t_high)) if np.any(bm) else 0,
                "fp_med": int(np.sum(cal_ben_probs[bm] >= t_med)) if np.any(bm) else 0,
                "n_malicious": int(np.sum(mm)),
                "tpr_high": round(float(np.mean(cal_mal_probs[mm] >= t_high)), 4) if np.any(mm) else None,
            }

        print(
            f"[Calibration] n_ben={len(cal_ben_probs)}, n_mal={len(cal_mal_probs)}, "
            f"ROC-AUC={cal_roc:.5f}, max_ben={max_cal_ben_prob:.5f}, "
            f"t_med={t_med:.6f}, t_high={t_high:.6f}, "
            f"cal_FP@high={cal_ben_fp_high}, cal_TPR@high={cal_mal_tpr_high * 100:.2f}%",
            flush=True,
        )
        if cal_mal_tpr_high < 0.50:
            raise RuntimeError(
                f"Calibration TPR floor gate failed: {cal_mal_tpr_high * 100:.2f}% < 50.0%"
            )

        # 6. Export Pure-NumPy .npz + Parity check
        parity_x = np.vstack([x_cal_mal[:256], x_cal_ben[:256]])
        sha_hex, model_size, max_parity_diff, exported_trees = export_lightgbm_to_npz(
            booster,
            args.output,
            best_iteration=best_iter,
            t_med=t_med,
            t_high=t_high,
            meta_extra={
                "cv_roc_auc_mean": cv_full["roc_auc_mean"],
                "cv_roc_auc_std": cv_full["roc_auc_std"],
                "cal_roc_auc": round(cal_roc, 6),
                "cal_benign_count": len(cal_ben_probs),
                "cal_malicious_count": len(cal_mal_probs),
            },
            val_parity_x=parity_x,
        )
        print(
            f"[Export] {args.output} ({model_size / 1024:.1f} KiB, sha256={sha_hex}, "
            f"parity_max_diff={max_parity_diff:.3e})",
            flush=True,
        )

        # 7. Single unburned Hard-Benign Holdout evaluation (15% vendor-disjoint)
        frozen_model = load_script_ml_model(
            args.output,
            expected_sha256=sha_hex,
            rules_root=args.output.parent.parent,
        )
        x_ho_ben = x_ben[ho_ben_mask]
        t_ho_ben = t_ben[ho_ben_mask]
        ho_probs = frozen_model.predict_proba_batch(x_ho_ben)
        n_ho = len(x_ho_ben)
        ho_fp_high = int(np.sum(ho_probs >= t_high))
        ho_fp_med = int(np.sum(ho_probs >= t_med))
        cp_lo, cp_hi = clopper_pearson_ci(ho_fp_high, n_ho)
        print(
            f"[Unburned Hard-Benign Holdout] n={n_ho} | "
            f"FP@t_high={ho_fp_high}/{n_ho} (CP95 [{cp_lo * 100:.2f}%, {cp_hi * 100:.2f}%]) | "
            f"FP@t_med={ho_fp_med}/{n_ho}",
            flush=True,
        )

        report = {
            "schema_version": 1,
            "malicious_npz_sha256": mal_npz_hashes,
            "dataset_counts": {
                "malicious_total": len(x_mal),
                "malicious_train": int(np.sum(tr_mal_mask)),
                "malicious_cal": int(np.sum(cal_mal_mask)),
                "benign_hard_total": len(x_ben),
                "benign_hard_train": int(np.sum(tr_ben_mask)),
                "benign_hard_cal": int(np.sum(cal_ben_mask)),
                "benign_hard_holdout": n_ho,
                "benign_clean_cal_v1_extra": len(x_cal_extra_1),
                "benign_corpus_v2_extra": len(x_cal_extra_2),
                "benign_holdout_by_type": dict(
                    Counter(SCRIPT_ML_TYPES[i] for i in t_ho_ben.tolist())
                ),
            },
            "cv_5fold_full_160": cv_full,
            "ablation_5fold_block1_4_68": cv_b14,
            "ablation_roc_auc_delta": round(
                cv_full["roc_auc_mean"] - cv_b14["roc_auc_mean"], 6
            ),
            "calibration": {
                "roc_auc": round(cal_roc, 6),
                "max_cal_benign_prob": round(max_cal_ben_prob, 6),
                "t_med_raw_p995": round(t_med_raw_p995, 6),
                "t_med": round(t_med, 6),
                "t_med_red_escalations_before": red_esc_before,
                "t_med_red_escalations_after": red_esc_after,
                "t_high": round(t_high, 6),
                "fp_at_t_high": cal_ben_fp_high,
                "fp_at_t_med": cal_ben_fp_med,
                "tpr_at_t_high": round(cal_mal_tpr_high, 6),
                "tpr_at_t_med": round(cal_mal_tpr_med, 6),
                "per_type": per_type_cal,
            },
            "model": {
                "path": str(args.output),
                "sha256": sha_hex,
                "size_bytes": model_size,
                "size_mib": round(model_size / (1024 * 1024), 4),
                "n_trees": exported_trees,
                "best_iteration": best_iter,
                "feature_dim": SCRIPT_ML_FEATURE_DIM,
                "t_med": t_med,
                "t_high": t_high,
                "lgb_vs_numpy_max_abs_diff": max_parity_diff,
            },
            "unburned_hard_benign_holdout": {
                "n_total": n_ho,
                "fp_at_t_high": ho_fp_high,
                "fpr_at_t_high": round(ho_fp_high / max(n_ho, 1), 6),
                "fpr_at_t_high_cp95": [round(cp_lo, 6), round(cp_hi, 6)],
                "fp_at_t_med": ho_fp_med,
                "fpr_at_t_med": round(ho_fp_med / max(n_ho, 1), 6),
            },
            "peak_rss_gb": round(ram_guard.peak_rss / (1024**3), 3),
            "total_seconds": round(time.time() - t_start, 1),
        }
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[DONE] Report written to {args.report}", flush=True)
        return 0
    finally:
        ram_guard.stop()


if __name__ == "__main__":
    raise SystemExit(main())
