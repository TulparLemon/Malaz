#!/usr/bin/env python3
"""Reproducible, memory-bounded offline training for Malaz PE-ML (Spec 021b).

Run exclusively inside the separate training venv ``C:\\MalazData\\.venv-ml-train``
(``scripts/requirements-ml-train.txt``). NEVER install training packages into
``C:\\Malaz\\.venv``.

Pipeline:
  1. Pass 1 (Disk-Streaming -> .npy Shards): streams ``Win32_train.zip``,
     ``Win64_train.zip``, ``Dot_Net_train.zip`` via ``zipfile.ZipFile.open()``
     (never unpacks), splits chronologically into Train (Weeks 1-46) and
     Validation (Weeks 47-52), and caches 25,000-row float32 shards under
     ``<cache-dir>`` (< 350 MB RAM).
  2. Pass 2 (Signature-Leak Ablation + psutil Peak-RAM Guard < 3.5 GB):
     trains deterministic LightGBM via ``lgb.Sequence`` over disk shards:
       - Variant A: ``unsigned-only benign`` (authenticode.num_certs == 0)
       - Variant B: ``mixed benign`` (unsigned benign upweighted 2.0x)
  3. Pass 3 (Chunked Validation, Clopper-Pearson Calibration, TPR-Floor &
     Adversarial Fake-Cert-Overlay Audit):
       - Audits Top-20 feature importances (checksum, overlay, certificate).
       - Runs adversarial fake-cert-overlay test on 20 unsigned PEs.
       - Calibrates ``t_high`` (95% Clopper-Pearson upper bound <= 0.05% on BOTH
         Unsigned-Only & Overall Benign) and ``t_med`` (empirical <= 0.03%) +
         counter-calibration on ``clean-cal-v1`` & 8 Benign Golden-Snapshot PEs.
       - Enforces hard TPR-Floor Gate (TPR@t_med >= 75%, TPR@t_high >= 60%).
  4. Exports ``rules/models/pe_ember2024_v1.npz`` (<= 3.0 MiB) and asserts
     LightGBM vs. Pure-NumPy parity < 1e-6 on >= 1,000 PEs + NaN/edge cases.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import os
import re
import struct
import sys
import threading
import time
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import psutil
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

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from malaz.core.pe_ml import (  # noqa: E402
    PE_ML_MODEL_MAX_BYTES,
    PE_ML_SCHEMA_VERSION,
    load_pe_ml_model,
)
from malaz.core.pe_ml_features import (  # noqa: E402
    _EMBER_DATA_DIR_NAMES,
    _EMBER_DLL_CHARACTERISTICS,
    _EMBER_DOS_MEMBERS,
    _EMBER_IMAGE_CHARACTERISTICS,
    _EMBER_PEFILE_WARNINGS,
    _EMBER_STRING_KEYS,
    PE_ML_EMBER_UPSTREAM_COMMIT,
    PE_ML_FEATURE_DIM,
    extract_pe_ml_features,
    vectorize_ember_jsonl_record,
)

# Pinned EMBER2024 provenance (HuggingFace joyce8/EMBER2024 & GitHub FutureComputing4AI/EMBER2024).
EMBER_HF_REVISION = "3d23efef7c0f0b702c5024400cfff4c3744a3832"
EMBER_GH_COMMIT = PE_ML_EMBER_UPSTREAM_COMMIT
EXPECTED_ZIP_SHA256: dict[str, str] = {
    "Win32_train.zip": "6cf9dea847960115f65d405d38b6b09d38c87225c8288dafedf00fed2512b1d4",
    "Win32_test.zip": "c05f6562dee3ace4195087be918eb00181e33bc31464c671fb5ba00c9dd5dfdb",
    "Win64_train.zip": "7b050100ce7bd87149bbfca442de3e02d4bf97d51251566caec2581eebe799fd",
    "Win64_test.zip": "52a5a05c1bfa5bb021bb8b44c2e0afcf8983dfa1c6c0a9d76db393e5c682ce10",
    "Dot_Net_train.zip": "b9f6e90ab75293a7ceb9339700586dd033a03d19766282755ee31dfa0836e625",
    "Dot_Net_test.zip": "b74c4181dbd77565fce16ba47c8ab0f7c7044ae6d880d859ec2c27365dea6299",
    "challenge.zip": "dd215997b10596e4397d2b305d54afe9678e91e3051918262f0172b36e40baf1",
}

TRAIN_ZIPS: tuple[tuple[str, int], ...] = (
    ("Win32_train.zip", 0),
    ("Win64_train.zip", 1),
    ("Dot_Net_train.zip", 2),
)
FILE_TYPE_NAMES: dict[int, str] = {0: "Win32", 1: "Win64", 2: "Dot_Net"}

# Sampling rates for Train (Weeks 1-46) -> ~360,000 stratified cached rows
# (~145k unsigned benign, ~55k signed benign, ~160k malicious).
TRAIN_SAMPLE_RATES: dict[tuple[int, int, int], float] = {
    # (ft_code, label, is_unsigned): keep probability in [0, 1]
    (0, 0, 1): 0.14,  # Win32 unsigned benign (~74k)
    (0, 0, 0): 0.03,  # Win32 signed benign (~26k)
    (0, 1, 1): 0.06,  # Win32 unsigned malicious (~79k)
    (0, 1, 0): 0.06,  # Win32 signed malicious (~4k)
    (1, 0, 1): 0.22,  # Win64 unsigned benign (~36k)
    (1, 0, 0): 0.06,  # Win64 signed benign (~18k)
    (1, 1, 1): 0.10,  # Win64 unsigned malicious (~43k)
    (1, 1, 0): 0.10,  # Win64 signed malicious (~3k)
    (2, 0, 1): 0.25,  # Dot_Net unsigned benign (~34k)
    (2, 0, 0): 0.11,  # Dot_Net signed benign (~10k)
    (2, 1, 1): 0.15,  # Dot_Net unsigned malicious (~33k)
    (2, 1, 0): 0.15,  # Dot_Net signed malicious (~2k)
}

SHARD_ROWS = 25_000
VAL_CHUNK_ROWS = 10_000
RAM_LIMIT_BYTES = int(3.5 * 1024 * 1024 * 1024)
SEED = 20260401

_SHA256_RE = re.compile(rb'"sha256"\s*:\s*"([0-9a-fA-F]{16})')
_LABEL_0_MARKER = b'"label": 0'
_LABEL_1_MARKER = b'"label": 1'
_NUM_CERTS_0_MARKER = b'"num_certs": 0'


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
                f"RSS={rss / (1024**3):.2f} GB > {self.limit_bytes / (1024**3):.2f} GB "
                f"(peak={self.peak_rss / (1024**3):.2f} GB)"
            )

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.sample()


def clopper_pearson_upper(k: int, n: int, alpha: float = 0.05) -> float:
    """Exact two-sided 95% Clopper-Pearson upper bound (matching malaz.lab.report)."""
    if n <= 0:
        return 1.0
    if k >= n:
        return 1.0
    return float(scipy_beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))


def feature_names_2558() -> list[str]:
    """Human-readable names for all 2,558 features (for Top-20 importance audit)."""
    names: list[str] = []
    # GeneralFileInfo (7)
    names.extend(
        ["general.size", "general.entropy", "general.is_pe", *(f"general.start_byte_{i}" for i in range(4))]
    )
    # ByteHistogram (256)
    names.extend([f"histogram.byte_{i:02x}" for i in range(256)])
    # ByteEntropyHistogram (256)
    names.extend([f"byteentropy.bin_{i}" for i in range(256)])
    # StringExtractor (177)
    names.extend(["strings.numstrings", "strings.avlength", "strings.printables"])
    names.extend([f"strings.pdist_{i}" for i in range(96)])
    names.append("strings.entropy")
    names.extend([f"strings.count.{k}" for k in _EMBER_STRING_KEYS])
    # HeaderFileInfo (74)
    names.extend([
        "header.coff.timestamp",
        "header.coff.number_of_sections",
        "header.coff.number_of_symbols",
        "header.coff.sizeof_optional_header",
        "header.coff.pointer_to_symbol_table",
        "header.coff.machine",
        "header.optional.subsystem",
        "header.optional.major_image_version",
        "header.optional.minor_image_version",
        "header.optional.major_linker_version",
        "header.optional.minor_linker_version",
        "header.optional.major_os_version",
        "header.optional.minor_os_version",
        "header.optional.major_subsystem_version",
        "header.optional.minor_subsystem_version",
        "header.optional.sizeof_code",
        "header.optional.sizeof_headers",
        "header.optional.sizeof_image",
        "header.optional.sizeof_initialized_data",
        "header.optional.sizeof_uninitialized_data",
        "header.optional.sizeof_stack_reserve",
        "header.optional.sizeof_stack_commit",
        "header.optional.sizeof_heap_reserve",
        "header.optional.sizeof_heap_commit",
        "header.optional.address_of_entrypoint",
        "header.optional.base_of_code",
        "header.optional.image_base",
        "header.optional.section_alignment",
        "header.optional.checksum",
        "header.optional.number_of_rvas_and_sizes",
    ])
    names.extend([f"header.coff.char.{c}" for c in _EMBER_IMAGE_CHARACTERISTICS])
    names.extend([f"header.opt.dllchar.{c}" for c in _EMBER_DLL_CHARACTERISTICS])
    names.extend([f"header.dos.{m}" for m in _EMBER_DOS_MEMBERS])
    # SectionInfo (224)
    names.extend([
        "section.n_sections",
        "section.n_zero_size",
        "section.n_empty_name",
        "section.n_rx",
        "section.n_w",
        "section.max_entropy",
        "section.min_entropy",
        "section.max_size_ratio",
        "section.min_size_ratio",
        "section.max_vsize_ratio",
        "section.min_vsize_ratio",
    ])
    names.extend([f"section.size_hash_{i}" for i in range(50)])
    names.extend([f"section.vsize_hash_{i}" for i in range(50)])
    names.extend([f"section.entropy_hash_{i}" for i in range(50)])
    names.extend([f"section.props_hash_{i}" for i in range(50)])
    names.extend([f"section.entry_hash_{i}" for i in range(10)])
    names.extend(["section.overlay.size", "section.overlay.size_ratio", "section.overlay.entropy"])
    # ImportsInfo (1282)
    names.extend(["imports.n_funcs", "imports.n_libs"])
    names.extend([f"imports.lib_hash_{i}" for i in range(256)])
    names.extend([f"imports.fn_hash_{i}" for i in range(1024)])
    # ExportsInfo (129)
    names.append("exports.has_exports_128")
    names.extend([f"exports.hash_{i}" for i in range(128)])
    # DataDirectories (32)
    for dname in _EMBER_DATA_DIR_NAMES:
        names.append(f"datadir.{dname}.size")
        names.append(f"datadir.{dname}.va")
    names.extend(["datadir.has_relocs", "datadir.has_dynamic_relocs"])
    # RichHeader (33)
    names.append("richheader.n_pairs")
    names.extend([f"richheader.hash_{i}" for i in range(32)])
    # PEFormatWarnings (88)
    names.extend([f"pefilewarn.{i}_{w[:24]}" for i, w in enumerate(_EMBER_PEFILE_WARNINGS)])
    names.append("pefilewarn.count")
    assert len(names) == PE_ML_FEATURE_DIM, f"Expected {PE_ML_FEATURE_DIM}, got {len(names)}"
    return names


def _fast_sample_bucket(sha_hex16: bytes) -> float:
    return int(sha_hex16[:8], 16) / float(1 << 32)


def _write_shard_arr(
    out_dir: Path,
    shard_idx: int,
    x_arr: np.ndarray,
    y_arr: np.ndarray,
    uns_arr: np.ndarray,
    ft_arr: np.ndarray,
) -> dict[str, Any]:
    base = f"shard_{shard_idx:04d}"
    np.save(out_dir / f"{base}_X.npy", x_arr)
    np.save(out_dir / f"{base}_y.npy", y_arr)
    np.save(out_dir / f"{base}_uns.npy", uns_arr)
    np.save(out_dir / f"{base}_ft.npy", ft_arr)
    return {"base": base, "n_rows": int(x_arr.shape[0])}


def build_disk_shards(
    data_dir: Path,
    cache_dir: Path,
    ram_guard: PeakRamGuard,
    *,
    force_rebuild: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Pass 1: Stream Train (Weeks 1-46) and Val (Weeks 47-52) into disk shards."""
    train_dir = cache_dir / "train_shards"
    val_dir = cache_dir / "val_shards"
    train_meta_path = train_dir / "manifest.json"
    val_meta_path = val_dir / "manifest.json"

    if not force_rebuild and train_meta_path.is_file() and val_meta_path.is_file():
        print("[Pass 1] Reusing existing disk shards under", cache_dir, flush=True)
        return (
            json.loads(train_meta_path.read_text(encoding="utf-8")),
            json.loads(val_meta_path.read_text(encoding="utf-8")),
        )

    train_dir.mkdir(parents=True, exist_ok=True)
    val_dir.mkdir(parents=True, exist_ok=True)

    # Clear any stale shard files
    for d in (train_dir, val_dir):
        for old in d.glob("shard_*.npy"):
            old.unlink(missing_ok=True)

    # --- Train shards (Weeks 1-46, deterministic stratified sample) ---
    t0 = time.time()
    print("[Pass 1a] Streaming Train (Weeks 1-46) -> disk shards...", flush=True)
    t_shards: list[dict[str, Any]] = []
    x_buf = np.empty((SHARD_ROWS, PE_ML_FEATURE_DIM), dtype=np.float32)
    y_buf = np.empty(SHARD_ROWS, dtype=np.int8)
    uns_buf = np.empty(SHARD_ROWS, dtype=np.int8)
    ft_buf = np.empty(SHARD_ROWS, dtype=np.int8)
    buf_n = 0
    t_stats: dict[str, int] = defaultdict(int)

    for zname, ft_code in TRAIN_ZIPS:
        zp = data_dir / zname
        with zipfile.ZipFile(zp, "r") as zf:
            members = sorted(n for n in zf.namelist() if n.endswith(".jsonl"))
            assert len(members) == 52, f"Expected 52 weekly files in {zname}, got {len(members)}"
            train_members = members[:46]
            for m_idx, member in enumerate(train_members):
                with zf.open(member, "r") as fh:
                    for raw_line in fh:
                        t_stats["scanned"] += 1
                        # Fast byte-level pre-filter before full JSON decode
                        if _LABEL_0_MARKER in raw_line:
                            pre_lbl = 0
                        elif _LABEL_1_MARKER in raw_line:
                            pre_lbl = 1
                        else:
                            continue
                        pre_uns = 1 if _NUM_CERTS_0_MARKER in raw_line else 0
                        rate = TRAIN_SAMPLE_RATES[(ft_code, pre_lbl, pre_uns)]
                        m_sha = _SHA256_RE.search(raw_line[:300])
                        if m_sha is None:
                            continue
                        if _fast_sample_bucket(m_sha.group(1)) >= rate:
                            continue

                        obj = json.loads(raw_line)
                        lbl = obj.get("label")
                        if lbl not in (0, 1):
                            continue
                        auth = obj.get("authenticode") or {}
                        is_uns = 1 if int(auth.get("num_certs", 0)) == 0 else 0
                        x_buf[buf_n] = vectorize_ember_jsonl_record(obj)
                        y_buf[buf_n] = int(lbl)
                        uns_buf[buf_n] = is_uns
                        ft_buf[buf_n] = ft_code
                        buf_n += 1
                        t_stats["kept"] += 1
                        t_stats[f"lbl{lbl}_uns{is_uns}"] += 1

                        if buf_n == SHARD_ROWS:
                            t_shards.append(
                                _write_shard_arr(train_dir, len(t_shards), x_buf, y_buf, uns_buf, ft_buf)
                            )
                            buf_n = 0
                            ram_guard.check("pass1_train_shards")

                if (m_idx + 1) % 15 == 0 or m_idx == len(train_members) - 1:
                    print(
                        f"  {zname} wk {m_idx+1}/46: kept={t_stats['kept']:,} "
                        f"RSS={ram_guard.sample()/(1024**2):.0f} MB ({time.time()-t0:.1f}s)",
                        flush=True,
                    )

    if buf_n > 0:
        t_shards.append(
            _write_shard_arr(
                train_dir, len(t_shards), x_buf[:buf_n], y_buf[:buf_n], uns_buf[:buf_n], ft_buf[:buf_n]
            )
        )
        buf_n = 0

    train_meta = {
        "split": "train_weeks_1_46",
        "feature_dim": PE_ML_FEATURE_DIM,
        "total_rows": sum(s["n_rows"] for s in t_shards),
        "stats": dict(t_stats),
        "shards": t_shards,
    }
    train_meta_path.write_text(json.dumps(train_meta, indent=2), encoding="utf-8")
    print(
        f"[Pass 1a] Train shards complete: {train_meta['total_rows']:,} rows in "
        f"{len(t_shards)} shards ({time.time()-t0:.1f}s)",
        flush=True,
    )

    # --- Validation shards (ALL Weeks 47-52 = 540,000 PEs for sharp Clopper-Pearson) ---
    t1 = time.time()
    print("[Pass 1b] Streaming Validation (ALL Weeks 47-52) -> disk shards...", flush=True)
    v_shards: list[dict[str, Any]] = []
    v_stats: dict[str, int] = defaultdict(int)

    for zname, ft_code in TRAIN_ZIPS:
        zp = data_dir / zname
        with zipfile.ZipFile(zp, "r") as zf:
            members = sorted(n for n in zf.namelist() if n.endswith(".jsonl"))
            val_members = members[46:]
            for m_idx, member in enumerate(val_members):
                with zf.open(member, "r") as fh:
                    for raw_line in fh:
                        obj = json.loads(raw_line)
                        lbl = obj.get("label")
                        if lbl not in (0, 1):
                            continue
                        auth = obj.get("authenticode") or {}
                        is_uns = 1 if int(auth.get("num_certs", 0)) == 0 else 0
                        x_buf[buf_n] = vectorize_ember_jsonl_record(obj)
                        y_buf[buf_n] = int(lbl)
                        uns_buf[buf_n] = is_uns
                        ft_buf[buf_n] = ft_code
                        buf_n += 1
                        v_stats["kept"] += 1
                        v_stats[f"lbl{lbl}_uns{is_uns}"] += 1

                        if buf_n == SHARD_ROWS:
                            v_shards.append(
                                _write_shard_arr(val_dir, len(v_shards), x_buf, y_buf, uns_buf, ft_buf)
                            )
                            buf_n = 0
                            ram_guard.check("pass1_val_shards")
                print(
                    f"  {zname} val wk {m_idx+1}/6: kept={v_stats['kept']:,} "
                    f"RSS={ram_guard.sample()/(1024**2):.0f} MB ({time.time()-t1:.1f}s)",
                    flush=True,
                )

    if buf_n > 0:
        v_shards.append(
            _write_shard_arr(
                val_dir, len(v_shards), x_buf[:buf_n], y_buf[:buf_n], uns_buf[:buf_n], ft_buf[:buf_n]
            )
        )
        buf_n = 0
    del x_buf, y_buf, uns_buf, ft_buf
    gc.collect()

    val_meta = {
        "split": "val_weeks_47_52",
        "feature_dim": PE_ML_FEATURE_DIM,
        "total_rows": sum(s["n_rows"] for s in v_shards),
        "stats": dict(v_stats),
        "shards": v_shards,
    }
    val_meta_path.write_text(json.dumps(val_meta, indent=2), encoding="utf-8")
    print(
        f"[Pass 1b] Val shards complete: {val_meta['total_rows']:,} rows in "
        f"{len(v_shards)} shards ({time.time()-t1:.1f}s)",
        flush=True,
    )
    return train_meta, val_meta


class ShardSequence(lgb.Sequence):
    """Memory-bounded LightGBM Sequence streaming filtered rows from .npy disk shards."""

    def __init__(
        self,
        shard_dir: Path,
        shard_entries: list[dict[str, Any]],
        row_masks: list[np.ndarray],
        batch_size: int = 8192,
    ) -> None:
        self.shard_dir = shard_dir
        self.batch_size = batch_size
        self._items: list[tuple[Path, np.ndarray]] = []
        self._cum_lengths: list[int] = [0]
        for entry, mask in zip(shard_entries, row_masks, strict=False):
            idxs = np.flatnonzero(mask)
            if len(idxs) > 0:
                self._items.append((shard_dir / f"{entry['base']}_X.npy", idxs))
                self._cum_lengths.append(self._cum_lengths[-1] + len(idxs))
        self._total = self._cum_lengths[-1]
        self._cached_idx: int = -1
        self._cached_arr: np.ndarray | None = None

    def __len__(self) -> int:
        return self._total

    def __getitem__(self, idx: int | slice | list[int]) -> np.ndarray:
        if isinstance(idx, slice):
            start, stop, step = idx.indices(self._total)
            if step != 1:
                return self._gather(np.arange(start, stop, step, dtype=np.int64))
            parts: list[np.ndarray] = []
            pos = start
            for s_i, (path, sel_idxs) in enumerate(self._items):
                s_lo = self._cum_lengths[s_i]
                s_hi = self._cum_lengths[s_i + 1]
                if s_hi <= pos:
                    continue
                if s_lo >= stop:
                    break
                loc_lo = max(pos, s_lo) - s_lo
                loc_hi = min(stop, s_hi) - s_lo
                arr = self._load_shard(s_i, path)
                parts.append(np.ascontiguousarray(arr[sel_idxs[loc_lo:loc_hi]], dtype=np.float64))
                pos = min(stop, s_hi)
            if len(parts) == 1:
                return parts[0]
            return np.vstack(parts)
        if isinstance(idx, (int, np.integer)):
            return self._gather(np.array([int(idx)], dtype=np.int64))[0]
        return self._gather(np.asarray(idx, dtype=np.int64))

    def _load_shard(self, s_i: int, path: Path) -> np.ndarray:
        if self._cached_idx != s_i:
            self._cached_arr = np.load(path, mmap_mode="r")
            self._cached_idx = s_i
        assert self._cached_arr is not None
        return self._cached_arr

    def _gather(self, indices: np.ndarray) -> np.ndarray:
        out = np.empty((len(indices), PE_ML_FEATURE_DIM), dtype=np.float64)
        for s_i, (path, sel_idxs) in enumerate(self._items):
            s_lo = self._cum_lengths[s_i]
            s_hi = self._cum_lengths[s_i + 1]
            in_s = (indices >= s_lo) & (indices < s_hi)
            if not np.any(in_s):
                continue
            arr = self._load_shard(s_i, path)
            local = indices[in_s] - s_lo
            out[in_s] = arr[sel_idxs[local]]
        return out


def train_variant(
    name: str,
    train_dir: Path,
    train_meta: dict[str, Any],
    ram_guard: PeakRamGuard,
    *,
    unsigned_only_benign: bool,
    unsigned_benign_weight: float = 2.0,
    num_boost_round: int = 950,
    num_leaves: int = 127,
    max_depth: int = 14,
    learning_rate: float = 0.05,
) -> tuple[lgb.Booster, dict[str, Any]]:
    """Train one LightGBM variant via lgb.Sequence with strict psutil RAM guard."""
    t0 = time.time()
    shards = train_meta["shards"]
    masks: list[np.ndarray] = []
    y_parts: list[np.ndarray] = []
    w_parts: list[np.ndarray] = []

    for entry in shards:
        y_s = np.load(train_dir / f"{entry['base']}_y.npy")
        u_s = np.load(train_dir / f"{entry['base']}_uns.npy")
        mask = (y_s == 1) | (y_s == 0) & (u_s == 1) if unsigned_only_benign else np.ones_like(y_s, dtype=bool)
        masks.append(mask)
        y_f = y_s[mask].astype(np.float32)
        u_f = u_s[mask]
        w_f = np.ones_like(y_f, dtype=np.float32)
        if not unsigned_only_benign:
            w_f[(y_f == 0) & (u_f == 1)] = float(unsigned_benign_weight)
        y_parts.append(y_f)
        w_parts.append(w_f)

    y_all = np.concatenate(y_parts)
    w_all = np.concatenate(w_parts)
    seq = ShardSequence(train_dir, shards, masks, batch_size=4096)
    print(
        f"[Train {name}] rows={len(seq):,} (ben={int(np.sum(y_all==0)):,}, mal={int(np.sum(y_all==1)):,}) "
        f"RSS={ram_guard.sample()/(1024**2):.0f} MB",
        flush=True,
    )

    params: dict[str, Any] = {
        "objective": "binary",
        "boosting_type": "gbdt",
        "metric": "binary_logloss",
        "num_leaves": num_leaves,
        "max_depth": max_depth,
        "learning_rate": learning_rate,
        "max_bin": 127,
        "bin_construct_sample_cnt": 50000,
        "min_child_samples": 100,
        "feature_fraction": 0.8,
        "bagging_fraction": 0.8,
        "bagging_freq": 1,
        "lambda_l2": 2.0,
        "feature_pre_filter": True,
        "free_raw_data": True,
        "deterministic": True,
        "force_col_wise": True,
        "use_missing": True,
        "zero_as_missing": False,
        "boost_from_average": True,
        "num_threads": 4,
        "seed": SEED,
        "feature_fraction_seed": SEED + 1,
        "bagging_seed": SEED + 2,
        "data_random_seed": SEED + 3,
        "verbose": -1,
    }

    dtrain = lgb.Dataset(
        seq,
        label=y_all,
        weight=w_all,
        free_raw_data=True,
        params={
            "max_bin": 127,
            "bin_construct_sample_cnt": 50000,
            "feature_pre_filter": True,
            "deterministic": True,
            "data_random_seed": SEED + 3,
            "num_threads": 4,
        },
    )

    def _ram_cb(env: lgb.callback.CallbackEnv) -> None:
        if env.iteration % 50 == 0 or env.iteration == env.end_iteration - 1:
            ram_guard.check(f"train_{name}_iter_{env.iteration}")
            print(
                f"  [{name}] iter {env.iteration+1}/{num_boost_round} "
                f"RSS={ram_guard.sample()/(1024**2):.0f} MB ({time.time()-t0:.1f}s)",
                flush=True,
            )

    booster = lgb.train(
        params,
        dtrain,
        num_boost_round=num_boost_round,
        callbacks=[_ram_cb],
    )
    ram_guard.check(f"train_{name}_post")
    del dtrain, seq, y_all, w_all
    gc.collect()

    meta_info = {
        "name": name,
        "unsigned_only_benign": unsigned_only_benign,
        "num_boost_round": num_boost_round,
        "num_leaves": num_leaves,
        "max_depth": max_depth,
        "train_seconds": round(time.time() - t0, 1),
    }
    return booster, meta_info


def predict_val_shards(
    booster: lgb.Booster,
    val_dir: Path,
    val_meta: dict[str, Any],
    ram_guard: PeakRamGuard,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Chunked LightGBM prediction over all Validation shards (< 200 MB RAM)."""
    probs_parts: list[np.ndarray] = []
    y_parts: list[np.ndarray] = []
    uns_parts: list[np.ndarray] = []
    ft_parts: list[np.ndarray] = []

    for entry in val_meta["shards"]:
        x_mmap = np.load(val_dir / f"{entry['base']}_X.npy", mmap_mode="r")
        y_s = np.load(val_dir / f"{entry['base']}_y.npy")
        u_s = np.load(val_dir / f"{entry['base']}_uns.npy")
        f_s = np.load(val_dir / f"{entry['base']}_ft.npy")
        n = int(x_mmap.shape[0])
        for s in range(0, n, VAL_CHUNK_ROWS):
            chunk = np.array(x_mmap[s : s + VAL_CHUNK_ROWS], dtype=np.float32)
            probs_parts.append(booster.predict(chunk))
        y_parts.append(y_s)
        uns_parts.append(u_s)
        ft_parts.append(f_s)
        ram_guard.check("val_predict")

    return (
        np.concatenate(probs_parts),
        np.concatenate(y_parts),
        np.concatenate(uns_parts),
        np.concatenate(ft_parts),
    )


def calibrate_thresholds(
    probs: np.ndarray,
    y: np.ndarray,
    uns: np.ndarray,
) -> dict[str, Any]:
    """Calibrate t_high (CP-95% upper <= 0.05%) and t_med (empirical <= 0.03%) on Val."""
    ben_all = probs[y == 0]
    ben_uns = probs[(y == 0) & (uns == 1)]
    mal_all = probs[y == 1]
    mal_uns = probs[(y == 1) & (uns == 1)]

    n_ben_all = len(ben_all)
    n_ben_uns = len(ben_uns)

    # Find max allowable FP count k such that CP-95% upper(k, n) <= 0.0005.
    def max_k_for_cp(n: int, target_upper: float = 0.0005) -> int:
        best = -1
        for k in range(max(1, int(n * target_upper) + 5)):
            if clopper_pearson_upper(k, n) <= target_upper:
                best = k
            else:
                break
        return best

    k_max_uns = max_k_for_cp(n_ben_uns, 0.00025)
    k_max_all = max_k_for_cp(n_ben_all, 0.00025)

    def threshold_for_k(scores: np.ndarray, k_allowed: int) -> float:
        if k_allowed < 0:
            return float(np.nextafter(np.max(scores), 1.0))
        if k_allowed >= len(scores):
            return 0.0
        sorted_desc = np.sort(scores)[::-1]
        # Choosing strictly above sorted_desc[k_allowed] guarantees <= k_allowed FPs.
        val = float(sorted_desc[k_allowed])
        return min(0.999999, val + 1e-7)

    t_high_uns = threshold_for_k(ben_uns, k_max_uns)
    t_high_all = threshold_for_k(ben_all, k_max_all)
    t_high = max(t_high_uns, t_high_all)

    # t_med: empirical FPR <= 0.03% on BOTH unsigned benign and overall benign, and <= t_high.
    k_med_uns = math.floor(n_ben_uns * 0.0003)
    k_med_all = math.floor(n_ben_all * 0.0003)
    t_med = min(t_high, max(threshold_for_k(ben_uns, k_med_uns), threshold_for_k(ben_all, k_med_all)))

    fp_high_uns = int(np.sum(ben_uns >= t_high))
    fp_high_all = int(np.sum(ben_all >= t_high))
    fp_med_uns = int(np.sum(ben_uns >= t_med))
    fp_med_all = int(np.sum(ben_all >= t_med))

    tpr_high_uns = float(np.mean(mal_uns >= t_high))
    tpr_high_all = float(np.mean(mal_all >= t_high))
    tpr_med_uns = float(np.mean(mal_uns >= t_med))
    tpr_med_all = float(np.mean(mal_all >= t_med))

    return {
        "roc_auc_overall": float(roc_auc_score(y, probs)),
        "pr_auc_overall": float(average_precision_score(y, probs)),
        "roc_auc_unsigned": float(roc_auc_score(y[uns == 1], probs[uns == 1])),
        "n_val_benign_all": n_ben_all,
        "n_val_benign_unsigned": n_ben_uns,
        "n_val_malicious_all": len(mal_all),
        "n_val_malicious_unsigned": len(mal_uns),
        "t_high_val": t_high,
        "t_med_val": t_med,
        "fp_high_unsigned": fp_high_uns,
        "fpr_high_unsigned": fp_high_uns / max(n_ben_uns, 1),
        "cp95_high_unsigned": clopper_pearson_upper(fp_high_uns, n_ben_uns),
        "fp_high_overall": fp_high_all,
        "fpr_high_overall": fp_high_all / max(n_ben_all, 1),
        "cp95_high_overall": clopper_pearson_upper(fp_high_all, n_ben_all),
        "fp_med_unsigned": fp_med_uns,
        "fpr_med_unsigned": fp_med_uns / max(n_ben_uns, 1),
        "fp_med_overall": fp_med_all,
        "fpr_med_overall": fp_med_all / max(n_ben_all, 1),
        "tpr_high_unsigned_mal": tpr_high_uns,
        "tpr_high_overall_mal": tpr_high_all,
        "tpr_med_unsigned_mal": tpr_med_uns,
        "tpr_med_overall_mal": tpr_med_all,
    }


def top_feature_importances(booster: lgb.Booster, top_k: int = 20) -> list[dict[str, Any]]:
    names = feature_names_2558()
    gains = booster.feature_importance(importance_type="gain")
    splits = booster.feature_importance(importance_type="split")
    total_gain = float(np.sum(gains)) or 1.0
    order = np.argsort(gains)[::-1][:top_k]
    return [
        {
            "rank": rank + 1,
            "feature_idx": int(idx),
            "name": names[int(idx)],
            "gain": float(gains[int(idx)]),
            "gain_pct": round(100.0 * float(gains[int(idx)]) / total_gain, 3),
            "splits": int(splits[int(idx)]),
        }
        for rank, idx in enumerate(order)
    ]


def _append_fake_cert_overlay(pe_bytes: bytes) -> bytes:
    """Append a fake PKCS#7-like overlay and point DataDirectories[SECURITY] at it."""
    buf = bytearray(pe_bytes)
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        return bytes(buf)
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew + 24 > len(buf) or buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return bytes(buf)
    opt_off = e_lfanew + 24
    if opt_off + 2 > len(buf):
        return bytes(buf)
    magic = struct.unpack_from("<H", buf, opt_off)[0]
    dd_off = opt_off + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
    if dd_off < 0 or dd_off + 40 > len(buf):
        return bytes(buf)
    # Pad to 8-byte boundary + fake WIN_CERTIFICATE (PKCS#7 SignedData ASN.1 header + cert strings)
    pad = (8 - (len(buf) % 8)) % 8
    buf.extend(b"\x00" * pad)
    cert_offset = len(buf)
    fake_pkcs7 = (
        b"\x30\x82\x04\x00\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
        b"DigiCert Trusted Root G4 Microsoft Code Signing PCA 2011 VeriSign Certificate Authority"
        + bytes((i * 73 + 17) & 0xFF for i in range(4096))
    )
    win_cert = struct.pack("<IHH", len(fake_pkcs7) + 8, 0x0200, 0x0002) + fake_pkcs7
    buf.extend(win_cert)
    # Write SECURITY DataDirectory (index 4: file offset + size)
    struct.pack_into("<II", buf, dd_off + 4 * 8, cert_offset, len(win_cert))
    return bytes(buf)


def run_adversarial_fake_cert_test(
    booster: lgb.Booster,
    t_high: float,
    t_med: float,
) -> dict[str, Any]:
    """Verify appending a fake Authenticode cert overlay cannot evade PE-ML detection."""
    # Collect 20 real unsigned PE fixtures from tests/data (malicious + corpus_v2 PE samples).
    pe_files: list[Path] = []
    for sub in ("tests/data/corpus_v2", "tests/data/malicious", "tests/data/benign"):
        d = ROOT / sub
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".exe", ".dll", ".scr", ".sys"):
                raw = p.read_bytes()
                if raw.startswith(b"MZ") and len(raw) <= 4 * 1024 * 1024:
                    pe_files.append(p)
            if len(pe_files) >= 20:
                break
        if len(pe_files) >= 20:
            break

    deltas: list[float] = []
    flips_high_to_clean = 0
    tested = 0
    for p in pe_files[:20]:
        raw = p.read_bytes()
        f_orig, sk1 = extract_pe_ml_features(raw)
        f_adv, sk2 = extract_pe_ml_features(_append_fake_cert_overlay(raw))
        if sk1 is not None or sk2 is not None or f_orig is None or f_adv is None:
            continue
        p_orig = float(booster.predict(f_orig[None, :])[0])
        p_adv = float(booster.predict(f_adv[None, :])[0])
        deltas.append(p_adv - p_orig)
        if p_orig >= t_high and p_adv < t_med:
            flips_high_to_clean += 1
        tested += 1

    return {
        "samples_tested": tested,
        "mean_prob_delta": float(np.mean(deltas)) if deltas else 0.0,
        "min_prob_delta": float(np.min(deltas)) if deltas else 0.0,
        "max_prob_delta": float(np.max(deltas)) if deltas else 0.0,
        "flips_high_to_clean": flips_high_to_clean,
    }


def score_local_benign_pes(
    booster: lgb.Booster,
    clean_cal_dir: Path | None,
) -> dict[str, Any]:
    """Score clean-cal-v1 PEs + the 8 Benign Golden-Snapshot PEs for counter-calibration."""
    snapshot_benign_pes = [
        ROOT / "tests/data/corpus_v2" / f"benign_pe_{i}.exe" for i in range(7)
    ] + [ROOT / "tests/data/corpus_v2/nested_electron_installer.exe"]

    snap_probs: dict[str, float] = {}
    for p in snapshot_benign_pes:
        if p.is_file():
            vec, sk = extract_pe_ml_features(p.read_bytes())
            if sk is None and vec is not None:
                snap_probs[p.name] = float(booster.predict(vec[None, :])[0])

    cal_probs: list[float] = []
    cal_unsigned_probs: list[float] = []
    if clean_cal_dir is not None and clean_cal_dir.is_dir():
        for p in sorted(clean_cal_dir.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix.lower() not in (".exe", ".dll", ".pyd", ".sys", ".ocx"):
                continue
            raw = p.read_bytes()
            if not raw.startswith(b"MZ"):
                continue
            vec, sk = extract_pe_ml_features(raw)
            if sk is None and vec is not None:
                prob = float(booster.predict(vec[None, :])[0])
                cal_probs.append(prob)
                if "pe_oss_unsigned" in p.parts or "hard_benign_pe" in p.parts:
                    cal_unsigned_probs.append(prob)

    return {
        "snapshot_benign_pe_probs": snap_probs,
        "snapshot_benign_max_prob": max(snap_probs.values()) if snap_probs else 0.0,
        "clean_cal_pe_count": len(cal_probs),
        "clean_cal_pe_max_prob": max(cal_probs) if cal_probs else 0.0,
        "clean_cal_pe_p99_prob": float(np.percentile(cal_probs, 99)) if cal_probs else 0.0,
        "clean_cal_unsigned_count": len(cal_unsigned_probs),
        "clean_cal_unsigned_max_prob": max(cal_unsigned_probs) if cal_unsigned_probs else 0.0,
    }


def export_lightgbm_to_npz(
    booster: lgb.Booster,
    output_path: Path,
    *,
    t_med: float,
    t_high: float,
    meta_extra: dict[str, Any],
    val_parity_x: np.ndarray,
) -> tuple[str, int, float]:
    """Export LightGBM booster to Pure-NumPy .npz and enforce < 1e-6 parity gate."""
    dump = booster.dump_model()
    objective = str(dump.get("objective", ""))
    if not objective.startswith("binary"):
        raise ValueError(f"Unsupported LightGBM objective: {objective}")
    if dump.get("average_output", False):
        raise ValueError("average_output=True is not supported by Pure-NumPy exporter")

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
            # Verified empirically: LightGBM C++ treats NaN as 0.0 when missing_type=='None'.
            dl = 1 if (float(node["threshold"]) >= 0.0) else 0
        elif mtype == "NaN":
            dl = 1 if node.get("default_left", False) else 0
        else:
            raise ValueError(f"Unsupported missing_type: {mtype} (train with zero_as_missing=False)")

        feat_id = int(node["split_feature"])
        if not (0 <= feat_id < PE_ML_FEATURE_DIM):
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
        root_idx = _emit_node(ti["tree_structure"], 0)
        tree_offsets.append(root_idx)

    # LightGBM binary with boost_from_average=True bakes init_score into tree 0 leaves -> base_score=0.0.
    base_score = 0.0
    meta_payload = {
        "schema_version": PE_ML_SCHEMA_VERSION,
        "feature_dim": PE_ML_FEATURE_DIM,
        "n_trees": len(tree_offsets),
        "total_nodes": len(left_child),
        "max_depth": max_depth_seen,
        "model_version": "pe_ember2024_v1",
        "ember_commit": EMBER_GH_COMMIT,
        "ember_hf_revision": EMBER_HF_REVISION,
        "calibration_summary": meta_extra,
    }
    meta_bytes = np.frombuffer(
        json.dumps(meta_payload, sort_keys=True).encode("utf-8"), dtype=np.uint8
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        output_path,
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

    raw_bytes = output_path.read_bytes()
    size_bytes = len(raw_bytes)
    if size_bytes > PE_ML_MODEL_MAX_BYTES:
        raise RuntimeError(
            f"Exported model {output_path} exceeds 3.0 MiB cap: {size_bytes} bytes"
        )
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    # Hard LightGBM vs Pure-NumPy Parity Gate (< 1e-6) on >= 1,000 Val PEs + synthetic edge cases!
    model = load_pe_ml_model(
        output_path,
        expected_sha256=sha256_hex,
        rules_root=output_path.parent.parent,
    )

    # Synthetic edge cases: NaN on negative thresholds, 0.0, vals==threshold, coff.timestamp > 1.7e9
    edge_rows = np.zeros((16, PE_ML_FEATURE_DIM), dtype=np.float32)
    edge_rows[0, :] = np.nan
    edge_rows[1, :] = 0.0
    edge_rows[2, 696] = np.float32(1_735_689_600.0)  # coff.timestamp > 1.7e9
    # Put NaN specifically on features that have negative thresholds in the trained trees
    neg_thr_feats = sorted(
        {
            int(split_feature[i])
            for i in range(len(left_child))
            if left_child[i] >= 0 and threshold[i] < 0.0
        }
    )
    for r_i in range(3, 10):
        edge_rows[r_i] = val_parity_x[r_i].copy()
        for f_id in neg_thr_feats[:20]:
            edge_rows[r_i, f_id] = np.nan
    # Exact boundary vals == threshold
    for r_i in range(10, 16):
        edge_rows[r_i] = val_parity_x[r_i].copy()
        for i in range(min(30, len(left_child))):
            if left_child[i] >= 0:
                edge_rows[r_i, int(split_feature[i])] = np.float32(threshold[i])

    x_parity = np.vstack([val_parity_x, edge_rows])
    lgb_probs = booster.predict(x_parity)
    np_batch_probs = model.predict_proba_batch(x_parity)
    batch_diff = float(np.max(np.abs(lgb_probs - np_batch_probs)))

    # Also verify single-sample predict_proba matches batch & LightGBM!
    single_diffs = [
        abs(float(lgb_probs[i]) - model.predict_proba(x_parity[i]))
        for i in range(min(100, len(x_parity)))
    ] + [
        abs(float(lgb_probs[len(val_parity_x) + j]) - model.predict_proba(edge_rows[j]))
        for j in range(len(edge_rows))
    ]
    max_diff = max(batch_diff, max(single_diffs))
    if max_diff >= 1e-6:
        raise RuntimeError(
            f"LightGBM vs Pure-NumPy parity gate FAILED: max_abs_diff={max_diff:.3e} >= 1e-6"
        )
    return sha256_hex, size_bytes, max_diff


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", type=Path, default=Path(r"C:\MalazData\ember2024"))
    ap.add_argument("--cache-dir", type=Path, default=Path(r"C:\MalazData\ember2024\_cache"))
    ap.add_argument("--clean-cal-dir", type=Path, default=Path(r"C:\MalazData\clean_sets_v1\clean-cal-v1"))
    ap.add_argument("--output", type=Path, default=ROOT / "rules/models/pe_ember2024_v1.npz")
    ap.add_argument("--report", type=Path, default=ROOT / "artifacts/pe_ml_training_report.json")
    ap.add_argument("--force-rebuild-shards", action="store_true")
    ap.add_argument("--verify-zips", action="store_true")
    ap.add_argument("--num-boost-round", type=int, default=950)
    ap.add_argument("--num-leaves", type=int, default=127)
    ap.add_argument("--max-depth", type=int, default=14)
    args = ap.parse_args(argv)

    ram_guard = PeakRamGuard(limit_bytes=RAM_LIMIT_BYTES)
    ram_guard.start()
    t_start = time.time()
    try:
        if args.verify_zips:
            print("[Verify] Checking SHA-256 of pinned EMBER2024 ZIPs...", flush=True)
            for fname, exp in EXPECTED_ZIP_SHA256.items():
                zp = args.data_dir / fname
                h = hashlib.sha256()
                with open(zp, "rb") as fh:
                    while chunk := fh.read(4 * 1024 * 1024):
                        h.update(chunk)
                if h.hexdigest().lower() != exp:
                    raise RuntimeError(f"ZIP SHA-256 mismatch for {fname}: {h.hexdigest()} != {exp}")
            print("[Verify] All 7 EMBER2024 ZIPs match pinned SHA-256.", flush=True)

        train_meta, val_meta = build_disk_shards(
            args.data_dir,
            args.cache_dir,
            ram_guard,
            force_rebuild=args.force_rebuild_shards,
        )
        train_dir = args.cache_dir / "train_shards"
        val_dir = args.cache_dir / "val_shards"

        # --- Signature-Leak Ablation: Variant A (unsigned-only benign) vs Variant B (mixed benign) ---
        ablation_results: dict[str, Any] = {}
        boosters: dict[str, lgb.Booster] = {}

        for var_name, uns_only in (("variant_a_unsigned_only", True), ("variant_b_mixed_weighted", False)):
            bst, tinfo = train_variant(
                var_name,
                train_dir,
                train_meta,
                ram_guard,
                unsigned_only_benign=uns_only,
                num_boost_round=args.num_boost_round,
                num_leaves=args.num_leaves,
                max_depth=args.max_depth,
            )
            val_probs, val_y, val_uns, _val_ft = predict_val_shards(bst, val_dir, val_meta, ram_guard)
            cal = calibrate_thresholds(val_probs, val_y, val_uns)
            top20 = top_feature_importances(bst, top_k=20)
            adv = run_adversarial_fake_cert_test(bst, cal["t_high_val"], cal["t_med_val"])
            local_ben = score_local_benign_pes(bst, args.clean_cal_dir)

            # Counter-calibration with clean-cal-v1 (0 RED FP on real-world clean-cal-v1 PEs)
            # Log val-only thresholds separately from synthetic 2-KB snapshot stub probs.
            print(
                f"  [Val-only {var_name}] t_med_val={cal['t_med_val']:.6f} "
                f"(TPR_uns={cal['tpr_med_unsigned_mal']*100:.2f}%, "
                f"FPR_uns={cal['fpr_med_unsigned']*100:.4f}%) | "
                f"t_high_val={cal['t_high_val']:.6f} "
                f"(TPR_uns={cal['tpr_high_unsigned_mal']*100:.2f}%, "
                f"CP95_uns={cal['cp95_high_unsigned']*100:.4f}%, "
                f"CP95_all={cal['cp95_high_overall']*100:.4f}%)",
                flush=True,
            )
            t_med_final = max(cal["t_med_val"], local_ben["clean_cal_pe_max_prob"] + 1e-4)
            t_high_final = max(cal["t_high_val"], t_med_final)
            # Re-evaluate final Val TPR / FPR at (t_med_final, t_high_final)
            mal_uns_probs = val_probs[(val_y == 1) & (val_uns == 1)]
            ben_uns_probs = val_probs[(val_y == 0) & (val_uns == 1)]
            ben_all_probs = val_probs[val_y == 0]
            final_tpr_med = float(np.mean(mal_uns_probs >= t_med_final))
            final_tpr_high = float(np.mean(mal_uns_probs >= t_high_final))
            final_fp_high_uns = int(np.sum(ben_uns_probs >= t_high_final))
            final_fp_high_all = int(np.sum(ben_all_probs >= t_high_final))

            ablation_results[var_name] = {
                "train_info": tinfo,
                "validation": cal,
                "local_benign_audit": local_ben,
                "final_thresholds": {
                    "t_med": t_med_final,
                    "t_high": t_high_final,
                    "val_tpr_unsigned_mal_at_t_med": final_tpr_med,
                    "val_tpr_unsigned_mal_at_t_high": final_tpr_high,
                    "val_cp95_fpr_high_unsigned": clopper_pearson_upper(
                        final_fp_high_uns, len(ben_uns_probs)
                    ),
                    "val_cp95_fpr_high_overall": clopper_pearson_upper(final_fp_high_all, len(ben_all_probs)),
                    "passes_tpr_floor": (final_tpr_med >= 0.75 and final_tpr_high >= 0.60),
                    "passes_cp95_fpr": (
                        clopper_pearson_upper(final_fp_high_uns, len(ben_uns_probs)) <= 0.0005
                        and clopper_pearson_upper(final_fp_high_all, len(ben_all_probs)) <= 0.0005
                    ),
                },
                "top20_features": top20,
                "adversarial_fake_cert_overlay": adv,
            }
            boosters[var_name] = bst
            print(
                f"[Ablation {var_name}] ROC-AUC={cal['roc_auc_overall']:.5f} "
                f"t_med={t_med_final:.6f} (TPR_uns={final_tpr_med*100:.2f}%) "
                f"t_high={t_high_final:.6f} (TPR_uns={final_tpr_high*100:.2f}%) "
                f"CP95_uns={clopper_pearson_upper(final_fp_high_uns, len(ben_uns_probs))*100:.4f}% "
                f"CP95_all={clopper_pearson_upper(final_fp_high_all, len(ben_all_probs))*100:.4f}% "
                f"snap_max={local_ben['snapshot_benign_max_prob']:.5f} "
                f"cal_max={local_ben['clean_cal_pe_max_prob']:.5f} "
                f"adv_flips={adv['flips_high_to_clean']}",
                flush=True,
            )

        # Select best passing variant (highest val TPR@t_high among passing variants).
        passing = [
            k
            for k, v in ablation_results.items()
            if v["final_thresholds"]["passes_tpr_floor"] and v["final_thresholds"]["passes_cp95_fpr"]
        ]
        if not passing:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps({"ablation": ablation_results}, indent=2), encoding="utf-8")
            raise RuntimeError(
                "HARD TPR-FLOOR / CP-95% FPR GATE FAILED for both variants! "
                "See report for details."
            )
        winner = max(
            passing,
            key=lambda k: ablation_results[k]["final_thresholds"]["val_tpr_unsigned_mal_at_t_high"],
        )
        win_bst = boosters[winner]
        win_res = ablation_results[winner]
        t_med_win = float(win_res["final_thresholds"]["t_med"])
        t_high_win = float(win_res["final_thresholds"]["t_high"])
        print(
            f"[Select] Winning variant: {winner} (t_med={t_med_win:.6f}, t_high={t_high_win:.6f})",
            flush=True,
        )

        # Load 1,000 real Validation PEs for hard LightGBM vs Pure-NumPy parity gate
        first_val_x = np.array(
            np.load(val_dir / f"{val_meta['shards'][0]['base']}_X.npy", mmap_mode="r")[:1000],
            dtype=np.float32,
        )
        sha256_hex, model_size, parity_diff = export_lightgbm_to_npz(
            win_bst,
            args.output,
            t_med=t_med_win,
            t_high=t_high_win,
            meta_extra={
                "winner_variant": winner,
                "val_roc_auc": round(win_res["validation"]["roc_auc_overall"], 6),
                "val_tpr_unsigned_at_t_high": round(
                    win_res["final_thresholds"]["val_tpr_unsigned_mal_at_t_high"], 6
                ),
                "val_tpr_unsigned_at_t_med": round(
                    win_res["final_thresholds"]["val_tpr_unsigned_mal_at_t_med"], 6
                ),
            },
            val_parity_x=first_val_x,
        )

        report = {
            "ember_gh_commit": EMBER_GH_COMMIT,
            "ember_hf_revision": EMBER_HF_REVISION,
            "winner_variant": winner,
            "exported_model_path": str(args.output),
            "exported_model_sha256": sha256_hex,
            "exported_model_bytes": model_size,
            "exported_model_mib": round(model_size / (1024 * 1024), 3),
            "lgb_vs_numpy_max_abs_diff": parity_diff,
            "peak_rss_bytes": ram_guard.peak_rss,
            "peak_rss_gb": round(ram_guard.peak_rss / (1024**3), 3),
            "ram_limit_gb": round(RAM_LIMIT_BYTES / (1024**3), 3),
            "total_seconds": round(time.time() - t_start, 1),
            "ablation": ablation_results,
        }
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(
            f"[DONE] Exported {args.output} ({model_size / (1024*1024):.3f} MiB), "
            f"SHA256={sha256_hex}, parity_diff={parity_diff:.3e}, "
            f"peak_RAM={ram_guard.peak_rss / (1024**3):.3f} GB",
            flush=True,
        )
        return 0
    finally:
        ram_guard.stop()


if __name__ == "__main__":
    raise SystemExit(main())
