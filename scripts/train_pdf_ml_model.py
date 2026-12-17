#!/usr/bin/env python3
"""Reproducible, zero-leakage offline training for Malaz PDF-ML (Spec 023).

Run exclusively inside the separate training venv ``C:\\MalazData\\.venv-ml-train``
(``scripts/requirements-ml-train.txt``). NEVER install training packages into
``C:\\Malaz\\.venv``.

Strict 3-Way Chronological Split (ZERO Test-Set Leakage):
  1. Weeks 1-44 of ``PDF_train.zip`` (88,000 of 104,000 PDFs): LightGBM training.
  2. Weeks 45-48 of ``PDF_train.zip`` (8,000 PDFs): Early stopping & selection.
  3. Weeks 49-52 of ``PDF_train.zip`` (8,000 PDFs, 4,000 benign)
     + ``clean-cal-v1`` benign PDFs + ``corpus_v2``/``benign`` PDFs (60):
     Exclusive calibration of ``(t_med, t_high)``.
  4. Single unburned final evaluation AFTER freezing model & thresholds:
     - ``PDF_test.zip`` (24,000 chronological PDFs, Weeks 53-64, 12,000 benign / 12,000 malicious)
     - ``challenge.zip`` (filter ``file_type == "PDF"``, 805 evasive PDFs)
     - SHA-256 overlap audit against local benign/corpus sets.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import importlib.util
import json
import math
import os
import sys
import threading
import time
import zipfile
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

from malaz.core.ember_common_features import (  # noqa: E402
    _EMBER_STRING_KEYS,
    EMBER_NON_PE_FEATURE_DIM,
    EMBER_UPSTREAM_COMMIT,
    extract_ember_non_pe_features,
    vectorize_ember_non_pe_record,
)
from malaz.core.pdf_ml import (  # noqa: E402
    PDF_ML_FEATURE_DIM,
    PDF_ML_SCHEMA_VERSION,
    load_pdf_ml_model,
)

EMBER_HF_REPO = "joyce8/EMBER2024"
EMBER_HF_REVISION = "3d23efef7c0f0b702c5024400cfff4c3744a3832"
EMBER_GH_COMMIT = EMBER_UPSTREAM_COMMIT

EXPORT_MAX_BYTES = int(1.5 * 1024 * 1024)  # Spec 023 hard export target <= 1.5 MiB
RAM_LIMIT_BYTES = int(3.5 * 1024 * 1024 * 1024)
SEED = 42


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
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def feature_names_696() -> list[str]:
    names: list[str] = [
        "general.size",
        "general.entropy",
        "general.is_pe",
        *(f"general.start_byte_{i}" for i in range(4)),
        *(f"histogram.byte_{i:02x}" for i in range(256)),
        *(f"byteentropy.bin_{i}" for i in range(256)),
        "strings.numstrings",
        "strings.avlength",
        "strings.printables",
        *(f"strings.pdist_{i}" for i in range(96)),
        "strings.entropy",
        *(f"strings.count.{k}" for k in _EMBER_STRING_KEYS),
    ]
    assert len(names) == EMBER_NON_PE_FEATURE_DIM, f"Expected 696, got {len(names)}"
    return names


def download_ember_pdf_zips(data_dir: Path) -> None:
    """Explicit opt-in download of EMBER2024 PDF_train.zip & PDF_test.zip from HuggingFace."""
    from huggingface_hub import hf_hub_download

    data_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("PDF_train.zip", "PDF_test.zip"):
        target = data_dir / fname
        if target.is_file() and target.stat().st_size > 1024:
            print(f"[Download] Reusing existing {target} ({target.stat().st_size:,} bytes)", flush=True)
            continue
        print(
            f"[Download] Fetching {EMBER_HF_REPO}@{EMBER_HF_REVISION[:12]}:{fname} -> {data_dir}...",
            flush=True,
        )
        local = hf_hub_download(
            repo_id=EMBER_HF_REPO,
            filename=fname,
            repo_type="dataset",
            revision=EMBER_HF_REVISION,
            local_dir=str(data_dir),
        )
        print(f"[Download] Saved {local} ({Path(local).stat().st_size:,} bytes)", flush=True)


def verify_thrember_parity(data_dir: Path, local_pdf_paths: list[Path]) -> dict[str, Any]:
    """Verify extract_ember_non_pe_features() parity against upstream thrember v3 + 20 edge cases."""
    vec_empty, sk_empty = extract_ember_non_pe_features(b"")
    assert vec_empty is None and sk_empty is not None and sk_empty.code == "empty"

    polyglot = b"MZ\x90\x00%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    vec_poly, sk_poly = extract_ember_non_pe_features(polyglot)
    assert sk_poly is None and vec_poly is not None
    assert vec_poly.shape == (696,) and vec_poly[2] == 1.0  # general.is_pe == 1

    edge_samples: list[tuple[str, bytes]] = [
        ("one_byte_nul", b"\x00"),
        ("one_byte_ff", b"\xff"),
        ("two_byte_mz", b"MZ"),
        ("four_byte_pdf", b"%PDF"),
        ("short_pdf", b"%PDF-1.4\n%%EOF"),
        ("polyglot_mz_pdf", polyglot),
        ("all_zero_4k", b"\x00" * 4096),
        ("all_ff_4k", b"\xff" * 4096),
        ("all_ascii_4k", (b"Hello PDF http://example.com /URI /FlateDecode " * 100)[:4096]),
        ("window_exact_2048", bytes(range(256)) * 8),
        ("window_2047", (bytes(range(256)) * 8)[:-1]),
        ("window_2049", (bytes(range(256)) * 8) + b"X"),
        ("mixed_urls", b"%PDF-1.7\nhttp://1.2.3.4/a https://test.example/b C:/Windows/cmd.exe HKCU\\Run\n"),
        (
            "mac_btc_b64",
            (
                b"%PDF-1.7\n00:11:22:33:44:55 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa "
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\n"
            ),
        ),
        (
            "pdf_keywords",
            b"%PDF-1.7\n/EmbeddedFile /FlateDecode /URI javascript onclick <script Invoke-Expression\n",
        ),
        ("high_entropy_8k", np.random.default_rng(42).bytes(8192)),
        ("repeated_strings", b"abcde\x00" * 2000),
        ("only_short_4char", b"abcd\x00" * 2000),
        ("binary_pdf_header", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + bytes(range(256)) * 4),
    ]
    for name, blob in edge_samples:
        v, sk = extract_ember_non_pe_features(blob)
        assert sk is None and v is not None, f"Edge case {name} failed: {sk}"
        assert v.shape == (696,) and v.dtype == np.float32
        assert bool(np.all(np.isfinite(v))), f"Non-finite in edge case {name}"

    t0 = time.perf_counter()
    bomb_vec, bomb_sk = extract_ember_non_pe_features(
        b"aaaaa\x00" * 10_600_000,
        max_bytes=64 * 1024 * 1024,
        deadline=time.monotonic() + 2.5,
    )
    bomb_dt = time.perf_counter() - t0
    assert bomb_vec is None and bomb_sk is not None and bomb_sk.code in ("resource_cap", "deadline")
    assert bomb_dt < 2.5, f"64 MiB bomb took {bomb_dt:.3f}s >= 2.5s"

    upstream_path = data_dir / "_upstream" / "features.py"
    max_diff = 0.0
    compared = 0
    if upstream_path.is_file():
        import types

        saved_sig = {k: sys.modules.get(k) for k in ("signify", "signify.authenticode", "pefile")}
        try:
            stub_sig = types.ModuleType("signify")
            stub_auth = types.ModuleType("signify.authenticode")
            stub_auth.SignedPEFile = object  # type: ignore[attr-defined]
            stub_sig.authenticode = stub_auth  # type: ignore[attr-defined]
            sys.modules["signify"] = stub_sig
            sys.modules["signify.authenticode"] = stub_auth
            spec = importlib.util.spec_from_file_location("_upstream_thrember_features", upstream_path)
            assert spec is not None and spec.loader is not None
            up_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(up_mod)
        finally:
            for k, v in saved_sig.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
        g_up = up_mod.GeneralFileInfo()
        h_up = up_mod.ByteHistogram()
        be_up = up_mod.ByteEntropyHistogram()
        s_up = up_mod.StringExtractor()

        def _up_vec(blob: bytes) -> np.ndarray:
            raw_g = g_up.raw_features(blob, pe=None)
            raw_g["is_pe"] = 1 if blob[:2] == b"MZ" else 0
            return np.hstack(
                [
                    g_up.process_raw_features(raw_g),
                    h_up.process_raw_features(h_up.raw_features(blob, pe=None)),
                    be_up.process_raw_features(be_up.raw_features(blob, pe=None)),
                    s_up.process_raw_features(s_up.raw_features(blob, pe=None)),
                ]
            ).astype(np.float32)

        parity_blobs: list[tuple[str, bytes]] = list(edge_samples)
        for p in local_pdf_paths:
            raw = p.read_bytes()
            if 0 < len(raw) <= 16 * 1024 * 1024:
                parity_blobs.append((p.name, raw))

        for name, blob in parity_blobs:
            ours, sk = extract_ember_non_pe_features(blob)
            assert sk is None and ours is not None, f"Parity sample {name} skipped: {sk}"
            ref = _up_vec(blob)
            diff = float(np.max(np.abs(ours.astype(np.float64) - ref.astype(np.float64))))
            if diff > max_diff:
                max_diff = diff
            compared += 1
        assert max_diff <= 1e-6, f"thrember parity failed: max_abs_diff={max_diff:.3e}"
        print(
            f"[Parity] extract_ember_non_pe_features vs thrember v3: "
            f"{compared} samples, max_abs_diff={max_diff:.3e}, 64MiB_bomb={bomb_dt:.3f}s",
            flush=True,
        )
    else:
        print(
            f"[Parity] Upstream features.py not found at {upstream_path}; "
            f"verified {len(edge_samples) + 1} edge cases (64MiB_bomb={bomb_dt:.3f}s)",
            flush=True,
        )

    return {
        "samples_compared": compared,
        "max_abs_diff": max_diff,
        "bomb_64mib_seconds": round(bomb_dt, 3),
        "bomb_64mib_skip_code": bomb_sk.code,
    }


def load_pdf_zip_splits(
    zip_path: Path,
    *,
    member_slice: slice | None = None,
    filter_file_type: str | None = None,
    ram_guard: PeakRamGuard,
) -> tuple[np.ndarray, np.ndarray, list[str], list[str]]:
    """Stream EMBER2024 JSONL records from a ZIP without unpacking to disk."""
    xs: list[np.ndarray] = []
    ys: list[int] = []
    shas: list[str] = []
    used_members: list[str] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = sorted(n for n in zf.namelist() if n.endswith(".jsonl"))
        if member_slice is not None:
            members = members[member_slice]
        used_members = list(members)
        for member in members:
            with zf.open(member, "r") as fh:
                for raw_line in fh:
                    if (
                        filter_file_type is not None
                        and f'"{filter_file_type}"'.encode() not in raw_line
                    ):
                        continue
                    rec = json.loads(raw_line)
                    if filter_file_type is not None and rec.get("file_type") != filter_file_type:
                        continue
                    label = int(rec.get("label", -1))
                    if label not in (0, 1):
                        continue
                    vec = vectorize_ember_non_pe_record(rec)
                    if vec.shape != (EMBER_NON_PE_FEATURE_DIM,) or not bool(
                        np.all(np.isfinite(vec))
                    ):
                        raise ValueError(
                            f"Invalid 696-dim vector in {zip_path.name}:{member} "
                            f"sha={rec.get('sha256')}"
                        )
                    xs.append(vec)
                    ys.append(label)
                    shas.append(str(rec.get("sha256") or "").lower())
            ram_guard.check(f"load_{zip_path.name}")

    if not xs:
        return (
            np.empty((0, EMBER_NON_PE_FEATURE_DIM), dtype=np.float32),
            np.empty(0, dtype=np.int8),
            [],
            used_members,
        )
    return np.vstack(xs), np.asarray(ys, dtype=np.int8), shas, used_members


def collect_local_benign_pdfs(clean_cal_dir: Path | None) -> list[Path]:
    """Collect local benign PDFs from clean-cal-v1 + repo benign/corpus_v2 fixtures."""
    found: list[Path] = []
    seen_real: set[str] = set()

    def _add(p: Path) -> None:
        if not p.is_file() or p.suffix.lower() != ".pdf":
            return
        rp = str(p.resolve())
        if rp in seen_real:
            return
        try:
            head = p.read_bytes()[:8]
        except OSError:
            return
        if b"%PDF" in head or p.stat().st_size > 0:
            seen_real.add(rp)
            found.append(p)

    if clean_cal_dir is not None and clean_cal_dir.is_dir():
        for p in sorted(clean_cal_dir.rglob("*.pdf")):
            _add(p)

    for rel_dir in ("tests/data/benign", "tests/data/corpus_v2"):
        d = ROOT / rel_dir
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*.pdf")):
            if rel_dir.endswith("corpus_v2") and not p.name.startswith("benign_"):
                continue
            _add(p)

    return found


def export_lightgbm_to_npz(
    booster: lgb.Booster,
    output_path: Path,
    *,
    t_med: float,
    t_high: float,
    meta_extra: dict[str, Any],
    val_parity_x: np.ndarray,
) -> tuple[str, int, float]:
    """Export LightGBM booster to Pure-NumPy .npz (<= 1.5 MiB) and enforce < 1e-6 parity."""
    dump = booster.dump_model()
    objective = str(dump.get("objective", ""))
    if not objective.startswith("binary"):
        raise ValueError(f"Unsupported LightGBM objective: {objective}")
    if dump.get("average_output", False):
        raise ValueError("average_output=True is not supported")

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
        if not (0 <= feat_id < PDF_ML_FEATURE_DIM):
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

    base_score = 0.0
    meta_payload = {
        "schema_version": PDF_ML_SCHEMA_VERSION,
        "feature_dim": PDF_ML_FEATURE_DIM,
        "n_trees": len(tree_offsets),
        "total_nodes": len(left_child),
        "max_depth": max_depth_seen,
        "model_version": "pdf_ember2024_v1",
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
    if size_bytes > EXPORT_MAX_BYTES:
        raise RuntimeError(
            f"Exported model {output_path} exceeds 1.5 MiB target: "
            f"{size_bytes:,} bytes ({size_bytes / (1024 * 1024):.3f} MiB)"
        )
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    model = load_pdf_ml_model(
        output_path,
        expected_sha256=sha256_hex,
        rules_root=output_path.parent.parent,
    )

    sample_x = val_parity_x[:1000].astype(np.float32, copy=False)
    edge_rows = np.zeros((10, PDF_ML_FEATURE_DIM), dtype=np.float32)
    edge_rows[0, :] = np.nan
    edge_rows[1, :] = 0.0
    for r_i in range(2, 6):
        edge_rows[r_i] = sample_x[r_i].copy()
        edge_rows[r_i, :20] = np.nan
    for r_i in range(6, 10):
        edge_rows[r_i] = sample_x[r_i].copy()
        for i in range(min(30, len(left_child))):
            if left_child[i] >= 0:
                edge_rows[r_i, int(split_feature[i])] = np.float32(threshold[i])

    x_parity = np.vstack([sample_x, edge_rows])
    lgb_probs = booster.predict(x_parity)
    np_batch_probs = model.predict_proba_batch(x_parity)
    batch_diff = float(np.max(np.abs(lgb_probs - np_batch_probs)))
    single_diff = max(
        abs(float(lgb_probs[i]) - model.predict_proba(x_parity[i]))
        for i in range(min(64, len(x_parity)))
    )
    max_diff = max(batch_diff, single_diff)
    if max_diff > 1e-6:
        raise RuntimeError(
            f"LightGBM vs Pure-NumPy parity gate FAILED: max_abs_diff={max_diff:.3e}"
        )
    return sha256_hex, size_bytes, max_diff


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--data-dir",
        type=Path,
        default=Path(r"C:\MalazData\ember2024"),
        help="Directory holding PDF_train.zip, PDF_test.zip, challenge.zip",
    )
    ap.add_argument(
        "--clean-cal-dir",
        type=Path,
        default=Path(r"C:\MalazData\clean_sets_v1\clean-cal-v1"),
        help="Clean calibration directory (NEVER clean-vb100-*!)",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=ROOT / "rules" / "models" / "pdf_ember2024_v1.npz",
        help="Output .npz path",
    )
    ap.add_argument(
        "--report",
        type=Path,
        default=ROOT / "artifacts" / "pdf_ml_training_report.json",
        help="Output JSON training & evaluation report path",
    )
    ap.add_argument(
        "--download",
        action="store_true",
        help="Explicit opt-in: download PDF_train.zip and PDF_test.zip from joyce8/EMBER2024",
    )
    args = ap.parse_args(argv)

    t_start = time.time()
    ram_guard = PeakRamGuard()
    ram_guard.start()

    try:
        if args.download:
            download_ember_pdf_zips(args.data_dir)

        pdf_train_zip = args.data_dir / "PDF_train.zip"
        pdf_test_zip = args.data_dir / "PDF_test.zip"
        challenge_zip = args.data_dir / "challenge.zip"
        for zp in (pdf_train_zip, pdf_test_zip, challenge_zip):
            if not zp.is_file():
                raise FileNotFoundError(
                    f"Missing dataset archive: {zp} (run with --download to fetch PDF zips)"
                )

        zip_sha256 = {
            "PDF_train.zip": sha256_file(pdf_train_zip),
            "PDF_test.zip": sha256_file(pdf_test_zip),
            "challenge.zip": sha256_file(challenge_zip),
        }
        print("[Dataset] SHA-256 checksums:", json.dumps(zip_sha256, indent=2), flush=True)

        local_benign_pdfs = collect_local_benign_pdfs(args.clean_cal_dir)
        print(f"[Local Benign] Found {len(local_benign_pdfs)} benign calibration PDFs", flush=True)
        parity_info = verify_thrember_parity(args.data_dir, local_benign_pdfs)

        with zipfile.ZipFile(pdf_train_zip, "r") as zf:
            all_train_members = sorted(n for n in zf.namelist() if n.endswith(".jsonl"))
        assert len(all_train_members) == 52, (
            f"Expected 52 weekly JSONLs in PDF_train.zip, got {len(all_train_members)}"
        )

        print("[Split] Loading Weeks 1-44 (Train), 45-48 (Early-Stop), 49-52 (Calib)...", flush=True)
        x_tr, y_tr, shas_tr, mem_tr = load_pdf_zip_splits(
            pdf_train_zip, member_slice=slice(0, 44), ram_guard=ram_guard
        )
        x_es, y_es, shas_es, mem_es = load_pdf_zip_splits(
            pdf_train_zip, member_slice=slice(44, 48), ram_guard=ram_guard
        )
        x_cal, y_cal, shas_cal, mem_cal = load_pdf_zip_splits(
            pdf_train_zip, member_slice=slice(48, 52), ram_guard=ram_guard
        )
        print(
            f"[Split] Train={len(y_tr):,} (ben={int((y_tr == 0).sum()):,}, mal={int((y_tr == 1).sum()):,}) | "
            f"ES={len(y_es):,} (ben={int((y_es == 0).sum()):,}, mal={int((y_es == 1).sum()):,}) | "
            f"Cal={len(y_cal):,} (ben={int((y_cal == 0).sum()):,}, mal={int((y_cal == 1).sum()):,})",
            flush=True,
        )

        params: dict[str, Any] = {
            "objective": "binary",
            "boosting_type": "gbdt",
            "metric": "binary_logloss",
            "num_leaves": 47,
            "max_depth": 8,
            "learning_rate": 0.05,
            "min_child_samples": 50,
            "colsample_bytree": 0.8,
            "subsample": 0.8,
            "subsample_freq": 1,
            "reg_lambda": 5.0,
            "use_missing": True,
            "zero_as_missing": False,
            "boost_from_average": True,
            "deterministic": True,
            "force_col_wise": True,
            "num_threads": 4,
            "seed": SEED,
            "feature_fraction_seed": SEED + 1,
            "bagging_seed": SEED + 2,
            "data_random_seed": SEED + 3,
            "verbose": -1,
        }
        dtrain = lgb.Dataset(x_tr, label=y_tr.astype(np.float32), free_raw_data=True)
        des = lgb.Dataset(
            x_es, label=y_es.astype(np.float32), reference=dtrain, free_raw_data=True
        )
        t_tr = time.time()
        booster = lgb.train(
            params,
            dtrain,
            num_boost_round=700,
            valid_sets=[des],
            valid_names=["early_stop"],
            callbacks=[lgb.early_stopping(stopping_rounds=50, verbose=True)],
        )
        best_iter = int(booster.best_iteration or booster.num_trees())
        print(
            f"[Train] Finished in {time.time() - t_tr:.1f}s: best_iteration={best_iter}, "
            f"n_trees={booster.num_trees()}",
            flush=True,
        )
        ram_guard.check("post_train")

        fnames = feature_names_696()
        gains = booster.feature_importance(importance_type="gain")
        total_gain = float(np.sum(gains)) or 1.0
        top_idx = np.argsort(gains)[::-1][:20]
        top20 = [
            {
                "rank": r + 1,
                "feature_id": int(idx),
                "name": fnames[int(idx)],
                "gain": round(float(gains[idx]), 2),
                "gain_share_pct": round(float(gains[idx]) / total_gain * 100.0, 2),
            }
            for r, idx in enumerate(top_idx)
        ]
        size_gain_share_pct = round(float(gains[0]) / total_gain * 100.0, 2)
        print(
            f"[Audit] Top-5 features: {[(t['name'], t['gain_share_pct']) for t in top20[:5]]} "
            f"(general.size share={size_gain_share_pct:.2f}%)",
            flush=True,
        )

        # Exclusive threshold calibration on Weeks 49-52 + clean-cal-v1 + corpus_v2 benign PDFs
        cal_probs = booster.predict(x_cal)
        cal_ben_probs = cal_probs[y_cal == 0]
        cal_mal_probs = cal_probs[y_cal == 1]

        local_ben_scores: list[tuple[str, float, str]] = []
        for p in local_benign_pdfs:
            raw = p.read_bytes()
            vec, sk = extract_ember_non_pe_features(raw)
            if sk is None and vec is not None:
                prob = float(booster.predict(vec[None, :])[0])
                local_ben_scores.append((p.name, prob, hashlib.sha256(raw).hexdigest()))

        local_max_prob = max((s[1] for s in local_ben_scores), default=0.0)
        local_p99_prob = (
            float(np.percentile([s[1] for s in local_ben_scores], 99))
            if local_ben_scores
            else 0.0
        )

        sorted_cal_ben = np.sort(cal_ben_probs)
        n_cal_ben = len(sorted_cal_ben)
        # Target <= 0.10% benign FPR on Cal AND 0 hits at t_high on local benign PDFs
        idx_high = max(0, n_cal_ben - 2)  # <= 1/2000 (~0.05%) empirical on Cal
        t_high_cal = float(sorted_cal_ben[idx_high]) + 1e-6
        t_high = min(0.999999, max(t_high_cal, local_max_prob + 1e-4))
        if float(np.mean(cal_mal_probs >= float(sorted_cal_ben[-1]) + 1e-6)) >= 0.75:
            t_high = min(0.999999, max(float(sorted_cal_ben[-1]) + 1e-6, local_max_prob + 1e-4))

        idx_med = max(0, math.floor(n_cal_ben * 0.995))
        t_med_cal = float(sorted_cal_ben[min(idx_med, n_cal_ben - 1)]) + 1e-6
        t_med = min(t_high - 1e-6, max(t_med_cal, local_p99_prob + 1e-4))
        if t_med <= 0.0 or t_med >= t_high:
            t_med = max(0.50, t_high * 0.90)

        cal_fp_high = int(np.sum(cal_ben_probs >= t_high))
        cal_fp_med = int(np.sum(cal_ben_probs >= t_med))
        cal_tpr_high = float(np.mean(cal_mal_probs >= t_high))
        cal_tpr_med = float(np.mean(cal_mal_probs >= t_med))
        cal_roc = float(roc_auc_score(y_cal, cal_probs))
        local_fp_high = sum(1 for _, pr, _ in local_ben_scores if pr >= t_high)
        local_fp_med = sum(1 for _, pr, _ in local_ben_scores if pr >= t_med)

        print(
            f"[Calib W49-52] ROC-AUC={cal_roc:.5f} | "
            f"t_med={t_med:.6f} (FP={cal_fp_med}/{n_cal_ben}="
            f"{cal_fp_med / n_cal_ben * 100:.3f}%, TPR={cal_tpr_med * 100:.2f}%) | "
            f"t_high={t_high:.6f} (FP={cal_fp_high}/{n_cal_ben}="
            f"{cal_fp_high / n_cal_ben * 100:.3f}%, TPR={cal_tpr_high * 100:.2f}%) | "
            f"local_benign={len(local_ben_scores)} "
            f"(max={local_max_prob:.5f}, FP@high={local_fp_high}, FP@med={local_fp_med})",
            flush=True,
        )

        # Export frozen model & verify parity BEFORE touching PDF_test/challenge
        sha256_hex, model_size, parity_diff = export_lightgbm_to_npz(
            booster,
            args.output,
            t_med=t_med,
            t_high=t_high,
            meta_extra={
                "cal_weeks": "49-52",
                "cal_roc_auc": round(cal_roc, 6),
                "cal_tpr_at_t_high": round(cal_tpr_high, 6),
                "cal_tpr_at_t_med": round(cal_tpr_med, 6),
                "local_benign_count": len(local_ben_scores),
                "local_benign_fp_at_t_high": local_fp_high,
            },
            val_parity_x=x_cal,
        )
        print(
            f"[Export] {args.output} ({model_size:,} bytes = {model_size / (1024 * 1024):.3f} MiB), "
            f"SHA256={sha256_hex}, lgb_vs_numpy_diff={parity_diff:.3e}",
            flush=True,
        )

        train_sha_set = set(shas_tr) | set(shas_es) | set(shas_cal)
        del x_tr, y_tr, x_es, y_es, x_cal, y_cal, dtrain, des
        gc.collect()

        # SINGLE UNBURNED FINAL EVALUATION on PDF_test + challenge
        frozen_model = load_pdf_ml_model(
            args.output,
            expected_sha256=sha256_hex,
            rules_root=args.output.parent.parent,
        )

        print("[Eval] Running single unburned evaluation on PDF_test.zip (Weeks 53-64)...", flush=True)
        x_test, y_test, shas_test, mem_test = load_pdf_zip_splits(
            pdf_test_zip, ram_guard=ram_guard
        )
        test_probs = frozen_model.predict_proba_batch(x_test)
        test_ben = test_probs[y_test == 0]
        test_mal = test_probs[y_test == 1]
        n_test_ben = len(test_ben)
        n_test_mal = len(test_mal)
        fp_test_high = int(np.sum(test_ben >= t_high))
        fp_test_med = int(np.sum(test_ben >= t_med))
        tp_test_high = int(np.sum(test_mal >= t_high))
        tp_test_med = int(np.sum(test_mal >= t_med))
        cp95_high_lo, cp95_high_hi = clopper_pearson_ci(fp_test_high, n_test_ben)
        cp95_med_lo, cp95_med_hi = clopper_pearson_ci(fp_test_med, n_test_ben)
        test_roc = float(roc_auc_score(y_test, test_probs))
        test_pr = float(average_precision_score(y_test, test_probs))
        test_overlap = sum(1 for s in shas_test if s and s in train_sha_set)

        print(
            f"[PDF_test] n={len(y_test):,} "
            f"(ben={n_test_ben:,}, mal={n_test_mal:,}, overlap={test_overlap}) | "
            f"ROC-AUC={test_roc:.5f} | PR-AUC={test_pr:.5f}\n"
            f"  @t_high ({t_high:.6f}): FPR={fp_test_high}/{n_test_ben} "
            f"({fp_test_high / n_test_ben * 100:.4f}%, "
            f"95% CP CI [{cp95_high_lo * 100:.4f}%, {cp95_high_hi * 100:.4f}%]), "
            f"TPR={tp_test_high}/{n_test_mal} ({tp_test_high / n_test_mal * 100:.2f}%)\n"
            f"  @t_med  ({t_med:.6f}): FPR={fp_test_med}/{n_test_ben} "
            f"({fp_test_med / n_test_ben * 100:.4f}%, "
            f"95% CP CI [{cp95_med_lo * 100:.4f}%, {cp95_med_hi * 100:.4f}%]), "
            f"TPR={tp_test_med}/{n_test_mal} ({tp_test_med / n_test_mal * 100:.2f}%)",
            flush=True,
        )

        print("[Eval] Running single unburned evaluation on challenge.zip (file_type == PDF)...", flush=True)
        x_ch, y_ch, shas_ch, _ = load_pdf_zip_splits(
            challenge_zip, filter_file_type="PDF", ram_guard=ram_guard
        )
        ch_probs = frozen_model.predict_proba_batch(x_ch)
        n_ch = len(y_ch)
        ch_tp_high = int(np.sum(ch_probs >= t_high))
        ch_tp_med = int(np.sum(ch_probs >= t_med))
        ch_overlap = sum(1 for s in shas_ch if s and s in train_sha_set)
        print(
            f"[Challenge PDF] n={n_ch:,} (overlap={ch_overlap}) | "
            f"TPR@t_high={ch_tp_high}/{n_ch} ({ch_tp_high / max(n_ch, 1) * 100:.2f}%) | "
            f"TPR@t_med={ch_tp_med}/{n_ch} ({ch_tp_med / max(n_ch, 1) * 100:.2f}%)",
            flush=True,
        )

        local_overlap = sum(1 for _, _, sha in local_ben_scores if sha in train_sha_set)

        report = {
            "ember_gh_commit": EMBER_GH_COMMIT,
            "ember_hf_repo": EMBER_HF_REPO,
            "ember_hf_revision": EMBER_HF_REVISION,
            "dataset_zip_sha256": zip_sha256,
            "thrember_parity": parity_info,
            "splits": {
                "train_weeks": len(mem_tr),
                "early_stop_weeks": len(mem_es),
                "calibration_weeks": len(mem_cal),
                "test_weeks": len(mem_test),
            },
            "model": {
                "path": str(args.output),
                "sha256": sha256_hex,
                "size_bytes": model_size,
                "size_mib": round(model_size / (1024 * 1024), 4),
                "n_trees": int(booster.num_trees()),
                "best_iteration": best_iter,
                "feature_dim": PDF_ML_FEATURE_DIM,
                "t_med": t_med,
                "t_high": t_high,
                "lgb_vs_numpy_max_abs_diff": parity_diff,
            },
            "feature_importance_audit": {
                "general_size_gain_share_pct": size_gain_share_pct,
                "top20": top20,
            },
            "calibration_w49_52": {
                "roc_auc": round(cal_roc, 6),
                "n_benign": n_cal_ben,
                "fp_at_t_high": cal_fp_high,
                "fpr_at_t_high": round(cal_fp_high / max(n_cal_ben, 1), 6),
                "tpr_at_t_high": round(cal_tpr_high, 6),
                "fp_at_t_med": cal_fp_med,
                "fpr_at_t_med": round(cal_fp_med / max(n_cal_ben, 1), 6),
                "tpr_at_t_med": round(cal_tpr_med, 6),
                "local_benign_count": len(local_ben_scores),
                "local_benign_max_prob": round(local_max_prob, 6),
                "local_benign_fp_at_t_high": local_fp_high,
                "local_benign_fp_at_t_med": local_fp_med,
                "local_benign_train_sha256_overlap": local_overlap,
            },
            "unburned_pdf_test": {
                "n_total": len(y_test),
                "n_benign": n_test_ben,
                "n_malicious": n_test_mal,
                "train_sha256_overlap": test_overlap,
                "roc_auc": round(test_roc, 6),
                "pr_auc": round(test_pr, 6),
                "fp_at_t_high": fp_test_high,
                "fpr_at_t_high": round(fp_test_high / max(n_test_ben, 1), 6),
                "fpr_at_t_high_cp95": [round(cp95_high_lo, 6), round(cp95_high_hi, 6)],
                "tp_at_t_high": tp_test_high,
                "tpr_at_t_high": round(tp_test_high / max(n_test_mal, 1), 6),
                "fp_at_t_med": fp_test_med,
                "fpr_at_t_med": round(fp_test_med / max(n_test_ben, 1), 6),
                "fpr_at_t_med_cp95": [round(cp95_med_lo, 6), round(cp95_med_hi, 6)],
                "tp_at_t_med": tp_test_med,
                "tpr_at_t_med": round(tp_test_med / max(n_test_mal, 1), 6),
            },
            "unburned_challenge_pdf": {
                "n_total": n_ch,
                "train_sha256_overlap": ch_overlap,
                "tp_at_t_high": ch_tp_high,
                "tpr_at_t_high": round(ch_tp_high / max(n_ch, 1), 6),
                "tp_at_t_med": ch_tp_med,
                "tpr_at_t_med": round(ch_tp_med / max(n_ch, 1), 6),
            },
            "peak_rss_bytes": ram_guard.peak_rss,
            "peak_rss_gb": round(ram_guard.peak_rss / (1024**3), 3),
            "total_seconds": round(time.time() - t_start, 1),
        }

        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(
            f"[DONE] Report written to {args.report} "
            f"(peak_RAM={ram_guard.peak_rss / (1024**3):.3f} GB, total={time.time() - t_start:.1f}s)",
            flush=True,
        )
        return 0
    finally:
        ram_guard.stop()


if __name__ == "__main__":
    raise SystemExit(main())
