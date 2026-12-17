"""Air-Gap Lab feature extractor for Offline Script & HTML ML (Spec 024).

Layer ``lab/`` (UI-free, strictly offline). Invoked exclusively behind the
``MALAZ_LAB_MODE=1`` CLI gate (``Malaz.exe --extract-script-features ...``)
inside air-gapped ``VM 202`` so raw malware bytes never leave the analyzer VM.

Outputs a strictly 5-member, pickle-free, purely numeric ``.npz`` archive:
``X.npy`` (``float32[N, 160]``), ``y.npy`` (``uint8[N]``),
``file_type_id.npy`` (``uint8[N]``), ``cluster_group.npy`` (``uint64[N]``),
and ``schema_version.npy`` (``int32[1]`` = ``[1]``) — zero strings, zero
``sha256_prefix``, zero ``object`` dtypes, zero ZIP comments.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import stat
import sys
import tempfile
import zipfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from numpy.lib import format as np_format

from .. import config
from ..core import magic
from ..core.script_ml_features import (
    SCRIPT_ML_FEATURE_DIM,
    SCRIPT_ML_TYPE_TO_ID,
    SCRIPT_ML_TYPES,
    extract_script_ml_features,
    resolve_script_ml_route,
)
from ..core.toolpath import is_path_reparse_or_symlink
from ..core.yara_engine import is_contained

AIRGAP_NPZ_SCHEMA_VERSION: int = 1
AIRGAP_NPZ_REQUIRED_MEMBERS: frozenset[str] = frozenset(
    {
        "X.npy",
        "y.npy",
        "file_type_id.npy",
        "cluster_group.npy",
        "schema_version.npy",
    }
)
AIRGAP_NPZ_MAX_UNCOMPRESSED_BYTES: int = 32 * 1024 * 1024
NEAR_DUPLICATE_COSINE_THRESHOLD: float = 0.95

_UNKNOWN_FAMILIES: frozenset[str] = frozenset({"", "unknown", "none", "n/a", "benign"})
_ALLOWED_TRAIN_SPLITS: frozenset[str] = frozenset({"dev", "train"})
_FIXED_ZIP_DATE_TIME: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)


@dataclass(frozen=True)
class ExtractionSummary:
    """Purely numeric extraction summary (zero filenames, hashes, or strings)."""

    extracted_count: int
    skipped_non_script: int
    skipped_test_or_benign: int
    skipped_missing_or_oversize: int
    cluster_count: int
    counts_by_type_id: tuple[int, ...]


def _is_safe_leaf_name(name: object) -> bool:
    if not isinstance(name, str) or not name or len(name) > 255:
        return False
    if "/" in name or "\\" in name or ":" in name or name in (".", ".."):
        return False
    return not any(ord(ch) < 32 or ch == "\x7f" for ch in name)


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        os.lstat(path)
    except OSError:
        return True
    return is_path_reparse_or_symlink(path)


def _resolve_sample_file(corpus_dir: Path, leaf_name: str) -> Path | None:
    """Locate ``leaf_name`` inside ``corpus_dir`` (or ``bad/`` / ``malicious/``)."""
    for candidate in (
        corpus_dir / leaf_name,
        corpus_dir / "bad" / leaf_name,
        corpus_dir / "malicious" / leaf_name,
    ):
        if not os.path.lexists(str(candidate)):
            continue
        if not is_contained(corpus_dir, candidate):
            continue
        if _is_reparse_or_symlink(candidate):
            continue
        try:
            st = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            return candidate
    return None


def _read_bounded_file(path: Path, max_bytes: int) -> bytes | None:
    """Read regular file up to ``max_bytes``; return ``None`` if empty or oversize."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > max_bytes:
            return None
        with path.open("rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError:
        return None
    if not data or len(data) > max_bytes:
        return None
    return data


def _detect_script_kind(data: bytes, suffix: str) -> str | None:
    """Match production magic + SVG root + canonical route resolution."""
    ft = magic.detect(data)
    ft = magic.refine_text_type(ft, suffix)
    ft = magic.refine_script_content(ft, data)
    is_svg = False
    if ft.type in ("xml", "html", "text", "unknown") or suffix == ".svg":
        probe = data[:65536]
        decoded = magic.decode_utf16_if_detected(probe)
        if decoded is None:
            decoded = probe.decode("utf-8", errors="replace")
        is_svg = magic.is_svg_root(decoded)
    route, script_kind = resolve_script_ml_route(ft.type, suffix, is_svg=is_svg)
    if route is None or script_kind is None:
        return None
    return script_kind


def _assign_cluster_groups(
    x_mat: np.ndarray,
    type_ids: np.ndarray,
    families: list[str],
    *,
    cosine_threshold: float = NEAR_DUPLICATE_COSINE_THRESHOLD,
) -> tuple[np.ndarray, int]:
    """Cluster unknown families by Block 2+4 cosine >= 0.95 and assign random uint64 IDs."""
    n = int(x_mat.shape[0])
    if n == 0:
        return np.zeros(0, dtype=np.uint64), 0

    parent = list(range(n))

    def _find(a: int) -> int:
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            parent[rb] = ra

    # 1. Union samples sharing a known family
    known_first: dict[str, int] = {}
    is_unknown = [False] * n
    for idx, raw_fam in enumerate(families):
        fam = (raw_fam or "").strip().lower()
        if fam in _UNKNOWN_FAMILIES:
            is_unknown[idx] = True
            continue
        first_idx = known_first.get(fam)
        if first_idx is None:
            known_first[fam] = idx
        else:
            _union(first_idx, idx)

    # 2. Near-duplicate Cosine >= 0.95 on scale-balanced Block 2 [7:32] + Block 4 [44:68]
    #    (49 dims) within the same file_type_id for unknown-family samples.
    unknown_indices = [i for i, u in enumerate(is_unknown) if u]
    if unknown_indices:
        b2 = x_mat[:, 7:32].astype(np.float64).copy()
        # Scale log-length/entropy features into ~[0, 1] so Block 4 API signals are not swamped.
        b2[:, [0, 1, 14, 15, 16, 17, 18, 21, 22, 23, 24]] /= 10.0
        b4 = x_mat[:, 44:68].astype(np.float64)
        b24 = np.hstack([b2, b4])
        norms = np.linalg.norm(b24, axis=1, keepdims=True)
        nonzero = (norms[:, 0] > 0.0) & np.isfinite(norms[:, 0])
        unit = np.zeros_like(b24)
        unit[nonzero] = b24[nonzero] / norms[nonzero]

        # Chunked matrix multiply keeps memory bounded even for large corpora.
        chunk_size = 512
        for start in range(0, len(unknown_indices), chunk_size):
            batch_ids = unknown_indices[start : start + chunk_size]
            sims = unit[batch_ids] @ unit.T
            rows, cols = np.where(sims >= cosine_threshold)
            for r_off, c_idx in zip(rows.tolist(), cols.tolist(), strict=True):
                u_idx = batch_ids[r_off]
                if (
                    u_idx != c_idx
                    and type_ids[u_idx] == type_ids[c_idx]
                    and nonzero[u_idx]
                    and nonzero[c_idx]
                ):
                    _union(u_idx, c_idx)

    # 3. Map each root to a unique, cryptographically random process-local uint64 ID
    root_to_id: dict[int, int] = {}
    used_ids: set[int] = set()
    groups = np.empty(n, dtype=np.uint64)
    for idx in range(n):
        root = _find(idx)
        gid = root_to_id.get(root)
        if gid is None:
            while True:
                cand = secrets.randbits(64)
                if cand != 0 and cand not in used_ids:
                    used_ids.add(cand)
                    root_to_id[root] = cand
                    gid = cand
                    break
        groups[idx] = np.uint64(gid)

    return groups, len(root_to_id)


def _write_strict_airgap_npz(
    out_path: Path,
    *,
    x_mat: np.ndarray,
    y_vec: np.ndarray,
    type_ids: np.ndarray,
    cluster_groups: np.ndarray,
) -> None:
    """Atomically write the strictly 5-member, pickle-free, comment-free numeric .npz."""
    arrays: dict[str, np.ndarray] = {
        "X.npy": np.ascontiguousarray(x_mat, dtype=np.float32),
        "y.npy": np.ascontiguousarray(y_vec, dtype=np.uint8),
        "file_type_id.npy": np.ascontiguousarray(type_ids, dtype=np.uint8),
        "cluster_group.npy": np.ascontiguousarray(cluster_groups, dtype=np.uint64),
        "schema_version.npy": np.array([AIRGAP_NPZ_SCHEMA_VERSION], dtype=np.int32),
    }

    if arrays["X.npy"].ndim != 2 or arrays["X.npy"].shape[1] != SCRIPT_ML_FEATURE_DIM:
        raise ValueError("Invalid X shape for air-gap export")
    if not bool(np.all(np.isfinite(arrays["X.npy"]))):
        raise ValueError("Non-finite values in X matrix")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".script_ml_extract_",
        suffix=".npz.tmp",
        dir=str(out_path.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        total_uncompressed = 0
        with zipfile.ZipFile(
            tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED
        ) as zf:
            zf.comment = b""
            for member_name in sorted(arrays):
                buf = io.BytesIO()
                np_format.write_array(buf, arrays[member_name], allow_pickle=False)
                payload = buf.getvalue()
                total_uncompressed += len(payload)
                if total_uncompressed > AIRGAP_NPZ_MAX_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Export exceeds uncompressed cap ({AIRGAP_NPZ_MAX_UNCOMPRESSED_BYTES} bytes)"
                    )
                info = zipfile.ZipInfo(
                    filename=member_name,
                    date_time=_FIXED_ZIP_DATE_TIME,
                )
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.comment = b""
                zf.writestr(info, payload)
        os.replace(tmp_path, out_path)
    except Exception:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def extract_script_features_corpus(
    corpus_dir: Path,
    manifest_path: Path,
    out_path: Path,
) -> ExtractionSummary:
    """Extract anonymous 160-dim malicious script vectors from a staged lab corpus.

    Fail-closed rules:
    * Processes ONLY ``label == "malicious"`` entries with ``split in {"dev", "train"}``
      (explicitly excludes ``split == "test"`` and ``label == "benign"``).
    * Verifies every file's SHA-256 against the manifest when present.
    * Rejects path traversal and symlinks/reparse points.
    * Writes strictly the 5-member numeric pickle-free ``.npz`` schema.
    """
    corpus_root = corpus_dir.resolve()
    if not corpus_root.is_dir():
        raise ValueError(f"Corpus directory does not exist: {corpus_root}")
    if not manifest_path.is_file():
        raise ValueError(f"Manifest file does not exist: {manifest_path}")

    raw_doc: Any = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw_doc, dict) or not isinstance(raw_doc.get("files"), list):
        raise ValueError("Manifest must be a JSON object with a 'files' list")

    vectors: list[np.ndarray] = []
    type_ids: list[int] = []
    families: list[str] = []
    skipped_non_script = 0
    skipped_test_or_benign = 0
    skipped_missing_or_oversize = 0

    for entry in raw_doc["files"]:
        if not isinstance(entry, dict):
            raise ValueError("Manifest files[] entries must be JSON objects")
        label = str(entry.get("label", "")).strip().lower()
        split = str(entry.get("split", "")).strip().lower()
        if label != "malicious" or split == "test" or split not in _ALLOWED_TRAIN_SPLITS:
            skipped_test_or_benign += 1
            continue

        leaf_name = entry.get("name")
        if not _is_safe_leaf_name(leaf_name):
            raise ValueError("Manifest contains unsafe entry name")
        assert isinstance(leaf_name, str)

        sample_path = _resolve_sample_file(corpus_root, leaf_name)
        if sample_path is None:
            skipped_missing_or_oversize += 1
            continue

        data = _read_bounded_file(sample_path, config.SCRIPT_ML_INPUT_MAX_BYTES)
        if data is None:
            skipped_missing_or_oversize += 1
            continue

        expected_sha = str(entry.get("sha256", "")).strip().lower()
        if expected_sha:
            actual_sha = hashlib.sha256(data).hexdigest()
            if actual_sha != expected_sha:
                raise ValueError("Manifest SHA-256 chain-of-custody mismatch")

        suffix = sample_path.suffix.lower() if sample_path.suffix else ""
        script_kind = _detect_script_kind(data, suffix)
        if script_kind is None:
            skipped_non_script += 1
            continue

        vec, skip = extract_script_ml_features(
            data,
            file_type=script_kind,
            max_bytes=config.SCRIPT_ML_INPUT_MAX_BYTES,
        )
        if skip is not None or vec is None:
            skipped_missing_or_oversize += 1
            continue

        vectors.append(vec)
        type_ids.append(SCRIPT_ML_TYPE_TO_ID[script_kind])
        families.append(str(entry.get("family", "unknown")))

    if vectors:
        x_mat = np.vstack(vectors).astype(np.float32, copy=False)
    else:
        x_mat = np.zeros((0, SCRIPT_ML_FEATURE_DIM), dtype=np.float32)

    y_vec = np.ones(len(vectors), dtype=np.uint8)
    tid_arr = np.array(type_ids, dtype=np.uint8)
    cluster_groups, cluster_count = _assign_cluster_groups(x_mat, tid_arr, families)

    _write_strict_airgap_npz(
        out_path,
        x_mat=x_mat,
        y_vec=y_vec,
        type_ids=tid_arr,
        cluster_groups=cluster_groups,
    )

    counts_by_type = tuple(
        int(np.sum(tid_arr == idx)) for idx in range(len(SCRIPT_ML_TYPES))
    )
    return ExtractionSummary(
        extracted_count=len(vectors),
        skipped_non_script=skipped_non_script,
        skipped_test_or_benign=skipped_test_or_benign,
        skipped_missing_or_oversize=skipped_missing_or_oversize,
        cluster_count=cluster_count,
        counts_by_type_id=counts_by_type,
    )


def run_extract_cli(
    corpus_dir: Path,
    manifest_path: Path,
    out_path: Path,
) -> int:
    """CLI entrypoint called from ``malaz.__main__`` under ``MALAZ_LAB_MODE=1``."""
    if os.environ.get("MALAZ_LAB_MODE") != "1":
        print(
            "FEHLER: --extract-script-features erfordert MALAZ_LAB_MODE=1.",
            file=sys.stderr,
        )
        return 2
    try:
        summary = extract_script_features_corpus(corpus_dir, manifest_path, out_path)
    except Exception as exc:
        print(
            f"FEHLER: Feature-Extraktion fehlgeschlagen ({type(exc).__name__}: {exc}).",
            file=sys.stderr,
        )
        return 2
    counts_str = ", ".join(
        f"{kind}={cnt}"
        for kind, cnt in zip(SCRIPT_ML_TYPES, summary.counts_by_type_id, strict=True)
    )
    print(
        f"[Script-ML-Extract] extracted={summary.extracted_count} "
        f"clusters={summary.cluster_count} "
        f"skipped_non_script={summary.skipped_non_script} "
        f"skipped_filtered={summary.skipped_test_or_benign} "
        f"skipped_size_or_missing={summary.skipped_missing_or_oversize} "
        f"types=({counts_str})"
    )
    return 0
