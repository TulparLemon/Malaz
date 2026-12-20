"""Air-Gap Lab feature extractor for Decompressed /FlateDecode PDF-ML (Spec 029).

Invoked strictly inside the air-gapped analyzer VM via the
``MALAZ_LAB_MODE=1`` CLI gate (``Malaz.exe --extract-pdf-decomp-features ...``)
so raw malicious PDFs NEVER leave the VM. Exports strictly the 4-member numeric,
pickle-free ``.npz`` schema:

* ``X.npy``: ``float32[N, 64]`` (``NaN`` allowed for Tri-State incomplete blocks; ``+/-inf`` forbidden)
* ``y.npy``: ``uint8[N]`` (1 = malicious)
* ``cluster_group.npy``: ``uint64[N]`` (deterministic family/hash group ID)
* ``schema_version.npy``: ``int32[1]`` (``[1]``)
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import zipfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from numpy.lib import format as np_format

from ..core.pdf_decomp_ml import PDF_DECOMP_ML_FEATURE_DIM
from ..pipelines.pdf_decomp_ml_features import (
    MAX_INPUT_BYTES,
    extract_pdf_decomp_features,
)

AIRGAP_PDF_DECOMP_SCHEMA_VERSION: int = 1
AIRGAP_PDF_DECOMP_REQUIRED_MEMBERS: frozenset[str] = frozenset(
    {
        "X.npy",
        "y.npy",
        "cluster_group.npy",
        "schema_version.npy",
    }
)
AIRGAP_PDF_DECOMP_MAX_UNCOMPRESSED_BYTES: int = 32 * 1024 * 1024
_UNKNOWN_FAMILIES: frozenset[str] = frozenset({"", "unknown", "none", "n/a", "benign"})
_ALLOWED_TRAIN_SPLITS: frozenset[str] = frozenset({"dev", "train"})
_FIXED_ZIP_DATE_TIME: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)


@dataclass(frozen=True)
class PdfDecompExtractionSummary:
    """Purely numeric extraction summary (zero filenames, hashes, or strings)."""

    extracted_count: int
    skipped_non_pdf: int
    skipped_test_or_benign: int
    skipped_missing_or_oversize: int
    incomplete_count: int
    cluster_count: int


def _is_safe_leaf_name(name: object) -> bool:
    if not isinstance(name, str) or not name or len(name) > 255:
        return False
    if "/" in name or "\\" in name or ":" in name or name in (".", ".."):
        return False
    return not any(ord(ch) < 32 or ch == "\x7f" for ch in name)


def _cluster_id(family: str, sha_hex: str) -> int:
    fam = family.strip().lower()
    key = f"fam:{fam}" if fam not in _UNKNOWN_FAMILIES else f"sha:{sha_hex}"
    digest = hashlib.blake2b(key.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "little")


def _write_npz_atomic(
    out_path: Path,
    x_mat: np.ndarray,
    y_vec: np.ndarray,
    cluster_groups: np.ndarray,
) -> None:
    arrays: dict[str, np.ndarray] = {
        "X.npy": np.ascontiguousarray(x_mat, dtype=np.float32),
        "y.npy": np.ascontiguousarray(y_vec, dtype=np.uint8),
        "cluster_group.npy": np.ascontiguousarray(cluster_groups, dtype=np.uint64),
        "schema_version.npy": np.array([AIRGAP_PDF_DECOMP_SCHEMA_VERSION], dtype=np.int32),
    }
    if arrays["X.npy"].ndim != 2 or arrays["X.npy"].shape[1] != PDF_DECOMP_ML_FEATURE_DIM:
        raise ValueError("Invalid X shape for PDF-Decomp-ML air-gap export")
    if bool(np.any(np.isinf(arrays["X.npy"]))):
        raise ValueError("Infinite values in X matrix")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".pdf_decomp_ml_extract_",
        suffix=".npz.tmp",
        dir=str(out_path.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        total_uncompressed = 0
        with zipfile.ZipFile(tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.comment = b""
            for member_name in sorted(arrays):
                buf = io.BytesIO()
                np_format.write_array(buf, arrays[member_name], allow_pickle=False)
                payload = buf.getvalue()
                total_uncompressed += len(payload)
                if total_uncompressed > AIRGAP_PDF_DECOMP_MAX_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Export exceeds uncompressed cap ({AIRGAP_PDF_DECOMP_MAX_UNCOMPRESSED_BYTES} bytes)"
                    )
                info = zipfile.ZipInfo(filename=member_name, date_time=_FIXED_ZIP_DATE_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.comment = b""
                zf.writestr(info, payload)
        os.replace(tmp_path, out_path)
    except Exception:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def extract_pdf_decomp_features_corpus(
    corpus_dir: Path,
    manifest_path: Path,
    out_path: Path,
) -> PdfDecompExtractionSummary:
    """Extract anonymous 64-dim malicious PDF vectors from a staged lab corpus."""
    corpus_root = corpus_dir.resolve()
    if not corpus_root.is_dir():
        raise ValueError(f"Corpus directory does not exist: {corpus_root}")
    if not manifest_path.is_file():
        raise ValueError(f"Manifest file does not exist: {manifest_path}")

    if manifest_path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Manifest file exceeds 16 MiB safety cap")
    raw_doc: Any = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(raw_doc, dict) and isinstance(raw_doc.get("files"), list):
        entries = raw_doc["files"]
    elif isinstance(raw_doc, dict) and isinstance(raw_doc.get("entries"), list):
        entries = raw_doc["entries"]
    elif isinstance(raw_doc, list):
        entries = raw_doc
    else:
        raise ValueError(
            "Unsupported manifest format (expected dict with 'files'/'entries' or list)"
        )

    vectors: list[np.ndarray] = []
    labels: list[int] = []
    groups: list[int] = []
    skipped_non_pdf = 0
    skipped_test_or_benign = 0
    skipped_missing_or_oversize = 0
    incomplete_count = 0

    for entry in entries:
        if not isinstance(entry, dict):
            skipped_missing_or_oversize += 1
            continue
        label = str(entry.get("label") or "").strip().lower()
        split = str(entry.get("split") or "").strip().lower()
        if label != "malicious" or split not in _ALLOWED_TRAIN_SPLITS:
            skipped_test_or_benign += 1
            continue

        rel_name = entry.get("filename") or entry.get("name") or entry.get("file")
        if not _is_safe_leaf_name(rel_name):
            skipped_missing_or_oversize += 1
            continue
        ext = Path(str(rel_name)).suffix.lower()
        if ext != ".pdf":
            file_type = str(entry.get("type") or entry.get("file_type") or "").strip().lower()
            if file_type != "pdf":
                skipped_non_pdf += 1
                continue

        candidate = corpus_root / str(label) / str(rel_name)
        if not candidate.exists():
            candidate = corpus_root / str(rel_name)
        if not candidate.is_file() or candidate.is_symlink():
            skipped_missing_or_oversize += 1
            continue
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(corpus_root)
            st = resolved.stat()
        except Exception:
            skipped_missing_or_oversize += 1
            continue
        if st.st_size <= 0 or st.st_size > MAX_INPUT_BYTES:
            skipped_missing_or_oversize += 1
            continue

        data = resolved.read_bytes()
        sha_actual = hashlib.sha256(data).hexdigest()
        sha_expected = str(entry.get("sha256") or "").strip().lower()
        if sha_expected and sha_actual != sha_expected:
            raise ValueError("Manifest SHA-256 mismatch during PDF-Decomp-ML extraction")
        if not data.startswith(b"%PDF-"):
            skipped_non_pdf += 1
            continue

        vec, skip_reason = extract_pdf_decomp_features(data)
        if skip_reason is not None:
            incomplete_count += 1
        vectors.append(vec)
        labels.append(1)
        groups.append(_cluster_id(str(entry.get("family") or ""), sha_actual))

    if vectors:
        x_mat = np.vstack(vectors).astype(np.float32)
        y_vec = np.array(labels, dtype=np.uint8)
        g_vec = np.array(groups, dtype=np.uint64)
    else:
        x_mat = np.zeros((0, PDF_DECOMP_ML_FEATURE_DIM), dtype=np.float32)
        y_vec = np.zeros((0,), dtype=np.uint8)
        g_vec = np.zeros((0,), dtype=np.uint64)

    _write_npz_atomic(out_path, x_mat, y_vec, g_vec)
    return PdfDecompExtractionSummary(
        extracted_count=len(vectors),
        skipped_non_pdf=skipped_non_pdf,
        skipped_test_or_benign=skipped_test_or_benign,
        skipped_missing_or_oversize=skipped_missing_or_oversize,
        incomplete_count=incomplete_count,
        cluster_count=len(set(groups)),
    )


def run_pdf_decomp_extract_cli(
    corpus_dir: Path,
    manifest_path: Path,
    out_path: Path,
) -> int:
    """CLI entry point for ``--extract-pdf-decomp-features``."""
    if os.environ.get("MALAZ_LAB_MODE") != "1":
        print(
            "FEHLER: --extract-pdf-decomp-features erfordert MALAZ_LAB_MODE=1.",
            file=sys.stderr,
        )
        return 2
    try:
        summary = extract_pdf_decomp_features_corpus(corpus_dir, manifest_path, out_path)
    except Exception as exc:
        print(f"FEHLER: PDF-Decomp-ML-Extraktion fehlgeschlagen ({type(exc).__name__}).", file=sys.stderr)
        return 1
    print(
        f"[PDF-Decomp-ML-Extract] extracted={summary.extracted_count} "
        f"incomplete={summary.incomplete_count} "
        f"clusters={summary.cluster_count} "
        f"skipped_non_pdf={summary.skipped_non_pdf} "
        f"skipped_test_or_benign={summary.skipped_test_or_benign} "
        f"skipped_missing_or_oversize={summary.skipped_missing_or_oversize}"
    )
    return 0
