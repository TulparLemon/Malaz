"""Pure-NumPy GBDT inference and integrity-pinned model loader for Offline PE-ML.

Layer 2 module (zero ``gui``/``workers``/``PySide6``/``lightgbm``/``scipy``
dependencies). Loads ``rules/models/pe_ember2024_v1.npz`` TOCTOU-free under
path-containment, Windows reparse-point, SHA-256 pin, ZIP-bomb, and acyclic
tree-graph validation.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import math
import os
import stat
import threading
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from .. import config
from .pe_ml_features import PE_ML_FEATURE_DIM
from .yara_engine import is_contained

PE_ML_SCHEMA_VERSION: int = 1
PE_ML_MODEL_MAX_BYTES: int = 3 * 1024 * 1024
PE_ML_MODEL_MAX_UNCOMPRESSED_BYTES: int = 32 * 1024 * 1024
PE_ML_MODEL_MAX_DEPTH: int = 32

# Pinned SHA-256 of rules/models/pe_ember2024_v1.npz (updated upon model export).
# Fail-closed: an empty or mismatched pin always raises PeMlModelError -> PE_ML_UNAVAILABLE.
PE_ML_MODEL_SHA256: str = "a724b207989019fef69671c4b51a91edfbbdc068223a501291a537af6a40a2a6"

_REPARSE_ATTR: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_REQUIRED_NPZ_KEYS: frozenset[str] = frozenset(
    {
        "left_child",
        "right_child",
        "split_feature",
        "threshold",
        "leaf_value",
        "default_left",
        "tree_offsets",
        "base_score",
        "thresholds",
        "meta_json",
    }
)


class PeMlModelError(RuntimeError):
    """Raised whenever the PE-ML model is missing, untrusted, corrupt, or invalid."""


def _stable_sigmoid_scalar(margin: float) -> float:
    if margin >= 0.0:
        return 1.0 / (1.0 + math.exp(-margin))
    exp_m = math.exp(margin)
    return exp_m / (1.0 + exp_m)


def _stable_sigmoid_array(margins: np.ndarray) -> np.ndarray:
    m = np.asarray(margins, dtype=np.float64)
    out = np.empty_like(m, dtype=np.float64)
    pos = m >= 0.0
    out[pos] = 1.0 / (1.0 + np.exp(-m[pos]))
    exp_neg = np.exp(m[~pos])
    out[~pos] = exp_neg / (1.0 + exp_neg)
    return out


def _is_path_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        st = os.lstat(path)
    except OSError:
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _REPARSE_ATTR)


def _check_path_safety(rules_root: Path, model_path: Path) -> Path:
    """Verify containment inside ``rules_root`` and reject any symlink/junction."""
    if not os.path.lexists(str(model_path)):
        raise PeMlModelError("PE-ML model file does not exist")
    if not is_contained(rules_root, model_path):
        raise PeMlModelError("PE-ML model path escapes RULES_DIR")

    root_resolved = rules_root.resolve()
    if _is_path_reparse_or_symlink(model_path):
        raise PeMlModelError("PE-ML model path is a symlink or Windows reparse point")
    try:
        model_st = os.lstat(model_path)
    except OSError as exc:
        raise PeMlModelError("Failed to stat PE-ML model file") from exc
    if not stat.S_ISREG(model_st.st_mode):
        raise PeMlModelError("PE-ML model path is not a regular file")

    # Also check every intermediate directory between rules_root and model_path (fail-closed).
    cur = model_path.parent
    reached_root = False
    for _ in range(16):
        if not os.path.lexists(str(cur)):
            raise PeMlModelError("PE-ML model parent directory does not exist")
        if _is_path_reparse_or_symlink(cur):
            raise PeMlModelError("PE-ML model parent directory is a symlink or reparse point")
        try:
            if cur.resolve() == root_resolved:
                reached_root = True
                break
        except OSError as exc:
            raise PeMlModelError("Failed to resolve PE-ML model parent directory") from exc
        if cur.parent == cur:
            break
        cur = cur.parent

    if not reached_root:
        raise PeMlModelError(
            "PE-ML model path exceeds parent verification depth or does not reach RULES_DIR"
        )

    return model_path.resolve()


def _validate_tree_graph(
    left_child: np.ndarray,
    right_child: np.ndarray,
    tree_offsets: np.ndarray,
) -> int:
    """Iteratively validate every tree is acyclic and within PE_ML_MODEL_MAX_DEPTH."""
    total_nodes = int(left_child.shape[0])
    actual_max_depth = 0

    for root_raw in tree_offsets:
        root = int(root_raw)
        if root < 0 or root >= total_nodes:
            raise PeMlModelError("tree_offsets entry out of bounds")

        # Iterative DFS tracking active recursion path (cycle detection) and depth.
        stack: list[tuple[int, int, int]] = [(root, 0, 0)]  # (node, depth, state)
        on_path: set[int] = set()
        visited: set[int] = set()

        while stack:
            node, depth, state = stack.pop()
            if state == 1:
                on_path.discard(node)
                continue
            if node in on_path:
                raise PeMlModelError("Cycle detected in PE-ML decision tree")
            if depth > PE_ML_MODEL_MAX_DEPTH:
                raise PeMlModelError(
                    f"PE-ML tree depth exceeds limit ({PE_ML_MODEL_MAX_DEPTH})"
                )
            if depth > actual_max_depth:
                actual_max_depth = depth
            if node in visited:
                # Re-visiting an already-checked node in a DAG could hide deeper paths;
                # GBDT trees must be strict trees (each node has a single parent).
                raise PeMlModelError("Shared node detected in PE-ML decision tree")
            visited.add(node)

            lc = int(left_child[node])
            rc = int(right_child[node])
            if lc < 0:
                continue  # Leaf node (including 1-node tree at depth 0)
            on_path.add(node)
            stack.append((node, depth, 1))
            stack.append((rc, depth + 1, 0))
            stack.append((lc, depth + 1, 0))

    return actual_max_depth


@dataclass(frozen=True)
class PeMlModel:
    """Immutable pure-NumPy binary GBDT ensemble."""

    left_child: np.ndarray
    right_child: np.ndarray
    split_feature: np.ndarray
    threshold: np.ndarray
    leaf_value: np.ndarray
    default_left: np.ndarray
    tree_offsets: np.ndarray
    base_score: float
    t_med: float
    t_high: float
    max_depth: int
    meta: dict[str, Any]
    sha256: str

    def predict_margin(self, features: np.ndarray) -> float:
        """Compute the raw log-odds margin for a single 2,558-dim feature vector."""
        feat = np.asarray(features, dtype=np.float32)
        if feat.ndim != 1 or feat.shape[0] != PE_ML_FEATURE_DIM:
            raise ValueError(
                f"Expected 1D feature vector of length {PE_ML_FEATURE_DIM}, got {feat.shape}"
            )

        nodes = self.tree_offsets.copy()
        left = self.left_child
        right = self.right_child
        split_f = self.split_feature
        thresh = self.threshold
        def_left = self.default_left

        for _ in range(self.max_depth + 1):
            active = left[nodes] >= 0
            if not np.any(active):
                break
            cur = nodes[active]
            vals = feat[split_f[cur]].astype(np.float64, copy=False)
            is_nan = np.isnan(vals)
            go_left = np.where(is_nan, def_left[cur] != 0, vals <= thresh[cur])
            nodes[active] = np.where(go_left, left[cur], right[cur])

        if not np.all(left[nodes] < 0):
            raise PeMlModelError("PE-ML tree traversal did not terminate at leaf nodes")

        return float(self.base_score + np.sum(self.leaf_value[nodes], dtype=np.float64))

    def predict_proba(self, features: np.ndarray) -> float:
        """Compute calibrated malware probability in ``[0.0, 1.0]`` for one PE."""
        return _stable_sigmoid_scalar(self.predict_margin(features))

    def predict_proba_batch(self, x_batch: np.ndarray) -> np.ndarray:
        """Vectorized batch inference over ``(B, 2558)`` feature matrix."""
        mat = np.asarray(x_batch, dtype=np.float32)
        if mat.ndim != 2 or mat.shape[1] != PE_ML_FEATURE_DIM:
            raise ValueError(
                f"Expected 2D matrix (N, {PE_ML_FEATURE_DIM}), got {mat.shape}"
            )
        batch_size = mat.shape[0]
        if batch_size == 0:
            return np.empty(0, dtype=np.float64)

        n_trees = int(self.tree_offsets.shape[0])
        nodes = np.broadcast_to(self.tree_offsets[None, :], (batch_size, n_trees)).copy()

        left = self.left_child
        right = self.right_child
        split_f = self.split_feature
        thresh = self.threshold
        def_left = self.default_left

        for _ in range(self.max_depth + 1):
            active = left[nodes] >= 0
            if not np.any(active):
                break
            rows, cols = np.nonzero(active)
            cur = nodes[rows, cols]
            vals = mat[rows, split_f[cur]].astype(np.float64, copy=False)
            is_nan = np.isnan(vals)
            go_left = np.where(is_nan, def_left[cur] != 0, vals <= thresh[cur])
            nodes[rows, cols] = np.where(go_left, left[cur], right[cur])

        if not np.all(left[nodes] < 0):
            raise PeMlModelError("PE-ML batch traversal did not terminate at leaf nodes")

        margins = self.base_score + np.sum(self.leaf_value[nodes], axis=1, dtype=np.float64)
        return _stable_sigmoid_array(margins)


def load_pe_ml_model(
    model_path: Path,
    *,
    expected_sha256: str,
    rules_root: Path | None = None,
) -> PeMlModel:
    """TOCTOU-free, integrity-pinned loader for a ``pe_ember2024_*.npz`` model."""
    pin = (expected_sha256 or "").strip().lower()
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
        raise PeMlModelError("PE-ML model SHA-256 pin is missing or malformed")

    root = rules_root if rules_root is not None else config.RULES_DIR
    _check_path_safety(root, model_path)

    # Single TOCTOU-free read with hard ceiling.
    try:
        with open(model_path, "rb") as fh:
            raw = fh.read(PE_ML_MODEL_MAX_BYTES + 1)
    except OSError as exc:
        raise PeMlModelError(f"Cannot read PE-ML model: {exc}") from exc

    if not raw:
        raise PeMlModelError("PE-ML model file is empty")
    if len(raw) > PE_ML_MODEL_MAX_BYTES:
        raise PeMlModelError(
            f"PE-ML model exceeds size cap ({PE_ML_MODEL_MAX_BYTES} bytes)"
        )

    actual_sha = hashlib.sha256(raw).hexdigest().lower()
    if not hmac.compare_digest(actual_sha, pin):
        raise PeMlModelError("PE-ML model SHA-256 verification failed")

    # ZIP bomb & archive structure guard with bounded actual-decompression reads
    # (defeats spoofed ZIP central-directory file_size headers too).
    arrays: dict[str, np.ndarray] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            infos = zf.infolist()
            if not infos or len(infos) > 32:
                raise PeMlModelError("Unexpected member count in PE-ML model archive")
            seen_names: set[str] = set()
            member_map: dict[str, zipfile.ZipInfo] = {}
            total_header_uncompressed = 0
            for zi in infos:
                if zi.filename in seen_names:
                    raise PeMlModelError("Duplicate member in PE-ML model archive")
                seen_names.add(zi.filename)
                if zi.file_size < 0:
                    raise PeMlModelError("Invalid member size in PE-ML model archive")
                total_header_uncompressed += zi.file_size
                if total_header_uncompressed > PE_ML_MODEL_MAX_UNCOMPRESSED_BYTES:
                    raise PeMlModelError(
                        "PE-ML model uncompressed payload exceeds safety cap (32 MiB)"
                    )
                if zi.filename.endswith(".npy"):
                    member_map[zi.filename[:-4]] = zi

            # Verify actual decompressed bytes across ALL archive members in bounded chunks
            # before deserializing (prevents OOM & spoofed-header ZIP bombs).
            total_actual_uncompressed = 0
            member_blobs: dict[str, bytes] = {}
            for zi in infos:
                chunks: list[bytes] = []
                with zf.open(zi, "r") as mfh:
                    while True:
                        chunk = mfh.read(65536)
                        if not chunk:
                            break
                        total_actual_uncompressed += len(chunk)
                        if total_actual_uncompressed > PE_ML_MODEL_MAX_UNCOMPRESSED_BYTES:
                            raise PeMlModelError(
                                "PE-ML model uncompressed payload exceeds safety cap (32 MiB)"
                            )
                        chunks.append(chunk)
                if zi.filename.endswith(".npy"):
                    member_blobs[zi.filename[:-4]] = b"".join(chunks)

            missing = _REQUIRED_NPZ_KEYS - set(member_map)
            if missing:
                raise PeMlModelError(f"PE-ML model missing required arrays: {sorted(missing)}")

            for key in sorted(_REQUIRED_NPZ_KEYS):
                arr = np.lib.format.read_array(io.BytesIO(member_blobs[key]), allow_pickle=False)
                arrays[key] = np.array(arr, copy=True)
    except PeMlModelError:
        raise
    except zipfile.BadZipFile as exc:
        raise PeMlModelError("PE-ML model is not a valid NPZ/ZIP archive") from exc
    except Exception as exc:
        raise PeMlModelError(f"Failed to deserialize PE-ML NPZ arrays: {exc}") from exc

    left_child = arrays["left_child"]
    right_child = arrays["right_child"]
    split_feature = arrays["split_feature"]
    threshold = arrays["threshold"]
    leaf_value = arrays["leaf_value"]
    default_left = arrays["default_left"]
    tree_offsets = arrays["tree_offsets"]
    base_score_arr = arrays["base_score"]
    thresholds_arr = arrays["thresholds"]
    meta_bytes = arrays["meta_json"]

    # Strict dtype & shape checks.
    expected_dtypes = (
        ("left_child", left_child, np.int32),
        ("right_child", right_child, np.int32),
        ("split_feature", split_feature, np.uint16),
        ("threshold", threshold, np.float64),
        ("leaf_value", leaf_value, np.float64),
        ("default_left", default_left, np.uint8),
        ("tree_offsets", tree_offsets, np.int32),
        ("base_score", base_score_arr, np.float64),
        ("thresholds", thresholds_arr, np.float64),
        ("meta_json", meta_bytes, np.uint8),
    )
    for name, arr, req_dtype in expected_dtypes:
        if arr.ndim != 1 or arr.dtype != req_dtype:
            raise PeMlModelError(
                f"Array '{name}' must be 1D {req_dtype}, got shape={arr.shape} dtype={arr.dtype}"
            )

    total_nodes = int(left_child.shape[0])
    if total_nodes <= 0:
        raise PeMlModelError("PE-ML model has zero nodes")
    for name, arr in (
        ("right_child", right_child),
        ("split_feature", split_feature),
        ("threshold", threshold),
        ("leaf_value", leaf_value),
        ("default_left", default_left),
    ):
        if int(arr.shape[0]) != total_nodes:
            raise PeMlModelError(f"Array '{name}' length mismatch with left_child")

    if int(tree_offsets.shape[0]) <= 0:
        raise PeMlModelError("PE-ML model has zero trees")
    if base_score_arr.shape != (1,) or not math.isfinite(float(base_score_arr[0])):
        raise PeMlModelError("Invalid base_score in PE-ML model")
    if thresholds_arr.shape != (2,) or not bool(np.all(np.isfinite(thresholds_arr))):
        raise PeMlModelError("Invalid thresholds in PE-ML model")

    t_med = float(thresholds_arr[0])
    t_high = float(thresholds_arr[1])
    if not (0.0 < t_med <= t_high < 1.0):
        raise PeMlModelError(f"Invalid calibration thresholds: t_med={t_med}, t_high={t_high}")

    # Leaf / internal consistency & bounds checks.
    is_leaf_left = left_child < 0
    is_leaf_right = right_child < 0
    if not bool(np.array_equal(is_leaf_left, is_leaf_right)):
        raise PeMlModelError("Inconsistent leaf flags between left_child and right_child")

    internal = ~is_leaf_left
    if bool(np.any(internal)):
        if bool(np.any(left_child[internal] >= total_nodes)) or bool(
            np.any(right_child[internal] >= total_nodes)
        ):
            raise PeMlModelError("Child node index out of bounds")
        if bool(np.any(split_feature[internal] >= PE_ML_FEATURE_DIM)):
            raise PeMlModelError("split_feature index out of bounds")
        if not bool(np.all(np.isfinite(threshold[internal]))):
            raise PeMlModelError("Non-finite threshold on internal node")

    if not bool(np.all(np.isfinite(leaf_value[is_leaf_left]))):
        raise PeMlModelError("Non-finite leaf_value on leaf node")
    if not bool(np.all((default_left == 0) | (default_left == 1))):
        raise PeMlModelError("default_left must contain only 0 or 1")

    # Parse metadata JSON.
    try:
        meta = json.loads(meta_bytes.tobytes().decode("utf-8"))
    except Exception as exc:
        raise PeMlModelError(f"Malformed meta_json in PE-ML model: {exc}") from exc
    if not isinstance(meta, dict):
        raise PeMlModelError("meta_json must decode to a JSON object")
    if meta.get("schema_version") != PE_ML_SCHEMA_VERSION:
        raise PeMlModelError(f"Unsupported PE-ML schema_version: {meta.get('schema_version')}")
    if meta.get("feature_dim") != PE_ML_FEATURE_DIM:
        raise PeMlModelError(f"Unsupported PE-ML feature_dim: {meta.get('feature_dim')}")

    actual_max_depth = _validate_tree_graph(left_child, right_child, tree_offsets)

    # Mark arrays read-only so the process-wide cached model is truly immutable.
    for arr in (
        left_child,
        right_child,
        split_feature,
        threshold,
        leaf_value,
        default_left,
        tree_offsets,
    ):
        arr.setflags(write=False)

    return PeMlModel(
        left_child=left_child,
        right_child=right_child,
        split_feature=split_feature,
        threshold=threshold,
        leaf_value=leaf_value,
        default_left=default_left,
        tree_offsets=tree_offsets,
        base_score=float(base_score_arr[0]),
        t_med=t_med,
        t_high=t_high,
        max_depth=actual_max_depth,
        meta=meta,
        sha256=actual_sha,
    )


_MODEL_CACHE: dict[tuple[str, str], PeMlModel] = {}
_MODEL_CACHE_LOCK = threading.Lock()


def clear_pe_ml_model_cache() -> None:
    """Clear the process-wide cached PE-ML model (for tests)."""
    with _MODEL_CACHE_LOCK:
        _MODEL_CACHE.clear()


def get_pe_ml_model(
    model_path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    rules_root: Path | None = None,
) -> PeMlModel:
    """Thread-safe, once-per-process cached loader for the bundled PE-ML model."""
    target = model_path if model_path is not None else config.PE_ML_MODEL_PATH
    pin = (expected_sha256 if expected_sha256 is not None else PE_ML_MODEL_SHA256).strip().lower()
    root = rules_root if rules_root is not None else config.RULES_DIR

    # Check path safety before computing cache key so reparse-point swaps never hit cache.
    resolved = _check_path_safety(root, target)
    cache_key = (str(resolved), pin)

    with _MODEL_CACHE_LOCK:
        cached = _MODEL_CACHE.get(cache_key)
        if cached is not None:
            return cached

    loaded = load_pe_ml_model(target, expected_sha256=pin, rules_root=root)
    with _MODEL_CACHE_LOCK:
        _MODEL_CACHE[cache_key] = loaded
    return loaded
