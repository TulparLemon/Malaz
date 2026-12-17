"""Shared Pure-NumPy GBDT inference engine and integrity-pinned model loader.

Layer 2 module (zero ``gui``/``workers``/``PySide6``/``pefile``/``lightgbm``/
``scipy`` dependencies). Provides TOCTOU-hardened loading under path-containment,
Windows reparse-point, open-descriptor ``S_ISREG`` check, fail-closed SHA-256
pinning, bounded streaming ZIP-bomb protection, strict array-schema validation,
acyclic tree-graph verification, and thread-safe positive/negative caching.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import io
import json
import math
import os
import stat
import threading
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from .toolpath import is_path_reparse_or_symlink
from .yara_engine import is_contained

REQUIRED_NPZ_KEYS: frozenset[str] = frozenset(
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
_REQUIRED_NPZ_FILENAMES: frozenset[str] = frozenset(f"{k}.npy" for k in REQUIRED_NPZ_KEYS)


class GbdtModelError(RuntimeError):
    """Raised whenever a bundled GBDT model is missing, untrusted, corrupt, or invalid."""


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


def _is_reparse_or_symlink_fail_closed(path: Path) -> bool:
    """Fail-closed symlink/junction/reparse-point check (returns True on OSError)."""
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


def check_model_path_safety(
    rules_root: Path,
    model_path: Path,
    *,
    error_cls: type[GbdtModelError] = GbdtModelError,
    label: str = "GBDT",
) -> Path:
    """Verify containment inside ``rules_root`` and reject any symlink/junction."""
    if not os.path.lexists(str(model_path)):
        raise error_cls(f"{label} model file does not exist")
    if not is_contained(rules_root, model_path):
        raise error_cls(f"{label} model path escapes RULES_DIR")

    root_resolved = rules_root.resolve()
    if _is_reparse_or_symlink_fail_closed(model_path):
        raise error_cls(f"{label} model path is a symlink or Windows reparse point")
    try:
        model_st = os.lstat(model_path)
    except OSError as exc:
        raise error_cls(f"Failed to stat {label} model file") from exc
    if not stat.S_ISREG(model_st.st_mode):
        raise error_cls(f"{label} model path is not a regular file")

    # Verify every intermediate directory between rules_root and model_path (fail-closed).
    cur = model_path.parent
    reached_root = False
    for _ in range(16):
        if not os.path.lexists(str(cur)):
            raise error_cls(f"{label} model parent directory does not exist")
        if _is_reparse_or_symlink_fail_closed(cur):
            raise error_cls(
                f"{label} model parent directory is a symlink or reparse point"
            )
        try:
            if cur.resolve() == root_resolved:
                reached_root = True
                break
        except OSError as exc:
            raise error_cls(
                f"Failed to resolve {label} model parent directory"
            ) from exc
        if cur.parent == cur:
            break
        cur = cur.parent

    if not reached_root:
        raise error_cls(
            f"{label} model path exceeds parent verification depth or does not reach RULES_DIR"
        )

    return model_path.resolve()


def _validate_tree_graph(
    left_child: np.ndarray,
    right_child: np.ndarray,
    tree_offsets: np.ndarray,
    *,
    max_depth: int,
    error_cls: type[GbdtModelError],
    label: str,
) -> int:
    """Iteratively validate every tree is acyclic and within ``max_depth``."""
    total_nodes = int(left_child.shape[0])
    actual_max_depth = 0

    for root_raw in tree_offsets:
        root = int(root_raw)
        if root < 0 or root >= total_nodes:
            raise error_cls("tree_offsets entry out of bounds")

        stack: list[tuple[int, int, int]] = [(root, 0, 0)]  # (node, depth, state)
        on_path: set[int] = set()
        visited: set[int] = set()

        while stack:
            node, depth, state = stack.pop()
            if state == 1:
                on_path.discard(node)
                continue
            if node in on_path:
                raise error_cls(f"Cycle detected in {label} decision tree")
            if depth > max_depth:
                raise error_cls(f"{label} tree depth exceeds limit ({max_depth})")
            if depth > actual_max_depth:
                actual_max_depth = depth
            if node in visited:
                raise error_cls(f"Shared node detected in {label} decision tree")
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
class GbdtModel:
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
    feature_dim: int = 0
    schema_version: int = 1
    model_version: str = ""
    _error_cls: type[GbdtModelError] = field(
        default=GbdtModelError, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self.feature_dim <= 0:
            dim = self.meta.get("feature_dim")
            if isinstance(dim, int) and not isinstance(dim, bool) and dim > 0:
                object.__setattr__(self, "feature_dim", dim)
        if not self.model_version:
            mv = self.meta.get("model_version")
            if isinstance(mv, str):
                object.__setattr__(self, "model_version", mv)
        sv = self.meta.get("schema_version")
        if isinstance(sv, int) and not isinstance(sv, bool) and sv > 0:
            object.__setattr__(self, "schema_version", sv)

    def predict_margin(self, features: np.ndarray) -> float:
        """Compute the raw log-odds margin for a single feature vector."""
        feat = np.asarray(features, dtype=np.float32)
        if feat.ndim != 1 or feat.shape[0] != self.feature_dim:
            raise ValueError(
                f"Expected 1D feature vector of length {self.feature_dim}, got {feat.shape}"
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
            raise self._error_cls("GBDT tree traversal did not terminate at leaf nodes")

        return float(self.base_score + np.sum(self.leaf_value[nodes], dtype=np.float64))

    def predict_proba(self, features: np.ndarray) -> float:
        """Compute calibrated malware probability in ``[0.0, 1.0]`` for one sample."""
        return _stable_sigmoid_scalar(self.predict_margin(features))

    def predict_proba_batch(self, x_batch: np.ndarray) -> np.ndarray:
        """Vectorized batch inference over ``(B, feature_dim)`` feature matrix."""
        mat = np.asarray(x_batch, dtype=np.float32)
        if mat.ndim != 2 or mat.shape[1] != self.feature_dim:
            raise ValueError(
                f"Expected 2D matrix (N, {self.feature_dim}), got {mat.shape}"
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
            raise self._error_cls(
                "GBDT batch traversal did not terminate at leaf nodes"
            )

        margins = self.base_score + np.sum(
            self.leaf_value[nodes], axis=1, dtype=np.float64
        )
        return _stable_sigmoid_array(margins)


def load_gbdt_npz(
    *,
    rules_root: Path,
    model_path: Path,
    expected_sha256: str,
    expected_feature_dim: int,
    max_zip_bytes: int,
    max_uncompressed_bytes: int,
    max_depth: int = 32,
    max_trees: int = 4096,
    max_nodes: int = 250_000,
    expected_schema_version: int = 1,
    error_cls: type[GbdtModelError] = GbdtModelError,
    label: str = "GBDT",
) -> GbdtModel:
    """TOCTOU-hardened, SHA-256-pinned loader for a Pure-NumPy GBDT ``.npz`` model."""
    pin = (expected_sha256 or "").strip().lower()
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
        raise error_cls(f"{label} model SHA-256 pin is missing or malformed")

    check_model_path_safety(rules_root, model_path, error_cls=error_cls, label=label)

    # Single bounded read with open-descriptor S_ISREG check (Windows has no O_NOFOLLOW;
    # cryptographic integrity is guaranteed by the SHA-256 pin on the exact read bytes).
    try:
        with open(model_path, "rb") as fh:
            f_st = os.fstat(fh.fileno())
            if not stat.S_ISREG(f_st.st_mode):
                raise error_cls(f"{label} model descriptor is not a regular file")
            raw = fh.read(max_zip_bytes + 1)
    except error_cls:
        raise
    except OSError as exc:
        raise error_cls(f"Cannot read {label} model: {exc}") from exc

    if not raw:
        raise error_cls(f"{label} model file is empty")
    if len(raw) > max_zip_bytes:
        raise error_cls(f"{label} model exceeds size cap ({max_zip_bytes} bytes)")

    actual_sha = hashlib.sha256(raw).hexdigest().lower()
    if not hmac.compare_digest(actual_sha, pin):
        raise error_cls(f"{label} model SHA-256 verification failed")

    # ZIP bomb & archive structure guard with bounded actual-decompression reads
    # (defeats spoofed ZIP central-directory file_size headers too).
    arrays: dict[str, np.ndarray] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            infos = zf.infolist()
            if not infos or len(infos) > 32:
                raise error_cls(f"Unexpected member count in {label} model archive")
            seen_names: set[str] = set()
            member_map: dict[str, zipfile.ZipInfo] = {}
            total_header_uncompressed = 0
            for zi in infos:
                if zi.filename in seen_names:
                    raise error_cls(f"Duplicate member in {label} model archive")
                seen_names.add(zi.filename)
                if zi.file_size < 0:
                    raise error_cls(f"Invalid member size in {label} model archive")
                total_header_uncompressed += zi.file_size
                if total_header_uncompressed > max_uncompressed_bytes:
                    raise error_cls(
                        f"{label} model uncompressed payload exceeds safety cap "
                        f"({max_uncompressed_bytes} bytes)"
                    )
                if zi.filename.endswith(".npy"):
                    member_map[zi.filename[:-4]] = zi

            total_actual_uncompressed = 0
            member_blobs: dict[str, bytes] = {}
            for zi in infos:
                chunks: list[bytes] = []
                member_actual = 0
                # Do not let a spoofed header file_size clamp ZipExtFile decompression early.
                probe = copy.copy(zi)
                probe.file_size = max_uncompressed_bytes + 65536 + 1
                with zf.open(probe, "r") as mfh:
                    while True:
                        chunk = mfh.read(65536)
                        if not chunk:
                            break
                        member_actual += len(chunk)
                        total_actual_uncompressed += len(chunk)
                        if total_actual_uncompressed > max_uncompressed_bytes:
                            raise error_cls(
                                f"{label} model uncompressed payload exceeds safety cap "
                                f"({max_uncompressed_bytes} bytes)"
                            )
                        chunks.append(chunk)
                if member_actual != zi.file_size:
                    raise error_cls(
                        f"{label} model member size header mismatch for {zi.filename}"
                    )
                if zi.filename.endswith(".npy"):
                    member_blobs[zi.filename[:-4]] = b"".join(chunks)

            missing = REQUIRED_NPZ_KEYS - set(member_map)
            if missing:
                raise error_cls(
                    f"{label} model missing required arrays: {sorted(missing)}"
                )
            unexpected = seen_names - _REQUIRED_NPZ_FILENAMES
            if unexpected:
                raise error_cls(
                    f"{label} model contains unexpected archive members: {sorted(unexpected)}"
                )

            for key in sorted(REQUIRED_NPZ_KEYS):
                arr = np.lib.format.read_array(
                    io.BytesIO(member_blobs[key]), allow_pickle=False
                )
                arrays[key] = np.array(arr, copy=True)
    except error_cls:
        raise
    except zipfile.BadZipFile as exc:
        raise error_cls(f"{label} model is not a valid NPZ/ZIP archive") from exc
    except Exception as exc:
        raise error_cls(f"Failed to deserialize {label} NPZ arrays: {exc}") from exc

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
            raise error_cls(
                f"Array '{name}' must be 1D {req_dtype}, got shape={arr.shape} dtype={arr.dtype}"
            )

    total_nodes = int(left_child.shape[0])
    if total_nodes <= 0:
        raise error_cls(f"{label} model has zero nodes")
    if total_nodes > max_nodes:
        raise error_cls(
            f"{label} model node count exceeds limit ({total_nodes} > {max_nodes})"
        )
    for name, arr in (
        ("right_child", right_child),
        ("split_feature", split_feature),
        ("threshold", threshold),
        ("leaf_value", leaf_value),
        ("default_left", default_left),
    ):
        if int(arr.shape[0]) != total_nodes:
            raise error_cls(f"Array '{name}' length mismatch with left_child")

    n_trees = int(tree_offsets.shape[0])
    if n_trees <= 0:
        raise error_cls(f"{label} model has zero trees")
    if n_trees > max_trees:
        raise error_cls(
            f"{label} model tree count exceeds limit ({n_trees} > {max_trees})"
        )
    if base_score_arr.shape != (1,) or not math.isfinite(float(base_score_arr[0])):
        raise error_cls(f"Invalid base_score in {label} model")
    if thresholds_arr.shape != (2,) or not bool(np.all(np.isfinite(thresholds_arr))):
        raise error_cls(f"Invalid thresholds in {label} model")

    t_med = float(thresholds_arr[0])
    t_high = float(thresholds_arr[1])
    if not (0.0 < t_med <= t_high < 1.0):
        raise error_cls(
            f"Invalid calibration thresholds: t_med={t_med}, t_high={t_high}"
        )

    is_leaf_left = left_child < 0
    is_leaf_right = right_child < 0
    if not bool(np.array_equal(is_leaf_left, is_leaf_right)):
        raise error_cls("Inconsistent leaf flags between left_child and right_child")

    internal = ~is_leaf_left
    if bool(np.any(internal)):
        if bool(np.any(left_child[internal] >= total_nodes)) or bool(
            np.any(right_child[internal] >= total_nodes)
        ):
            raise error_cls("Child node index out of bounds")
        if bool(np.any(split_feature[internal] >= expected_feature_dim)):
            raise error_cls("split_feature index out of bounds")
        if not bool(np.all(np.isfinite(threshold[internal]))):
            raise error_cls("Non-finite threshold on internal node")

    if not bool(np.all(np.isfinite(leaf_value[is_leaf_left]))):
        raise error_cls("Non-finite leaf_value on leaf node")
    if not bool(np.all((default_left == 0) | (default_left == 1))):
        raise error_cls("default_left must contain only 0 or 1")

    try:
        meta = json.loads(meta_bytes.tobytes().decode("utf-8"))
    except Exception as exc:
        raise error_cls(f"Malformed meta_json in {label} model: {exc}") from exc
    if not isinstance(meta, dict):
        raise error_cls("meta_json must decode to a JSON object")
    raw_sv = meta.get("schema_version")
    if (
        not isinstance(raw_sv, int)
        or isinstance(raw_sv, bool)
        or raw_sv != expected_schema_version
    ):
        raise error_cls(f"Unsupported {label} schema_version: {raw_sv}")
    raw_fd = meta.get("feature_dim")
    if (
        not isinstance(raw_fd, int)
        or isinstance(raw_fd, bool)
        or raw_fd != expected_feature_dim
    ):
        raise error_cls(f"Unsupported {label} feature_dim: {raw_fd}")

    actual_max_depth = _validate_tree_graph(
        left_child,
        right_child,
        tree_offsets,
        max_depth=max_depth,
        error_cls=error_cls,
        label=label,
    )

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

    model_version = str(meta.get("model_version") or "")
    return GbdtModel(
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
        feature_dim=expected_feature_dim,
        schema_version=expected_schema_version,
        model_version=model_version,
        _error_cls=error_cls,
    )


_CacheKey = tuple[
    str,
    str,
    str,
    int,
    int,
    int,
    int,
    int,
    int,
    int,
    type[GbdtModelError],
]


class GbdtModelCache:
    """Thread-safe cache for loaded GBDT models with negative-error caching."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._models: dict[_CacheKey, GbdtModel] = {}
        self._errors: dict[_CacheKey, GbdtModelError] = {}

    def clear(self) -> None:
        with self._lock:
            self._models.clear()
            self._errors.clear()

    def get_or_load(
        self,
        *,
        rules_root: Path,
        model_path: Path,
        expected_sha256: str,
        expected_feature_dim: int,
        max_zip_bytes: int,
        max_uncompressed_bytes: int,
        max_depth: int = 32,
        max_trees: int = 4096,
        max_nodes: int = 250_000,
        expected_schema_version: int = 1,
        error_cls: type[GbdtModelError] = GbdtModelError,
        label: str = "GBDT",
    ) -> GbdtModel:
        pin = (expected_sha256 or "").strip().lower()
        cache_key: _CacheKey = (
            os.path.normcase(os.path.abspath(str(rules_root))),
            os.path.normcase(os.path.abspath(str(model_path))),
            pin,
            expected_feature_dim,
            expected_schema_version,
            max_zip_bytes,
            max_uncompressed_bytes,
            max_depth,
            max_trees,
            max_nodes,
            error_cls,
        )
        with self._lock:
            cached_model = self._models.get(cache_key)
            if cached_model is not None:
                return cached_model
            cached_err = self._errors.get(cache_key)
            if cached_err is not None:
                raise cached_err

        # Cache miss: load_gbdt_npz enforces full path safety, reparse/symlink
        # checks, S_ISREG, SHA-256 pinning, and tree validation before returning.
        try:
            loaded = load_gbdt_npz(
                rules_root=rules_root,
                model_path=model_path,
                expected_sha256=pin,
                expected_feature_dim=expected_feature_dim,
                max_zip_bytes=max_zip_bytes,
                max_uncompressed_bytes=max_uncompressed_bytes,
                max_depth=max_depth,
                max_trees=max_trees,
                max_nodes=max_nodes,
                expected_schema_version=expected_schema_version,
                error_cls=error_cls,
                label=label,
            )
        except GbdtModelError as exc:
            with self._lock:
                self._errors[cache_key] = exc
            raise

        with self._lock:
            self._models[cache_key] = loaded
            self._errors.pop(cache_key, None)
        return loaded
