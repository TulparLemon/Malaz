#!/usr/bin/env python3
"""Hardened SSH Forced-Command dispatcher for AI-driven Malaz lab automation.

Implements Spec 018 section 3.6 + guarded AI fetch trigger (PR 2):
- Intended as the ``authorized_keys`` Forced-Command for Linux user ``lab-ai``:
  ``restrict,no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,
  command="/opt/malaz-lab/venv/bin/python -I -B /opt/malaz-lab/scripts/lab_ai_dispatch.py
  --config /etc/malaz-lab/ai_dispatch.json"``
- Parses ``SSH_ORIGINAL_COMMAND`` with ``shlex.split(..., posix=True)`` and
  ``shell=False`` exclusively.
- Allows ONLY three strictly validated commands:
  1. ``upload-bundle <40-hex-build-sha>``
     Reads a zip/tar bundle from stdin (<= 250 MiB), rejects symlinks/reparse
     points/traversal/lab-control files, verifies ``sha256sums.txt`` 1:1
     including ``Malaz.exe``, and stores it immutably under
     ``<bundles_dir>/<build_sha>/``.
  2. ``run <frozen-corpus-id> <static_only|with_av> <40-hex-build-sha>``
     Delegates to ``lab-runner`` (never exposes ``--split test``) and returns
     ONLY validated free-text-free ``ai_triage_dev.json`` on stdout.
  3. ``fetch <corpus-id> <file-types-csv> <limit>``
     Enforces fixed file-type allowlist, immutable target corpus snapshot,
     hard per-run cap (<= 50), and locked UTC daily cap (<= 200), then
     delegates to separate Linux user ``lab-fetch`` (zero API-key or internet
     access for ``lab-ai``) and returns ONLY sanitized counts + manifest SHA.

Exit codes:
  0  Success (validated JSON on stdout)
  2  Command / argument / quota / confinement / bundle validation error
  3  Delegated execution / timeout / output validation failure
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, BinaryIO

fcntl: Any
try:
    import fcntl as _fcntl

    fcntl = _fcntl
except ImportError:  # pragma: no cover - Windows test host
    fcntl = None

msvcrt: Any
try:
    import msvcrt as _msvcrt

    msvcrt = _msvcrt
except ImportError:  # pragma: no cover - POSIX host
    msvcrt = None

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import lab_ai_export  # noqa: E402
import lab_fetch  # noqa: E402

from malaz.security.safe_extract import unsafe_name_reason  # noqa: E402

SCHEMA_DISPATCH_OK = "malaz.ai_dispatch_result/1"
SCHEMA_FETCH_OK = "malaz.ai_fetch_result/1"
SCHEMA_DISPATCH_ERR = "malaz.ai_dispatch_error/1"
SCHEMA_TRIAGE_DEV = "malaz.ai_triage_dev/1"

DEFAULT_CONFIG_PATH = Path("/etc/malaz-lab/ai_dispatch.json")

# Non-overridable security ceilings (config can only tighten, never raise).
HARD_MAX_BUNDLE_BYTES = 250 * 1024 * 1024
HARD_MAX_BUNDLE_MEMBERS = 5000
HARD_MAX_FETCH_PER_RUN = 50
HARD_MAX_FETCH_PER_DAY = 200
HARD_MAX_FILE_TYPES_PER_CALL = 10
HARD_MAX_TRIAGE_JSON_BYTES = 16 * 1024 * 1024
HARD_MAX_COMMAND_CHARS = 512
STREAM_CHUNK_BYTES = 64 * 1024
DEFAULT_RUN_TIMEOUT = 2400
DEFAULT_FETCH_TIMEOUT = 900

_BUILD_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CORPUS_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_LIMIT_RE = re.compile(r"^[1-9][0-9]{0,2}$")
_VALID_ENGINE_PROFILES = frozenset({"static_only", "with_av"})
_WIN_REPARSE_ATTR = 0x0400

# Lab control scripts and 7-Zip binaries remain immutable root-owned under
# /opt/malaz-lab/ and may NEVER be supplied or shadowed via AI bundle uploads.
_FORBIDDEN_BUNDLE_BASENAMES = frozenset(
    {
        "7z.exe",
        "7z.dll",
        "7za.exe",
        "lab_guard.ps1",
        "sandbox_inner.ps1",
        "proxmox_guest_launch.ps1",
        "launch.ps1",
        "lab_ai_export.py",
        "run_lab_proxmox.py",
        "lab_fetch.py",
        "lab_ingest.py",
        "lab_ai_dispatch.py",
    }
)


class DispatchError(ValueError):
    """Fail-closed dispatcher error mapped to a closed error_code and exit code."""

    def __init__(self, error_code: str, detail: str, *, exit_code: int = 2) -> None:
        super().__init__(detail)
        self.error_code = error_code
        self.exit_code = exit_code


@dataclass(frozen=True)
class DispatchConfig:
    bundles_dir: Path
    corpora_dir: Path
    runs_dir: Path
    state_dir: Path
    benign_dir: Path
    runner_cmd: tuple[str, ...]
    fetch_cmd: tuple[str, ...]
    max_bundle_bytes: int = HARD_MAX_BUNDLE_BYTES
    max_fetch_per_run: int = HARD_MAX_FETCH_PER_RUN
    max_fetch_per_day: int = HARD_MAX_FETCH_PER_DAY
    run_timeout: int = DEFAULT_RUN_TIMEOUT
    fetch_timeout: int = DEFAULT_FETCH_TIMEOUT


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        file_attrs = getattr(st, "st_file_attributes", 0) or 0
        if file_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", _WIN_REPARSE_ATTR):
            return True
    except OSError:
        return True
    return False



def _parse_cmd_list(raw: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise DispatchError("CONFIG_INVALID", f"{field_name} must be a non-empty list")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip() or "\x00" in item:
            raise DispatchError("CONFIG_INVALID", f"invalid token in {field_name}")
        out.append(item)
    return tuple(out)


def _clamp_positive_int(raw: object, *, default: int, hard_max: int, minimum: int = 1) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise DispatchError("CONFIG_INVALID", "numeric config field must be an integer")
    val = raw
    if val < minimum:
        raise DispatchError("CONFIG_INVALID", f"config integer must be >= {minimum}")
    return min(val, hard_max)


def load_config(config_path: Path) -> DispatchConfig:
    """Load root-owned JSON dispatcher configuration with strict checks."""
    if not os.path.lexists(str(config_path)):
        raise DispatchError("CONFIG_INVALID", f"config file missing: {config_path}")
    if _is_reparse_or_symlink(config_path):
        raise DispatchError("CONFIG_INVALID", "config file must not be a symlink/reparse point")
    try:
        st = os.lstat(config_path)
    except OSError as exc:
        raise DispatchError("CONFIG_INVALID", f"cannot stat config: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise DispatchError("CONFIG_INVALID", "config path is not a regular file")
    if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o002) != 0:
        raise DispatchError("CONFIG_INVALID", "config file must not be world-writable")
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DispatchError("CONFIG_INVALID", f"invalid config JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise DispatchError("CONFIG_INVALID", "config root must be a JSON object")

    def _req_dir(key: str) -> Path:
        raw = data.get(key)
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise DispatchError("CONFIG_INVALID", f"missing directory config '{key}'")
        return Path(os.path.abspath(raw))

    return DispatchConfig(
        bundles_dir=_req_dir("bundles_dir"),
        corpora_dir=_req_dir("corpora_dir"),
        runs_dir=_req_dir("runs_dir"),
        state_dir=_req_dir("state_dir"),
        benign_dir=_req_dir("benign_dir"),
        runner_cmd=_parse_cmd_list(data.get("runner_cmd"), "runner_cmd"),
        fetch_cmd=_parse_cmd_list(data.get("fetch_cmd"), "fetch_cmd"),
        max_bundle_bytes=_clamp_positive_int(
            data.get("max_bundle_bytes"),
            default=HARD_MAX_BUNDLE_BYTES,
            hard_max=HARD_MAX_BUNDLE_BYTES,
            minimum=1024,
        ),
        max_fetch_per_run=_clamp_positive_int(
            data.get("max_fetch_per_run"),
            default=HARD_MAX_FETCH_PER_RUN,
            hard_max=HARD_MAX_FETCH_PER_RUN,
            minimum=1,
        ),
        max_fetch_per_day=_clamp_positive_int(
            data.get("max_fetch_per_day"),
            default=HARD_MAX_FETCH_PER_DAY,
            hard_max=HARD_MAX_FETCH_PER_DAY,
            minimum=1,
        ),
        run_timeout=_clamp_positive_int(
            data.get("run_timeout"),
            default=DEFAULT_RUN_TIMEOUT,
            hard_max=7200,
            minimum=5,
        ),
        fetch_timeout=_clamp_positive_int(
            data.get("fetch_timeout"),
            default=DEFAULT_FETCH_TIMEOUT,
            hard_max=3600,
            minimum=5,
        ),
    )


def _confine_child(base_dir: Path, child_name: str) -> Path:
    """Resolve ``base_dir / child_name`` and prove strict realpath confinement."""
    if not child_name or "/" in child_name or "\\" in child_name or child_name in {".", ".."}:
        raise DispatchError("INVALID_ARGS", f"unsafe child identifier: {child_name!r}")
    base_real = Path(os.path.realpath(base_dir))
    candidate = base_dir / child_name
    cand_real = Path(os.path.realpath(candidate))
    if cand_real == base_real:
        raise DispatchError("INVALID_ARGS", "child resolves to base directory")
    try:
        cand_real.relative_to(base_real)
    except ValueError as exc:
        raise DispatchError("INVALID_ARGS", "path escaped confined base directory") from exc
    return candidate


def _normalize_archive_relpath(raw_name: str) -> str:
    """Validate and normalize a bundle archive member path (fail-closed)."""
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise DispatchError("BUNDLE_INVALID", "unsafe member path in bundle")
    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip("/")
    if not cleaned:
        return ""
    if cleaned.startswith("/") or ":" in cleaned.split("/", 1)[0]:
        raise DispatchError("BUNDLE_INVALID", "absolute or drive path in bundle")
    if unsafe_name_reason(cleaned):
        raise DispatchError("BUNDLE_INVALID", f"rejected unsafe member name: {cleaned[:40]!r}")
    parts = cleaned.split("/")
    for seg in parts:
        if seg in {"", ".", ".."}:
            raise DispatchError("BUNDLE_INVALID", "path traversal segment in bundle")
        if seg != seg.strip() or seg.endswith("."):
            raise DispatchError(
                "BUNDLE_INVALID", "trailing dot or whitespace in bundle path segment"
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in seg):
            raise DispatchError("BUNDLE_INVALID", "control character in bundle path")
    basename = parts[-1].lower()
    norm_base = basename.rstrip(". ")
    if (
        basename in _FORBIDDEN_BUNDLE_BASENAMES
        or norm_base in _FORBIDDEN_BUNDLE_BASENAMES
        or norm_base.endswith(".ps1")
    ):
        raise DispatchError("BUNDLE_INVALID", f"forbidden file in bundle: {basename}")
    return "/".join(parts)


def _extract_stream_hashed(
    src: IO[bytes],
    dest_path: Path,
    *,
    remaining_bytes: int,
) -> tuple[str, int]:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    hasher = hashlib.sha256()
    written = 0
    flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(dest_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as out_fh:
            while True:
                chunk = src.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > remaining_bytes:
                    raise DispatchError("BUNDLE_OVERSIZE", "extracted bundle size limit exceeded")
                hasher.update(chunk)
                out_fh.write(chunk)
    except Exception:
        dest_path.unlink(missing_ok=True)
        raise
    return hasher.hexdigest(), written


def _extract_zip_bundle(
    archive_path: Path,
    extract_root: Path,
    *,
    max_total_bytes: int,
) -> dict[str, str]:
    extracted_hashes: dict[str, str] = {}
    seen_lower: set[str] = set()
    total_bytes = 0
    member_count = 0
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                member_count += 1
                if member_count > HARD_MAX_BUNDLE_MEMBERS:
                    raise DispatchError("BUNDLE_INVALID", "bundle member count exceeded")
                unix_mode = info.external_attr >> 16
                ifmt = stat.S_IFMT(unix_mode)
                if (
                    stat.S_ISLNK(unix_mode)
                    or (ifmt not in (0, stat.S_IFREG, stat.S_IFDIR))
                    or (info.external_attr & _WIN_REPARSE_ATTR)
                ):
                    raise DispatchError("BUNDLE_INVALID", "symlink/reparse/special member rejected")
                rel = _normalize_archive_relpath(info.filename)
                if info.is_dir():
                    if rel:
                        target_dir = extract_root / rel
                        _assert_confined_under(extract_root, target_dir)
                        target_dir.mkdir(parents=True, exist_ok=True)
                    continue
                if not rel:
                    raise DispatchError("BUNDLE_INVALID", "empty member path")
                rel_low = rel.lower()
                if rel in extracted_hashes or rel_low in seen_lower:
                    raise DispatchError("BUNDLE_INVALID", f"duplicate member in bundle: {rel}")
                dest = extract_root / rel
                _assert_confined_under(extract_root, dest)
                with zf.open(info, "r") as member_fh:
                    digest, nbytes = _extract_stream_hashed(
                        member_fh, dest, remaining_bytes=max_total_bytes - total_bytes
                    )
                total_bytes += nbytes
                seen_lower.add(rel_low)
                extracted_hashes[rel] = digest
    except DispatchError:
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        raise DispatchError("BUNDLE_INVALID", f"corrupt zip bundle: {exc}") from exc
    return extracted_hashes


def _extract_tar_bundle(
    archive_path: Path,
    extract_root: Path,
    *,
    max_total_bytes: int,
) -> dict[str, str]:
    extracted_hashes: dict[str, str] = {}
    seen_lower: set[str] = set()
    total_bytes = 0
    member_count = 0
    try:
        with tarfile.open(archive_path, mode="r:*") as tf:
            for member in tf:
                member_count += 1
                if member_count > HARD_MAX_BUNDLE_MEMBERS:
                    raise DispatchError("BUNDLE_INVALID", "bundle member count exceeded")
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise DispatchError("BUNDLE_INVALID", "non-regular tar member rejected")
                rel = _normalize_archive_relpath(member.name)
                if member.isdir():
                    if rel:
                        target_dir = extract_root / rel
                        _assert_confined_under(extract_root, target_dir)
                        target_dir.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isreg():
                    raise DispatchError("BUNDLE_INVALID", "unsupported tar member type rejected")
                if not rel:
                    raise DispatchError("BUNDLE_INVALID", "empty member path")
                rel_low = rel.lower()
                if rel in extracted_hashes or rel_low in seen_lower:
                    raise DispatchError("BUNDLE_INVALID", f"duplicate member in bundle: {rel}")
                dest = extract_root / rel
                _assert_confined_under(extract_root, dest)
                src_fh = tf.extractfile(member)
                if src_fh is None:
                    raise DispatchError("BUNDLE_INVALID", "unreadable tar regular member")
                with src_fh:
                    digest, nbytes = _extract_stream_hashed(
                        src_fh, dest, remaining_bytes=max_total_bytes - total_bytes
                    )
                total_bytes += nbytes
                seen_lower.add(rel_low)
                extracted_hashes[rel] = digest
    except DispatchError:
        raise
    except (tarfile.TarError, OSError, ValueError) as exc:
        raise DispatchError("BUNDLE_INVALID", f"corrupt tar bundle: {exc}") from exc
    return extracted_hashes


def _assert_confined_under(root: Path, target: Path) -> None:
    root_real = Path(os.path.realpath(root))
    target_real = Path(os.path.realpath(target))
    try:
        target_real.relative_to(root_real)
    except ValueError as exc:
        raise DispatchError("BUNDLE_INVALID", "extracted path escapes staging root") from exc


def _parse_sha256sums(sums_path: Path) -> dict[str, str]:
    try:
        if sums_path.stat().st_size > 4 * 1024 * 1024:
            raise DispatchError("BUNDLE_INVALID", "sha256sums.txt exceeds 4 MiB limit")
        text = sums_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DispatchError("BUNDLE_INVALID", f"cannot read sha256sums.txt: {exc}") from exc
    expected: dict[str, str] = {}
    seen_lower: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            raise DispatchError("BUNDLE_INVALID", "malformed line in sha256sums.txt")
        digest = parts[0].lower()
        raw_rel = parts[1].lstrip("*").strip()
        if not _SHA256_RE.fullmatch(digest):
            raise DispatchError("BUNDLE_INVALID", "invalid sha256 hex in sha256sums.txt")
        rel = _normalize_archive_relpath(raw_rel)
        rel_low = rel.lower()
        if not rel or rel_low == "sha256sums.txt":
            raise DispatchError("BUNDLE_INVALID", "invalid path entry in sha256sums.txt")
        if rel in expected or rel_low in seen_lower:
            raise DispatchError("BUNDLE_INVALID", f"duplicate entry in sha256sums.txt: {rel}")
        seen_lower.add(rel_low)
        expected[rel] = digest
    if not expected:
        raise DispatchError("BUNDLE_INVALID", "sha256sums.txt is empty")
    return expected


def _is_posix() -> bool:
    return os.name == "posix"


def _harden_readonly_posix(directory: Path) -> None:
    if not _is_posix():
        return
    for root_str, _dirs, files in os.walk(directory, topdown=False, followlinks=False):
        root_p = Path(root_str)
        for fname in files:
            os.chmod(root_p / fname, 0o440)
        os.chmod(root_p, 0o550)  # noqa: S103 - read+traverse only (no write/world)


def handle_upload_bundle(
    cfg: DispatchConfig,
    build_sha: str,
    *,
    stdin_stream: BinaryIO,
) -> dict[str, Any]:
    """Validate and immutably store an uploaded Malaz Nuitka bundle."""
    if not _BUILD_SHA_RE.fullmatch(build_sha):
        raise DispatchError("INVALID_ARGS", "build_sha must be 40 lowercase hex chars")

    try:
        cfg.bundles_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DispatchError("INTERNAL_ERROR", f"cannot prepare bundles_dir: {exc}", exit_code=3) from exc
    if _is_reparse_or_symlink(cfg.bundles_dir):
        raise DispatchError("CONFIG_INVALID", "bundles_dir must not be a symlink/reparse point")

    target_dir = _confine_child(cfg.bundles_dir, build_sha)
    if os.path.lexists(str(target_dir)):
        raise DispatchError("BUNDLE_EXISTS", f"bundle already exists: {build_sha}")

    try:
        stage_parent = Path(
            tempfile.mkdtemp(prefix=f".stage_{build_sha[:12]}_", dir=str(cfg.bundles_dir))
        )
    except OSError as exc:
        raise DispatchError("INTERNAL_ERROR", f"cannot create staging dir: {exc}", exit_code=3) from exc
    try:
        archive_path = stage_parent / "bundle.archive"
        total_in = 0
        first_magic = b""
        with archive_path.open("wb") as out_fh:
            while True:
                chunk = stdin_stream.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                if len(first_magic) < 4:
                    first_magic += chunk[: 4 - len(first_magic)]
                total_in += len(chunk)
                if total_in > cfg.max_bundle_bytes:
                    raise DispatchError("BUNDLE_OVERSIZE", "uploaded bundle exceeds byte limit")
                out_fh.write(chunk)
        if total_in == 0:
            raise DispatchError("BUNDLE_INVALID", "empty bundle upload")

        extract_root = stage_parent / "extracted"
        extract_root.mkdir(mode=0o700)
        max_unpacked = cfg.max_bundle_bytes * 2
        if first_magic == b"PK\x03\x04":
            extracted_hashes = _extract_zip_bundle(
                archive_path, extract_root, max_total_bytes=max_unpacked
            )
        else:
            extracted_hashes = _extract_tar_bundle(
                archive_path, extract_root, max_total_bytes=max_unpacked
            )

        if "sha256sums.txt" not in extracted_hashes:
            raise DispatchError("BUNDLE_INVALID", "bundle missing required sha256sums.txt")
        if "Malaz.exe" not in extracted_hashes:
            raise DispatchError("BUNDLE_INVALID", "bundle missing required Malaz.exe")

        expected = _parse_sha256sums(extract_root / "sha256sums.txt")
        actual_files = {k: v for k, v in extracted_hashes.items() if k != "sha256sums.txt"}
        if set(expected.keys()) != set(actual_files.keys()):
            raise DispatchError(
                "BUNDLE_INVALID",
                "sha256sums.txt file set does not match extracted bundle files",
            )
        for rel, want_sha in expected.items():
            if actual_files[rel] != want_sha:
                raise DispatchError("BUNDLE_INVALID", f"checksum mismatch for {rel}")

        _harden_readonly_posix(extract_root)
        try:
            os.rename(extract_root, target_dir)
        except OSError as exc:
            raise DispatchError("BUNDLE_EXISTS", f"bundle target already exists: {build_sha}") from exc
        return {
            "schema": SCHEMA_DISPATCH_OK,
            "status": "ok",
            "command": "upload-bundle",
            "build_sha": build_sha,
            "file_count": len(actual_files),
            "malaz_exe_sha256": actual_files["Malaz.exe"],
        }
    finally:
        if os.name == "posix" and stage_parent.exists():
            for root_str, _dirs, files in os.walk(stage_parent, topdown=True, followlinks=False):
                root_p = Path(root_str)
                with contextlib.suppress(OSError):
                    os.chmod(root_p, 0o700)
                for fname in files:
                    with contextlib.suppress(OSError):
                        os.chmod(root_p / fname, 0o600)
        shutil.rmtree(stage_parent, ignore_errors=True)


_TRIAGE_TOP_KEYS = frozenset(
    {
        "schema",
        "engine_profile",
        "av_engines",
        "av_signatures_stale",
        "manifest_sha256",
        "totals_dev",
        "dev_misses",
        "dev_yellow_malicious",
        "dev_false_positives",
    }
)
_TRIAGE_TOTALS_KEYS = frozenset(
    {
        "malicious_total",
        "malicious_detected_red",
        "malicious_detected_yellow",
        "malicious_miss",
        "malicious_unchecked",
        "malicious_error",
        "malicious_missing",
        "benign_total",
        "benign_clean",
        "benign_fp_yellow",
        "benign_fp_red",
        "benign_unchecked",
        "benign_error",
        "benign_missing",
    }
)
_TRIAGE_ENTRY_KEYS = frozenset(
    {
        "sample_id",
        "label",
        "type",
        "family_id",
        "status",
        "verdict",
        "score",
        "rule_ids",
        "unchecked_ids",
        "error_code",
    }
)
_VALID_TRIAGE_STATUSES = frozenset(
    {"detected", "miss", "flagged", "clean", "unchecked", "error", "missing"}
)


def _validate_triage_entry(entry: object) -> None:
    if not isinstance(entry, dict) or set(entry.keys()) != _TRIAGE_ENTRY_KEYS:
        raise DispatchError("TRIAGE_INVALID", "invalid entry keys in ai_triage_dev.json", exit_code=3)
    sample_id = entry["sample_id"]
    if not isinstance(sample_id, str) or not lab_ai_export._SAMPLE_ID_RE.fullmatch(sample_id):
        raise DispatchError("TRIAGE_INVALID", "invalid sample_id in ai_triage_dev.json", exit_code=3)
    if entry["label"] not in ("malicious", "benign"):
        raise DispatchError("TRIAGE_INVALID", "invalid label in ai_triage_dev.json", exit_code=3)
    ftype = entry["type"]
    if not isinstance(ftype, str) or not lab_ai_export._TYPE_RE.fullmatch(ftype):
        raise DispatchError("TRIAGE_INVALID", "invalid type in ai_triage_dev.json", exit_code=3)
    fam = entry["family_id"]
    if not isinstance(fam, str) or (
        fam not in ("unknown", "benign")
        and not lab_ai_export._FAMILY_SHORT_RE.fullmatch(fam)
    ):
        raise DispatchError("TRIAGE_INVALID", "invalid family_id in ai_triage_dev.json", exit_code=3)
    if len(lab_ai_export._CAMEL_HUMPS_RE.findall(fam)) >= 3:
        raise DispatchError("TRIAGE_INVALID", "suspicious family_id in ai_triage_dev.json", exit_code=3)
    if entry["status"] not in _VALID_TRIAGE_STATUSES:
        raise DispatchError("TRIAGE_INVALID", "invalid status in ai_triage_dev.json", exit_code=3)
    verdict = entry["verdict"]
    if verdict is not None and (
        not isinstance(verdict, str) or verdict not in lab_ai_export._VALID_VERDICTS
    ):
        raise DispatchError("TRIAGE_INVALID", "invalid verdict in ai_triage_dev.json", exit_code=3)
    score = entry["score"]
    if score is not None and (isinstance(score, bool) or not isinstance(score, int)):
        raise DispatchError("TRIAGE_INVALID", "invalid score in ai_triage_dev.json", exit_code=3)
    for list_key in ("rule_ids", "unchecked_ids"):
        items = entry[list_key]
        if not isinstance(items, list):
            raise DispatchError("TRIAGE_INVALID", f"invalid {list_key} in ai_triage_dev.json", exit_code=3)
        for tok in items:
            if not isinstance(tok, str) or not lab_ai_export._RULE_ID_RE.fullmatch(tok):
                raise DispatchError("TRIAGE_INVALID", f"invalid token in {list_key}", exit_code=3)
    if entry["error_code"] not in lab_ai_export._VALID_ERROR_CODES:
        raise DispatchError("TRIAGE_INVALID", "invalid error_code in ai_triage_dev.json", exit_code=3)


def _validate_triage_doc(
    triage_doc: object,
    *,
    expected_engine_profile: str,
    expected_manifest_sha: str,
) -> dict[str, Any]:
    if not isinstance(triage_doc, dict) or set(triage_doc.keys()) != _TRIAGE_TOP_KEYS:
        raise DispatchError(
            "TRIAGE_INVALID", "unexpected schema or keys in ai_triage_dev.json", exit_code=3
        )
    if triage_doc["schema"] != SCHEMA_TRIAGE_DEV:
        raise DispatchError("TRIAGE_INVALID", "unexpected schema in ai_triage_dev.json", exit_code=3)
    if triage_doc["engine_profile"] != expected_engine_profile:
        raise DispatchError("TRIAGE_INVALID", "engine_profile mismatch in ai_triage_dev.json", exit_code=3)
    if triage_doc["av_engines"] not in lab_ai_export._VALID_AV_ENGINES:
        raise DispatchError("TRIAGE_INVALID", "invalid av_engines in ai_triage_dev.json", exit_code=3)
    if not isinstance(triage_doc["av_signatures_stale"], bool):
        raise DispatchError("TRIAGE_INVALID", "invalid av_signatures_stale flag", exit_code=3)
    if str(triage_doc["manifest_sha256"]).lower() != expected_manifest_sha:
        raise DispatchError("TRIAGE_INVALID", "manifest_sha256 mismatch in ai_triage_dev.json", exit_code=3)
    totals = triage_doc["totals_dev"]
    if not isinstance(totals, dict) or not set(totals.keys()).issubset(_TRIAGE_TOTALS_KEYS):
        raise DispatchError("TRIAGE_INVALID", "invalid totals_dev in ai_triage_dev.json", exit_code=3)
    for k, v in totals.items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise DispatchError("TRIAGE_INVALID", f"invalid counter '{k}' in totals_dev", exit_code=3)
    for list_key in ("dev_misses", "dev_yellow_malicious", "dev_false_positives"):
        entries = triage_doc[list_key]
        if not isinstance(entries, list):
            raise DispatchError("TRIAGE_INVALID", f"{list_key} must be a list", exit_code=3)
        for entry in entries:
            _validate_triage_entry(entry)
    return triage_doc


def handle_run(
    cfg: DispatchConfig,
    corpus_id: str,
    engine_profile: str,
    build_sha: str,
) -> dict[str, Any]:
    """Delegate an isolated lab evaluation run and return validated ai_triage_dev.json."""
    if not _CORPUS_ID_RE.fullmatch(corpus_id):
        raise DispatchError("INVALID_ARGS", "invalid corpus_id")
    if engine_profile not in _VALID_ENGINE_PROFILES:
        raise DispatchError("INVALID_ARGS", "engine_profile must be static_only or with_av")
    if not _BUILD_SHA_RE.fullmatch(build_sha):
        raise DispatchError("INVALID_ARGS", "build_sha must be 40 lowercase hex chars")

    corpus_dir = _confine_child(cfg.corpora_dir, corpus_id)
    manifest_file = corpus_dir / "input_ro" / "manifest.json"
    if (
        _is_reparse_or_symlink(corpus_dir)
        or _is_reparse_or_symlink(manifest_file)
        or not manifest_file.is_file()
    ):
        raise DispatchError("CORPUS_NOT_FOUND", f"frozen corpus not found: {corpus_id}")
    manifest_sha_file = corpus_dir / "input_ro" / "manifest.sha256"
    if (
        not os.path.lexists(str(manifest_sha_file))
        or _is_reparse_or_symlink(manifest_sha_file)
        or not manifest_sha_file.is_file()
    ):
        raise DispatchError("CORPUS_INVALID", "missing or invalid manifest.sha256 sidecar")
    try:
        first_ln = manifest_sha_file.read_text(encoding="utf-8").splitlines()
        manifest_bytes = manifest_file.read_bytes()
    except (OSError, UnicodeDecodeError) as exc:
        raise DispatchError("CORPUS_INVALID", f"cannot read corpus manifest: {exc}") from exc
    parts = first_ln[0].strip().split() if first_ln else []
    if (
        len(parts) < 2
        or not _SHA256_RE.fullmatch(parts[0].lower())
        or parts[1].lstrip("*") != "manifest.json"
    ):
        raise DispatchError("CORPUS_INVALID", "malformed manifest.sha256 sidecar")
    actual_msha = hashlib.sha256(manifest_bytes).hexdigest()
    if actual_msha != parts[0].lower():
        raise DispatchError("CORPUS_INVALID", "corpus manifest.json failed sha256 verification")

    bundle_dir = _confine_child(cfg.bundles_dir, build_sha)
    if _is_reparse_or_symlink(bundle_dir) or not (bundle_dir / "Malaz.exe").is_file():
        raise DispatchError("BUNDLE_NOT_FOUND", f"bundle not found: {build_sha}")

    try:
        cfg.runs_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DispatchError("INTERNAL_ERROR", f"cannot prepare runs_dir: {exc}", exit_code=3) from exc
    if _is_reparse_or_symlink(cfg.runs_dir):
        raise DispatchError("CONFIG_INVALID", "runs_dir must not be a symlink/reparse point")

    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_slug = f"{ts}_{corpus_id}_{build_sha[:12]}_{uuid.uuid4().hex[:8]}"
    run_out_dir = _confine_child(cfg.runs_dir, run_slug)
    try:
        run_out_dir.mkdir(exist_ok=False)
        # Ensure shared malaz-lab group write access for lab-runner regardless of SSH umask.
        if _is_posix():
            os.chmod(run_out_dir, 0o2770)  # noqa: S103 - malaz-lab group write, zero world perms
    except OSError as exc:
        raise DispatchError("INTERNAL_ERROR", f"cannot create run output dir: {exc}", exit_code=3) from exc

    cmd = [
        *cfg.runner_cmd,
        "--staging-dir",
        str(corpus_dir),
        "--malaz-bundle-dir",
        str(bundle_dir),
        "--output-dir",
        str(run_out_dir),
        "--engine-profile",
        engine_profile,
        "--build-sha",
        build_sha,
    ]
    try:
        res = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=cfg.run_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DispatchError("RUN_TIMEOUT", "lab runner timed out", exit_code=3) from exc
    except OSError as exc:
        raise DispatchError(
            "RUN_FAILED", f"failed to invoke runner: {type(exc).__name__}", exit_code=3
        ) from exc

    if res.returncode != 0:
        raise DispatchError("RUN_FAILED", f"lab runner exited with {res.returncode}", exit_code=3)

    triage_path = run_out_dir / "ai_triage_dev.json"
    if (
        not os.path.lexists(str(triage_path))
        or _is_reparse_or_symlink(triage_path)
        or not triage_path.is_file()
    ):
        raise DispatchError(
            "TRIAGE_MISSING", "runner did not produce ai_triage_dev.json", exit_code=3
        )

    try:
        if triage_path.stat().st_size > HARD_MAX_TRIAGE_JSON_BYTES:
            raise DispatchError(
                "TRIAGE_INVALID", "ai_triage_dev.json exceeds size limit", exit_code=3
            )
        raw_bytes = triage_path.read_bytes()
    except DispatchError:
        raise
    except OSError as exc:
        raise DispatchError(
            "TRIAGE_INVALID", f"cannot read ai_triage_dev.json: {exc}", exit_code=3
        ) from exc
    if len(raw_bytes) > HARD_MAX_TRIAGE_JSON_BYTES or b"\x00" in raw_bytes:
        raise DispatchError(
            "TRIAGE_INVALID", "ai_triage_dev.json exceeds size or contains NUL", exit_code=3
        )
    try:
        triage_doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DispatchError(
            "TRIAGE_INVALID", f"malformed ai_triage_dev.json: {exc}", exit_code=3
        ) from exc

    return _validate_triage_doc(
        triage_doc,
        expected_engine_profile=engine_profile,
        expected_manifest_sha=actual_msha,
    )


@contextlib.contextmanager
def _quota_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        raise DispatchError("INTERNAL_ERROR", f"cannot open quota lock: {exc}", exit_code=3) from exc
    fh = os.fdopen(fd, "a+b")
    try:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        elif msvcrt is not None:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"0")
                fh.flush()
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            elif msvcrt is not None:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        fh.close()


def _reserve_daily_fetch_quota(
    state_dir: Path,
    *,
    corpus_id: str,
    requested_limit: int,
    max_per_day: int,
    today_utc: str | None = None,
) -> tuple[int, int]:
    """Atomically check and reserve daily fetch quota under an exclusive lock.

    Charging ``requested_limit`` upfront before calling the external API
    prevents race-condition quota bypass and repeated probing attempts.
    Returns ``(new_used_today, remaining_today)``.
    """
    day = today_utc or datetime.now(UTC).strftime("%Y-%m-%d")
    lock_path = state_dir / "fetch_daily_quota.lock"
    ledger_path = state_dir / "fetch_daily_quota.json"

    with _quota_lock(lock_path):
        ledger: dict[str, Any] = {}
        if os.path.lexists(str(ledger_path)):
            if _is_reparse_or_symlink(ledger_path) or not ledger_path.is_file():
                raise DispatchError("INTERNAL_ERROR", "quota ledger is not a regular file", exit_code=3)
            try:
                loaded = json.loads(ledger_path.read_text(encoding="utf-8"))
                if not isinstance(loaded, dict):
                    raise ValueError("not an object")
                ledger = loaded
            except (OSError, ValueError) as exc:
                raise DispatchError("INTERNAL_ERROR", f"corrupt quota ledger: {exc}", exit_code=3) from exc

        day_rec = ledger.get(day)
        if not isinstance(day_rec, dict):
            day_rec = {"used": 0, "events": []}
        used = day_rec.get("used", 0)
        if isinstance(used, bool) or not isinstance(used, int) or used < 0:
            raise DispatchError("INTERNAL_ERROR", "corrupt quota counter", exit_code=3)

        if used + requested_limit > max_per_day:
            raise DispatchError(
                "DAILY_QUOTA_EXCEEDED",
                f"daily fetch quota exceeded ({used}+{requested_limit} > {max_per_day})",
                exit_code=2,
            )

        new_used = used + requested_limit
        events = day_rec.get("events")
        if not isinstance(events, list):
            events = []
        events.append(
            {
                "utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "corpus_id": corpus_id,
                "requested": requested_limit,
            }
        )
        ledger[day] = {"used": new_used, "events": events[-500:]}

        tmp_path = state_dir / f".tmp_quota_{os.getpid()}.json"
        flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        rendered = json.dumps(ledger, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(rendered)
                fh.flush()
            os.replace(tmp_path, ledger_path)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            raise DispatchError(
                "INTERNAL_ERROR", f"failed saving quota ledger: {exc}", exit_code=3
            ) from exc

    return new_used, max_per_day - new_used


def handle_fetch(
    cfg: DispatchConfig,
    corpus_id: str,
    file_types_csv: str,
    limit_str: str,
) -> dict[str, Any]:
    """Guarded AI fetch trigger delegating to separate Linux user ``lab-fetch``."""
    if not _CORPUS_ID_RE.fullmatch(corpus_id):
        raise DispatchError("INVALID_ARGS", "invalid corpus_id")
    if not _LIMIT_RE.fullmatch(limit_str):
        raise DispatchError("INVALID_ARGS", "limit must be a positive integer")
    limit = int(limit_str)
    if not (1 <= limit <= cfg.max_fetch_per_run):
        raise DispatchError(
            "INVALID_ARGS",
            f"limit must be in 1..{cfg.max_fetch_per_run}",
        )
    try:
        file_types = sorted(lab_fetch.parse_file_types(file_types_csv))
    except lab_fetch.FetchConfigError as exc:
        raise DispatchError("INVALID_ARGS", str(exc)) from exc
    if len(file_types) > HARD_MAX_FILE_TYPES_PER_CALL:
        raise DispatchError(
            "INVALID_ARGS",
            f"at most {HARD_MAX_FILE_TYPES_PER_CALL} file types allowed per fetch",
        )

    try:
        cfg.corpora_dir.mkdir(parents=True, exist_ok=True)
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DispatchError(
            "INTERNAL_ERROR", f"cannot prepare corpora/state dir: {exc}", exit_code=3
        ) from exc
    if _is_reparse_or_symlink(cfg.corpora_dir) or _is_reparse_or_symlink(cfg.state_dir):
        raise DispatchError("CONFIG_INVALID", "corpora_dir/state_dir must not be symlinks")
    if _is_reparse_or_symlink(cfg.benign_dir) or not cfg.benign_dir.is_dir():
        raise DispatchError("CONFIG_INVALID", "frozen benign_dir missing or invalid")

    target_corpus_dir = _confine_child(cfg.corpora_dir, corpus_id)
    if os.path.lexists(str(target_corpus_dir)):
        raise DispatchError("CORPUS_EXISTS", f"immutable corpus already exists: {corpus_id}")

    used_today, remaining_today = _reserve_daily_fetch_quota(
        cfg.state_dir,
        corpus_id=corpus_id,
        requested_limit=limit,
        max_per_day=cfg.max_fetch_per_day,
    )

    result_json_path = cfg.state_dir / f".fetch_result_{corpus_id}_{uuid.uuid4().hex[:8]}.json"
    cmd = [
        *cfg.fetch_cmd,
        "--corpus-id",
        corpus_id,
        "--file-types",
        ",".join(file_types),
        "--limit",
        str(limit),
        "--target-dir",
        str(target_corpus_dir),
        "--benign-dir",
        str(cfg.benign_dir),
        "--result-json",
        str(result_json_path),
    ]
    try:
        try:
            res = subprocess.run(
                cmd,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=cfg.fetch_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise DispatchError("FETCH_TIMEOUT", "lab-fetch timed out", exit_code=3) from exc
        except OSError as exc:
            raise DispatchError(
                "FETCH_FAILED", f"failed to invoke fetch helper: {type(exc).__name__}", exit_code=3
            ) from exc

        if res.returncode != 0:
            raise DispatchError("FETCH_FAILED", f"lab-fetch exited with {res.returncode}", exit_code=3)

        if (
            not os.path.lexists(str(result_json_path))
            or _is_reparse_or_symlink(result_json_path)
            or not result_json_path.is_file()
        ):
            raise DispatchError("FETCH_FAILED", "lab-fetch did not write result JSON", exit_code=3)

        try:
            raw_res = json.loads(result_json_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise DispatchError(
                "FETCH_FAILED", f"invalid lab-fetch result JSON: {exc}", exit_code=3
            ) from exc
        if not isinstance(raw_res, dict):
            raise DispatchError("FETCH_FAILED", "lab-fetch result must be a JSON object", exit_code=3)

        # Strictly extract ONLY integer counters and verified manifest_sha256 (drop any free text).
        counters: dict[str, int] = {}
        for key in ("downloaded", "accepted_malicious", "accepted_benign", "rejected_total"):
            val = raw_res.get(key)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise DispatchError(
                    "FETCH_FAILED", f"invalid counter '{key}' in fetch result", exit_code=3
                )
            counters[key] = val
        for opt_key in ("skipped_not_zip", "skipped_oversize", "skipped_truncated"):
            opt_val = raw_res.get(opt_key, 0)
            if isinstance(opt_val, bool) or not isinstance(opt_val, int) or opt_val < 0:
                raise DispatchError(
                    "FETCH_FAILED", f"invalid counter '{opt_key}' in fetch result", exit_code=3
                )
            counters[opt_key] = opt_val

        manifest_sha = str(raw_res.get("manifest_sha256") or "").strip().lower()
        if not _SHA256_RE.fullmatch(manifest_sha):
            raise DispatchError("FETCH_FAILED", "invalid manifest_sha256 in fetch result", exit_code=3)

        manifest_path = target_corpus_dir / "input_ro" / "manifest.json"
        if _is_reparse_or_symlink(manifest_path) or not manifest_path.is_file():
            raise DispatchError(
                "FETCH_FAILED", "fetched corpus missing input_ro/manifest.json", exit_code=3
            )
        try:
            actual_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        except OSError as exc:
            raise DispatchError(
                "FETCH_FAILED", f"cannot read fetched manifest.json: {exc}", exit_code=3
            ) from exc
        if actual_sha != manifest_sha:
            raise DispatchError(
                "FETCH_FAILED", "manifest_sha256 mismatch on fetched corpus", exit_code=3
            )

        return {
            "schema": SCHEMA_FETCH_OK,
            "status": "ok",
            "command": "fetch",
            "corpus_id": corpus_id,
            "file_types": file_types,
            "requested_limit": limit,
            "downloaded": counters["downloaded"],
            "partial": counters["downloaded"] < limit,
            "skipped_not_zip": counters["skipped_not_zip"],
            "skipped_oversize": counters["skipped_oversize"],
            "skipped_truncated": counters["skipped_truncated"],
            "accepted_malicious": counters["accepted_malicious"],
            "accepted_benign": counters["accepted_benign"],
            "rejected_total": counters["rejected_total"],
            "manifest_sha256": manifest_sha,
            "daily_quota_used": used_today,
            "daily_quota_limit": cfg.max_fetch_per_day,
            "daily_quota_remaining": remaining_today,
        }
    finally:
        result_json_path.unlink(missing_ok=True)


def dispatch_command(
    raw_command: str,
    cfg: DispatchConfig,
    *,
    stdin_stream: BinaryIO | None = None,
) -> dict[str, Any]:
    """Parse and execute exactly one allowlisted SSH Forced-Command."""
    if not isinstance(raw_command, str) or not raw_command.strip():
        raise DispatchError("INVALID_COMMAND", "empty command")
    if len(raw_command) > HARD_MAX_COMMAND_CHARS:
        raise DispatchError("INVALID_COMMAND", "command exceeds maximum length")
    if any(ch in raw_command for ch in ("\x00", "\r", "\n")):
        raise DispatchError("INVALID_COMMAND", "control characters rejected in command")
    try:
        tokens = shlex.split(raw_command, posix=True)
    except ValueError as exc:
        raise DispatchError("INVALID_COMMAND", f"malformed command syntax: {exc}") from exc
    if not tokens or len(tokens) > 10:
        raise DispatchError("INVALID_COMMAND", "invalid command token count")

    subcmd = tokens[0]
    if subcmd == "upload-bundle":
        if len(tokens) != 2:
            raise DispatchError("INVALID_ARGS", "usage: upload-bundle <40-hex-build-sha>")
        stream = stdin_stream if stdin_stream is not None else io.BytesIO(b"")
        return handle_upload_bundle(cfg, tokens[1], stdin_stream=stream)
    if subcmd == "run":
        if len(tokens) != 4:
            raise DispatchError(
                "INVALID_ARGS",
                "usage: run <frozen-corpus-id> <static_only|with_av> <40-hex-build-sha>",
            )
        return handle_run(cfg, tokens[1], tokens[2], tokens[3])
    if subcmd == "fetch":
        if len(tokens) != 4:
            raise DispatchError(
                "INVALID_ARGS",
                "usage: fetch <corpus-id> <file-types-csv> <limit>",
            )
        return handle_fetch(cfg, tokens[1], tokens[2], tokens[3])

    raise DispatchError("INVALID_COMMAND", "unknown command")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="SSH Forced-Command dispatcher for AI-driven Malaz lab runs."
    )
    ap.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="Path to root-owned ai_dispatch.json config file",
    )
    ap.add_argument(
        "--command",
        type=str,
        default=None,
        help="Explicit command override (default: SSH_ORIGINAL_COMMAND env var)",
    )
    return ap.parse_args(argv)


def main(
    argv: list[str] | None = None,
    *,
    stdin_stream: BinaryIO | None = None,
) -> int:
    args = _parse_args(argv)
    raw_cmd = (
        args.command
        if args.command is not None
        else os.environ.get("SSH_ORIGINAL_COMMAND", "")
    )
    stream = stdin_stream if stdin_stream is not None else sys.stdin.buffer
    try:
        cfg = load_config(args.config)
        result = dispatch_command(raw_cmd, cfg, stdin_stream=stream)
    except DispatchError as exc:
        err_payload = {
            "schema": SCHEMA_DISPATCH_ERR,
            "status": "error",
            "error_code": exc.error_code,
        }
        print(json.dumps(err_payload, ensure_ascii=True, indent=2))
        return exc.exit_code

    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
