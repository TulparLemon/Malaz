"""Proxmox VE 9.2.2 controller orchestrator for the Malaz AI Malware Lab.

Implements Spec 018 §3.4 (PR 1):
- Exclusive per-VM lock (``fcntl.flock`` on POSIX) + unique ``run_id`` binding.
- Builds a read-only Run-ISO (``xorriso -as mkisofs -iso-level 3 -J -joliet-long`` so
  Windows 11 preserves 68-75 char ``<sha256>.<ext>`` filenames without Joliet
  64-char truncation; no symlink following).
- Streams ISO upload in 64-KiB chunks via stdlib ``http.client.HTTPSConnection``
  (constant ~1 MiB RAM on the controller VM) after verifying free space on
  ``lab-iso``.
- Enforces strict TLS verification against ``--pve-ca-cert`` and verifies
  ``status == "stopped" and exitstatus == "OK"`` on every Proxmox UPID task.
- Runs unprivileged guest task ``MalazLabRun`` via QGA ``agent/exec``, checks
  ``agent/exec-status`` + task status for fast-fail, terminates all
  ``labrunner`` processes via ``taskkill`` BEFORE fetching outputs, then pulls
  only the 3 compact allowlisted files (``DONE.json``, ``guard.json``,
  ``results.csv``; ``eval.json`` optional via ``--fetch-eval-json``) using PVE
  9.2.2 ``agent/file-read?decode=0`` (lossless ASCII base64, zero Perl UTF-8
  corruption) with ``truncated`` fail-closed check, SHA-256 verification
  against ``DONE.json.output_sha256``, and double-read byte-equality check on
  ``DONE.json``.
- Guarantees ``stop`` + ``clean-baseline`` rollback + Run-ISO deletion in
  ``finally`` (including on timeout, HTTP errors, and ``SIGTERM``/``SIGHUP``).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

fcntl: Any
try:
    import fcntl as _fcntl

    fcntl = _fcntl
except ImportError:  # pragma: no cover - Windows test host
    fcntl = None

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_CSV_HEADER = (
    "Gruppe,Datei,Typ,Urteil,Score,Top-Findings,Ungeprueft,Datei_ID"
)
MAX_QGA_FILE_BYTES = 16 * 1024 * 1024
MAX_SAMPLES_HARD_CAP = 2000
UPLOAD_CHUNK_BYTES = 65536
SIG_STALE_DAYS = 14
_VALID_ENGINE_PROFILES = frozenset({"static_only", "with_av", "full_offline"})
_AV_ENGINE_PROFILES = frozenset({"with_av", "full_offline"})
_VALID_AV_ENGINES = frozenset(
    {"disabled", "defender", "clamav", "defender+clamav", "none", "unknown"}
)
_SEVENZ_NAMES = frozenset({"7z.exe", "7z.dll", "7za.exe", "7zr.exe"})
XORRISO_TIMEOUT = 600
POSTPROCESS_TIMEOUT = 120

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TOKEN_RE = re.compile(
    r"^(?:PVEAPIToken=)?([A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+=[A-Za-z0-9._-]+)$"
)
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Timing defaults (overridable in unit tests for sub-second Mock-PVE runs).
UPID_POLL_INTERVAL = 1.0
QGA_PING_INTERVAL = 3.0
QGA_PING_TIMEOUT = 180.0
DONE_POLL_INTERVAL = 5.0
TASK_STATUS_POLL_EVERY = 3
EXEC_STATUS_TIMEOUT = 30.0
HTTP_REQUEST_TIMEOUT = 30.0
HTTP_UPLOAD_TIMEOUT = 600.0


class PreflightError(ValueError):
    """Configuration, path, manifest, or pre-flight failure (Exit 2)."""


class IntegrityError(RuntimeError):
    """Output/guard/transport/rollback security violation (Exit 4)."""


class ProxmoxApiError(RuntimeError):
    """Proxmox REST API HTTP or task failure."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _is_within_repo(path: Path) -> bool:
    real_target = Path(os.path.realpath(path))
    real_root = Path(os.path.realpath(ROOT))
    try:
        real_target.relative_to(real_root)
        return True
    except ValueError:
        return False


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = Path(os.path.realpath(a))
    rb = Path(os.path.realpath(b))
    for x, y in ((ra, rb), (rb, ra)):
        try:
            x.relative_to(y)
            return True
        except ValueError:
            pass
    return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(UPLOAD_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_sha256_sidecar(path: Path, expected_name: str) -> str:
    if not path.is_file():
        raise PreflightError(f"missing checksum file: {path}")
    first_line = path.read_text(encoding="utf-8").splitlines()
    if not first_line:
        raise PreflightError(f"empty checksum file: {path}")
    parts = first_line[0].strip().split()
    if len(parts) < 2 or not _SHA256_RE.fullmatch(parts[0].lower()):
        raise PreflightError(f"malformed checksum file: {path}")
    if parts[1].lstrip("*") != expected_name:
        raise PreflightError(
            f"checksum file {path} targets {parts[1]!r}, expected {expected_name!r}"
        )
    return parts[0].lower()


def _load_pve_token(token_file: Path) -> str:
    if token_file.is_symlink() or not token_file.is_file():
        raise PreflightError(f"PVE token file missing or symlink: {token_file}")
    if os.name == "posix":
        mode = token_file.stat().st_mode & 0o777
        if (mode & 0o077) != 0:
            raise PreflightError(
                f"PVE token file must not be group/world-accessible (mode {oct(mode)}): {token_file}"
            )
    raw = token_file.read_text(encoding="utf-8").strip()
    if not raw or "\n" in raw or "\r" in raw:
        raise PreflightError("PVE token file must contain a single non-empty line")
    match = _TOKEN_RE.fullmatch(raw)
    if not match:
        raise PreflightError(
            "PVE token format invalid (expected PVEAPIToken=user@realm!id=secret)"
        )
    return f"PVEAPIToken={match.group(1)}"


def _assert_no_symlinks(directory: Path) -> None:
    if directory.is_symlink():
        raise PreflightError(f"symlink directory rejected: {directory}")
    for root_str, dirs, files in os.walk(directory, followlinks=False):
        root_p = Path(root_str)
        for name in dirs + files:
            p = root_p / name
            if p.is_symlink():
                raise PreflightError(f"symlink rejected inside {directory}: {p}")


def build_run_iso(stage_dir: Path, iso_path: Path) -> None:
    """Build a read-only ISO-9660 Level 3 + Joliet-long Run-ISO using ``xorriso``.

    Kept as a module-level function so Windows unit tests (T4) can monkeypatch
    it cleanly without requiring ``xorriso`` on the Windows host.
    """
    _assert_no_symlinks(stage_dir)
    xorriso = shutil.which("xorriso")
    if not xorriso:
        raise PreflightError("xorriso not found in PATH (install package 'xorriso')")
    # xorriso 1.5.x mkisofs emulation does not accept -udf and treats '--' as
    # end-of-emulation; resolve stage_dir so it is always an absolute path
    # (never starting with '-'). ISO-9660 Level 3 + Joliet-long preserves up to
    # 103 UTF-16 characters on Windows 11 (covering 75-char <sha256>.<ext> names).
    resolved_stage = stage_dir.resolve(strict=True)
    cmd = [
        xorriso,
        "-as",
        "mkisofs",
        "-iso-level",
        "3",
        "-J",
        "-joliet-long",
        "-V",
        "MALAZLAB",
        "-o",
        str(iso_path),
        str(resolved_stage),
    ]
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=XORRISO_TIMEOUT
        )
    except subprocess.TimeoutExpired as exc:
        raise PreflightError(f"xorriso timed out after {XORRISO_TIMEOUT}s") from exc
    if res.returncode != 0 or not iso_path.is_file():
        raise PreflightError(
            f"xorriso failed (rc={res.returncode}): {res.stderr.strip()[:300]}"
        )


def _default_lock_path(vmid: int) -> Path:
    if os.name == "posix":
        run_dir = Path("/run/malaz-lab")
        if run_dir.is_dir() and os.access(run_dir, os.W_OK):
            return run_dir / f"vm-{vmid}.lock"
        return Path.home() / ".cache" / "malaz-lab" / f"vm-{vmid}.lock"
    return Path(tempfile.gettempdir()) / f"malaz_lab_vm_{vmid}.lock"


@contextlib.contextmanager
def _vm_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        raise PreflightError(f"failed to open VM lock {lock_path}: {exc}") from exc
    fh = os.fdopen(fd, "a+", encoding="utf-8")
    try:
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise PreflightError(
                    f"another lab run already holds VM lock {lock_path}"
                ) from exc
        yield
    finally:
        if fcntl is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        fh.close()


def _validate_preflight(args: argparse.Namespace) -> dict[str, Any]:
    if args.engine_profile not in _VALID_ENGINE_PROFILES:
        raise PreflightError(f"unsupported engine_profile: {args.engine_profile!r}")
    if not (1 <= args.max_samples_per_run <= MAX_SAMPLES_HARD_CAP):
        raise PreflightError(
            f"--max-samples-per-run must be in 1..{MAX_SAMPLES_HARD_CAP}"
        )
    if args.timeout_minutes < 1 or args.timeout_minutes > 180:
        raise PreflightError("--timeout-minutes must be in 1..180")
    for label, val in (
        ("--pve-node", args.pve_node),
        ("--snapshot", args.snapshot),
        ("--iso-storage", args.iso_storage),
        ("--cdrom-device", args.cdrom_device),
    ):
        if not _SAFE_SLUG_RE.fullmatch(val):
            raise PreflightError(f"invalid {label}: {val!r}")

    for label, p in (
        ("--staging-dir", args.staging_dir),
        ("--output-dir", args.output_dir),
        ("--malaz-bundle-dir", args.malaz_bundle_dir),
    ):
        if p.is_symlink() or not p.is_dir():
            raise PreflightError(
                f"{label} must be an existing non-symlink directory: {p}"
            )

    if _is_within_repo(args.staging_dir):
        raise PreflightError(
            f"--staging-dir must lie outside repo ROOT: {args.staging_dir}"
        )
    if _is_within_repo(args.output_dir):
        raise PreflightError(
            f"--output-dir must lie outside repo ROOT: {args.output_dir}"
        )
    if _paths_overlap(args.staging_dir, args.output_dir):
        raise PreflightError("--staging-dir and --output-dir must not overlap")
    if any(args.output_dir.iterdir()):
        raise PreflightError(
            f"--output-dir must be empty before run: {args.output_dir}"
        )

    input_ro = args.staging_dir / "input_ro"
    if input_ro.is_symlink() or not input_ro.is_dir():
        raise PreflightError(f"missing input_ro directory in staging_dir: {input_ro}")
    _assert_no_symlinks(input_ro)

    manifest_path = input_ro / "manifest.json"
    summary_path = input_ro / "ingest_summary.json"
    if not manifest_path.is_file() or not summary_path.is_file():
        raise PreflightError("manifest.json or ingest_summary.json missing in input_ro")

    expected_manifest_sha = _parse_sha256_sidecar(
        input_ro / "manifest.sha256", "manifest.json"
    )
    actual_manifest_sha = _sha256_file(manifest_path)
    if actual_manifest_sha != expected_manifest_sha:
        raise PreflightError("manifest.json SHA-256 mismatch against manifest.sha256")

    expected_summary_sha = _parse_sha256_sidecar(
        input_ro / "ingest_summary.sha256", "ingest_summary.json"
    )
    actual_summary_sha = _sha256_file(summary_path)
    if actual_summary_sha != expected_summary_sha:
        raise PreflightError(
            "ingest_summary.json SHA-256 mismatch against ingest_summary.sha256"
        )

    ingest_summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if str(ingest_summary.get("manifest_sha256", "")).lower() != actual_manifest_sha:
        raise PreflightError(
            "ingest_summary.json manifest_sha256 does not match manifest.json"
        )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("files")
    if not isinstance(entries, list) or len(entries) == 0:
        raise PreflightError("manifest.json contains no entries")
    if len(entries) > args.max_samples_per_run:
        raise PreflightError(
            f"manifest has {len(entries)} entries, exceeding "
            f"--max-samples-per-run={args.max_samples_per_run}"
        )

    _assert_no_symlinks(args.malaz_bundle_dir)
    malaz_exe = args.malaz_bundle_dir / "Malaz.exe"
    if not malaz_exe.is_file():
        raise PreflightError(f"Malaz.exe missing in --malaz-bundle-dir: {malaz_exe}")
    sevenz_source = args.sevenz_dir
    if sevenz_source is not None:
        if sevenz_source.is_symlink() or not sevenz_source.is_dir():
            raise PreflightError(f"--sevenz-dir must be an existing directory: {sevenz_source}")
        _assert_no_symlinks(sevenz_source)
        for entry in args.malaz_bundle_dir.rglob("*"):
            if entry.name.lower() in _SEVENZ_NAMES:
                raise PreflightError(
                    f"untrusted {entry.name} rejected in --malaz-bundle-dir "
                    "when --sevenz-dir is set"
                )
        has_7z = (
            (sevenz_source / "7z.exe").is_file()
            and (sevenz_source / "7z.dll").is_file()
        ) or (sevenz_source / "7za.exe").is_file()
        if not has_7z:
            raise PreflightError("7z.exe+7z.dll or 7za.exe missing in --sevenz-dir")
    else:
        has_7z = (
            (args.malaz_bundle_dir / "7z.exe").is_file()
            and (args.malaz_bundle_dir / "7z.dll").is_file()
        ) or (args.malaz_bundle_dir / "7za.exe").is_file()
        if not has_7z:
            raise PreflightError(
                "7z.exe+7z.dll or 7za.exe missing in --malaz-bundle-dir (or pass --sevenz-dir)"
            )

    scripts_dir = args.scripts_dir
    for req_script in ("sandbox_inner.ps1", "lab_guard.ps1"):
        sp = scripts_dir / req_script
        if sp.is_symlink() or not sp.is_file():
            raise PreflightError(f"required guest script missing or symlink: {sp}")

    pw = "infected"
    if args.password_file is not None:
        if args.password_file.is_symlink() or not args.password_file.is_file():
            raise PreflightError(f"password file missing: {args.password_file}")
        pw = args.password_file.read_text(encoding="utf-8").strip("\r\n")
        if not pw:
            raise PreflightError("password file is empty")

    token_header = ""
    if not args.preflight_only:
        if not args.pve_host or not args.pve_host.strip():
            raise PreflightError("--pve-host is required unless --preflight-only is set")
        if args.pve_token_file is None or args.pve_ca_cert is None:
            raise PreflightError(
                "--pve-token-file and --pve-ca-cert are required unless "
                "--preflight-only is set"
            )
        if args.pve_ca_cert.is_symlink() or not args.pve_ca_cert.is_file():
            raise PreflightError(f"CA certificate missing: {args.pve_ca_cert}")
        token_header = _load_pve_token(args.pve_token_file)

    return {
        "input_ro": input_ro,
        "manifest_path": manifest_path,
        "manifest_sha256": actual_manifest_sha,
        "ingest_summary": ingest_summary,
        "malaz_exe_sha256": _sha256_file(malaz_exe),
        "zip_password": pw,
        "token_header": token_header,
        "sample_count": len(entries),
    }


def _is_posix() -> bool:
    return os.name == "posix"


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0) or 0
        if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400):
            return True
    except OSError:
        return True
    return False


def _copy_regular_file_nofollow(src_f: Path, dst_f: Path) -> None:
    """Copy a single regular file without following symlinks (closes CWE-367 copyfile+chmod TOCTOU)."""
    if _is_symlink_or_reparse(src_f):
        raise PreflightError(
            f"symlink/reparse point rejected while staging ISO tree: {src_f}"
        )
    st_l = os.lstat(src_f)
    if not stat.S_ISREG(st_l.st_mode):
        raise PreflightError(
            f"non-regular file rejected while staging ISO tree: {src_f}"
        )
    sflags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        sfd = os.open(str(src_f), sflags)
    except OSError as exc:
        raise PreflightError(
            f"symlink/unreadable file rejected while staging ISO tree: {src_f}: {exc}"
        ) from exc
    dfd = -1
    try:
        st_f = os.fstat(sfd)
        if not stat.S_ISREG(st_f.st_mode):
            raise PreflightError(
                f"non-regular file rejected while staging ISO tree: {src_f}"
            )
        dflags = (
            os.O_CREAT
            | os.O_EXCL
            | os.O_WRONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
        )
        try:
            dfd = os.open(str(dst_f), dflags, 0o600)
        except OSError as exc:
            raise PreflightError(
                f"cannot safely create staged file {dst_f}: {exc}"
            ) from exc
        with os.fdopen(sfd, "rb") as sfh:
            sfd = -1
            with os.fdopen(dfd, "wb") as dfh:
                dfd = -1
                shutil.copyfileobj(sfh, dfh, length=65536)
                if _is_posix():
                    fchmod = getattr(os, "fchmod", None)
                    if fchmod is not None:
                        fchmod(dfh.fileno(), 0o600)
                    else:
                        os.chmod(dst_f, 0o600)
    finally:
        if dfd >= 0:
            os.close(dfd)
        if sfd >= 0:
            os.close(sfd)


def _copy_tree_writable(
    src: Path,
    dst: Path,
    *,
    reject_names: frozenset[str] = frozenset(),
) -> None:
    """Copy a directory tree with owner-writable modes (never copystat 0o550/0o440 or follow symlinks)."""
    if _is_symlink_or_reparse(src):
        raise PreflightError(f"symlink/reparse point rejected while staging ISO tree: {src}")
    if not src.is_dir():
        raise PreflightError(f"ISO staging source is not a directory: {src}")

    def _on_walk_error(exc: OSError) -> None:
        raise PreflightError(f"unreadable directory while staging ISO tree: {exc}") from exc

    os.makedirs(dst, exist_ok=True)
    if _is_posix():
        os.chmod(dst, 0o700)
    for root_str, dirs, files in os.walk(
        src, topdown=True, followlinks=False, onerror=_on_walk_error
    ):
        root_p = Path(root_str)
        rel = root_p.relative_to(src)
        target_root = dst / rel
        os.makedirs(target_root, exist_ok=True)
        if _is_posix():
            os.chmod(target_root, 0o700)
        for dname in dirs:
            src_d = root_p / dname
            if reject_names and dname.lower() in reject_names:
                raise PreflightError(
                    f"untrusted {dname} rejected while staging ISO tree: {src_d}"
                )
            if _is_symlink_or_reparse(src_d):
                raise PreflightError(
                    f"symlink/reparse point rejected while staging ISO tree: {src_d}"
                )
            dst_d = target_root / dname
            os.makedirs(dst_d, exist_ok=True)
            if _is_posix():
                os.chmod(dst_d, 0o700)
        for fname in files:
            src_f = root_p / fname
            if reject_names and fname.lower() in reject_names:
                raise PreflightError(
                    f"untrusted {fname} rejected while staging ISO tree: {src_f}"
                )
            _copy_regular_file_nofollow(src_f, target_root / fname)


def _stage_iso_tree(
    stage_dir: Path,
    *,
    input_ro: Path,
    malaz_bundle_dir: Path,
    scripts_dir: Path,
    engine_profile: str,
    manifest_sha256: str,
    zip_password: str,
    run_id: str,
    sevenz_dir: Path | None = None,
) -> None:
    dst_in = stage_dir / "input_ro"
    dst_malaz = stage_dir / "malaz"
    _copy_tree_writable(input_ro, dst_in)
    _copy_tree_writable(
        malaz_bundle_dir,
        dst_malaz,
        reject_names=_SEVENZ_NAMES if sevenz_dir is not None else frozenset(),
    )
    if sevenz_dir is not None:
        for name in ("7z.exe", "7z.dll", "7za.exe"):
            src_file = sevenz_dir / name
            if os.path.lexists(str(src_file)):
                if _is_symlink_or_reparse(src_file):
                    raise PreflightError(f"symlink/reparse point rejected in sevenz_dir: {src_file}")
                if src_file.is_file():
                    _copy_regular_file_nofollow(src_file, dst_malaz / name)

    for script_name in ("sandbox_inner.ps1", "lab_guard.ps1"):
        src_script = scripts_dir / script_name
        if _is_symlink_or_reparse(src_script):
            raise PreflightError(f"symlink/reparse point rejected in scripts_dir: {src_script}")
        _copy_regular_file_nofollow(src_script, dst_in / script_name)

    cfg = {
        "schema_version": 1,
        "guest_mode": "proxmox",
        "engine_profile": engine_profile,
        "no_remediate": engine_profile in _AV_ENGINE_PROFILES,
        "run_id": run_id,
        "manifest_sha256": manifest_sha256,
        "zip_password": zip_password,
        "auto_shutdown": False,
    }
    cfg_path = dst_in / "sandbox_cfg.json"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    if _is_posix():
        os.chmod(cfg_path, 0o600)


class ProxmoxClient:
    """Minimal, strictly TLS-verified Proxmox VE 9.2.2 REST API client (stdlib only)."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        node: str,
        token_header: str,
        ca_cert: Path,
    ) -> None:
        self.host = host
        self.port = port
        self.node = node
        self.token_header = token_header
        self.ssl_ctx = ssl.create_default_context(cafile=str(ca_cert))
        self.ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def _connect(self, timeout: float) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(
            self.host,
            self.port,
            timeout=timeout,
            context=self.ssl_ctx,
        )

    def request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        form_body: dict[str, str] | None = None,
        timeout: float = HTTP_REQUEST_TIMEOUT,
    ) -> Any:
        headers = {"Authorization": self.token_header}
        body: bytes | None = None
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        elif form_body is not None:
            body = urllib.parse.urlencode(form_body).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            headers["Content-Length"] = str(len(body))

        conn = self._connect(timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_QGA_FILE_BYTES * 2 + 1)
            if len(raw) > MAX_QGA_FILE_BYTES * 2:
                raise IntegrityError(f"{method} {path} response exceeded 32 MiB cap")
        except (OSError, http.client.HTTPException) as exc:
            raise ProxmoxApiError(f"{method} {path} failed: {exc}") from exc
        finally:
            conn.close()

        if resp.status < 200 or resp.status >= 300:
            snippet = raw.decode("utf-8", errors="replace")[:240]
            raise ProxmoxApiError(
                f"{method} {path} -> HTTP {resp.status}: {snippet}",
                status_code=resp.status,
            )
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProxmoxApiError(
                f"{method} {path} returned invalid JSON: {exc}"
            ) from exc
        if not isinstance(doc, dict) or "data" not in doc:
            raise ProxmoxApiError(f"{method} {path} missing 'data' envelope")
        return doc["data"]

    def wait_upid(self, upid: str, *, timeout: float = 300.0) -> None:
        encoded = urllib.parse.quote(upid, safe="")
        path = f"/api2/json/nodes/{self.node}/tasks/{encoded}/status"
        deadline = time.monotonic() + timeout
        while True:
            data = self.request_json("GET", path)
            if isinstance(data, dict) and data.get("status") == "stopped":
                exitstatus = str(data.get("exitstatus") or "")
                if exitstatus != "OK":
                    raise ProxmoxApiError(
                        f"UPID {upid} finished with exitstatus={exitstatus!r}"
                    )
                return
            if time.monotonic() >= deadline:
                raise ProxmoxApiError(f"UPID {upid} timed out after {timeout:.0f}s")
            time.sleep(UPID_POLL_INTERVAL)

    def storage_available_bytes(self, storage: str) -> int:
        data = self.request_json(
            "GET", f"/api2/json/nodes/{self.node}/storage/{storage}/status"
        )
        if not isinstance(data, dict) or "avail" not in data:
            raise ProxmoxApiError(f"storage {storage} status missing 'avail'")
        return int(data["avail"])

    def list_isos(self, storage: str) -> list[dict[str, Any]]:
        data = self.request_json(
            "GET",
            f"/api2/json/nodes/{self.node}/storage/{storage}/content?content=iso",
        )
        return (
            [item for item in data if isinstance(item, dict)]
            if isinstance(data, list)
            else []
        )

    def delete_iso(self, storage: str, filename: str) -> None:
        volid = f"{storage}:iso/{filename}"
        encoded = urllib.parse.quote(volid, safe="")
        res = self.request_json(
            "DELETE",
            f"/api2/json/nodes/{self.node}/storage/{storage}/content/{encoded}",
        )
        if isinstance(res, str) and res.startswith("UPID:"):
            self.wait_upid(res, timeout=120.0)

    def cleanup_orphan_isos(self, storage: str) -> int:
        removed = 0
        for item in self.list_isos(storage):
            volid = str(item.get("volid") or "")
            prefix = f"{storage}:iso/malaz_run_"
            if volid.startswith(prefix) and volid.endswith(".iso"):
                fname = volid.split("/", 1)[1]
                self.delete_iso(storage, fname)
                removed += 1
        return removed

    def upload_iso_streamed(self, storage: str, iso_path: Path, filename: str) -> None:
        """Stream multipart/form-data ISO upload in 64-KiB chunks (constant RAM)."""
        iso_size = iso_path.stat().st_size
        avail = self.storage_available_bytes(storage)
        if avail < iso_size * 2:
            raise PreflightError(
                f"insufficient free space on storage {storage!r}: "
                f"avail={avail} bytes < required={iso_size * 2} bytes"
            )

        boundary = f"----MalazLabBoundary{uuid.uuid4().hex}"
        part_content = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="content"\r\n\r\n'
            f"iso\r\n"
        ).encode()
        part_file_hdr = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="filename"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        closing = f"\r\n--{boundary}--\r\n".encode()
        total_len = len(part_content) + len(part_file_hdr) + iso_size + len(closing)

        path = f"/api2/json/nodes/{self.node}/storage/{storage}/upload"
        conn = self._connect(HTTP_UPLOAD_TIMEOUT)
        try:
            conn.putrequest("POST", path)
            conn.putheader("Authorization", self.token_header)
            conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            conn.putheader("Content-Length", str(total_len))
            conn.endheaders()
            conn.send(part_content)
            conn.send(part_file_hdr)
            with iso_path.open("rb") as fh:
                while True:
                    chunk = fh.read(UPLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    conn.send(chunk)
            conn.send(closing)
            resp = conn.getresponse()
            raw = resp.read(1024 * 1024)
        except (OSError, http.client.HTTPException) as exc:
            raise ProxmoxApiError(f"ISO upload failed: {exc}") from exc
        finally:
            conn.close()

        if resp.status < 200 or resp.status >= 300:
            snippet = raw.decode("utf-8", errors="replace")[:240]
            raise ProxmoxApiError(
                f"ISO upload -> HTTP {resp.status}: {snippet}",
                status_code=resp.status,
            )
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProxmoxApiError(f"ISO upload returned invalid JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise ProxmoxApiError("ISO upload returned non-object JSON")
        upid = doc.get("data")
        if isinstance(upid, str) and upid.startswith("UPID:"):
            self.wait_upid(upid, timeout=HTTP_UPLOAD_TIMEOUT)

    def vm_status(self, vmid: int) -> str:
        data = self.request_json(
            "GET", f"/api2/json/nodes/{self.node}/qemu/{vmid}/status/current"
        )
        return str(data.get("status") or "") if isinstance(data, dict) else ""

    def vm_stop(self, vmid: int) -> None:
        if self.vm_status(vmid) == "stopped":
            return
        upid = self.request_json(
            "POST", f"/api2/json/nodes/{self.node}/qemu/{vmid}/status/stop"
        )
        if isinstance(upid, str) and upid.startswith("UPID:"):
            self.wait_upid(upid, timeout=120.0)

    def vm_rollback(self, vmid: int, snapshot: str) -> None:
        upid = self.request_json(
            "POST",
            f"/api2/json/nodes/{self.node}/qemu/{vmid}/snapshot/{snapshot}/rollback",
        )
        if isinstance(upid, str) and upid.startswith("UPID:"):
            self.wait_upid(upid, timeout=180.0)

    def vm_set_cdrom(
        self, vmid: int, cdrom_device: str, storage: str, filename: str
    ) -> None:
        self.request_json(
            "PUT",
            f"/api2/json/nodes/{self.node}/qemu/{vmid}/config",
            form_body={cdrom_device: f"{storage}:iso/{filename},media=cdrom"},
        )

    def vm_start(self, vmid: int) -> None:
        upid = self.request_json(
            "POST", f"/api2/json/nodes/{self.node}/qemu/{vmid}/status/start"
        )
        if isinstance(upid, str) and upid.startswith("UPID:"):
            self.wait_upid(upid, timeout=120.0)

    def wait_qga_ping(self, vmid: int, *, timeout: float = QGA_PING_TIMEOUT) -> None:
        path = f"/api2/json/nodes/{self.node}/qemu/{vmid}/agent/ping"
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.request_json("POST", path)
                return
            except ProxmoxApiError as exc:
                if time.monotonic() >= deadline:
                    raise ProxmoxApiError(
                        f"QGA agent/ping timed out after {timeout:.0f}s"
                    ) from exc
                time.sleep(QGA_PING_INTERVAL)

    def agent_exec_wait(
        self, vmid: int, command: list[str], *, timeout: float = EXEC_STATUS_TIMEOUT
    ) -> dict[str, Any]:
        exec_res = self.request_json(
            "POST",
            f"/api2/json/nodes/{self.node}/qemu/{vmid}/agent/exec",
            json_body={"command": command},
        )
        if not isinstance(exec_res, dict) or "pid" not in exec_res:
            raise ProxmoxApiError(
                f"agent/exec returned unexpected payload: {exec_res!r}"
            )
        pid = int(exec_res["pid"])
        status_path = (
            f"/api2/json/nodes/{self.node}/qemu/{vmid}/agent/exec-status?pid={pid}"
        )
        deadline = time.monotonic() + timeout
        transient_timeouts = 0
        while True:
            try:
                st = self.request_json("GET", status_path)
                transient_timeouts = 0
            except ProxmoxApiError as exc:
                # PVE QGA guest-exec-status has an internal 5s QMP timeout that can
                # transiently return HTTP 500 ("got timeout") right after VM boot I/O.
                if (
                    exc.status_code == 500
                    and "timeout" in str(exc).lower()
                    and transient_timeouts < 3
                    and time.monotonic() < deadline
                ):
                    transient_timeouts += 1
                    time.sleep(UPID_POLL_INTERVAL)
                    continue
                raise
            if isinstance(st, dict) and st.get("exited"):
                return st
            if time.monotonic() >= deadline:
                raise ProxmoxApiError(
                    f"agent/exec pid={pid} timed out after {timeout:.0f}s"
                )
            time.sleep(UPID_POLL_INTERVAL)

    def agent_file_read_bytes(self, vmid: int, guest_path: str) -> bytes:
        """Read a guest file losslessly via PVE 9.2.2 ``agent/file-read?decode=0``."""
        encoded_path = urllib.parse.quote(guest_path, safe="")
        url_path = (
            f"/api2/json/nodes/{self.node}/qemu/{vmid}/agent/file-read"
            f"?file={encoded_path}&decode=0"
        )
        data = None
        for attempt in range(4):
            try:
                data = self.request_json("GET", url_path)
                break
            except ProxmoxApiError as exc:
                if (
                    exc.status_code == 500
                    and "timeout" in str(exc).lower()
                    and attempt < 3
                ):
                    time.sleep(2.0)
                    continue
                raise
        if not isinstance(data, dict) or not isinstance(data.get("content"), str):
            raise IntegrityError(
                f"agent/file-read returned invalid envelope for {guest_path}"
            )
        if bool(data.get("truncated", 0)):
            raise IntegrityError(
                f"agent/file-read truncated (>16 MiB) for {guest_path}"
            )
        try:
            raw = base64.b64decode(data["content"].encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
            raise IntegrityError(
                f"agent/file-read decode=0 invalid base64 for {guest_path}: {exc}"
            ) from exc
        if len(raw) > MAX_QGA_FILE_BYTES:
            raise IntegrityError(
                f"agent/file-read exceeded 16 MiB cap for {guest_path}"
            )
        return raw


def _validate_text_bytes(raw: bytes, label: str) -> str:
    if b"\x00" in raw:
        raise IntegrityError(f"NUL byte detected in {label}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError(f"invalid UTF-8 in {label}: {exc}") from exc


def _date_is_stale(date_str: str, today_utc: dt.date) -> bool:
    if not date_str or not _DATE_RE.fullmatch(date_str):
        return True
    try:
        sig_date = dt.date.fromisoformat(date_str)
    except ValueError:
        return True
    return (today_utc - sig_date).days > SIG_STALE_DAYS


def _is_sig_stale(
    def_sig_date: str,
    clam_sig_date: str,
    *,
    engine_profile: str,
    av_engines: str,
    today_utc: dt.date,
) -> bool:
    if engine_profile not in _AV_ENGINE_PROFILES:
        return False
    engines = av_engines.strip().lower()
    if engines not in {"defender", "clamav", "defender+clamav"}:
        return True
    stale = False
    if "defender" in engines:
        stale = stale or _date_is_stale(def_sig_date, today_utc)
    if "clamav" in engines:
        stale = stale or _date_is_stale(clam_sig_date, today_utc)
    return stale


_ISOLATION_PREFLIGHT_KEYS = frozenset({"die", "yara_ext", "feeds"})
_EXTRAS_LOADED_KEYS = frozenset({"die", "yara_external", "yara_signature_base", "feeds"})


def _strict_isolation_preflight(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or set(raw.keys()) != _ISOLATION_PREFLIGHT_KEYS:
        return None
    die = raw.get("die")
    yara_ext = raw.get("yara_ext")
    feeds = raw.get("feeds")
    if (
        not isinstance(die, bool)
        or not isinstance(yara_ext, bool)
        or not isinstance(feeds, int)
        or isinstance(feeds, bool)
        or feeds < 0
    ):
        return None
    return {"die": die, "yara_ext": yara_ext, "feeds": feeds}


def _strict_extras_loaded(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or set(raw.keys()) != _EXTRAS_LOADED_KEYS:
        return None
    die = raw.get("die")
    yara_ext = raw.get("yara_external")
    yara_sig = raw.get("yara_signature_base")
    feeds = raw.get("feeds")
    if (
        not isinstance(die, bool)
        or not isinstance(yara_ext, bool)
        or not isinstance(yara_sig, bool)
        or not isinstance(feeds, int)
        or isinstance(feeds, bool)
        or feeds < 0
    ):
        return None
    return {
        "die": die,
        "yara_external": yara_ext,
        "yara_signature_base": yara_sig,
        "feeds": feeds,
    }


def _write_lab_meta(
    output_dir: Path,
    *,
    engine_profile: str,
    av_engines: str,
    manifest_sha256: str,
    ingest_summary: dict[str, Any],
    sandbox_status: str,
    build_sha: str,
    malaz_exe_sha256: str,
    done_obj: dict[str, Any],
) -> Path:
    today = dt.datetime.now(dt.UTC).date()
    def_sig_ver = str(done_obj.get("defender_sig_version") or "")
    def_sig_date = str(done_obj.get("defender_sig_date_utc") or "")
    clam_sig_ver = str(done_obj.get("clamav_sig_version") or "")
    clam_sig_date = str(done_obj.get("clamav_sig_date_utc") or "")
    meta = {
        "schema_version": 1,
        "run_date_utc": today.isoformat(),
        "engine_profile": engine_profile,
        "av_engines": av_engines,
        "dryrun": False,
        "manifest_sha256": manifest_sha256,
        "ingest_rejected": int(ingest_summary.get("rejected_total", 0)),
        "ingest_rejected_detail": dict(ingest_summary.get("rejected") or {}),
        "sandbox_status": sandbox_status,
        "disable_remediation": engine_profile in _AV_ENGINE_PROFILES,
        "build_sha": build_sha,
        "malaz_exe_sha256": malaz_exe_sha256,
        "defender_sig_version": def_sig_ver,
        "defender_sig_date_utc": def_sig_date,
        "clamav_sig_version": clam_sig_ver,
        "clamav_sig_date_utc": clam_sig_date,
        "av_signatures_stale": _is_sig_stale(
            def_sig_date,
            clam_sig_date,
            engine_profile=engine_profile,
            av_engines=av_engines,
            today_utc=today,
        ),
    }
    parsed_iso = _strict_isolation_preflight(done_obj.get("isolation_preflight"))
    if parsed_iso is not None:
        meta["isolation_preflight"] = parsed_iso
    parsed_extras = _strict_extras_loaded(done_obj.get("extras_loaded"))
    if parsed_extras is not None:
        meta["extras_loaded"] = parsed_extras
    meta_path = output_dir / "lab_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta_path


def _wait_for_done(
    client: ProxmoxClient,
    vmid: int,
    *,
    guest_out_dir: str,
    timeout_seconds: float,
) -> bytes:
    done_guest_path = f"{guest_out_dir}\\DONE.json"
    deadline = time.monotonic() + timeout_seconds
    poll_count = 0
    task_ready_since: float | None = None

    while True:
        try:
            return client.agent_file_read_bytes(vmid, done_guest_path)
        except ProxmoxApiError as exc:
            # Proxmox returns HTTP 500 when the file does not exist yet in the guest.
            if exc.status_code not in {500, 404}:
                raise

        poll_count += 1
        if poll_count % TASK_STATUS_POLL_EVERY == 0:
            try:
                qres = client.agent_exec_wait(
                    vmid,
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "(Get-ScheduledTask -TaskName 'MalazLabRun').State",
                    ],
                )
                state_tok = str(qres.get("out-data") or "").strip().lower()
                if state_tok == "running":
                    task_ready_since = None
                elif state_tok:
                    now = time.monotonic()
                    if task_ready_since is None:
                        task_ready_since = now
                    elif now - task_ready_since >= 10.0:
                        raise IntegrityError(
                            "MalazLabRun is no longer Running and DONE.json never appeared"
                        )
            except ProxmoxApiError:
                pass

        if time.monotonic() >= deadline:
            raise IntegrityError(
                f"guest run timed out after {timeout_seconds:.0f}s waiting for DONE.json"
            )
        time.sleep(DONE_POLL_INTERVAL)


def _fetch_and_validate_outputs(
    client: ProxmoxClient,
    vmid: int,
    *,
    guest_out_dir: str,
    expected_manifest_sha: str,
    expected_engine_profile: str,
    expected_run_id: str,
    fetch_eval_json: bool,
) -> tuple[int, dict[str, Any], dict[str, bytes]]:
    """Staged QGA output fetch & integrity validation (Spec 018 §3.4)."""
    # Terminate all unprivileged labrunner processes BEFORE reading outputs
    # to eliminate live-process TOCTOU races on C:\lab_out.
    try:
        client.agent_exec_wait(
            vmid,
            ["taskkill.exe", "/F", "/FI", "USERNAME eq labrunner"],
        )
    except ProxmoxApiError as exc:
        print(
            f"run_lab_proxmox [warn]: taskkill labrunner failed before output fetch: {exc}",
            file=sys.stderr,
        )

    done_raw = client.agent_file_read_bytes(vmid, f"{guest_out_dir}\\DONE.json")
    done_text = _validate_text_bytes(done_raw, "DONE.json")
    try:
        done_obj = json.loads(done_text)
    except json.JSONDecodeError as exc:
        raise IntegrityError(f"DONE.json invalid JSON: {exc}") from exc
    if not isinstance(done_obj, dict):
        raise IntegrityError("DONE.json is not a JSON object")

    if str(done_obj.get("run_id") or "") != expected_run_id:
        raise IntegrityError("DONE.json run_id mismatch")
    if str(done_obj.get("manifest_sha256") or "").lower() != expected_manifest_sha:
        raise IntegrityError("DONE.json manifest_sha256 mismatch")
    if str(done_obj.get("engine_profile") or "") != expected_engine_profile:
        raise IntegrityError("DONE.json engine_profile mismatch")

    out_hashes = done_obj.get("output_sha256")
    if not isinstance(out_hashes, dict):
        raise IntegrityError("DONE.json missing output_sha256 map")

    # Stage 2: guard.json is ALWAYS mandatory and must report ok == true.
    expected_guard_sha = str(out_hashes.get("guard.json") or "").lower()
    if not _SHA256_RE.fullmatch(expected_guard_sha):
        raise IntegrityError("DONE.json output_sha256 missing valid guard.json hash")
    guard_raw = client.agent_file_read_bytes(vmid, f"{guest_out_dir}\\guard.json")
    if hashlib.sha256(guard_raw).hexdigest() != expected_guard_sha:
        raise IntegrityError("guard.json SHA-256 mismatch against DONE.json")
    guard_text = _validate_text_bytes(guard_raw, "guard.json")
    try:
        guard_obj = json.loads(guard_text)
    except json.JSONDecodeError as exc:
        raise IntegrityError(f"guard.json invalid JSON: {exc}") from exc
    if not isinstance(guard_obj, dict) or guard_obj.get("ok") is not True:
        raise IntegrityError("guard.json.ok is not true (fail-closed)")

    status = str(done_obj.get("status") or "")
    if status == "guard_failed":
        raise IntegrityError("DONE.json reports guard_failed (fail-closed)")

    files: dict[str, bytes] = {"DONE.json": done_raw, "guard.json": guard_raw}

    if status in {"custody_failed", "eval_failed", "error"}:
        return 3, done_obj, files
    if status != "ok":
        raise IntegrityError(f"unexpected DONE.json status: {status!r}")

    # Enforce profile-specific isolation / offline-extras integrity fail-closed.
    if expected_engine_profile == "full_offline":
        if "isolation_preflight" in done_obj:
            raise IntegrityError(
                "unexpected isolation_preflight in full_offline DONE.json"
            )
        parsed_extras = _strict_extras_loaded(done_obj.get("extras_loaded"))
        if (
            parsed_extras is None
            or not parsed_extras["die"]
            or not parsed_extras["yara_external"]
            or not parsed_extras["yara_signature_base"]
            or parsed_extras["feeds"] != 3
        ):
            raise IntegrityError(
                "DONE.json extras_loaded missing, incomplete, or malformed for full_offline"
            )
    else:
        if "extras_loaded" in done_obj:
            raise IntegrityError(
                f"unexpected extras_loaded in {expected_engine_profile} DONE.json"
            )
        parsed_iso = _strict_isolation_preflight(done_obj.get("isolation_preflight"))
        if (
            parsed_iso is None
            or parsed_iso["die"]
            or parsed_iso["yara_ext"]
            or parsed_iso["feeds"] != 0
        ):
            raise IntegrityError(
                "DONE.json isolation_preflight missing, contaminated, or malformed (fail-closed)"
            )

    # Stage 3 (status == "ok"): fetch & verify results.csv (+ optional eval.json).
    expected_csv_sha = str(out_hashes.get("results.csv") or "").lower()
    if not _SHA256_RE.fullmatch(expected_csv_sha):
        raise IntegrityError("DONE.json output_sha256 missing valid results.csv hash")
    csv_raw = client.agent_file_read_bytes(vmid, f"{guest_out_dir}\\results.csv")
    if hashlib.sha256(csv_raw).hexdigest() != expected_csv_sha:
        raise IntegrityError("results.csv SHA-256 mismatch against DONE.json")
    csv_text = _validate_text_bytes(csv_raw, "results.csv")
    first_line = csv_text.lstrip("\ufeff").splitlines()[0] if csv_text.strip() else ""
    if first_line != EXPECTED_CSV_HEADER:
        raise IntegrityError(f"results.csv header mismatch: {first_line!r}")
    files["results.csv"] = csv_raw

    if fetch_eval_json:
        expected_eval_sha = str(out_hashes.get("eval.json") or "").lower()
        if not _SHA256_RE.fullmatch(expected_eval_sha):
            raise IntegrityError(
                "DONE.json output_sha256 missing valid eval.json hash"
            )
        eval_raw = client.agent_file_read_bytes(vmid, f"{guest_out_dir}\\eval.json")
        if hashlib.sha256(eval_raw).hexdigest() != expected_eval_sha:
            raise IntegrityError("eval.json SHA-256 mismatch against DONE.json")
        eval_text = _validate_text_bytes(eval_raw, "eval.json")
        try:
            json.loads(eval_text)
        except json.JSONDecodeError as exc:
            raise IntegrityError(f"eval.json invalid JSON: {exc}") from exc
        files["eval.json"] = eval_raw

    # Double-read DONE.json and assert byte-equality (guards against concurrent mutation).
    done_raw_2 = client.agent_file_read_bytes(vmid, f"{guest_out_dir}\\DONE.json")
    if done_raw_2 != done_raw:
        raise IntegrityError("DONE.json changed during output collection (TOCTOU)")

    return 0, done_obj, files


def _run_postprocessing(
    *,
    python_exe: str,
    scripts_dir: Path,
    manifest_path: Path,
    output_dir: Path,
) -> None:
    report_json = output_dir / "report.json"
    report_md = output_dir / "report.md"
    lab_meta = output_dir / "lab_meta.json"
    triage_out = output_dir / "ai_triage_dev.json"

    try:
        r1 = subprocess.run(
            [
                python_exe,
                "-I",
                "-B",
                str(scripts_dir / "realworld_report.py"),
                str(manifest_path),
                str(output_dir / "results.csv"),
                "--json",
                str(report_json),
                "--markdown",
                str(report_md),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=POSTPROCESS_TIMEOUT,
        )
    except subprocess.TimeoutExpired as exc:
        raise IntegrityError(
            f"realworld_report.py timed out after {POSTPROCESS_TIMEOUT}s"
        ) from exc
    if r1.returncode != 0:
        raise IntegrityError(
            f"realworld_report.py failed (rc={r1.returncode}): {r1.stderr.strip()[:240]}"
        )

    try:
        r2 = subprocess.run(
            [
                python_exe,
                "-I",
                "-B",
                str(scripts_dir / "lab_ai_export.py"),
                "--report",
                str(report_json),
                "--lab-meta",
                str(lab_meta),
                "--out",
                str(triage_out),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=POSTPROCESS_TIMEOUT,
        )
    except subprocess.TimeoutExpired as exc:
        raise IntegrityError(
            f"lab_ai_export.py timed out after {POSTPROCESS_TIMEOUT}s"
        ) from exc
    if r2.returncode != 0:
        raise IntegrityError(
            f"lab_ai_export.py failed (rc={r2.returncode}): {r2.stderr.strip()[:240]}"
        )


def run_proxmox_lab(args: argparse.Namespace) -> int:
    try:
        ctx = _validate_preflight(args)
    except (PreflightError, json.JSONDecodeError, OSError) as exc:
        print(f"run_lab_proxmox [preflight]: {exc}", file=sys.stderr)
        return 2

    run_id = uuid.uuid4().hex
    iso_filename = f"malaz_run_{run_id}.iso"

    if args.preflight_only:
        try:
            with tempfile.TemporaryDirectory(prefix="malaz_iso_preflight_") as tmp_str:
                tmp_dir = Path(tmp_str)
                stage_dir = tmp_dir / "stage"
                iso_path = tmp_dir / iso_filename
                _stage_iso_tree(
                    stage_dir,
                    input_ro=ctx["input_ro"],
                    malaz_bundle_dir=args.malaz_bundle_dir,
                    scripts_dir=args.scripts_dir,
                    engine_profile=args.engine_profile,
                    manifest_sha256=ctx["manifest_sha256"],
                    zip_password=ctx["zip_password"],
                    run_id=run_id,
                    sevenz_dir=args.sevenz_dir,
                )
                if not args.skip_iso_build:
                    build_run_iso(stage_dir, iso_path)
        except (PreflightError, OSError) as exc:
            print(f"run_lab_proxmox [preflight]: {exc}", file=sys.stderr)
            return 2
        print(
            json.dumps(
                {
                    "preflight_ok": True,
                    "run_id": run_id,
                    "engine_profile": args.engine_profile,
                    "manifest_sha256": ctx["manifest_sha256"],
                    "sample_count": ctx["sample_count"],
                },
                indent=2,
            )
        )
        return 0

    lock_path = args.lock_file or _default_lock_path(args.vmid)

    def _on_signal(signum: int, _frame: object) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _on_signal)
    prev_sighup = None
    if hasattr(signal, "SIGHUP"):
        prev_sighup = signal.getsignal(signal.SIGHUP)
        signal.signal(signal.SIGHUP, _on_signal)

    client = ProxmoxClient(
        host=args.pve_host,
        port=args.pve_port,
        node=args.pve_node,
        token_header=ctx["token_header"],
        ca_cert=args.pve_ca_cert,
    )

    iso_uploaded = False
    exit_code = 4
    done_obj: dict[str, Any] = {}
    collected_files: dict[str, bytes] = {}
    rollback_ok = False

    try:
        with (
            _vm_lock(lock_path),
            tempfile.TemporaryDirectory(prefix="malaz_iso_run_") as tmp_str,
        ):
            tmp_dir = Path(tmp_str)
            stage_dir = tmp_dir / "stage"
            iso_path = tmp_dir / iso_filename
            _stage_iso_tree(
                stage_dir,
                input_ro=ctx["input_ro"],
                malaz_bundle_dir=args.malaz_bundle_dir,
                scripts_dir=args.scripts_dir,
                engine_profile=args.engine_profile,
                manifest_sha256=ctx["manifest_sha256"],
                zip_password=ctx["zip_password"],
                run_id=run_id,
                sevenz_dir=args.sevenz_dir,
            )
            build_run_iso(stage_dir, iso_path)

            try:
                client.vm_stop(args.vmid)
                client.vm_rollback(args.vmid, args.snapshot)
                client.cleanup_orphan_isos(args.iso_storage)
                client.upload_iso_streamed(args.iso_storage, iso_path, iso_filename)
                iso_uploaded = True
                client.vm_set_cdrom(
                    args.vmid, args.cdrom_device, args.iso_storage, iso_filename
                )
                client.vm_start(args.vmid)
                client.wait_qga_ping(args.vmid)

                launch_res = client.agent_exec_wait(
                    args.vmid,
                    ["schtasks.exe", "/run", "/tn", "MalazLabRun"],
                )
                if int(launch_res.get("exitcode", 1)) != 0:
                    raise IntegrityError(
                        f"schtasks /run MalazLabRun failed: rc={launch_res.get('exitcode')}"
                    )

                _wait_for_done(
                    client,
                    args.vmid,
                    guest_out_dir=args.guest_out_dir,
                    timeout_seconds=float(args.timeout_minutes * 60),
                )

                exit_code, done_obj, collected_files = _fetch_and_validate_outputs(
                    client,
                    args.vmid,
                    guest_out_dir=args.guest_out_dir,
                    expected_manifest_sha=ctx["manifest_sha256"],
                    expected_engine_profile=args.engine_profile,
                    expected_run_id=run_id,
                    fetch_eval_json=bool(args.fetch_eval_json),
                )
            except PreflightError as exc:
                print(f"run_lab_proxmox [preflight]: {exc}", file=sys.stderr)
                exit_code = 2
            except (IntegrityError, ProxmoxApiError, KeyboardInterrupt) as exc:
                print(f"run_lab_proxmox [abort]: {exc}", file=sys.stderr)
                exit_code = 4
            finally:
                try:
                    client.vm_stop(args.vmid)
                    client.vm_rollback(args.vmid, args.snapshot)
                    rollback_ok = True
                except Exception as exc:
                    print(
                        f"run_lab_proxmox [cleanup-rollback-error]: {exc}",
                        file=sys.stderr,
                    )
                    rollback_ok = False
                if iso_uploaded:
                    try:
                        client.delete_iso(args.iso_storage, iso_filename)
                    except Exception as exc:
                        print(
                            f"run_lab_proxmox [cleanup-iso-error]: {exc}",
                            file=sys.stderr,
                        )
    except PreflightError as exc:
        print(f"run_lab_proxmox [lock]: {exc}", file=sys.stderr)
        return 2
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        if prev_sighup is not None and hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, prev_sighup)

    if not rollback_ok:
        return 4

    if exit_code in {0, 3}:
        for fname, raw in collected_files.items():
            (args.output_dir / fname).write_bytes(raw)
        raw_av = str(
            done_obj.get("av_engines")
            or ("disabled" if args.engine_profile == "static_only" else "unknown")
        ).strip().lower()
        av_engines = raw_av if raw_av in _VALID_AV_ENGINES else "unknown"
        _write_lab_meta(
            args.output_dir,
            engine_profile=args.engine_profile,
            av_engines=av_engines,
            manifest_sha256=ctx["manifest_sha256"],
            ingest_summary=ctx["ingest_summary"],
            sandbox_status=str(done_obj.get("status") or "error"),
            build_sha=args.build_sha,
            malaz_exe_sha256=ctx["malaz_exe_sha256"],
            done_obj=done_obj,
        )

    if exit_code == 0 and not args.skip_postprocess:
        try:
            _run_postprocessing(
                python_exe=args.python_exe,
                scripts_dir=args.scripts_dir,
                manifest_path=ctx["manifest_path"],
                output_dir=args.output_dir,
            )
        except IntegrityError as exc:
            print(f"run_lab_proxmox [postprocess]: {exc}", file=sys.stderr)
            return 4

    return exit_code


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Run a Malaz evaluation batch in an air-gapped Proxmox VE 9 KVM VM."
    )
    ap.add_argument("--staging-dir", type=Path, required=True)
    ap.add_argument("--malaz-bundle-dir", type=Path, required=True)
    ap.add_argument("--sevenz-dir", type=Path, default=None)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument(
        "--engine-profile",
        choices=("static_only", "with_av", "full_offline"),
        required=True,
    )
    ap.add_argument("--pve-host", default="")
    ap.add_argument("--pve-port", type=int, default=8006)
    ap.add_argument("--pve-node", default="pve")
    ap.add_argument("--vmid", type=int, default=200)
    ap.add_argument("--snapshot", default="clean-baseline")
    ap.add_argument("--iso-storage", default="lab-iso")
    ap.add_argument("--cdrom-device", default="ide2")
    ap.add_argument("--pve-token-file", type=Path, default=None)
    ap.add_argument("--pve-ca-cert", type=Path, default=None)
    ap.add_argument("--password-file", type=Path, default=None)
    ap.add_argument("--build-sha", default="local")
    ap.add_argument("--guest-out-dir", default=r"C:\lab_out")
    ap.add_argument("--timeout-minutes", type=int, default=35)
    ap.add_argument("--max-samples-per-run", type=int, default=1500)
    ap.add_argument("--fetch-eval-json", action="store_true")
    ap.add_argument("--preflight-only", action="store_true")
    ap.add_argument("--skip-iso-build", action="store_true")
    ap.add_argument("--skip-postprocess", action="store_true")
    ap.add_argument("--lock-file", type=Path, default=None)
    ap.add_argument("--scripts-dir", type=Path, default=ROOT / "scripts")
    ap.add_argument("--python-exe", default=sys.executable)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return run_proxmox_lab(_parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
