"""Hardened Detect It Easy 4.0.0 (MIT) downloader and verifier.

Explicit opt-in user action only (never invoked automatically at startup or
during scans). Downloads the SHA-256-pinned portable ``die_win64_4.0.0.zip``
archive over an allowlisted HTTPS-only opener, verifies the archive digest
BEFORE opening ``ZipFile``, extracts a strict CLI-only allowlist (``diec.exe``,
root runtime DLLs, ``db/``, ``db_custom/``, ``info/``, license files — never
GUI binaries ``die.exe``/``diel.exe``/``die-update.exe``), verifies the pinned
``diec.exe`` SHA-256, and swaps atomically into ``config.DIE_USER_DIR``.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import io
import logging
import os
import shutil
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from .. import config
from ..security.safe_extract import is_safe_member_name
from .atomicwrite import path_lock, replace_tree
from .toolpath import (
    has_reparse_point_in_ancestry,
    is_path_reparse_or_symlink,
    which_absolute,
)
from .yara_engine import UpdateCancelledError

_STREAM_CHUNK_BYTES = 65536
_MAX_REDIRECT_HOPS = 3
_DEFAULT_WALL_TIMEOUT_SECONDS = 120.0
_SWAP_MAX_ATTEMPTS = 6
_SWAP_RETRY_DELAY_SECONDS = 0.2

_ALLOWED_ROOT_META_FILES = frozenset({"license.txt", "license", "readme.md", "portable"})
_ALLOWED_DATA_SUBDIRS = frozenset({"db", "db_custom", "info"})
_FORBIDDEN_DATA_SUFFIXES = frozenset({".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".com", ".scr"})


@dataclass
class DieUpdateResult:
    """Outcome of a Detect It Easy download/install run."""

    ok: bool = False
    version: str = ""
    installed_dir: str = ""
    files_extracted: int = 0
    cancelled: bool = False
    error: str = ""
    lines: list[str] = field(default_factory=list)


log = logging.getLogger(__name__)

# Process-local verification cache for user-installed diec.exe: keyed by
# (normcase_path, st_size, st_mtime_ns, expected_pin) so folder quick-scans do
# not re-hash the 8 MB binary 250 times while immediately invalidating on any
# size/mtime/pin change.
_USER_DIEC_CACHE: dict[tuple[str, int, int, str], bool] = {}
_USER_DIEC_LOCK = threading.Lock()


def is_valid_sha256_hex(value: str | None) -> bool:
    """Return True iff ``value`` is a non-empty 64-character ASCII hex digest."""
    if not value or len(value) != 64:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in value)


def clear_user_diec_cache() -> None:
    """Clear the process-local verification cache (for tests)."""
    with _USER_DIEC_LOCK:
        _USER_DIEC_CACHE.clear()


def is_in_user_die_dir(binary: Path) -> bool:
    """Return True when ``binary`` resides inside ``config.DIE_USER_DIR``."""
    try:
        user_root = os.path.normcase(os.path.abspath(str(config.DIE_USER_DIR)))
        bin_abs = os.path.normcase(os.path.abspath(str(binary)))
        return bin_abs == user_root or bin_abs.startswith(user_root + os.sep)
    except OSError:
        return False


def verify_user_diec(path: Path) -> bool:
    """Verify pinned SHA-256 and reparse-point safety of ``DIE_USER_DIR/diec.exe``."""
    expected = (config.DIE_DIEC_EXE_SHA256 or "").strip().lower()
    if not is_valid_sha256_hex(expected):
        return False
    if is_path_reparse_or_symlink(path) or has_reparse_point_in_ancestry(
        path, stop_at=config.USER_DATA_DIR
    ):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    cache_key = (
        os.path.normcase(os.path.abspath(str(path))),
        st.st_size,
        st.st_mtime_ns,
        expected,
    )
    with _USER_DIEC_LOCK:
        cached = _USER_DIEC_CACHE.get(cache_key)
    if cached is not None:
        return cached
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return False
    ok = hmac.compare_digest(h.hexdigest(), expected)
    with _USER_DIEC_LOCK:
        if len(_USER_DIEC_CACHE) > 32:
            _USER_DIEC_CACHE.clear()
        _USER_DIEC_CACHE[cache_key] = ok
    return ok


def locate_diec_binary(
    *, which_fn: Callable[[str], Path | None] | None = None
) -> Path | None:
    """Locate a usable ``diec.exe`` (system install -> verified user dir -> PATH)."""
    for candidate in config.DIE_CANDIDATES:
        path = Path(candidate)
        if path.is_file():
            return path
    user_exe = config.DIE_USER_DIR / "diec.exe"
    if user_exe.is_file():
        if verify_user_diec(user_exe):
            return user_exe
        log.warning(
            "User-installed diec.exe at %s failed SHA-256 / path verification — skipping (fail-closed)",
            user_exe,
        )
    lookup = which_absolute if which_fn is None else which_fn
    for name in ("diec", "diec.exe"):
        found = lookup(name)
        if found:
            return Path(found)
    return None


def validate_die_url(url: str) -> str:
    """Validate an initial or redirect URL against Malaz's strict DIE allowlist."""
    if not url or any(ord(ch) < 32 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"Ungültige DIE-Download-URL: {url!r}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Nur HTTPS für DIE-Download erlaubt: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Userinfo in DIE-Download-URL verboten: {url}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Ungültiger Port in DIE-Download-URL: {url}") from exc
    if port not in (None, 443):
        raise ValueError(f"Unerlaubter Port {port} in DIE-Download-URL: {url}")
    host = (parsed.hostname or "").lower()
    if host not in config.DIE_RELEASE_ALLOWED_HOSTS:
        raise ValueError(f"Unerlaubter Host für DIE-Download: {host or '<leer>'}")
    raw_path = parsed.path or ""
    decoded_path = urllib.parse.unquote(raw_path)
    for candidate_path in (raw_path, decoded_path):
        if "\\" in candidate_path:
            raise ValueError(f"Backslash im DIE-Download-Pfad verboten: {url}")
        if any(seg == ".." for seg in candidate_path.split("/")):
            raise ValueError(f"Pfad-Traversal ('..') in DIE-Download-URL verboten: {url}")
    return url


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler enforcing max hops and strict HTTPS host/port/path allowlist."""

    def __init__(self, max_hops: int = _MAX_REDIRECT_HOPS) -> None:
        self._max_hops = max_hops
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self._hops += 1
        if self._hops > self._max_hops:
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"Zu viele Weiterleitungen (> {self._max_hops})",
                headers,
                fp,
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_die_url(resolved)
        return urllib.request.Request(  # noqa: S310
            resolved,
            headers={"User-Agent": f"Malaz/{config.DIE_RELEASE_VERSION}"},
        )


def build_die_opener(*, max_hops: int = _MAX_REDIRECT_HOPS) -> urllib.request.OpenerDirector:
    """Build a minimal HTTPS-only opener with NO HTTP/FTP/File/Data/EnvProxy handlers."""
    tls_ctx = ssl.create_default_context()
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler({}))
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=tls_ctx))
    opener.add_handler(_AllowlistedRedirectHandler(max_hops=max_hops))
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def _download_pinned_zip(
    url: str,
    *,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int | None], None] | None = None,
    timeout_seconds: float = _DEFAULT_WALL_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
) -> tuple[io.BytesIO, str]:
    """Stream the DIE archive into a single ``BytesIO`` with incremental SHA-256."""
    validate_die_url(url)
    expected_zip_sha = (config.DIE_RELEASE_SHA256 or "").strip().lower()
    if not is_valid_sha256_hex(expected_zip_sha):
        raise ValueError("DIE_RELEASE_SHA256 ist leer oder ungültig (fail-closed).")

    if cancel_event is not None and cancel_event.is_set():
        raise UpdateCancelledError("Download abgebrochen")

    active_opener = opener or build_die_opener()
    req = urllib.request.Request(  # noqa: S310
        url, headers={"User-Agent": f"Malaz/{config.DIE_RELEASE_VERSION}"}
    )
    deadline = time.monotonic() + max(1.0, float(timeout_seconds))
    cap = int(config.DIE_RELEASE_MAX_ZIP_BYTES)
    buf = io.BytesIO()
    digest = hashlib.sha256()
    received = 0

    with active_opener.open(req, timeout=min(30.0, float(timeout_seconds))) as resp:
        final_url = resp.geturl() or url
        validate_die_url(final_url)
        total_hdr: int | None = None
        raw_cl = resp.headers.get("Content-Length") if getattr(resp, "headers", None) else None
        if raw_cl and str(raw_cl).strip().isdigit():
            parsed_cl = int(str(raw_cl).strip())
            if parsed_cl > cap:
                raise ValueError(
                    f"DIE-Archiv überschreitet das Größenlimit ({cap // (1024 * 1024)} MB)."
                )
            total_hdr = parsed_cl

        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise UpdateCancelledError("Download abgebrochen")
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"DIE-Download überschritt das Zeitlimit ({int(timeout_seconds)} s)."
                )
            chunk = resp.read(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            received += len(chunk)
            if received > cap:
                raise ValueError(
                    f"DIE-Archiv überschreitet das Größenlimit ({cap // (1024 * 1024)} MB)."
                )
            buf.write(chunk)
            digest.update(chunk)
            if progress_callback is not None:
                with suppress(Exception):
                    progress_callback(received, total_hdr)

    if cancel_event is not None and cancel_event.is_set():
        raise UpdateCancelledError("Download abgebrochen")

    actual_sha = digest.hexdigest()
    if not hmac.compare_digest(actual_sha, expected_zip_sha):
        raise ValueError(
            "SHA-256-Prüfsumme des DIE-Archivs stimmt nicht überein "
            f"(erwartet {expected_zip_sha[:12]}…, erhalten {actual_sha[:12]}…)."
        )
    buf.seek(0)
    return buf, actual_sha


def _validate_zip_member_name(raw_name: str, *, is_dir: bool) -> str:
    """Enforce strict Windows/NTFS + Zip-Slip rules on a ZIP member path."""
    if not raw_name:
        raise ValueError("Leerer ZIP-Eintragsname im DIE-Archiv.")
    if "\\" in raw_name:
        raise ValueError(f"Backslash im ZIP-Eintrag verboten: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ValueError(f"Absoluter ZIP-Eintrag verboten: {raw_name!r}")
    if ":" in raw_name:
        raise ValueError(f"NTFS-ADS / Doppelpunkt im ZIP-Eintrag verboten: {raw_name!r}")
    if any(ord(ch) < 32 or ord(ch) == 0x7F for ch in raw_name):
        raise ValueError(f"Steuerzeichen im ZIP-Eintrag verboten: {raw_name!r}")

    clean = raw_name[:-1] if (is_dir and raw_name.endswith("/")) else raw_name
    if not clean:
        raise ValueError("Leerer Verzeichnisname im DIE-Archiv.")
    if clean != clean.strip():
        raise ValueError(f"Führende/nachgestellte Leerzeichen im ZIP-Eintrag verboten: {raw_name!r}")

    segments = clean.split("/")
    for seg in segments:
        if not seg:
            raise ValueError(f"Leeres Pfadsegment im ZIP-Eintrag verboten: {raw_name!r}")
        if seg != seg.strip():
            raise ValueError(f"Leerzeichen am Segmentrand im ZIP-Eintrag verboten: {raw_name!r}")
        if seg.rstrip(". ") != seg:
            raise ValueError(
                f"Nachgestellter Punkt/Leerzeichen im ZIP-Segment verboten: {raw_name!r}"
            )
    if not is_safe_member_name(clean):
        raise ValueError(f"Unsicherer ZIP-Eintragsname abgelehnt: {raw_name!r}")
    return clean


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000


def _is_allowed_die_relpath(rel_posix: str) -> bool:
    """Strict allowlist for CLI-only DIE extraction (never GUI binaries!)."""
    low = rel_posix.lower()
    if "/" not in low:
        if low == "diec.exe":
            return True
        if low.endswith(".dll"):
            return True
        return low in _ALLOWED_ROOT_META_FILES
    top, rest = low.split("/", 1)
    if top not in _ALLOWED_DATA_SUBDIRS or not rest:
        return False
    return not any(rest.endswith(suf) for suf in _FORBIDDEN_DATA_SUFFIXES)


def _check_target_reparse_safety(target_dir: Path) -> None:
    """Reject symlinks/reparse points on USER_DATA_DIR, tools/, and target_dir."""
    candidates: list[Path] = [config.USER_DATA_DIR, config.USER_DATA_DIR / "tools", target_dir]
    cur = target_dir.parent
    while cur != cur.parent:
        candidates.append(cur)
        if os.path.normcase(str(cur)) == os.path.normcase(str(config.USER_DATA_DIR)):
            break
        cur = cur.parent
    for path in candidates:
        if is_path_reparse_or_symlink(path):
            raise ValueError(
                f"Symlink oder Windows-Reparse-Point im Zielpfad abgelehnt: {path}"
            )


def _cleanup_orphans(target_dir: Path) -> None:
    parent = target_dir.parent
    if not parent.is_dir():
        return
    prefixes = (f".{target_dir.name}.staging-", f".{target_dir.name}.old-")
    with suppress(OSError):
        for entry in parent.iterdir():
            if entry.name.startswith(prefixes) and not is_path_reparse_or_symlink(entry):
                shutil.rmtree(entry, ignore_errors=True)


def _replace_tree_with_retry(staged: Path, target_dir: Path) -> None:
    """Run ``replace_tree`` with bounded retry on Windows sharing violations (WinError 5/32)."""
    for attempt in range(_SWAP_MAX_ATTEMPTS):
        try:
            replace_tree(staged, target_dir)
            return
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            retryable = isinstance(exc, PermissionError) or winerr in (5, 32) or exc.errno in (
                errno.EACCES,
                errno.EPERM,
            )
            if not retryable or attempt == _SWAP_MAX_ATTEMPTS - 1:
                if retryable:
                    raise PermissionError(
                        "DIE-Zielverzeichnis ist derzeit gesperrt (z. B. durch laufendes "
                        "diec.exe oder einen Virenscanner) — bitte kurz warten und erneut versuchen."
                    ) from exc
                raise
            time.sleep(_SWAP_RETRY_DELAY_SECONDS * (attempt + 1))


def _extract_verified_die_zip(
    zip_stream: io.BytesIO,
    target_dir: Path,
    *,
    cancel_event: threading.Event | None = None,
) -> int:
    """Validate and extract the CLI-only allowlist from a SHA-256-verified ZIP."""
    expected_diec_sha = (config.DIE_DIEC_EXE_SHA256 or "").strip().lower()
    if not is_valid_sha256_hex(expected_diec_sha):
        raise ValueError("DIE_DIEC_EXE_SHA256 ist leer oder ungültig (fail-closed).")

    _check_target_reparse_safety(target_dir)
    target_dir.parent.mkdir(parents=True, exist_ok=True)
    _check_target_reparse_safety(target_dir)

    with zipfile.ZipFile(zip_stream, "r") as zf:
        infos = zf.infolist()
        file_infos = [i for i in infos if not i.is_dir()]
        if len(file_infos) > int(config.DIE_RELEASE_MAX_FILES):
            raise ValueError(
                f"DIE-Archiv enthält zu viele Dateien (> {config.DIE_RELEASE_MAX_FILES})."
            )

        seen_lower: set[str] = set()
        validated_files: list[tuple[zipfile.ZipInfo, str]] = []
        diec_candidates: list[str] = []

        for info in infos:
            if info.flag_bits & 0x1:
                raise ValueError(f"Verschlüsselter ZIP-Eintrag abgelehnt: {info.filename!r}")
            if _is_zip_symlink(info):
                raise ValueError(f"Symlink im DIE-Archiv abgelehnt: {info.filename!r}")
            clean = _validate_zip_member_name(info.filename, is_dir=info.is_dir())
            low = clean.lower()
            if not info.is_dir():
                if low in seen_lower:
                    raise ValueError(f"Case-Kollision im DIE-Archiv abgelehnt: {clean!r}")
                seen_lower.add(low)
                validated_files.append((info, clean))
                if low == "diec.exe" or low.endswith("/diec.exe"):
                    diec_candidates.append(clean)

        if len(diec_candidates) != 1:
            raise ValueError(
                f"Erwartet genau eine diec.exe im DIE-Archiv, gefunden: {len(diec_candidates)}."
            )
        diec_member = diec_candidates[0]
        root_prefix = diec_member[: -len("diec.exe")]

        selected: list[tuple[zipfile.ZipInfo, str]] = []
        for info, clean in validated_files:
            if root_prefix:
                if not clean.startswith(root_prefix):
                    continue
                rel = clean[len(root_prefix) :]
            else:
                rel = clean
            if not rel or not _is_allowed_die_relpath(rel):
                continue
            selected.append((info, rel))

        max_uncompressed = int(config.DIE_RELEASE_MAX_UNCOMPRESSED_BYTES)
        staging = Path(
            tempfile.mkdtemp(
                prefix=f".{target_dir.name}.staging-",
                dir=str(target_dir.parent),
            )
        )
        try:
            if is_path_reparse_or_symlink(staging):
                raise ValueError("Staging-Verzeichnis ist ein Reparse-Point.")

            total_written = 0
            extracted_count = 0
            diec_sha_actual: str | None = None

            for info, rel in selected:
                if cancel_event is not None and cancel_event.is_set():
                    raise UpdateCancelledError("Entpacken abgebrochen")

                dest = staging / Path(*rel.split("/"))
                dest.parent.mkdir(parents=True, exist_ok=True)
                is_diec = rel.lower() == "diec.exe"
                diec_hasher = hashlib.sha256() if is_diec else None

                with zf.open(info, "r") as src, open(dest, "wb") as dst:
                    while True:
                        if cancel_event is not None and cancel_event.is_set():
                            raise UpdateCancelledError("Entpacken abgebrochen")
                        chunk = src.read(_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > max_uncompressed:
                            raise ValueError(
                                "DIE-Archiv überschreitet das entpackte Größenlimit "
                                f"({max_uncompressed // (1024 * 1024)} MB)."
                            )
                        dst.write(chunk)
                        if diec_hasher is not None:
                            diec_hasher.update(chunk)

                if diec_hasher is not None:
                    diec_sha_actual = diec_hasher.hexdigest()
                extracted_count += 1

            if diec_sha_actual is None or not hmac.compare_digest(
                diec_sha_actual, expected_diec_sha
            ):
                raise ValueError(
                    "SHA-256-Prüfsumme von diec.exe stimmt nicht mit dem gepinnten Wert überein."
                )

            if cancel_event is not None and cancel_event.is_set():
                raise UpdateCancelledError("Installation abgebrochen")

            with path_lock(target_dir):
                _replace_tree_with_retry(staging, target_dir)
                _cleanup_orphans(target_dir)
            return extracted_count
        finally:
            shutil.rmtree(staging, ignore_errors=True)


def install_die(
    line_callback: Callable[[str], None] | None = None,
    *,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int | None], None] | None = None,
    timeout_seconds: float = _DEFAULT_WALL_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
) -> DieUpdateResult:
    """Download, verify, and atomically install Detect It Easy CLI into ``DIE_USER_DIR``."""
    result = DieUpdateResult(version=config.DIE_RELEASE_VERSION)

    def say(line: str) -> None:
        result.lines.append(line)
        if line_callback is not None:
            with suppress(Exception):
                line_callback(line)

    target_dir = config.DIE_USER_DIR
    try:
        say(
            f"[Malaz] Lade Detect It Easy {config.DIE_RELEASE_VERSION} (MIT) "
            f"von {config.DIE_RELEASE_URL} …"
        )
        zip_stream, zip_sha = _download_pinned_zip(
            config.DIE_RELEASE_URL,
            cancel_event=cancel_event,
            progress_callback=progress_callback,
            timeout_seconds=timeout_seconds,
            opener=opener,
        )
        say(f"[Malaz] SHA-256 verifiziert ({zip_sha[:12]}…) — entpacke CLI-Komponenten …")
        count = _extract_verified_die_zip(
            zip_stream, target_dir, cancel_event=cancel_event
        )
        result.ok = True
        result.installed_dir = str(target_dir)
        result.files_extracted = count
        say(
            f"[Malaz] Detect It Easy {config.DIE_RELEASE_VERSION} installiert "
            f"({count} Dateien in {target_dir}) — ab sofort 100 % offline nutzbar."
        )
    except UpdateCancelledError:
        result.cancelled = True
        result.error = "Abgebrochen"
        say("[Malaz] DIE-Installation abgebrochen — Bestand unverändert.")
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"
        say(f"[Malaz] DIE-Installation fehlgeschlagen: {result.error}")
    return result
