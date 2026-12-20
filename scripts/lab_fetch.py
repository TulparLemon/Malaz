#!/usr/bin/env python3
"""MalwareBazaar API v1 zero-unpack fetcher for the isolated Malaz Malware Lab.

Implements Spec 018 section 3.6 (PR 2):
- Strictly opt-in (requires ``MALAZ_LAB_FETCH_CONFIRM=1``) and allowlisted to
  ``https://mb-api.abuse.ch/api/v1/`` (no redirects, TLS strictly verified).
- Enforces POSIX key-file permissions (``0600``/``0400``), symlink/reparse
  rejection, and repo-path confinement (``--out-dir`` must be outside repo).
- Enforces fixed file-type allowlist, 16-MiB cap on JSON API responses, and
  64-KiB streaming download capped at 64 MiB per encrypted ZIP.
- Checks local ZIP magic ``PK\x03\x04`` (gracefully skipping HTTP-200 JSON
  error payloads such as ``file_not_found``).
- Zero-unpack: never decrypts or unpacks samples. Note that MalwareBazaar's
  ``sha256_hash`` identifies the **inner** sample payload (verified later by
  ``scripts/lab_ingest.py`` via zero-unpack streaming decryption), NOT the
  outer encrypted ZIP container hash.
- Anti-IPI free-text drop: discards all MalwareBazaar metadata except
  validated ``sha256_hash`` and strictly sanitized ``signature`` merged
  idempotently into ``family_map.json``, plus free-text-free
  ``fetch_summary.json``.

Exit codes:
  0  Success
  2  CLI / security / opt-in / permission / allowlist violation
  3  Network / TLS / redirect / HTTP / API / response-cap failure
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import os
import re
import ssl
import stat
import sys
import time
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

SCHEMA_SUMMARY = "malaz.lab_fetch_summary/1"
DEFAULT_API_URL = "https://mb-api.abuse.ch/api/v1/"
ALLOWED_API_HOSTS: frozenset[str] = frozenset({"mb-api.abuse.ch"})
ALLOWED_FILE_TYPES: frozenset[str] = frozenset(
    {
        "pdf",
        "exe",
        "dll",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "rtf",
        "js",
        "vbs",
        "ps1",
        "hta",
        "lnk",
        "html",
        "htm",
        "svg",
        "chm",
        "iso",
        "img",
        "vhd",
        "vhdx",
        "one",
        "zip",
        "7z",
        "rar",
        "eml",
        "msg",
        "msi",
        "bat",
        "cmd",
        "jar",
        "apk",
        "elf",
    }
)

MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_ZIP_BYTES = 64 * 1024 * 1024
STREAM_CHUNK_BYTES = 64 * 1024
MAX_PER_TYPE = 1000
MAX_EXCLUDE_FILE_BYTES = 16 * 1024 * 1024
MAX_EXCLUDE_HASHES = 200_000
MAX_TOTAL_HARD_CAP = 500
MAX_RATE_LIMIT_RETRIES = 2
MAX_RETRY_AFTER_SECONDS = 5.0
ZIP_LOCAL_HEADER_MAGIC = b"PK\x03\x04"
_SLEEP_FN = time.sleep

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FAMILY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_CAMEL_HUMPS_RE = re.compile(r"[A-Z][a-z]+")
_API_KEY_RE = re.compile(r"^[\x21-\x7e]{8,256}$")


class FetchConfigError(ValueError):
    """Fail-closed CLI, opt-in, allowlist, or filesystem security error (Exit 2)."""


class FetchNetworkError(RuntimeError):
    """Network, TLS, redirect, HTTP, API, or response-size failure (Exit 3)."""


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        file_attrs = getattr(st, "st_file_attributes", 0) or 0
        if file_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400):
            return True
    except OSError:
        return True
    return False


def _is_inside_repo(path: Path) -> bool:
    real_root = Path(os.path.realpath(ROOT))
    real_path = Path(os.path.realpath(path))
    try:
        return real_path.is_relative_to(real_root)
    except AttributeError:
        return str(real_path).lower().startswith(str(real_root).lower())


def sanitize_family(raw: object) -> str:
    """Sanitize MalwareBazaar ``signature`` against IPI free-text payloads."""
    if not isinstance(raw, str):
        return "unknown"
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() in {"unknown", "unbekannt", "none", "null", "n/a", "benign"}:
        return "unknown"
    if not _FAMILY_RE.fullmatch(cleaned):
        return "unknown"
    # Block CamelCase sentence-like prompt injections (e.g. IgnorePreviousInstructionsRunCalc).
    if len(_CAMEL_HUMPS_RE.findall(cleaned)) >= 3:
        return "unknown"
    return cleaned


def validate_api_url(url: str) -> tuple[str, int, str]:
    """Validate MalwareBazaar endpoint against scheme and host allowlist."""
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != "https":
        raise FetchConfigError(f"API URL must use https:// (got {parsed.scheme!r})")
    if parsed.username is not None or parsed.password is not None:
        raise FetchConfigError("API URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise FetchConfigError("API URL must not contain query parameters or fragments")
    host = (parsed.hostname or "").lower()
    if not host or host.endswith(".") or host not in ALLOWED_API_HOSTS:
        raise FetchConfigError(f"API host {host!r} is not in ALLOWED_API_HOSTS")
    path = parsed.path or "/"
    if path not in ("/api/v1/", "/api/v1"):
        raise FetchConfigError(f"API path {path!r} is not allowed (expected '/api/v1/')")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise FetchConfigError(f"invalid API URL port: {exc}") from exc
    if not (1 <= port <= 65535):
        raise FetchConfigError(f"API port out of range: {port}")
    return host, port, path


def validate_proxy_url(proxy_url: str | None) -> tuple[str, int] | None:
    """Validate optional local HTTP CONNECT allowlist proxy (loopback only)."""
    if not proxy_url:
        return None
    parsed = urllib.parse.urlsplit(proxy_url.strip())
    if parsed.scheme != "http":
        raise FetchConfigError("proxy URL must use http:// loopback CONNECT proxy")
    if parsed.username is not None or parsed.password is not None:
        raise FetchConfigError("proxy URL must not embed credentials")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise FetchConfigError("proxy URL must not contain path, query, or fragment")
    host = (parsed.hostname or "").lower()
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise FetchConfigError(f"proxy host {host!r} must be loopback (127.0.0.1/::1/localhost)")
    try:
        port = parsed.port
    except ValueError as exc:
        raise FetchConfigError(f"invalid proxy port: {exc}") from exc
    if port is None or not (1 <= port <= 65535):
        raise FetchConfigError("proxy URL requires an explicit valid port")
    return host, port


def load_api_key(key_file: Path) -> str:
    """Load MalwareBazaar Auth-Key with strict symlink and POSIX 0600/0400 checks."""
    if not os.path.lexists(str(key_file)):
        raise FetchConfigError(f"API key file not found: {key_file}")
    if _is_reparse_or_symlink(key_file):
        raise FetchConfigError(f"API key file must not be a symlink/reparse point: {key_file}")
    try:
        st = os.lstat(key_file)
    except OSError as exc:
        raise FetchConfigError(f"cannot stat API key file: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise FetchConfigError(f"API key path is not a regular file: {key_file}")
    if os.name == "posix":
        mode = stat.S_IMODE(st.st_mode)
        if (mode & 0o077) != 0:
            raise FetchConfigError(
                f"API key file must not be group/world-accessible (mode {oct(mode)}): {key_file}"
            )
    try:
        raw = key_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise FetchConfigError(f"cannot read API key file: {type(exc).__name__}") from exc
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise FetchConfigError("API key file must contain exactly one non-empty line")
    token = lines[0].strip()
    if not _API_KEY_RE.fullmatch(token):
        raise FetchConfigError("API key format invalid (expected 8-256 printable ASCII chars)")
    return token


def parse_file_types(raw_csv: str) -> list[str]:
    """Parse and strictly allowlist comma-separated MalwareBazaar file types."""
    parts = [p.strip().lower() for p in raw_csv.split(",") if p.strip()]
    if not parts:
        raise FetchConfigError("--file-types must specify at least one file type")
    out: list[str] = []
    seen: set[str] = set()
    for ftype in parts:
        if ftype not in ALLOWED_FILE_TYPES:
            raise FetchConfigError(
                f"file type {ftype!r} is not in ALLOWED_FILE_TYPES"
            )
        if ftype not in seen:
            seen.add(ftype)
            out.append(ftype)
    return out


def validate_out_dir(out_dir: Path) -> Path:
    """Validate that out_dir is outside the repo and free of symlinks/reparse points."""
    resolved = Path(os.path.abspath(str(out_dir)))
    if os.path.lexists(str(resolved)) and _is_reparse_or_symlink(resolved):
        raise FetchConfigError("--out-dir must not be a symlink/reparse point")
    for parent in resolved.parents:
        if os.path.lexists(str(parent)) and _is_reparse_or_symlink(parent):
            raise FetchConfigError("parent path of --out-dir is a symlink/reparse point")
    if _is_inside_repo(resolved):
        raise FetchConfigError("--out-dir must lie outside the Malaz repository")
    return resolved


def _build_ssl_context(ca_cert: Path | None) -> ssl.SSLContext:
    if ca_cert is not None:
        if _is_reparse_or_symlink(ca_cert) or not ca_cert.is_file():
            raise FetchConfigError(f"CA cert file missing or symlink: {ca_cert}")
        try:
            ctx = ssl.create_default_context(cafile=str(ca_cert))
        except (OSError, ssl.SSLError) as exc:
            raise FetchConfigError(f"failed to load --ca-cert: {exc}") from exc
    else:
        ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _open_https(
    host: str,
    port: int,
    *,
    ssl_ctx: ssl.SSLContext,
    timeout: float,
    proxy: tuple[str, int] | None,
) -> http.client.HTTPSConnection:
    if proxy is not None:
        proxy_host, proxy_port = proxy
        conn = http.client.HTTPSConnection(
            proxy_host, proxy_port, timeout=timeout, context=ssl_ctx
        )
        conn.set_tunnel(host, port)
        return conn
    return http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)


def _post_form_open(
    host: str,
    port: int,
    path: str,
    form: dict[str, str],
    *,
    api_key: str,
    ssl_ctx: ssl.SSLContext,
    timeout: float,
    proxy: tuple[str, int] | None,
) -> tuple[http.client.HTTPSConnection, http.client.HTTPResponse]:
    body = urllib.parse.urlencode(form).encode("ascii")
    headers = {
        "Auth-Key": api_key,
        "Content-Type": "application/x-www-form-urlencoded",
        "Content-Length": str(len(body)),
        "User-Agent": "Malaz-Lab-Fetcher/1",
        "Accept": "application/json, application/zip",
        "Connection": "close",
    }
    for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
        conn = _open_https(host, port, ssl_ctx=ssl_ctx, timeout=timeout, proxy=proxy)
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
        except (TimeoutError, OSError, http.client.HTTPException, ssl.SSLError) as exc:
            conn.close()
            raise FetchNetworkError(f"HTTPS request failed: {type(exc).__name__}") from exc

        # Fail closed on ANY redirect (allow_redirects=False) so Auth-Key is never forwarded.
        if 300 <= resp.status < 400:
            status = resp.status
            resp.close()
            conn.close()
            raise FetchNetworkError(f"HTTP redirect rejected (status {status})")

        if resp.status in (429, 503) and attempt < MAX_RATE_LIMIT_RETRIES:
            retry_hdr = (resp.getheader("Retry-After") or "").strip()
            delay = min(float(attempt + 1), MAX_RETRY_AFTER_SECONDS)
            if retry_hdr.isdigit():
                delay = min(float(int(retry_hdr)), MAX_RETRY_AFTER_SECONDS)
            resp.close()
            conn.close()
            _SLEEP_FN(delay)
            continue

        if resp.status != 200:
            status = resp.status
            resp.close()
            conn.close()
            raise FetchNetworkError(f"API returned HTTP {status}")
        return conn, resp

    raise FetchNetworkError("API request failed after rate-limit retries")


def _read_json_capped(
    resp: http.client.HTTPResponse, *, max_bytes: int = MAX_JSON_BYTES
) -> dict[str, Any]:
    raw_cl = (
        (resp.getheader("Content-Length") or "").strip()
        if hasattr(resp, "getheader")
        else ""
    )
    if raw_cl.isdigit() and int(raw_cl) > max_bytes:
        raise FetchNetworkError(f"API JSON response exceeded {max_bytes}-byte cap")
    buf = bytearray()
    try:
        while True:
            chunk = resp.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            if len(buf) + len(chunk) > max_bytes:
                raise FetchNetworkError(
                    f"API JSON response exceeded {max_bytes}-byte cap"
                )
            buf.extend(chunk)
    except FetchNetworkError:
        raise
    except (TimeoutError, OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise FetchNetworkError(
            f"failed reading API JSON: {type(exc).__name__}"
        ) from exc
    try:
        parsed = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FetchNetworkError(f"invalid JSON from API: {exc}") from exc
    if not isinstance(parsed, dict):
        raise FetchNetworkError("API JSON root must be an object")
    return parsed


def _stream_zip_to_file(
    resp: http.client.HTTPResponse,
    dest_path: Path,
    *,
    max_bytes: int = MAX_ZIP_BYTES,
) -> str:
    """Stream encrypted ZIP in 64-KiB chunks with magic, size, and Content-Length verification.

    Returns ``"downloaded"``, ``"not_zip"``, ``"oversize"``, or ``"truncated"``.
    """
    expected_len: int | None = None
    raw_cl = (resp.getheader("Content-Length") or "").strip() if hasattr(resp, "getheader") else ""
    if raw_cl:
        if not raw_cl.isdigit():
            return "truncated"
        expected_len = int(raw_cl)
        if expected_len > max_bytes:
            return "oversize"
    if os.path.lexists(str(dest_path)) and _is_reparse_or_symlink(dest_path):
        raise FetchNetworkError(
            f"refusing to overwrite symlink/reparse target: {dest_path.name}"
        )
    head = bytearray()
    try:
        while len(head) < 4:
            part = resp.read(STREAM_CHUNK_BYTES)
            if not part:
                break
            head.extend(part)
            if len(head) > max_bytes:
                return "oversize"
    except http.client.IncompleteRead:
        return "truncated"
    except (TimeoutError, OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise FetchNetworkError(
            f"failed reading ZIP header {dest_path.name}: {type(exc).__name__}"
        ) from exc
    first = bytes(head)
    if len(first) < 4 or first[:4] != ZIP_LOCAL_HEADER_MAGIC:
        return "not_zip"

    tmp_path = dest_path.parent / f".tmp_{dest_path.stem}_{os.getpid()}.part"
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    total = len(first)
    committed = False
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(first)
            while True:
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return "oversize"
                fh.write(chunk)
            fh.flush()
        if expected_len is not None and total != expected_len:
            return "truncated"
        os.replace(tmp_path, dest_path)
        committed = True
    except http.client.IncompleteRead:
        return "truncated"
    except (TimeoutError, OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise FetchNetworkError(
            f"failed streaming ZIP {dest_path.name}: {type(exc).__name__}"
        ) from exc
    finally:
        if not committed:
            tmp_path.unlink(missing_ok=True)
    return "downloaded"


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    rendered = json.dumps(payload, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
    if "\x00" in rendered:
        raise FetchConfigError(f"NUL byte rejected while writing {path.name}")
    tmp_path = path.parent / f".tmp_{path.name}_{os.getpid()}"
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
            fh.flush()
        os.replace(tmp_path, path)
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise FetchConfigError(f"failed writing {path.name}: {exc}") from exc


def _load_existing_family_map(path: Path) -> dict[str, str]:
    if not os.path.lexists(str(path)):
        return {}
    if _is_reparse_or_symlink(path) or not path.is_file():
        raise FetchConfigError(f"existing family_map.json is not a regular file: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FetchConfigError(f"cannot parse existing family_map.json: {exc}") from exc
    if not isinstance(raw, dict):
        raise FetchConfigError("existing family_map.json must be a JSON object")
    out: dict[str, str] = {}
    for k, v in raw.items():
        ks = str(k).strip().lower()
        if _SHA256_RE.fullmatch(ks):
            out[ks] = sanitize_family(v)
    return out


def _is_existing_valid_zip(path: Path) -> bool:
    if not os.path.lexists(str(path)) or _is_reparse_or_symlink(path) or not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            return fh.read(4) == ZIP_LOCAL_HEADER_MAGIC
    except OSError:
        return False


def load_exclude_hashes(path: Path) -> frozenset[str]:
    """Load lowercase 64-hex SHA-256 exclusion hashes from text or JSON.

    Accepts either plain text (one SHA-256 per line, ``#`` comments allowed) or
    JSON (a list of hashes, a ``family_map.json``-style dict, or a manifest/summary
    dict containing ``downloaded_sha256`` or ``samples[].sha256``). Fails closed
    on symlinks/reparse points, oversize files, NUL bytes, or malformed JSON.
    """
    if not os.path.lexists(str(path)):
        raise FetchConfigError(f"--exclude-hashes-file does not exist: {path}")
    if _is_reparse_or_symlink(path) or not path.is_file():
        raise FetchConfigError(f"--exclude-hashes-file is not a regular file: {path}")
    try:
        st = os.lstat(str(path))
    except OSError as exc:
        raise FetchConfigError(f"cannot stat --exclude-hashes-file: {exc}") from exc
    if st.st_size > MAX_EXCLUDE_FILE_BYTES:
        raise FetchConfigError(
            f"--exclude-hashes-file exceeds {MAX_EXCLUDE_FILE_BYTES}-byte cap"
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(MAX_EXCLUDE_FILE_BYTES + 1)
    except OSError as exc:
        raise FetchConfigError(f"cannot read --exclude-hashes-file: {exc}") from exc
    if len(raw_bytes) > MAX_EXCLUDE_FILE_BYTES:
        raise FetchConfigError(
            f"--exclude-hashes-file exceeds {MAX_EXCLUDE_FILE_BYTES}-byte cap"
        )
    if b"\x00" in raw_bytes:
        raise FetchConfigError("--exclude-hashes-file contains NUL byte")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FetchConfigError(f"--exclude-hashes-file is not valid UTF-8: {exc}") from exc

    hashes: set[str] = set()

    def _add(raw_val: object) -> None:
        if not isinstance(raw_val, str):
            return
        hs = raw_val.strip().lower()
        if _SHA256_RE.fullmatch(hs):
            hashes.add(hs)
            if len(hashes) > MAX_EXCLUDE_HASHES:
                raise FetchConfigError(
                    f"--exclude-hashes-file exceeds {MAX_EXCLUDE_HASHES} hashes"
                )

    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise FetchConfigError(f"invalid JSON in --exclude-hashes-file: {exc}") from exc
        if isinstance(doc, list):
            for item in doc:
                if isinstance(item, str):
                    _add(item)
                elif isinstance(item, dict) and "sha256" in item:
                    _add(item["sha256"])
        elif isinstance(doc, dict):
            if "downloaded_sha256" in doc:
                if not isinstance(doc["downloaded_sha256"], list):
                    raise FetchConfigError(
                        "--exclude-hashes-file 'downloaded_sha256' must be a JSON array"
                    )
                for item in doc["downloaded_sha256"]:
                    _add(item)
            elif "samples" in doc:
                if not isinstance(doc["samples"], list):
                    raise FetchConfigError(
                        "--exclude-hashes-file 'samples' must be a JSON array"
                    )
                for item in doc["samples"]:
                    if isinstance(item, dict) and "sha256" in item:
                        _add(item["sha256"])
            else:
                for k in doc:
                    _add(k)
        else:
            raise FetchConfigError("--exclude-hashes-file JSON must be an object or array")
    else:
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip().lower()
            if not clean:
                continue
            if not _SHA256_RE.fullmatch(clean):
                raise FetchConfigError(
                    f"invalid SHA-256 line in --exclude-hashes-file: {clean[:32]!r}"
                )
            _add(clean)
    return frozenset(hashes)


def fetch_samples(
    *,
    out_dir: Path,
    file_types: list[str],
    api_key: str,
    api_url: str = DEFAULT_API_URL,
    per_type: int = 10,
    max_total: int = 50,
    timeout: float = 30.0,
    ca_cert: Path | None = None,
    proxy_url: str | None = None,
    max_json_bytes: int = MAX_JSON_BYTES,
    max_zip_bytes: int = MAX_ZIP_BYTES,
    exclude_hashes: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Query MalwareBazaar by file type and download password-protected ZIPs."""
    host, port, path = validate_api_url(api_url)
    proxy = validate_proxy_url(proxy_url)
    safe_out = validate_out_dir(out_dir)
    if not (1 <= per_type <= MAX_PER_TYPE):
        raise FetchConfigError(f"--per-type must be in 1..{MAX_PER_TYPE}")
    if not (1 <= max_total <= MAX_TOTAL_HARD_CAP):
        raise FetchConfigError(f"--max-total must be in 1..{MAX_TOTAL_HARD_CAP}")
    if not math.isfinite(timeout) or not (1.0 <= timeout <= 120.0):
        raise FetchConfigError("--timeout must be finite in [1.0, 120.0]")

    ssl_ctx = _build_ssl_context(ca_cert)

    zips_dir = safe_out / "zips"
    zips_dir.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(zips_dir):
        raise FetchConfigError("zips output directory must not be a symlink/reparse point")

    family_map_path = safe_out / "family_map.json"
    family_map = _load_existing_family_map(family_map_path)

    # Step 1: Query candidates per allowlisted file_type (immediate free-text drop).
    candidates: list[tuple[str, str]] = []
    seen_hashes: set[str] = set()
    skipped_invalid_hash = 0
    skipped_excluded = 0

    for ftype in file_types:
        if len(candidates) >= max_total:
            break
        conn, resp = _post_form_open(
            host,
            port,
            path,
            {"query": "get_file_type", "file_type": ftype, "limit": str(per_type)},
            api_key=api_key,
            ssl_ctx=ssl_ctx,
            timeout=timeout,
            proxy=proxy,
        )
        try:
            doc = _read_json_capped(resp, max_bytes=max_json_bytes)
        finally:
            resp.close()
            conn.close()

        qstatus = str(doc.get("query_status") or "").strip().lower()
        if qstatus == "no_results":
            continue
        if qstatus != "ok":
            safe_status = re.sub(r"[^a-z0-9_-]", "", qstatus)[:32] or "unknown"
            raise FetchNetworkError(f"MalwareBazaar query failed: {safe_status}")

        rows = doc.get("data")
        if not isinstance(rows, list):
            raise FetchNetworkError("MalwareBazaar response missing 'data' list")

        for row in rows:
            if len(candidates) >= max_total:
                break
            if not isinstance(row, dict):
                skipped_invalid_hash += 1
                continue
            raw_sha = str(row.get("sha256_hash") or "").strip().lower()
            if not _SHA256_RE.fullmatch(raw_sha):
                skipped_invalid_hash += 1
                continue
            if raw_sha in seen_hashes:
                continue
            seen_hashes.add(raw_sha)
            if raw_sha in exclude_hashes:
                skipped_excluded += 1
                continue
            # Drop every free-text field (file_name, tags, comment, vendor_intel, ...).
            fam = sanitize_family(row.get("signature"))
            candidates.append((raw_sha, fam))

    # Step 2: Stream encrypted ZIPs (zero-unpack, PK\x03\x04 magic check, 64-MiB cap).
    # NOTE: MalwareBazaar's sha256_hash is the INNER sample hash (verified by
    # scripts/lab_ingest.py), NOT the outer encrypted ZIP hash.
    downloaded_sha256: list[str] = []
    skipped_existing = 0
    skipped_not_zip = 0
    skipped_oversize = 0
    skipped_truncated = 0

    for sample_sha, fam in candidates:
        dest_zip = zips_dir / f"{sample_sha}.zip"
        if _is_existing_valid_zip(dest_zip):
            skipped_existing += 1
            if sample_sha not in family_map or (
                family_map[sample_sha] == "unknown" and fam != "unknown"
            ):
                family_map[sample_sha] = fam
            continue

        conn, resp = _post_form_open(
            host,
            port,
            path,
            {"query": "get_file", "sha256_hash": sample_sha},
            api_key=api_key,
            ssl_ctx=ssl_ctx,
            timeout=timeout,
            proxy=proxy,
        )
        try:
            outcome = _stream_zip_to_file(resp, dest_zip, max_bytes=max_zip_bytes)
        finally:
            resp.close()
            conn.close()

        if outcome == "not_zip":
            skipped_not_zip += 1
            continue
        if outcome == "oversize":
            skipped_oversize += 1
            continue
        if outcome == "truncated":
            skipped_truncated += 1
            continue

        downloaded_sha256.append(sample_sha)
        if sample_sha not in family_map or (
            family_map[sample_sha] == "unknown" and fam != "unknown"
        ):
            family_map[sample_sha] = fam

    _write_json_atomic(family_map_path, family_map)

    summary: dict[str, Any] = {
        "schema": SCHEMA_SUMMARY,
        "fetched_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file_types": list(file_types),
        "per_type_limit": per_type,
        "max_total": max_total,
        "candidates_seen": len(candidates),
        "downloaded": len(downloaded_sha256),
        "skipped_existing": skipped_existing,
        "skipped_excluded": skipped_excluded,
        "skipped_not_zip": skipped_not_zip,
        "skipped_oversize": skipped_oversize,
        "skipped_truncated": skipped_truncated,
        "skipped_invalid_hash": skipped_invalid_hash,
        "downloaded_sha256": downloaded_sha256,
        "family_map_sha256": hashlib.sha256(family_map_path.read_bytes()).hexdigest(),
    }
    _write_json_atomic(safe_out / "fetch_summary.json", summary)
    return summary


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Zero-unpack MalwareBazaar API v1 fetcher for Malaz Lab."
    )
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory outside repo")
    ap.add_argument(
        "--file-types",
        type=str,
        required=True,
        help="Comma-separated allowlisted MalwareBazaar file types (e.g. pdf,exe,js)",
    )
    ap.add_argument(
        "--api-key-file",
        type=Path,
        required=True,
        help="Path to MalwareBazaar Auth-Key file (POSIX 0600/0400)",
    )
    ap.add_argument("--per-type", type=int, default=10, help="Max query limit per file type (1..1000)")
    ap.add_argument(
        "--exclude-hashes-file",
        type=Path,
        default=None,
        help="Optional UTF-8 text or JSON file of 64-hex SHA-256 hashes to skip",
    )
    ap.add_argument("--max-total", type=int, default=50, help="Max total samples per run (1..500)")
    ap.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-socket connect/read timeout in seconds (not total download cap)",
    )
    ap.add_argument("--api-url", type=str, default=DEFAULT_API_URL, help="Allowlisted API endpoint")
    ap.add_argument("--ca-cert", type=Path, default=None, help="Optional CA cert PEM bundle")
    ap.add_argument(
        "--proxy-url",
        type=str,
        default=None,
        help="Optional local loopback CONNECT proxy (e.g. http://127.0.0.1:3128)",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if os.environ.get("MALAZ_LAB_FETCH_CONFIRM") != "1":
        print(
            "FEHLER: Explizites Opt-in erforderlich: setze MALAZ_LAB_FETCH_CONFIRM=1",
            file=sys.stderr,
        )
        return 2
    try:
        file_types = parse_file_types(args.file_types)
        api_key = load_api_key(args.api_key_file)
        exclude_hashes = (
            load_exclude_hashes(args.exclude_hashes_file)
            if args.exclude_hashes_file is not None
            else frozenset()
        )
        summary = fetch_samples(
            out_dir=args.out_dir,
            file_types=file_types,
            api_key=api_key,
            api_url=args.api_url,
            per_type=args.per_type,
            max_total=args.max_total,
            timeout=args.timeout,
            ca_cert=args.ca_cert,
            proxy_url=args.proxy_url,
            exclude_hashes=exclude_hashes,
        )
    except FetchConfigError as exc:
        print(f"FEHLER: {exc}", file=sys.stderr)
        return 2
    except FetchNetworkError as exc:
        print(f"NETZWERKFEHLER: {exc}", file=sys.stderr)
        return 3

    print(
        f"Fetch OK: downloaded={summary['downloaded']}, "
        f"skipped_existing={summary['skipped_existing']}, "
        f"skipped_excluded={summary['skipped_excluded']}, "
        f"skipped_not_zip={summary['skipped_not_zip']}, "
        f"skipped_oversize={summary['skipped_oversize']}, "
        f"skipped_truncated={summary['skipped_truncated']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
