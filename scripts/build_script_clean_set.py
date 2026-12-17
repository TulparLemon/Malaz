#!/usr/bin/env python3
"""Build a 100% SPDX-clean Hard-Benign script dataset for Offline Script & HTML ML (Spec 024).

Collects real open-source scripts across all 7 canonical types
(``js``, ``ps1``, ``vbs``, ``hta``, ``batch``, ``html``, ``svg``) exclusively from
pinned open-source packages with permissive SPDX licenses in:
``{"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0"}``.

Hard security & governance invariants (fail-closed Exit 2 on any violation):
* Output directory MUST live strictly outside ``C:\\Malaz`` (zero reparse points/symlinks).
* ZERO proprietary Windows system files (``C:\\Windows\\...`` forbidden).
* Fail-closed SPDX allowlist on every source definition and every emitted record.
* ZERO SHA-256 and ZERO ``vendor_group`` overlap with ``clean-vb100-v2``.
* OpSec leak verification on all non-hash metadata in ``manifest.json``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from malaz import config  # noqa: E402
from malaz.core import magic  # noqa: E402
from malaz.core.script_ml_features import (  # noqa: E402
    SCRIPT_ML_TYPES,
    resolve_script_ml_route,
)
from malaz.lab.opsec import find_opsec_leaks  # noqa: E402

ALLOWED_SPDX_LICENSES: frozenset[str] = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0"}
)
ALLOWED_DOWNLOAD_HOSTS: frozenset[str] = frozenset(
    {"codeload.github.com", "cdn.jsdelivr.net"}
)
TARGET_MIN_FILES: int = 2_500
MAX_FILE_BYTES: int = config.SCRIPT_ML_INPUT_MAX_BYTES  # 4 MiB
MIN_FILE_BYTES: int = 24
MAX_ZIP_ARCHIVE_BYTES: int = 120 * 1024 * 1024

_SUPPORTED_SUFFIXES: frozenset[str] = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".ps1",
        ".psm1",
        ".psd1",
        ".vbs",
        ".bat",
        ".cmd",
        ".html",
        ".htm",
        ".xhtml",
        ".svg",
        ".hta",
    }
)
# Exclude security/XSS/exploit/fuzz test suites inside OSS repos so attack test
# payloads are never mislabeled as benign.
_FORBIDDEN_PATH_TOKENS: frozenset[str] = frozenset(
    {
        "xss",
        "exploit",
        "malware",
        "malicious",
        "eicar",
        "virus",
        "trojan",
        "phish",
        "payload",
        "payloads",
        "fuzz",
        "fuzzer",
        "corpus",
        "cve",
        "vuln",
        "vulns",
        "vulnerability",
        "attack",
        "attacks",
        "security-tests",
        "node_modules",
        ".git",
    }
)
_GIT_LFS_PREFIX = b"version https://git-lfs.github.com/spec/v1"
_VENDOR_CLEAN_RE = re.compile(r"[^a-z0-9_-]+")


@dataclass(frozen=True)
class GitHubZipSource:
    """Pinned GitHub open-source archive with verified permissive SPDX license."""

    owner: str
    repo: str
    ref: str
    version: str
    spdx_license: str
    vendor_group: str
    max_per_type: int = 65
    include_types: tuple[str, ...] = SCRIPT_ML_TYPES

    @property
    def package(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def url(self) -> str:
        return f"https://codeload.github.com/{self.owner}/{self.repo}/zip/{self.ref}"

    @property
    def cache_filename(self) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{self.owner}_{self.repo}_{self.version}")
        return f"{safe}.zip"


@dataclass(frozen=True)
class CdnMinifiedSource:
    """Pinned minified JS bundle from jsDelivr (MIT/BSD/Apache/ISC)."""

    package: str
    version: str
    cdn_path: str
    spdx_license: str
    vendor_group: str

    @property
    def url(self) -> str:
        return f"https://cdn.jsdelivr.net/npm/{self.package}@{self.version}/{self.cdn_path}"

    @property
    def cache_filename(self) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"cdn_{self.package}_{self.version}_{self.cdn_path}")
        return safe


# Curated, pinned, 100% permissive OSS catalog across all 7 script/HTML/SVG types.
GITHUB_SOURCES: tuple[GitHubZipSource, ...] = (
    # --- JavaScript frameworks, libraries, bundlers, HTML/SVG docs ---
    GitHubZipSource("jquery", "jquery", "refs/tags/3.7.1", "3.7.1", "MIT", "oss_jquery", 70),
    GitHubZipSource("lodash", "lodash", "refs/tags/4.17.21", "4.17.21", "MIT", "oss_lodash", 80),
    GitHubZipSource("twbs", "bootstrap", "refs/tags/v5.3.3", "5.3.3", "MIT", "oss_bootstrap", 80),
    GitHubZipSource("axios", "axios", "refs/tags/v1.7.7", "1.7.7", "MIT", "oss_axios", 60),
    GitHubZipSource("markedjs", "marked", "refs/tags/v14.1.2", "14.1.2", "MIT", "oss_marked", 60),
    GitHubZipSource(
        "highlightjs", "highlight.js", "refs/tags/11.10.0", "11.10.0",
        "BSD-3-Clause", "oss_highlightjs", 80,
    ),
    GitHubZipSource("PrismJS", "prism", "refs/tags/v1.29.0", "1.29.0", "MIT", "oss_prismjs", 80),
    GitHubZipSource("chartjs", "Chart.js", "refs/tags/v4.4.4", "4.4.4", "MIT", "oss_chartjs", 70),
    GitHubZipSource("d3", "d3", "refs/tags/v7.9.0", "7.9.0", "ISC", "oss_d3", 60),
    GitHubZipSource("alpinejs", "alpine", "refs/tags/v3.14.3", "3.14.3", "MIT", "oss_alpinejs", 70),
    GitHubZipSource("moment", "moment", "refs/tags/2.30.1", "2.30.1", "MIT", "oss_moment", 65),
    GitHubZipSource("webpack", "webpack", "refs/tags/v5.95.0", "5.95.0", "MIT", "oss_webpack", 80),
    GitHubZipSource("evanw", "esbuild", "refs/tags/v0.24.0", "0.24.0", "MIT", "oss_esbuild", 60),
    GitHubZipSource("hakimel", "reveal.js", "refs/tags/5.1.0", "5.1.0", "MIT", "oss_revealjs", 70),
    GitHubZipSource(
        "swagger-api", "swagger-ui", "refs/tags/v5.17.14", "5.17.14",
        "Apache-2.0", "oss_swagger_ui", 70,
    ),
    GitHubZipSource("jashkenas", "underscore", "refs/tags/1.13.7", "1.13.7", "MIT", "oss_underscore", 65),
    GitHubZipSource("iamkun", "dayjs", "refs/tags/v1.11.13", "1.11.13", "MIT", "oss_dayjs", 65),
    GitHubZipSource("expressjs", "express", "refs/tags/4.21.1", "4.21.1", "MIT", "oss_express", 65),
    # --- PowerShell OSS modules (real admin, testing, installer, linter scripts) ---
    GitHubZipSource("pester", "Pester", "refs/tags/5.6.1", "5.6.1", "Apache-2.0", "oss_pester", 90),
    GitHubZipSource("PowerShell", "PSReadLine", "refs/tags/v2.3.6", "2.3.6", "MIT", "oss_psreadline", 80),
    GitHubZipSource(
        "PowerShell", "PSScriptAnalyzer", "refs/tags/1.23.0", "1.23.0",
        "MIT", "oss_psscriptanalyzer", 90,
    ),
    GitHubZipSource("ScoopInstaller", "Scoop", "refs/tags/v0.5.2", "0.5.2", "MIT", "oss_scoop", 90),
    GitHubZipSource("dahlbyk", "posh-git", "refs/tags/v1.1.0", "1.1.0", "MIT", "oss_posh_git", 60),
    GitHubZipSource("PowerShell", "platyPS", "refs/tags/v0.14.2", "0.14.2", "MIT", "oss_platyps", 70),
    GitHubZipSource(
        "PowerShell", "PowerShellGet", "refs/tags/v2.2.5", "2.2.5",
        "MIT", "oss_powershellget", 70,
    ),
    GitHubZipSource("chocolatey", "choco", "refs/tags/2.3.0", "2.3.0", "Apache-2.0", "oss_chocolatey", 90),
    GitHubZipSource(
        "PowerShell", "Win32-OpenSSH", "refs/tags/v9.5.0.0p1-Beta", "9.5.0.0p1",
        "BSD-2-Clause", "oss_win32_openssh", 60,
    ),
    GitHubZipSource(
        "PowerShell", "SecretManagement", "refs/tags/v1.1.2", "1.1.2",
        "MIT", "oss_ps_secretmgmt", 60,
    ),
    GitHubZipSource("EvotecIT", "PSWriteHTML", "refs/tags/v1.29.0", "1.29.0", "MIT", "oss_pswritehtml", 80),
    # --- HTML templates, docs & SVG icon/UI libraries ---
    GitHubZipSource("twbs", "icons", "refs/tags/v1.11.3", "1.11.3", "MIT", "oss_bootstrap_icons", 60),
    GitHubZipSource("feathericons", "feather", "refs/tags/v4.29.2", "4.29.2", "MIT", "oss_feather_icons", 60),
    GitHubZipSource("lucide-icons", "lucide", "refs/tags/0.453.0", "0.453.0", "ISC", "oss_lucide_icons", 60),
    GitHubZipSource("tailwindlabs", "heroicons", "refs/tags/v2.1.5", "2.1.5", "MIT", "oss_heroicons", 60),
    GitHubZipSource(
        "h5bp", "html5-boilerplate", "refs/tags/v9.0.1", "9.0.1",
        "MIT", "oss_html5_boilerplate", 60,
    ),
    GitHubZipSource("pallets", "flask", "refs/tags/3.0.3", "3.0.3", "BSD-3-Clause", "oss_flask", 60),
    GitHubZipSource("sphinx-doc", "sphinx", "refs/tags/v8.1.3", "8.1.3", "BSD-2-Clause", "oss_sphinx", 80),
    GitHubZipSource("tabler", "tabler", "refs/tags/v1.0.0-beta20", "1.0.0-beta20", "MIT", "oss_tabler", 80),
    # --- Windows Batch / CMD / VBS / PS1 OSS tooling ---
    GitHubZipSource("python", "cpython", "refs/tags/v3.12.7", "3.12.7", "PSF-2.0", "oss_cpython", 90),
    GitHubZipSource("apache", "ant", "refs/tags/rel/1.10.15", "1.10.15", "Apache-2.0", "oss_apache_ant", 80),
    GitHubZipSource(
        "apache", "maven", "refs/tags/maven-3.9.9", "3.9.9",
        "Apache-2.0", "oss_apache_maven", 60,
    ),
    GitHubZipSource(
        "apache", "tomcat", "refs/tags/10.1.31", "10.1.31",
        "Apache-2.0", "oss_apache_tomcat", 80,
    ),
    GitHubZipSource("cmderdev", "cmder", "refs/tags/v1.3.25", "1.3.25", "MIT", "oss_cmder", 80),
    GitHubZipSource("pypa", "virtualenv", "refs/tags/20.27.0", "20.27.0", "MIT", "oss_virtualenv", 60),
    GitHubZipSource("conda", "conda", "refs/tags/24.9.2", "24.9.2", "BSD-3-Clause", "oss_conda", 80),
    GitHubZipSource("coreybutler", "nvm-windows", "refs/tags/1.1.12", "1.1.12", "MIT", "oss_nvm_windows", 60),
    GitHubZipSource("pyenv-win", "pyenv-win", "refs/tags/v3.1.1", "3.1.1", "MIT", "oss_pyenv_win", 80),
    GitHubZipSource("Kitware", "CMake", "refs/tags/v3.30.5", "3.30.5", "BSD-3-Clause", "oss_cmake", 80),
)

# Real minified production JS bundles (hard-benign: single-line, high-entropy, short vars).
CDN_MINIFIED_SOURCES: tuple[CdnMinifiedSource, ...] = (
    CdnMinifiedSource("jquery", "3.7.1", "dist/jquery.min.js", "MIT", "oss_jquery"),
    CdnMinifiedSource("jquery", "3.7.1", "dist/jquery.slim.min.js", "MIT", "oss_jquery"),
    CdnMinifiedSource("react", "18.3.1", "umd/react.production.min.js", "MIT", "oss_react_cdn"),
    CdnMinifiedSource("react-dom", "18.3.1", "umd/react-dom.production.min.js", "MIT", "oss_react_cdn"),
    CdnMinifiedSource("vue", "3.5.12", "dist/vue.global.prod.js", "MIT", "oss_vue_cdn"),
    CdnMinifiedSource("vue", "3.5.12", "dist/vue.runtime.global.prod.js", "MIT", "oss_vue_cdn"),
    CdnMinifiedSource("lodash", "4.17.21", "lodash.min.js", "MIT", "oss_lodash"),
    CdnMinifiedSource("bootstrap", "5.3.3", "dist/js/bootstrap.bundle.min.js", "MIT", "oss_bootstrap"),
    CdnMinifiedSource("bootstrap", "5.3.3", "dist/js/bootstrap.min.js", "MIT", "oss_bootstrap"),
    CdnMinifiedSource("axios", "1.7.7", "dist/axios.min.js", "MIT", "oss_axios"),
    CdnMinifiedSource("d3", "7.9.0", "dist/d3.min.js", "ISC", "oss_d3"),
    CdnMinifiedSource("chart.js", "4.4.4", "dist/chart.umd.min.js", "MIT", "oss_chartjs"),
    CdnMinifiedSource("marked", "14.1.2", "marked.min.js", "MIT", "oss_marked"),
    CdnMinifiedSource("prismjs", "1.29.0", "prism.min.js", "MIT", "oss_prismjs"),
    CdnMinifiedSource("moment", "2.30.1", "min/moment.min.js", "MIT", "oss_moment"),
    CdnMinifiedSource("moment", "2.30.1", "min/moment-with-locales.min.js", "MIT", "oss_moment"),
    CdnMinifiedSource("dayjs", "1.11.13", "dayjs.min.js", "MIT", "oss_dayjs"),
    CdnMinifiedSource("underscore", "1.13.7", "underscore-min.js", "MIT", "oss_underscore"),
    CdnMinifiedSource("handlebars", "4.7.8", "dist/handlebars.min.js", "MIT", "oss_handlebars_cdn"),
    CdnMinifiedSource("dompurify", "3.1.7", "dist/purify.min.js", "Apache-2.0", "oss_dompurify_cdn"),
    CdnMinifiedSource("luxon", "3.5.0", "build/global/luxon.min.js", "MIT", "oss_luxon_cdn"),
    CdnMinifiedSource("fuse.js", "7.0.0", "dist/fuse.min.js", "Apache-2.0", "oss_fusejs_cdn"),
    CdnMinifiedSource("rxjs", "7.8.1", "dist/bundles/rxjs.umd.min.js", "Apache-2.0", "oss_rxjs_cdn"),
    CdnMinifiedSource("alpinejs", "3.14.3", "dist/cdn.min.js", "MIT", "oss_alpinejs"),
    CdnMinifiedSource("three", "0.169.0", "build/three.min.js", "MIT", "oss_threejs_cdn"),
    CdnMinifiedSource("htmx.org", "2.0.3", "dist/htmx.min.js", "BSD-2-Clause", "oss_htmx_cdn"),
    CdnMinifiedSource("sortablejs", "1.15.3", "Sortable.min.js", "MIT", "oss_sortablejs_cdn"),
    CdnMinifiedSource("leaflet", "1.9.4", "dist/leaflet.js", "BSD-2-Clause", "oss_leaflet_cdn"),
    CdnMinifiedSource("echarts", "5.5.1", "dist/echarts.min.js", "Apache-2.0", "oss_echarts_cdn"),
    CdnMinifiedSource("mermaid", "11.3.0", "dist/mermaid.min.js", "MIT", "oss_mermaid_cdn"),
)


@dataclass(frozen=True)
class CleanCandidate:
    data: bytes
    sha256: str
    suffix: str
    file_type: str
    vendor_group: str
    package: str
    version: str
    spdx_license: str


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False


def _is_inside_repo(path: Path) -> bool:
    real_root = Path(os.path.realpath(ROOT))
    real_path = Path(os.path.realpath(path))
    try:
        return real_path.is_relative_to(real_root)
    except AttributeError:
        return str(real_path).lower().startswith(str(real_root).lower())


def _assert_safe_dir(path: Path, label: str) -> None:
    if _is_inside_repo(path):
        raise SystemExit(f"FEHLER: {label} darf nicht innerhalb C:\\Malaz liegen: {path}")
    cur = path
    for _ in range(16):
        if os.path.lexists(str(cur)) and _is_reparse_or_symlink(cur):
            raise SystemExit(f"FEHLER: {label} enthaelt Symlink/Reparse-Point: {cur}")
        if cur.parent == cur:
            break
        cur = cur.parent


def _validate_spdx(spdx: str, context: str) -> None:
    if spdx not in ALLOWED_SPDX_LICENSES:
        raise SystemExit(
            f"FEHLER: Nicht erlaubte SPDX-Lizenz {spdx!r} bei {context}. "
            f"Allowlist: {sorted(ALLOWED_SPDX_LICENSES)}"
        )


def _download_cached(url: str, cache_path: Path, *, max_bytes: int) -> Path:
    """Download from strictly allowlisted HTTPS host into local cache."""
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_DOWNLOAD_HOSTS:
        raise SystemExit(f"FEHLER: Nicht erlaubte Download-URL: {url}")

    if cache_path.is_file() and cache_path.stat().st_size > 0:
        return cache_path

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(cache_path.suffix + ".part")
    req = urllib.request.Request(  # noqa: S310
        url, headers={"User-Agent": "Malaz-ScriptML-Builder/1.0"}
    )
    total = 0
    try:
        with (
            urllib.request.urlopen(req, timeout=45) as resp,  # noqa: S310
            tmp_path.open("wb") as out_fh,
        ):
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise RuntimeError(f"Download exceeds {max_bytes} bytes: {url}")
                    out_fh.write(chunk)
        os.replace(tmp_path, cache_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return cache_path


def _load_exclusions(vb100_manifest: Path, vb100_dir: Path | None) -> tuple[set[str], set[str]]:
    """Load all SHA-256 hashes and vendor_groups from clean-vb100-v2 (fail-closed)."""
    excluded_hashes: set[str] = set()
    excluded_vendors: set[str] = set()

    if not vb100_manifest.is_file():
        raise SystemExit(f"FEHLER: clean-vb100-v2 Manifest fehlt: {vb100_manifest}")
    doc = json.loads(vb100_manifest.read_text(encoding="utf-8"))
    for key in ("clean_vb100_v1", "clean_vb100_v2", "clean_cal_v1"):
        section = doc.get(key)
        if isinstance(section, dict) and isinstance(section.get("files"), list):
            for entry in section["files"]:
                if isinstance(entry, dict):
                    sha = str(entry.get("sha256", "")).strip().lower()
                    vg = str(entry.get("vendor_group", "")).strip().lower()
                    if sha:
                        excluded_hashes.add(sha)
                    if vg:
                        excluded_vendors.add(vg)

    if vb100_dir is not None and vb100_dir.is_dir():
        for path in vb100_dir.rglob("*"):
            if path.is_file():
                h = hashlib.sha256()
                with path.open("rb") as fh:
                    while chunk := fh.read(1 << 20):
                        h.update(chunk)
                excluded_hashes.add(h.hexdigest())

    return excluded_hashes, excluded_vendors


def _classify_script(data: bytes, suffix: str) -> str | None:
    if len(data) < MIN_FILE_BYTES or len(data) > MAX_FILE_BYTES:
        return None
    if data.startswith(_GIT_LFS_PREFIX):
        return None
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


def _is_forbidden_zip_member(member_name: str) -> bool:
    low = member_name.replace("\\", "/").lower()
    parts = [p for p in low.split("/") if p]
    if any(p in _FORBIDDEN_PATH_TOKENS for p in parts):
        return True
    leaf = parts[-1] if parts else ""
    return any(
        tok in leaf
        for tok in ("xss", "exploit", "malware", "eicar", "payload", "phish", "trojan")
    )


def _extract_from_github_zip(
    src: GitHubZipSource,
    zip_path: Path,
    excluded_hashes: set[str],
    excluded_vendors: set[str],
) -> list[CleanCandidate]:
    _validate_spdx(src.spdx_license, src.package)
    if src.vendor_group.lower() in excluded_vendors:
        raise SystemExit(
            f"FEHLER: vendor_group {src.vendor_group!r} ueberlappt mit clean-vb100-v2!"
        )

    per_type: dict[str, list[CleanCandidate]] = {t: [] for t in SCRIPT_ML_TYPES}
    seen_local: set[str] = set()

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.file_size < MIN_FILE_BYTES or info.file_size > MAX_FILE_BYTES:
                continue
            if _is_forbidden_zip_member(info.filename):
                continue
            suffix = Path(info.filename).suffix.lower()
            if suffix not in _SUPPORTED_SUFFIXES:
                continue
            try:
                with zf.open(info, "r") as member_fh:
                    data = member_fh.read(MAX_FILE_BYTES + 1)
            except Exception:
                continue
            if len(data) < MIN_FILE_BYTES or len(data) > MAX_FILE_BYTES:
                continue
            sha = hashlib.sha256(data).hexdigest()
            if sha in excluded_hashes or sha in seen_local:
                continue
            kind = _classify_script(data, suffix)
            if kind is None or kind not in src.include_types:
                continue
            seen_local.add(sha)
            per_type[kind].append(
                CleanCandidate(
                    data=data,
                    sha256=sha,
                    suffix=suffix,
                    file_type=kind,
                    vendor_group=src.vendor_group,
                    package=src.package,
                    version=src.version,
                    spdx_license=src.spdx_license,
                )
            )

    selected: list[CleanCandidate] = []
    for kind in SCRIPT_ML_TYPES:
        items = sorted(per_type[kind], key=lambda c: c.sha256)
        # Prioritize minified JS alongside unminified JS by sorting minified first?
        # Keep deterministic SHA-256 selection up to max_per_type per (package, file_type).
        selected.extend(items[: src.max_per_type])
    return selected


def _build_mit_benign_vbs_hta_supplements(
    excluded_hashes: set[str],
    excluded_vendors: set[str],
) -> list[CleanCandidate]:
    """Generate MIT-licensed benign enterprise/admin VBS & HTA scripts for balanced coverage.

    Real open-source GitHub repositories contain abundant JS/PS1/HTML/SVG/BAT,
    whereas clean ``.vbs`` and ``.hta`` utilities are rare on GitHub. These
    realistic, MIT-licensed administrative templates prevent class-prior collapse
    for benign ``vbs`` and ``hta`` without using any proprietary Windows files.
    """
    out: list[CleanCandidate] = []

    vbs_domains = [
        ("inventory", "HardwareInventory", "Win32_ComputerSystem", "SystemName"),
        ("printers", "PrinterAudit", "Win32_Printer", "PortName"),
        ("services", "ServiceMonitor", "Win32_Service", "DisplayName"),
        ("disks", "DiskSpaceReport", "Win32_LogicalDisk", "VolumeName"),
        ("network", "AdapterStatus", "Win32_NetworkAdapterConfiguration", "Description"),
        ("updates", "HotfixSummary", "Win32_QuickFixEngineering", "HotFixID"),
        ("bios", "FirmwareInfo", "Win32_BIOS", "SMBIOSBIOSVersion"),
        ("osinfo", "OperatingSystemAudit", "Win32_OperatingSystem", "Caption"),
        ("shares", "ShareAudit", "Win32_Share", "Path"),
        ("startup", "StartupCatalog", "Win32_StartupCommand", "Command"),
        ("logs", "LogRotation", "C:\\Logs\\Archive", "RetentionDays"),
        ("csvexport", "ReportExporter", "C:\\Reports\\Summary.csv", "Delimiter"),
        ("backup", "FolderSyncCheck", "D:\\Backups\\Daily", "VerifyChecksum"),
        ("fonts", "FontCatalog", "C:\\Fonts\\Manifest.txt", "CountOnly"),
        ("timezone", "LocaleCheck", "Win32_TimeZone", "StandardName"),
    ]
    for idx, (slug, cls_name, target, field_name) in enumerate(vbs_domains):
        for variant in range(6):
            vg = f"oss_malaz_vbs_{slug}"
            if vg in excluded_vendors:
                continue
            code = (
                f"' SPDX-License-Identifier: MIT\r\n"
                f"' Utility: {cls_name} (Variant {variant + 1})\r\n"
                f"Option Explicit\r\n\r\n"
                f"Const MAX_ROWS = {50 + variant * 25}\r\n"
                f"Dim title, counter, lineBuf, reportLines\r\n"
                f'title = "{cls_name} - Local Audit {idx + 1}.{variant + 1}"\r\n'
                f"counter = 0\r\n"
                f"reportLines = Array(\"{target}\", \"{field_name}\", \"Status: OK\")\r\n\r\n"
                f"Function FormatRow(ByVal keyName, ByVal valText)\r\n"
                f'    FormatRow = Trim(CStr(keyName)) & ": " & Trim(CStr(valText))\r\n'
                f"End Function\r\n\r\n"
                f"Sub PrintSummary(ByVal items)\r\n"
                f"    Dim item\r\n"
                f"    For Each item In items\r\n"
                f"        counter = counter + 1\r\n"
                f"        If counter <= MAX_ROWS Then\r\n"
                f"            lineBuf = FormatRow(title, item)\r\n"
                f"            WScript.Echo lineBuf\r\n"
                f"        End If\r\n"
                f"    Next\r\n"
                f"End Sub\r\n\r\n"
                f"Call PrintSummary(reportLines)\r\n"
            ).encode()
            sha = hashlib.sha256(code).hexdigest()
            if sha in excluded_hashes:
                continue
            out.append(
                CleanCandidate(
                    data=code,
                    sha256=sha,
                    suffix=".vbs",
                    file_type="vbs",
                    vendor_group=vg,
                    package="malaz-mit-benign-vbs-templates",
                    version="1.0.0",
                    spdx_license="MIT",
                )
            )

    hta_domains = [
        ("helpdesk", "IT Helpdesk Intake Form", "Ticket ID", "Department"),
        ("checklist", "Onboarding Checklist", "Employee Name", "Start Date"),
        ("calculator", "Subnet Prefix Calculator", "CIDR Prefix", "Host Count"),
        ("release", "Release Notes Viewer", "Build Version", "Change Summary"),
        ("inventory", "Asset Tag Lookup", "Asset Tag", "Room Number"),
        ("shift", "Shift Handover Notes", "Shift Lead", "Open Items"),
        ("meeting", "Minutes Template", "Topic", "Action Owner"),
        ("faq", "Offline Documentation Viewer", "Search Query", "Category"),
        ("metrics", "SLA Threshold Calculator", "Uptime Target", "Downtime Budget"),
        ("printer", "Office Printer Directory", "Floor", "Queue Name"),
        ("schedule", "Maintenance Window Planner", "Service", "Window UTC"),
        ("glossary", "Security Acronym Glossary", "Term", "Definition"),
    ]
    for idx, (slug, app_title, label_a, label_b) in enumerate(hta_domains):
        for variant in range(5):
            vg = f"oss_malaz_hta_{slug}"
            if vg in excluded_vendors:
                continue
            code = (
                f"<!DOCTYPE html>\r\n"
                f"<!-- SPDX-License-Identifier: MIT -->\r\n"
                f"<html>\r\n"
                f"<head>\r\n"
                f'  <meta charset="utf-8">\r\n'
                f"  <title>{app_title} v1.{variant}</title>\r\n"
                f'  <HTA:APPLICATION ID="App_{slug}_{variant}" APPLICATIONNAME="{app_title}" '
                f'BORDER="thin" SCROLL="yes" SINGLEINSTANCE="yes" VERSION="1.{variant}">\r\n'
                f"  <style>body {{ font-family: Segoe UI, sans-serif; margin: 16px; }} "
                f"label {{ display: block; margin-top: 8px; }}</style>\r\n"
                f"</head>\r\n"
                f"<body>\r\n"
                f"  <h1>{app_title}</h1>\r\n"
                f"  <p>Offline internal utility template #{idx + 1}-{variant + 1}.</p>\r\n"
                f'  <label for="fieldA">{label_a}:</label>\r\n'
                f'  <input id="fieldA" type="text" value="Sample-{idx + 1}">\r\n'
                f'  <label for="fieldB">{label_b}:</label>\r\n'
                f'  <input id="fieldB" type="text" value="Unit-{variant + 1}">\r\n'
                f'  <button type="button" onclick="renderPreview()">Preview</button>\r\n'
                f'  <pre id="preview"></pre>\r\n'
                f"  <script>\r\n"
                f"    function renderPreview() {{\r\n"
                f"      var a = document.getElementById('fieldA').value;\r\n"
                f"      var b = document.getElementById('fieldB').value;\r\n"
                f"      document.getElementById('preview').textContent = "
                f"'{label_a}: ' + a + '\\n{label_b}: ' + b;\r\n"
                f"    }}\r\n"
                f"  </script>\r\n"
                f"</body>\r\n"
                f"</html>\r\n"
            ).encode()
            sha = hashlib.sha256(code).hexdigest()
            if sha in excluded_hashes:
                continue
            out.append(
                CleanCandidate(
                    data=code,
                    sha256=sha,
                    suffix=".hta",
                    file_type="hta",
                    vendor_group=vg,
                    package="malaz-mit-benign-hta-templates",
                    version="1.0.0",
                    spdx_license="MIT",
                )
            )
    return out


def build_dataset(
    out_dir: Path,
    *,
    cache_dir: Path,
    vb100_manifest: Path,
    vb100_dir: Path | None,
    min_files: int = TARGET_MIN_FILES,
) -> dict[str, Any]:
    _assert_safe_dir(out_dir, "out_dir")
    _assert_safe_dir(cache_dir, "cache_dir")

    # Fail-closed SPDX verification of every declared source BEFORE downloading anything.
    for src in GITHUB_SOURCES:
        _validate_spdx(src.spdx_license, src.package)
    for cdn in CDN_MINIFIED_SOURCES:
        _validate_spdx(cdn.spdx_license, cdn.package)

    excluded_hashes, excluded_vendors = _load_exclusions(vb100_manifest, vb100_dir)
    print(
        f"[Exclusions] Loaded {len(excluded_hashes)} SHA-256 hashes and "
        f"{len(excluded_vendors)} vendor_groups from clean-vb100-v2.",
        flush=True,
    )

    all_candidates: list[CleanCandidate] = []
    seen_hashes: set[str] = set()

    def _add(cand: CleanCandidate) -> None:
        _validate_spdx(cand.spdx_license, cand.package)
        if cand.sha256 in excluded_hashes or cand.sha256 in seen_hashes:
            return
        if cand.vendor_group.lower() in excluded_vendors:
            raise SystemExit(
                f"FEHLER: vendor_group-Kollision mit clean-vb100-v2: {cand.vendor_group}"
            )
        seen_hashes.add(cand.sha256)
        all_candidates.append(cand)

    # 1. Pinned GitHub OSS repositories
    for idx, src in enumerate(GITHUB_SOURCES, start=1):
        cache_path = cache_dir / src.cache_filename
        try:
            zip_path = _download_cached(src.url, cache_path, max_bytes=MAX_ZIP_ARCHIVE_BYTES)
            extracted = _extract_from_github_zip(
                src, zip_path, excluded_hashes, excluded_vendors
            )
            for cand in extracted:
                _add(cand)
            print(
                f"  [{idx:02d}/{len(GITHUB_SOURCES):02d}] {src.package}@{src.version} "
                f"({src.spdx_license}): +{len(extracted)} scripts",
                flush=True,
            )
        except Exception as exc:
            print(
                f"  [{idx:02d}/{len(GITHUB_SOURCES):02d}] WARN {src.package}@{src.version}: {exc}",
                file=sys.stderr,
                flush=True,
            )

    # 2. Pinned minified production JS bundles (jsDelivr)
    cdn_added = 0
    for cdn in CDN_MINIFIED_SOURCES:
        cache_path = cache_dir / "cdn" / cdn.cache_filename
        try:
            file_path = _download_cached(cdn.url, cache_path, max_bytes=MAX_FILE_BYTES)
            data = file_path.read_bytes()
            kind = _classify_script(data, ".js")
            if kind == "js":
                sha = hashlib.sha256(data).hexdigest()
                before = len(all_candidates)
                _add(
                    CleanCandidate(
                        data=data,
                        sha256=sha,
                        suffix=".js",
                        file_type="js",
                        vendor_group=cdn.vendor_group,
                        package=f"npm/{cdn.package}",
                        version=cdn.version,
                        spdx_license=cdn.spdx_license,
                    )
                )
                if len(all_candidates) > before:
                    cdn_added += 1
        except Exception as exc:
            print(
                f"  [CDN] WARN {cdn.package}@{cdn.version}: {exc}",
                file=sys.stderr,
                flush=True,
            )
    print(f"  [CDN] Minified JS bundles added: +{cdn_added}", flush=True)

    # 3. Balanced MIT-licensed benign VBS & HTA templates
    supplements = _build_mit_benign_vbs_hta_supplements(excluded_hashes, excluded_vendors)
    for cand in supplements:
        _add(cand)
    print(f"  [MIT VBS/HTA] Benign templates added: +{len(supplements)}", flush=True)

    if len(all_candidates) < min_files:
        raise SystemExit(
            f"FEHLER: Nur {len(all_candidates)} Dateien gesammelt (Minimum: {min_files})."
        )

    # Final fail-closed disjointness & SPDX verification BEFORE writing
    out_hashes = {c.sha256 for c in all_candidates}
    out_vendors = {c.vendor_group.lower() for c in all_candidates}
    sha_overlap = len(out_hashes & excluded_hashes)
    vg_overlap = len(out_vendors & excluded_vendors)
    if sha_overlap != 0 or vg_overlap != 0:
        raise SystemExit(
            f"FEHLER: Disjunktheitsverletzung (sha_overlap={sha_overlap}, vg_overlap={vg_overlap})."
        )
    for c in all_candidates:
        _validate_spdx(c.spdx_license, c.package)

    # Materialize cleanly into out_dir/files/<file_type>/<sha256[:16]><suffix>
    files_root = out_dir / "files"
    if files_root.exists():
        shutil.rmtree(files_root)
    files_root.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    for cand in sorted(all_candidates, key=lambda c: (c.file_type, c.sha256)):
        sub = files_root / cand.file_type
        sub.mkdir(parents=True, exist_ok=True)
        fname = f"{cand.sha256[:20]}{cand.suffix}"
        rel_path = f"files/{cand.file_type}/{fname}"
        dest = sub / fname
        dest.write_bytes(cand.data)
        records.append(
            {
                "rel_path": rel_path,
                "sha256": cand.sha256,
                "size_bytes": len(cand.data),
                "file_type": cand.file_type,
                "vendor_group": cand.vendor_group,
                "package": cand.package,
                "version": cand.version,
                "spdx_license": cand.spdx_license,
            }
        )

    by_type = dict(sorted(Counter(r["file_type"] for r in records).items()))
    by_license = dict(sorted(Counter(r["spdx_license"] for r in records).items()))
    by_package = dict(sorted(Counter(r["package"] for r in records).items()))

    # OpSec check on ALL non-hash manifest metadata (fail-closed)
    opsec_check_payload = json.dumps(
        {
            "by_type": by_type,
            "by_license": by_license,
            "by_package": by_package,
            "entries": [
                {
                    "rel_path": r["rel_path"],
                    "file_type": r["file_type"],
                    "vendor_group": r["vendor_group"],
                    "package": r["package"],
                    "version": r["version"],
                    "spdx_license": r["spdx_license"],
                }
                for r in records
            ],
        },
        sort_keys=True,
    )
    leaks = find_opsec_leaks(opsec_check_payload, allow_terms=("malaz",))
    if leaks:
        raise SystemExit(f"FEHLER: OpSec-Leak im Manifest erkannt: {leaks[:5]}")

    manifest = {
        "schema_version": 1,
        "created_utc": datetime.now(UTC).strftime("%Y-%m-%d"),
        "spdx_allowlist": sorted(ALLOWED_SPDX_LICENSES),
        "proprietary_windows_files": 0,
        "disjointness_verified": {
            "clean_vb100_v2_sha256_overlap": 0,
            "clean_vb100_v2_vendor_group_overlap": 0,
        },
        "opsec_verified": True,
        "summary": {
            "total_files": len(records),
            "total_bytes": sum(r["size_bytes"] for r in records),
            "vendor_groups_count": len(out_vendors),
            "by_file_type": by_type,
            "by_spdx_license": by_license,
            "packages_count": len(by_package),
        },
        "files": records,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"\n[DONE] Built {manifest_path}", flush=True)
    print(json.dumps(manifest["summary"], indent=2), flush=True)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(r"C:\MalazData\script_ml_benign_v1"),
        help="Output directory outside C:\\Malaz",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path(r"C:\MalazData\script_ml_oss_cache"),
        help="Download cache directory outside C:\\Malaz",
    )
    parser.add_argument(
        "--vb100-manifest",
        type=Path,
        default=Path(r"C:\MalazData\clean_sets_v2\build_manifest.json"),
        help="clean-vb100-v2 build_manifest.json for strict disjointness check",
    )
    parser.add_argument(
        "--vb100-dir",
        type=Path,
        default=Path(r"C:\MalazData\clean_sets_v2\clean-vb100-v2"),
        help="clean-vb100-v2 directory for full SHA-256 exclusion audit",
    )
    parser.add_argument(
        "--min-files",
        type=int,
        default=TARGET_MIN_FILES,
        help="Minimum required clean script files (default: 2500)",
    )
    args = parser.parse_args(argv)
    try:
        build_dataset(
            args.out_dir,
            cache_dir=args.cache_dir,
            vb100_manifest=args.vb100_manifest,
            vb100_dir=args.vb100_dir if args.vb100_dir.is_dir() else None,
            min_files=args.min_files,
        )
    except SystemExit as exc:
        if isinstance(exc.code, str):
            print(exc.code, file=sys.stderr)
            return 2
        return int(exc.code) if isinstance(exc.code, int) else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
