#!/usr/bin/env python3
"""Deterministic, OpSec- & license-clean real-world Clean-Set builder for Malaz Lab.

Implements Spec 018 § 7.2 (Phase C / QA-005):
* Builds two strictly disjoint clean corpora outside the repository:
    1. ``clean-cal-v1`` (~400 files) for multi-round rule/threshold calibration.
    2. ``clean-vb100-v1`` (>= 1,000 files, strictly <= 900 MiB total) as a
       single-shot blind FP evaluation holdout (~850 files <= 2 MiB across 9
       categories + ~150 Hard-Benign PEs 2-10 MiB).
  Optionally also emits ``clean-vb100-std`` + ``clean-vb100-hardpe`` split
  directories so long AV/full_offline runs can be executed in two fast batches
  and aggregated via ``scripts/lab_compare.py --fp-only``.
* 100% offline-by-default (zero network calls).
* Enforces strict vendor/project disjointness (anti-sibling-leakage): every
  ``vendor_group`` is assigned exclusively to ``cal`` OR ``vb100``, never both.
* Enforces zero SHA-256 overlap, zero private user folders, no symlinks/reparse
  points, strict path confinement outside the Git repo, and zero OpSec leaks
  (verified via ``malaz.lab.opsec.find_opsec_leaks``).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from malaz.lab.opsec import find_opsec_leaks  # noqa: E402

STD_MAX_BYTES = 2 * 1024 * 1024
HARDPE_MIN_BYTES = 2 * 1024 * 1024 + 1
HARDPE_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_VB100_MAX_MB = 900
_CHUNK_BYTES = 64 * 1024

_SKIP_DIR_TOKENS = frozenset(
    {
        "test",
        "tests",
        "testing",
        "fixture",
        "fixtures",
        "malware",
        "malicious",
        "eicar",
        "exploit",
        "exploits",
        "payload",
        "payloads",
        "sample",
        "samples",
        "fuzz",
        "__pycache__",
        ".git",
        ".pytest_cache",
        "node_modules",
    }
)

_PRIVATE_DIR_TOKENS = frozenset(
    {
        "documents",
        "desktop",
        "downloads",
        "pictures",
        "videos",
        "music",
        "onedrive",
        "roaming",
        "favorites",
        "contacts",
    }
)

_SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,10}$")

# Target allocations per category for standard tier (<= 2 MiB) and hard PE tier (2-10 MiB).
DEFAULT_VB100_TARGETS: dict[str, int] = {
    "pe_signed_sys": 150,
    "pe_oss_unsigned": 150,
    "pdf_real": 100,
    "office_real": 100,
    "js_and_scripts": 120,
    "html_svg": 80,
    "archives_images": 60,
    "email_shortcuts": 50,
    "benign_frozen_misc": 50,
    "hard_benign_pe": 150,
}

DEFAULT_CAL_TARGETS: dict[str, int] = {
    "pe_signed_sys": 60,
    "pe_oss_unsigned": 60,
    "pdf_real": 40,
    "office_real": 40,
    "js_and_scripts": 50,
    "html_svg": 35,
    "archives_images": 25,
    "email_shortcuts": 25,
    "benign_frozen_misc": 35,
    "hard_benign_pe": 30,
}


class BuildCorpusError(ValueError):
    """Fail-closed validation or post-condition error (maps to Exit 2)."""


@dataclass(frozen=True)
class Candidate:
    """One candidate benign file (disk-backed or in-memory deterministic bytes)."""

    sha256: str
    size_bytes: int
    ext: str
    category: str
    tier: str  # "std" | "hard_pe"
    vendor_group: str
    source_tag: str
    src_path: Path | None = None
    raw_bytes: bytes | None = None


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        file_attrs = getattr(st, "st_file_attributes", 0)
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


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return h.hexdigest(), total


def _sanitize_ext(ext: str) -> str:
    low = ext.lower()
    return low if _SAFE_EXT_RE.fullmatch(low) else ".bin"


def _vendor_slug(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_.-]+", "_", raw.lower()).strip("_.-")
    return cleaned[:48] or "generic"


def _has_forbidden_segment(parts: tuple[str, ...], *, check_private: bool = True) -> bool:
    for seg in parts:
        low = seg.lower()
        if low in _SKIP_DIR_TOKENS:
            return True
        if check_private and low in _PRIVATE_DIR_TOKENS:
            return True
    return False


_GIT_LFS_PREFIX = b"version https://git-lfs.github.com/spec/"

_EXPECTED_MAGIC: dict[str, tuple[bytes, ...]] = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".pdf": (b"%PDF-",),
    ".exe": (b"MZ",),
    ".dll": (b"MZ",),
    ".pyd": (b"MZ",),
    ".sfx": (b"MZ",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".docx": (b"PK\x03\x04", b"PK\x05\x06"),
    ".xlsx": (b"PK\x03\x04", b"PK\x05\x06"),
    ".pptx": (b"PK\x03\x04", b"PK\x05\x06"),
    ".jar": (b"PK\x03\x04", b"PK\x05\x06"),
    ".gz": (b"\x1f\x8b",),
    ".rtf": (b"{\\rtf",),
}


def _has_valid_clean_header(path: Path, ext: str) -> bool:
    """Reject Git-LFS pointer stubs and broken format-mismatched files."""
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
    except OSError:
        return False
    if not head or head.startswith(_GIT_LFS_PREFIX):
        return False
    expected = _EXPECTED_MAGIC.get(ext.lower())
    if expected is not None:
        return any(head.startswith(magic) for magic in expected)
    return True


def _derive_vendor_group(base_tag: str, rel_parts: tuple[str, ...], stem: str) -> str:
    """Derive a stable vendor/project group so sibling files never split across cal/vb100."""
    stem_low = _vendor_slug(stem)
    if base_tag in ("ms_sys32", "ms_syswow64", "ms_dotnet"):
        # Group Windows system binaries by 3-char subsystem prefix (e.g. api, d3d, wmi, net)
        prefix = re.sub(r"[^a-z0-9]", "", stem_low)[:3] or "sys"
        return f"{base_tag}:{prefix}"
    if base_tag == "py_venv":
        # Group by top-level distribution name, folding companion *.libs / *.dist-info dirs
        lowered = [p.lower() for p in rel_parts]
        raw_top = ""
        if "site-packages" in lowered:
            idx = lowered.index("site-packages")
            if idx + 1 < len(rel_parts):
                raw_top = rel_parts[idx + 1]
        elif rel_parts:
            raw_top = rel_parts[0]
        if raw_top:
            pkg = _vendor_slug(raw_top.split(".")[0])
            return f"oss_pkg:{pkg}"
        return "oss_pkg:venv"
    if base_tag == "git_mingw":
        # Keep Git-for-Windows / MSYS2 binaries in one group to prevent usr/bin vs mingw64/bin leakage
        return "app_git_mingw"
    if base_tag == "ms_edge":
        prefix = re.sub(r"[^a-z0-9]", "", stem_low)[:4] or "edge"
        return f"ms_edge:{prefix}"
    if base_tag == "ps_modules":
        mod = _vendor_slug(rel_parts[0]) if rel_parts else "ps"
        return f"ps_mod:{mod}"
    if base_tag.startswith("fp_"):
        # Strip trailing digits so numbered sibling series (foto00/foto01, irs882/irs941) stay grouped
        raw_prefix = re.sub(r"[^a-z0-9]", "", stem_low)[:6]
        prefix = re.sub(r"\d+$", "", raw_prefix) or raw_prefix or "doc"
        return f"{base_tag}:{prefix}"
    if base_tag.startswith("frozen_"):
        parts = stem_low.split("_")
        grp = "_".join(parts[:2]) if len(parts) >= 2 else stem_low
        return f"{base_tag}:{grp}"
    if base_tag.startswith("oss_ext_"):
        proj = _vendor_slug(rel_parts[0]) if rel_parts else stem_low
        return f"oss_ext:{proj}"
    return _vendor_slug(base_tag)


def _scan_root_candidates(
    root_dir: Path,
    *,
    category: str,
    tier: str,
    base_tag: str,
    allowed_exts: frozenset[str],
    min_bytes: int,
    max_bytes: int,
    recursive: bool,
    max_scan: int,
    allow_test_dirs: bool = False,
) -> list[Candidate]:
    """Scan a single local directory for benign candidates without following symlinks."""
    if not root_dir.is_dir() or _is_reparse_or_symlink(root_dir):
        return []

    found_paths: list[tuple[tuple[str, ...], Path]] = []
    if recursive:
        for dirpath, dirnames, filenames in os.walk(root_dir, topdown=True, followlinks=False):
            dirnames.sort(key=str.lower)
            rel_dir = Path(dirpath).relative_to(root_dir)
            safe_dirs: list[str] = []
            for dname in dirnames:
                dpath = Path(dirpath) / dname
                if _is_reparse_or_symlink(dpath):
                    continue
                if not allow_test_dirs and _has_forbidden_segment((dname,)):
                    continue
                safe_dirs.append(dname)
            dirnames[:] = safe_dirs
            for fname in sorted(filenames, key=str.lower):
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()
                if ext not in allowed_exts:
                    continue
                if not allow_test_dirs and any(
                    tok in fname.lower() for tok in ("eicar", "malware", "exploit", "payload")
                ):
                    continue
                found_paths.append((rel_dir.parts, fpath))
    else:
        for fpath in sorted(root_dir.iterdir(), key=lambda p: p.name.lower()):
            if fpath.is_dir() or _is_reparse_or_symlink(fpath):
                continue
            if fpath.suffix.lower() not in allowed_exts:
                continue
            if not allow_test_dirs and any(
                tok in fpath.name.lower() for tok in ("eicar", "malware", "exploit", "payload")
            ):
                continue
            found_paths.append(((), fpath))

    # Pre-filter by size tier before applying max_scan so 2-10 MiB PEs are never crowded out
    sized_paths: list[tuple[tuple[str, ...], Path]] = []
    for rel_parts, fpath in found_paths:
        if _is_reparse_or_symlink(fpath):
            continue
        try:
            st = fpath.stat()
            if not stat.S_ISREG(st.st_mode):
                continue
            if not (min_bytes <= st.st_size <= max_bytes):
                continue
        except OSError:
            continue
        if not _has_valid_clean_header(fpath, fpath.suffix):
            continue
        sized_paths.append((rel_parts, fpath))

    if len(sized_paths) > max_scan:
        sized_paths.sort(
            key=lambda item: hashlib.sha256(f"{base_tag}:{item[1].name.lower()}".encode()).hexdigest()
        )
        sized_paths = sized_paths[:max_scan]

    out: list[Candidate] = []
    for rel_parts, fpath in sized_paths:
        try:
            digest, nbytes = _sha256_file(fpath)
        except OSError:
            continue
        if not (min_bytes <= nbytes <= max_bytes):
            continue
        vgroup = _derive_vendor_group(base_tag, rel_parts, fpath.stem)
        out.append(
            Candidate(
                sha256=digest,
                size_bytes=nbytes,
                ext=_sanitize_ext(fpath.suffix),
                category=category,
                tier=tier,
                vendor_group=vgroup,
                source_tag=base_tag,
                src_path=fpath,
            )
        )
    return out


# --------------------------------------------------------------------------- #
# Pure-Python deterministic clean generators (zero external deps, 0 OpSec)
# --------------------------------------------------------------------------- #


def _make_candidate(
    raw: bytes,
    *,
    ext: str,
    category: str,
    vendor_group: str,
    source_tag: str = "synth_clean",
) -> Candidate:
    digest = hashlib.sha256(raw).hexdigest()
    return Candidate(
        sha256=digest,
        size_bytes=len(raw),
        ext=_sanitize_ext(ext),
        category=category,
        tier="std",
        vendor_group=vendor_group,
        source_tag=source_tag,
        raw_bytes=raw,
    )


def _build_clean_pdf(idx: int, *, with_form: bool = False, with_link: bool = False) -> bytes:
    """Build a valid minimal PDF 1.7 document (optional benign AcroForm or https link)."""
    text = f"Malaz Clean Benchmark Document #{idx:04d} - Quarterly Report Summary"
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET\n".encode("ascii")

    objects: list[bytes] = []
    catalog_extra = ""
    page_extra = ""
    if with_form:
        catalog_extra = " /AcroForm << /Fields [6 0 R] >>"
        page_extra = " /Annots [6 0 R]"
    elif with_link:
        page_extra = " /Annots [6 0 R]"

    objects.append(f"1 0 obj\n<< /Type /Catalog /Pages 2 0 R{catalog_extra} >>\nendobj\n".encode())
    objects.append(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    objects.append(
        (
            f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R{page_extra} >>\nendobj\n"
        ).encode()
    )
    objects.append(
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream\nendobj\n"
    )
    objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    if with_form:
        objects.append(
            (
                f"6 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Tx /T (Note{idx}) "
                f"/V (Approved) /Rect [72 680 300 700] /P 3 0 R >>\nendobj\n"
            ).encode()
        )
    elif with_link:
        objects.append(
            (
                f"6 0 obj\n<< /Type /Annot /Subtype /Link /Rect [72 680 280 700] "
                f"/A << /S /URI /URI (https://example.org/docs/report-{idx}) >> >>\nendobj\n"
            ).encode()
        )

    buf = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode())
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode())
    buf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode())
    return bytes(buf)


_ZIP_FIXED_DATE_TIME: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)


def _zip_writestr(zf: zipfile.ZipFile, name: str, data: str | bytes) -> None:
    """Write a cross-OS deterministic ZIP entry with fixed timestamp and DEFLATE compression."""
    zinfo = zipfile.ZipInfo(filename=name, date_time=_ZIP_FIXED_DATE_TIME)
    zinfo.create_system = 3  # UNIX (matches POSIX external_attr across Windows/Linux)
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    zinfo.external_attr = 0o600 << 16
    zf.writestr(zinfo, data, compress_type=zipfile.ZIP_DEFLATED)


def _build_clean_docx(idx: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _zip_writestr(
            zf,
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" '
            'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        _zip_writestr(
            zf,
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/>'
            "</Relationships>",
        )
        _zip_writestr(
            zf,
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f"<w:body><w:p><w:r><w:t>Clean project notes edition {idx} (https://example.org/notes/{idx})</w:t></w:r></w:p></w:body>"
            "</w:document>",
        )
    return buf.getvalue()


def _build_clean_xlsx(idx: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _zip_writestr(
            zf,
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" '
            'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            "</Types>",
        )
        _zip_writestr(
            zf,
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/>'
            "</Relationships>",
        )
        _zip_writestr(
            zf,
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet1.xml"/>'
            "</Relationships>",
        )
        _zip_writestr(
            zf,
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Budget" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        _zip_writestr(
            zf,
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            f'<row r="1"><c r="A1"><v>{100 + idx}</v></c><c r="A2"><v>{200 + idx}</v></c></row>'
            f'<row r="2"><c r="A3"><f>SUM(A1:A2)</f><v>{300 + 2 * idx}</v></c></row>'
            "</sheetData></worksheet>",
        )
    return buf.getvalue()


def _build_clean_rtf(idx: int) -> bytes:
    return (
        r"{\rtf1\ansi\deff0{\fonttbl{\f0 Helvetica;}}"
        f"\\f0\\fs22 Clean engineering memo #{idx:04d}.\\par "
        f"Quarterly capacity review and SLA metrics: 99.{idx % 10} percent.\\par "
        r"}"
    ).encode("ascii")


def _build_clean_js(idx: int) -> bytes:
    """Realistic minified JS utility bundle (benign decodeURIComponent, array/math/CRC helpers)."""
    return (
        "!function(e,t){'use strict';"
        f"const n=['alpha','beta','gamma','delta','v{idx}'];"
        "function r(o){return decodeURIComponent(String(o||'').replace(/\\+/g,' '))}"
        "function c(s){let h=0x811c9dc5;"
        "for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);"
        "h=Math.imul(h,16777619)}return h>>>0}"
        f"const u=n.map((x,i)=>x+':'+(i+{idx})).join(',');"
        f"e.cleanLib{idx}={{parseQuery:r,fnv1a:c,version:u,sum:(a)=>a.reduce((x,y)=>x+y,0)}};"
        "}(typeof globalThis!=='undefined'?globalThis:{},{});\n"
    ).encode()


def _build_clean_ps1(idx: int) -> bytes:
    return (
        f"# Benign inventory helper #{idx:04d}\n"
        f"param([string]$Label = 'Report-{idx:04d}')\n"
        "$items = @('alpha', 'beta', 'gamma')\n"
        "$summary = [pscustomobject]@{ Label = $Label; Count = $items.Count; Status = 'OK' }\n"
        "Write-Output ($summary | ConvertTo-Json -Compress)\n"
    ).encode()


def _build_clean_bat(idx: int) -> bytes:
    return (
        "@echo off\r\n"
        f"rem Benign build version check #{idx:04d}\r\n"
        "setlocal\r\n"
        f"set APP_VER=1.0.{idx}\r\n"
        "echo Build check OK: %APP_VER%\r\n"
        "endlocal\r\n"
    ).encode("ascii")


def _build_clean_html(idx: int) -> bytes:
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head><meta charset="utf-8">'
        f"<title>Portal Guide #{idx:04d}</title></head>\n"
        "<body>\n"
        f"<h1>Documentation Section {idx}</h1>\n"
        '<form method="post" action="/settings/profile">'
        '<label>Display Name <input type="text" name="display_name" autocomplete="name"></label>'
        '<button type="submit">Save</button></form>\n'
        "<script>\n"
        "const params = new URLSearchParams(window.location.search);\n"
        "const q = decodeURIComponent(params.get('q') || '');\n"
        f"document.title = 'Guide #{idx} ' + q.slice(0, 32);\n"
        "</script>\n</body></html>\n"
    ).encode()


def _build_clean_svg(idx: int) -> bytes:
    hue = (idx * 37) % 360
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="120" height="120">\n'
        f"  <title>Clean Chart Icon {idx}</title>\n"
        f'  <rect x="8" y="8" width="104" height="104" rx="14" fill="hsl({hue}, 55%, 45%)"/>\n'
        f'  <circle cx="60" cy="60" r="{20 + (idx % 18)}" fill="#ffffff" fill-opacity="0.85"/>\n'
        "</svg>\n"
    ).encode()


def _build_clean_zip(idx: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _zip_writestr(zf, f"docs/readme_{idx:04d}.txt", f"Clean archive documentation #{idx}\n")
        _zip_writestr(zf, f"docs/summary_{idx:04d}.pdf", _build_clean_pdf(idx + 5000))
    return buf.getvalue()


def _build_clean_targz(idx: int) -> bytes:
    raw_tar = io.BytesIO()
    payload = f"Clean release tarball notes #{idx:04d}\nversion=1.0.{idx}\n".encode()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        info = tarfile.TarInfo(name=f"release-{idx:04d}/NOTES.txt")
        info.size = len(payload)
        info.mtime = 1700000000 + idx
        tf.addfile(info, io.BytesIO(payload))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(raw_tar.getvalue())
    return gz_buf.getvalue()


def _build_clean_iso(idx: int) -> bytes:
    """Build a minimal valid ISO-9660 Level 1 image containing a benign README.TXT."""
    sector = 2048
    readme_data = f"Clean ISO-9660 documentation archive #{idx:04d}.\r\n".encode("ascii")
    # Layout: 0..15 empty, 16 PVD, 17 terminator, 18 root dir, 19 README.TXT
    total_sectors = 20
    img = bytearray(total_sectors * sector)

    def _both16(v: int) -> bytes:
        return struct.pack("<H", v) + struct.pack(">H", v)

    def _both32(v: int) -> bytes:
        return struct.pack("<I", v) + struct.pack(">I", v)

    def _dir_record(name_bytes: bytes, lba: int, size: int, flags: int) -> bytes:
        rec_len = 33 + len(name_bytes)
        if rec_len % 2 == 1:
            rec_len += 1
        rec = bytearray(rec_len)
        rec[0] = rec_len
        rec[2:10] = _both32(lba)
        rec[10:18] = _both32(size)
        # Recording date: 2026-01-01 00:00:00 UTC
        rec[18:25] = bytes([126, 1, 1, 0, 0, 0, 0])
        rec[25] = flags
        rec[28:32] = _both16(1)
        rec[32] = len(name_bytes)
        rec[33 : 33 + len(name_bytes)] = name_bytes
        return bytes(rec)

    dot = _dir_record(b"\x00", 18, sector, 0x02)
    dotdot = _dir_record(b"\x01", 18, sector, 0x02)
    file_rec = _dir_record(b"README.TXT;1", 19, len(readme_data), 0x00)
    root_dir = dot + dotdot + file_rec
    img[18 * sector : 18 * sector + len(root_dir)] = root_dir
    img[19 * sector : 19 * sector + len(readme_data)] = readme_data

    # Primary Volume Descriptor (sector 16)
    pvd = bytearray(sector)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"MALAZ_CLEAN".ljust(32, b" ")
    pvd[40:72] = f"CLEAN_DOC_{idx:04d}".encode("ascii").ljust(32, b" ")
    pvd[80:88] = _both32(total_sectors)
    pvd[120:124] = _both16(1)
    pvd[124:128] = _both16(1)
    pvd[128:132] = _both16(sector)
    pvd[156 : 156 + len(dot)] = dot
    img[16 * sector : 17 * sector] = pvd

    # Volume Descriptor Set Terminator (sector 17)
    term = bytearray(sector)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1
    img[17 * sector : 18 * sector] = term
    return bytes(img)


def _build_clean_eml(idx: int) -> bytes:
    return (
        f"From: Updates <updates@example.org>\r\n"
        f"To: Team <team@example.org>\r\n"
        f"Subject: Weekly Engineering Digest #{idx:04d}\r\n"
        f"Date: Mon, 15 Dec 2025 09:00:00 +0000\r\n"
        f"Message-ID: <digest-{idx:04d}@example.org>\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"Hello team,\r\n\r\n"
        f"Weekly build report #{idx:04d} completed with zero regressions.\r\n"
        f"Documentation: https://example.org/changelog/{idx:04d}\r\n"
    ).encode()


def _build_clean_url(idx: int) -> bytes:
    return (f"[InternetShortcut]\r\nURL=https://example.org/reference/article-{idx:04d}\r\n").encode("ascii")


def _build_clean_lnk(idx: int) -> bytes:
    """Build a valid benign MS-SHLLINK shortcut pointing to a local readme text file."""
    # Flags: HasRelativePath (0x08) | HasWorkingDir (0x10) | IsUnicode (0x80)
    flags = 0x08 | 0x10 | 0x80
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    # MS-SHLLINK 2.1 ShellLinkHeader (exact 76 bytes = 0x4C, 14 fields):
    # HeaderSize(I), LinkCLSID(16s), LinkFlags(I), FileAttributes(I),
    # CreationTime(Q), AccessTime(Q), WriteTime(Q), FileSize(I),
    # IconIndex(I), ShowCommand(I), HotKey(H), Reserved1(H), Reserved2(I), Reserved3(I)
    header = struct.pack(
        "<I16sIIQQQIIIHHII",
        0x4C,
        clsid,
        flags,
        0x20,  # FILE_ATTRIBUTE_ARCHIVE
        0,
        0,
        0,
        128,
        0,
        1,  # SW_SHOWNORMAL
        0,
        0,
        0,
        0,
    )
    rel_path = f".\\manual_{idx:04d}.txt"
    work_dir = "C:\\Docs"
    rel_u16 = rel_path.encode("utf-16-le")
    wd_u16 = work_dir.encode("utf-16-le")
    body = (
        struct.pack("<H", len(rel_path))
        + rel_u16
        + struct.pack("<H", len(work_dir))
        + wd_u16
        + struct.pack("<I", 0)  # TerminalBlock
    )
    return header + body


def _build_clean_jar(idx: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _zip_writestr(
            zf,
            "META-INF/MANIFEST.MF",
            f"Manifest-Version: 1.0\r\nImplementation-Title: clean-lib-{idx}\r\n"
            f"Implementation-Version: 1.0.{idx}\r\n",
        )
        _zip_writestr(zf, f"org/example/info_{idx}.properties", f"module=clean-{idx}\nstatus=ok\n")
    return buf.getvalue()


def _generate_deterministic_clean_candidates(
    *,
    counts_by_cat: dict[str, int],
    seed: str = "malaz-qa005-v1",
) -> list[Candidate]:
    """Generate clean, vendor-grouped synthetic candidates to top up underrepresented categories."""
    out: list[Candidate] = []
    if seed == "malaz-qa005-v1":
        idx_offset = 0
        vg_pfx = "synth_"
    else:
        idx_offset = 10_000 + (int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:6], 16) % 800_000)
        seed_slug = re.sub(r"[^a-z0-9]+", "_", seed.lower()).strip("_")[:20] or "s"
        vg_pfx = f"synth_{seed_slug}_"

    for i in range(counts_by_cat.get("pdf_real", 0)):
        idx = idx_offset + i
        raw = _build_clean_pdf(idx, with_form=(i % 3 == 1), with_link=(i % 3 == 2))
        out.append(
            _make_candidate(raw, ext=".pdf", category="pdf_real", vendor_group=f"{vg_pfx}pdf:{i // 4}")
        )

    for i in range(counts_by_cat.get("office_real", 0)):
        idx = idx_offset + i
        mod = i % 3
        if mod == 0:
            raw, ext = _build_clean_docx(idx), ".docx"
        elif mod == 1:
            raw, ext = _build_clean_xlsx(idx), ".xlsx"
        else:
            raw, ext = _build_clean_rtf(idx), ".rtf"
        out.append(
            _make_candidate(raw, ext=ext, category="office_real", vendor_group=f"{vg_pfx}office:{i // 4}")
        )

    for i in range(counts_by_cat.get("js_and_scripts", 0)):
        idx = idx_offset + i
        mod = i % 5
        if mod in (0, 1, 2):
            raw, ext = _build_clean_js(idx), ".js"
        elif mod == 3:
            raw, ext = _build_clean_ps1(idx), ".ps1"
        else:
            raw, ext = _build_clean_bat(idx), ".bat"
        out.append(
            _make_candidate(raw, ext=ext, category="js_and_scripts", vendor_group=f"{vg_pfx}script:{i // 4}")
        )

    for i in range(counts_by_cat.get("html_svg", 0)):
        idx = idx_offset + i
        if i % 2 == 0:
            raw, ext = _build_clean_html(idx), ".html"
        else:
            raw, ext = _build_clean_svg(idx), ".svg"
        out.append(_make_candidate(raw, ext=ext, category="html_svg", vendor_group=f"{vg_pfx}web:{i // 4}"))

    for i in range(counts_by_cat.get("archives_images", 0)):
        idx = idx_offset + i
        mod = i % 3
        if mod == 0:
            raw, ext = _build_clean_zip(idx), ".zip"
        elif mod == 1:
            raw, ext = _build_clean_targz(idx), ".gz"
        else:
            raw, ext = _build_clean_iso(idx), ".iso"
        out.append(
            _make_candidate(raw, ext=ext, category="archives_images", vendor_group=f"{vg_pfx}arch:{i // 3}")
        )

    for i in range(counts_by_cat.get("email_shortcuts", 0)):
        idx = idx_offset + i
        mod = i % 3
        if mod == 0:
            raw, ext = _build_clean_eml(idx), ".eml"
        elif mod == 1:
            raw, ext = _build_clean_url(idx), ".url"
        else:
            raw, ext = _build_clean_lnk(idx), ".lnk"
        out.append(
            _make_candidate(raw, ext=ext, category="email_shortcuts", vendor_group=f"{vg_pfx}mail:{i // 3}")
        )

    for i in range(counts_by_cat.get("benign_frozen_misc", 0)):
        idx = idx_offset + i
        raw = _build_clean_jar(idx)
        out.append(
            _make_candidate(
                raw, ext=".jar", category="benign_frozen_misc", vendor_group=f"{vg_pfx}jar:{i // 3}"
            )
        )

    return out


def _collect_benign_frozen() -> list[Candidate]:
    """Collect verified benign fixtures from tests/data/corpus_v2 (strictly label == 'benign')."""
    out: list[Candidate] = []
    manifest_p = ROOT / "tests" / "data" / "corpus_v2_manifest.json"
    corpus_dir = ROOT / "tests" / "data" / "corpus_v2"
    if manifest_p.is_file() and corpus_dir.is_dir():
        try:
            doc = json.loads(manifest_p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = {}
        files_meta = (doc.get("fixtures") or doc.get("files")) if isinstance(doc, dict) else None
        if isinstance(files_meta, dict):
            for fname, meta in sorted(files_meta.items()):
                if not isinstance(meta, dict):
                    continue
                if str(meta.get("kind") or meta.get("label") or meta.get("group") or "").lower() not in (
                    "benign",
                    "good",
                ):
                    continue
                fpath = corpus_dir / fname
                if not fpath.is_file() or _is_reparse_or_symlink(fpath):
                    continue
                try:
                    digest, nbytes = _sha256_file(fpath)
                except OSError:
                    continue
                if not (0 < nbytes <= STD_MAX_BYTES):
                    continue
                vgroup = _derive_vendor_group("frozen_v2", (), fpath.stem)
                out.append(
                    Candidate(
                        sha256=digest,
                        size_bytes=nbytes,
                        ext=_sanitize_ext(fpath.suffix),
                        category="benign_frozen_misc",
                        tier="std",
                        vendor_group=vgroup,
                        source_tag="frozen_v2",
                        src_path=fpath,
                    )
                )
        elif isinstance(files_meta, list):
            for meta in files_meta:
                if not isinstance(meta, dict):
                    continue
                if str(meta.get("kind") or meta.get("label") or meta.get("group") or "").lower() not in (
                    "benign",
                    "good",
                ):
                    continue
                fname = str(meta.get("name") or meta.get("file") or "")
                if not fname:
                    continue
                fpath = corpus_dir / fname
                if not fpath.is_file() or _is_reparse_or_symlink(fpath):
                    continue
                try:
                    digest, nbytes = _sha256_file(fpath)
                except OSError:
                    continue
                if not (0 < nbytes <= STD_MAX_BYTES):
                    continue
                vgroup = _derive_vendor_group("frozen_v2", (), fpath.stem)
                out.append(
                    Candidate(
                        sha256=digest,
                        size_bytes=nbytes,
                        ext=_sanitize_ext(fpath.suffix),
                        category="benign_frozen_misc",
                        tier="std",
                        vendor_group=vgroup,
                        source_tag="frozen_v2",
                        src_path=fpath,
                    )
                )
    return out


def collect_default_windows_candidates(
    *,
    include_synthetic_fill: bool = True,
    seed: str = "malaz-qa005-v1",
    extra_oss_dirs: tuple[Path, ...] | list[Path] = (),
) -> list[Candidate]:
    """Collect clean real-world files from safe Windows/OSS/fp_korpus locations (offline)."""
    candidates: list[Candidate] = []
    local_app = Path(os.environ.get("LOCALAPPDATA", ""))
    fp_root = local_app / "Malaz" / "fp_korpus" if str(local_app) else Path("__nonexistent__")
    py_sys = Path(sys.base_prefix)

    specs: list[tuple[Path, str, str, str, frozenset[str], int, int, bool, int]] = [
        # 1. Signed Windows system PEs (<= 2 MiB)
        (
            Path(r"C:\Windows\System32"),
            "pe_signed_sys",
            "std",
            "ms_sys32",
            frozenset({".exe", ".dll"}),
            4096,
            STD_MAX_BYTES,
            False,
            500,
        ),
        (
            Path(r"C:\Windows\SysWOW64"),
            "pe_signed_sys",
            "std",
            "ms_syswow64",
            frozenset({".exe", ".dll"}),
            4096,
            STD_MAX_BYTES,
            False,
            500,
        ),
        (
            Path(r"C:\Windows\Microsoft.NET\Framework64"),
            "pe_signed_sys",
            "std",
            "ms_dotnet",
            frozenset({".exe", ".dll"}),
            4096,
            STD_MAX_BYTES,
            True,
            250,
        ),
        # 2. Unsigned/OSS Windows PEs/PYDs (<= 2 MiB)
        (
            ROOT / "tools" / "Git",
            "pe_oss_unsigned",
            "std",
            "git_mingw",
            frozenset({".exe", ".dll"}),
            4096,
            STD_MAX_BYTES,
            True,
            300,
        ),
        (
            ROOT / ".venv" / "Lib" / "site-packages",
            "pe_oss_unsigned",
            "std",
            "py_venv",
            frozenset({".pyd", ".dll", ".exe"}),
            4096,
            STD_MAX_BYTES,
            True,
            350,
        ),
        (
            py_sys,
            "pe_oss_unsigned",
            "std",
            "py_sys",
            frozenset({".pyd", ".dll", ".exe"}),
            4096,
            STD_MAX_BYTES,
            True,
            100,
        ),
        (
            Path(r"C:\Program Files\ClamAV"),
            "pe_oss_unsigned",
            "std",
            "app_clamav",
            frozenset({".exe", ".dll"}),
            4096,
            STD_MAX_BYTES,
            True,
            60,
        ),
        (
            Path(r"C:\Program Files\Detect It Easy"),
            "pe_oss_unsigned",
            "std",
            "app_die",
            frozenset({".exe", ".dll"}),
            4096,
            STD_MAX_BYTES,
            True,
            60,
        ),
        (
            Path(r"C:\Program Files\GnuPG"),
            "pe_oss_unsigned",
            "std",
            "app_gnupg",
            frozenset({".exe", ".dll"}),
            4096,
            STD_MAX_BYTES,
            True,
            60,
        ),
        (
            Path(r"C:\Program Files\7-Zip"),
            "pe_oss_unsigned",
            "std",
            "app_sevenzip",
            frozenset({".exe", ".dll", ".sfx"}),
            4096,
            STD_MAX_BYTES,
            False,
            30,
        ),
        # 3. Real PDFs (<= 2 MiB)
        (
            fp_root / "pdf_arxiv",
            "pdf_real",
            "std",
            "fp_pdf_arxiv",
            frozenset({".pdf"}),
            512,
            STD_MAX_BYTES,
            True,
            80,
        ),
        (
            fp_root / "pdf_formulare",
            "pdf_real",
            "std",
            "fp_pdf_form",
            frozenset({".pdf"}),
            512,
            STD_MAX_BYTES,
            True,
            80,
        ),
        # 4. Real Office (<= 2 MiB)
        (
            fp_root / "docx",
            "office_real",
            "std",
            "fp_docx",
            frozenset({".docx"}),
            512,
            STD_MAX_BYTES,
            True,
            60,
        ),
        (
            fp_root / "xlsx",
            "office_real",
            "std",
            "fp_xlsx",
            frozenset({".xlsx"}),
            512,
            STD_MAX_BYTES,
            True,
            60,
        ),
        (
            fp_root / "pptx",
            "office_real",
            "std",
            "fp_pptx",
            frozenset({".pptx"}),
            512,
            STD_MAX_BYTES,
            True,
            60,
        ),
        # 5. Real JS & admin scripts (<= 2 MiB)
        (
            Path(r"C:\Program Files\WindowsPowerShell"),
            "js_and_scripts",
            "std",
            "ps_modules",
            frozenset({".ps1"}),
            128,
            STD_MAX_BYTES,
            True,
            80,
        ),
        (
            Path(r"C:\Windows\System32\WindowsPowerShell"),
            "js_and_scripts",
            "std",
            "ps_modules",
            frozenset({".ps1"}),
            128,
            STD_MAX_BYTES,
            True,
            80,
        ),
        (
            ROOT / "tools" / "Git",
            "js_and_scripts",
            "std",
            "git_mingw",
            frozenset({".js", ".bat", ".cmd", ".ps1"}),
            128,
            STD_MAX_BYTES,
            True,
            120,
        ),
        (
            ROOT / ".venv" / "Lib" / "site-packages",
            "js_and_scripts",
            "std",
            "py_venv",
            frozenset({".js", ".ps1", ".bat"}),
            128,
            STD_MAX_BYTES,
            True,
            120,
        ),
        # 6. Real HTML & SVG (<= 2 MiB)
        (
            ROOT / "tools" / "Git",
            "html_svg",
            "std",
            "git_mingw",
            frozenset({".html", ".htm", ".svg"}),
            128,
            STD_MAX_BYTES,
            True,
            200,
        ),
        (
            ROOT / ".venv" / "Lib" / "site-packages",
            "html_svg",
            "std",
            "py_venv",
            frozenset({".html", ".htm", ".svg"}),
            128,
            STD_MAX_BYTES,
            True,
            100,
        ),
        # 7. Real archives (<= 2 MiB)
        (
            fp_root / "zip",
            "archives_images",
            "std",
            "fp_zip",
            frozenset({".zip"}),
            128,
            STD_MAX_BYTES,
            True,
            60,
        ),
        # 8. Real emails (<= 2 MiB)
        (
            fp_root / "eml",
            "email_shortcuts",
            "std",
            "fp_eml",
            frozenset({".eml"}),
            128,
            STD_MAX_BYTES,
            True,
            50,
        ),
        (
            fp_root / "eml_liste_aktuell",
            "email_shortcuts",
            "std",
            "fp_eml_list",
            frozenset({".eml"}),
            128,
            STD_MAX_BYTES,
            True,
            50,
        ),
        # 9. Real benign images
        (
            fp_root / "png",
            "benign_frozen_misc",
            "std",
            "fp_png",
            frozenset({".png"}),
            128,
            STD_MAX_BYTES,
            True,
            40,
        ),
        (
            fp_root / "jpg",
            "benign_frozen_misc",
            "std",
            "fp_jpg",
            frozenset({".jpg", ".jpeg"}),
            128,
            STD_MAX_BYTES,
            True,
            40,
        ),
        # Tier 2: Hard-Benign PEs (2-10 MiB)
        (
            ROOT / "tools" / "Git",
            "hard_benign_pe",
            "hard_pe",
            "git_mingw",
            frozenset({".exe", ".dll"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            100,
        ),
        (
            ROOT / ".venv" / "Lib" / "site-packages",
            "hard_benign_pe",
            "hard_pe",
            "py_venv",
            frozenset({".pyd", ".dll", ".exe"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            100,
        ),
        (
            py_sys,
            "hard_benign_pe",
            "hard_pe",
            "py_sys",
            frozenset({".pyd", ".dll", ".exe"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            50,
        ),
        (
            Path(r"C:\Program Files\ClamAV"),
            "hard_benign_pe",
            "hard_pe",
            "app_clamav",
            frozenset({".exe", ".dll"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            30,
        ),
        (
            Path(r"C:\Program Files\Detect It Easy"),
            "hard_benign_pe",
            "hard_pe",
            "app_die",
            frozenset({".exe", ".dll"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            30,
        ),
        (
            Path(r"C:\Program Files\GnuPG"),
            "hard_benign_pe",
            "hard_pe",
            "app_gnupg",
            frozenset({".exe", ".dll"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            30,
        ),
        (
            Path(r"C:\Windows\Microsoft.NET\Framework64"),
            "hard_benign_pe",
            "hard_pe",
            "ms_dotnet",
            frozenset({".exe", ".dll"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            60,
        ),
        (
            Path(r"C:\Windows\System32"),
            "hard_benign_pe",
            "hard_pe",
            "ms_sys32",
            frozenset({".exe", ".dll"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            False,
            200,
        ),
        (
            Path(r"C:\Program Files (x86)\Microsoft\EdgeCore"),
            "hard_benign_pe",
            "hard_pe",
            "ms_edge",
            frozenset({".exe", ".dll"}),
            HARDPE_MIN_BYTES,
            HARDPE_MAX_BYTES,
            True,
            120,
        ),
    ]

    for idx_oss, extra_dir in enumerate(extra_oss_dirs):
        oss_tag = f"oss_ext_{idx_oss}"
        specs.append(
            (
                Path(extra_dir),
                "pe_oss_unsigned",
                "std",
                oss_tag,
                frozenset({".exe", ".dll", ".pyd", ".ocx"}),
                4096,
                STD_MAX_BYTES,
                True,
                1000,
            )
        )
        specs.append(
            (
                Path(extra_dir),
                "hard_benign_pe",
                "hard_pe",
                oss_tag,
                frozenset({".exe", ".dll", ".pyd", ".ocx"}),
                HARDPE_MIN_BYTES,
                HARDPE_MAX_BYTES,
                True,
                600,
            )
        )

    for (
        rdir,
        cat,
        tier,
        tag,
        exts,
        min_b,
        max_b,
        rec,
        limit,
    ) in specs:
        candidates.extend(
            _scan_root_candidates(
                rdir,
                category=cat,
                tier=tier,
                base_tag=tag,
                allowed_exts=exts,
                min_bytes=min_b,
                max_bytes=max_b,
                recursive=rec,
                max_scan=limit,
            )
        )

    candidates.extend(_collect_benign_frozen())

    if include_synthetic_fill:
        candidates.extend(
            _generate_deterministic_clean_candidates(
                counts_by_cat={
                    "pdf_real": 150,
                    "office_real": 140,
                    "js_and_scripts": 140,
                    "html_svg": 100,
                    "archives_images": 100,
                    "email_shortcuts": 80,
                    "benign_frozen_misc": 30 if seed == "malaz-qa005-v1" else 60,
                },
                seed=seed,
            )
        )

    return candidates


def _deduplicate_candidates(candidates: list[Candidate]) -> list[Candidate]:
    """Deduplicate strictly by SHA-256 while preserving deterministic preference."""
    by_hash: dict[str, Candidate] = {}
    for cand in sorted(
        candidates,
        key=lambda c: (
            0 if c.src_path is not None else 1,  # prefer real files over synthetic
            c.category,
            c.vendor_group,
            c.sha256,
        ),
    ):
        if cand.sha256 not in by_hash:
            by_hash[cand.sha256] = cand
    return list(by_hash.values())


def _assign_vendor_groups(
    candidates: list[Candidate],
    *,
    seed: str,
    cal_targets: dict[str, int],
    vb100_targets: dict[str, int],
) -> dict[str, str]:
    """Deterministically assign every vendor_group exclusively to 'cal' or 'vb100'.

    Uses greedy stratified assignment ordered by deterministic group hash so
    every category gets adequate vendor-disjoint coverage in both sets, with
    ZERO vendor_group ever split across both corpora.
    """
    group_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for c in candidates:
        group_counts[c.vendor_group][c.category] += 1

    # Order groups deterministically by (rare-category priority, sha256(seed:group))
    def _group_order(vg: str) -> tuple[int, str]:
        # Prioritize hard_benign_pe groups first so both cal & vb100 hit hard PE targets
        has_hard = 0 if group_counts[vg].get("hard_benign_pe", 0) > 0 else 1
        digest = hashlib.sha256(f"{seed}:{vg}".encode()).hexdigest()
        return (has_hard, digest)

    ordered_groups = sorted(group_counts.keys(), key=_group_order)
    cal_have: Counter[str] = Counter()
    vb_have: Counter[str] = Counter()
    assignment: dict[str, str] = {}

    for vg in ordered_groups:
        cats = group_counts[vg]
        # Compute unmet demand score in cal vs vb100
        cal_need = 0.0
        vb_need = 0.0
        for cat, cnt in cats.items():
            ct = cal_targets.get(cat, 0)
            vt = vb100_targets.get(cat, 0)
            if ct > 0 and cal_have[cat] < ct:
                cal_need += min(cnt, ct - cal_have[cat]) / float(ct)
            if vt > 0 and vb_have[cat] < vt:
                vb_need += min(cnt, vt - vb_have[cat]) / float(vt)

        if vb_need > cal_need:
            split = "vb100"
        elif cal_need > vb_need:
            split = "cal"
        else:
            # Deterministic ~72% vb100 / ~28% cal tie-breaker
            bucket = int(hashlib.sha256(f"tie:{seed}:{vg}".encode()).hexdigest()[:8], 16) / float(1 << 32)
            split = "cal" if bucket < 0.28 else "vb100"

        assignment[vg] = split
        target_counter = cal_have if split == "cal" else vb_have
        for cat, cnt in cats.items():
            target_counter[cat] += cnt

    return assignment


def _select_for_split(
    candidates: list[Candidate],
    *,
    targets: dict[str, int],
    max_total_bytes: int,
    seed: str,
    prefer_oss_ext_pe: bool = False,
) -> list[Candidate]:
    """Select candidates per category respecting exact byte budget and diversity."""
    by_cat: dict[str, list[Candidate]] = defaultdict(list)
    for c in candidates:
        by_cat[c.category].append(c)

    selected: list[Candidate] = []
    used_bytes = 0

    # Reserve budget for std categories first (smaller), then fill hard_benign_pe
    cat_order = [c for c in targets if c != "hard_benign_pe"] + (
        ["hard_benign_pe"] if "hard_benign_pe" in targets else []
    )

    for cat in cat_order:
        goal = targets.get(cat, 0)
        if goal <= 0:
            continue
        pool = by_cat.get(cat, [])
        if not pool:
            continue

        # Prefer real disk files first, then round-robin across vendor_groups for max diversity.
        # For hard_benign_pe, favor smaller 2-6 MiB PEs first to fit ~150 cleanly under 900 MiB.
        by_vg: dict[str, list[Candidate]] = defaultdict(list)
        for cand in pool:
            by_vg[cand.vendor_group].append(cand)
        for items in by_vg.values():
            items.sort(
                key=lambda c: (
                    0 if c.src_path is not None else 1,
                    c.size_bytes if cat == "hard_benign_pe" else 0,
                    hashlib.sha256(f"{seed}:{c.sha256}".encode()).hexdigest(),
                )
            )

        def _vg_sort_key(g: str, _cat: str = cat) -> tuple[int, str]:
            prio = (
                0
                if (
                    prefer_oss_ext_pe
                    and _cat in ("pe_oss_unsigned", "hard_benign_pe")
                    and g.startswith("oss_ext:")
                )
                else 1
            )
            return (prio, hashlib.sha256(f"rr:{seed}:{_cat}:{g}".encode()).hexdigest())

        vg_keys = sorted(by_vg.keys(), key=_vg_sort_key)
        picked = 0
        idx_map = {g: 0 for g in vg_keys}
        vg_phases = (
            [
                [g for g in vg_keys if g.startswith("oss_ext:")],
                [g for g in vg_keys if not g.startswith("oss_ext:")],
            ]
            if (prefer_oss_ext_pe and cat in ("pe_oss_unsigned", "hard_benign_pe"))
            else [vg_keys]
        )
        for phase_vgs in vg_phases:
            while picked < goal and phase_vgs:
                progressed = False
                for vg in phase_vgs:
                    if picked >= goal:
                        break
                    items = by_vg[vg]
                    while idx_map[vg] < len(items):
                        cand = items[idx_map[vg]]
                        idx_map[vg] += 1
                        if used_bytes + cand.size_bytes <= max_total_bytes:
                            selected.append(cand)
                            used_bytes += cand.size_bytes
                            picked += 1
                            progressed = True
                            break
                if not progressed:
                    break

    return selected


def _write_candidate_set(dest_dir: Path, items: list[Candidate]) -> list[dict[str, Any]]:
    """Materialize selected candidates into dest_dir using content-addressed names."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for cand in sorted(items, key=lambda c: (c.category, c.sha256)):
        cat_dir = dest_dir / cand.category
        cat_dir.mkdir(parents=True, exist_ok=True)
        fname = f"{cand.sha256}{cand.ext}"
        out_path = cat_dir / fname
        if cand.src_path is not None:
            shutil.copyfile(cand.src_path, out_path)
        elif cand.raw_bytes is not None:
            out_path.write_bytes(cand.raw_bytes)
        else:
            raise BuildCorpusError(f"Candidate {cand.sha256} has neither src_path nor raw_bytes")
        actual_sha, actual_size = _sha256_file(out_path)
        if actual_sha != cand.sha256 or actual_size != cand.size_bytes:
            out_path.unlink(missing_ok=True)
            raise BuildCorpusError(f"Copy integrity mismatch for {fname}")
        records.append(
            {
                "sha256": cand.sha256,
                "name": fname,
                "size_bytes": cand.size_bytes,
                "category": cand.category,
                "tier": cand.tier,
                "vendor_group": cand.vendor_group,
                "source_tag": cand.source_tag,
                "synthetic": cand.src_path is None,
            }
        )
    return records


def _load_excluded_manifests(
    manifest_paths: tuple[Path, ...] | list[Path],
) -> tuple[set[str], set[str]]:
    """Load SHA-256 hashes and vendor_groups from prior build_manifest.json files."""
    excl_hashes: set[str] = set()
    excl_vgs: set[str] = set()
    for mpath in manifest_paths:
        p = Path(mpath)
        if not p.is_file():
            raise BuildCorpusError(f"--exclude-manifest nicht gefunden: {p}")
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise BuildCorpusError(f"--exclude-manifest unlesbar ({p}): {exc}") from exc
        if not isinstance(doc, dict):
            raise BuildCorpusError(f"--exclude-manifest ist kein JSON-Objekt: {p}")
        for val in doc.values():
            if isinstance(val, dict) and isinstance(val.get("files"), list):
                for rec in val["files"]:
                    if isinstance(rec, dict):
                        h = rec.get("sha256")
                        vg = rec.get("vendor_group")
                        if isinstance(h, str) and h:
                            excl_hashes.add(h.lower())
                        if isinstance(vg, str) and vg:
                            excl_vgs.add(vg)
    return excl_hashes, excl_vgs


def _verify_unsigned_pe_counts(
    dest_dir: Path,
    records: list[dict[str, Any]],
    *,
    require_verified: bool = False,
) -> tuple[int, int]:
    """Count selected PEs in std (<=2 MiB) & hard_pe (2-10 MiB) with Authenticode != Valid."""
    pe_exts = {".exe", ".dll", ".pyd", ".ocx", ".sys", ".sfx"}
    std_paths: list[Path] = []
    hard_paths: list[Path] = []
    for rec in records:
        name = str(rec.get("name", ""))
        ext = Path(name).suffix.lower()
        if ext not in pe_exts:
            continue
        fpath = dest_dir / str(rec["category"]) / name
        if rec.get("tier") == "hard_pe":
            hard_paths.append(fpath)
        elif rec.get("category") == "pe_oss_unsigned":
            std_paths.append(fpath)

    all_paths = std_paths + hard_paths
    if not all_paths:
        return 0, 0

    valid_set: set[str] = set()
    evaluated_set: set[str] = set()
    if os.name != "nt":
        if require_verified:
            raise BuildCorpusError(
                "Authenticode-Verifizierung fuer --min-unsigned-pe-* erfordert Windows."
            )
    else:
        pwsh = shutil.which("powershell.exe") or shutil.which("powershell")
        if not pwsh:
            if require_verified:
                raise BuildCorpusError(
                    "PowerShell nicht verfuegbar — Authenticode-Verifizierung fehlgeschlagen."
                )
        else:
            # Batch Get-AuthenticodeSignature via stdin paths to avoid 300+ process spawns.
            ps_script = (
                "$input | ForEach-Object { "
                "$p = $_.Trim(); "
                "if ($p) { "
                "$s = (Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue).Status; "
                "Write-Output ($p + '|' + [string]$s) "
                "} }"
            )
            proc = subprocess.run(
                [pwsh, "-NoProfile", "-NonInteractive", "-Command", ps_script],
                input="\n".join(str(p) for p in all_paths),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
                check=False,
            )
            if proc.returncode != 0:
                if require_verified:
                    raise BuildCorpusError(
                        f"Authenticode-Verifizierung fehlgeschlagen (PowerShell RC={proc.returncode})."
                    )
            else:
                for line in proc.stdout.splitlines():
                    if "|" in line:
                        p_str, st_str = line.rsplit("|", 1)
                        norm_p = os.path.normcase(os.path.abspath(p_str.strip()))
                        evaluated_set.add(norm_p)
                        if st_str.strip() == "Valid":
                            valid_set.add(norm_p)
                if require_verified and len(evaluated_set) < len(all_paths):
                    raise BuildCorpusError(
                        "Authenticode-Verifizierung unvollstaendig "
                        f"({len(evaluated_set)}/{len(all_paths)} PEs)."
                    )

    uns_std = sum(
        1 for p in std_paths if os.path.normcase(os.path.abspath(str(p))) not in valid_set
    )
    uns_hard = sum(
        1 for p in hard_paths if os.path.normcase(os.path.abspath(str(p))) not in valid_set
    )
    return uns_std, uns_hard


def build_clean_corpora(
    out_dir: Path,
    candidates: list[Candidate],
    *,
    seed: str = "malaz-qa005-v1",
    cal_targets: dict[str, int] | None = None,
    vb100_targets: dict[str, int] | None = None,
    cal_max_mb: int = 350,
    vb100_max_mb: int = DEFAULT_VB100_MAX_MB,
    min_cal_files: int = 1,
    min_vb100_files: int = 1,
    emit_vb100_splits: bool = True,
    exclude_manifests: tuple[Path, ...] | list[Path] = (),
    vb100_only: bool = False,
    vb100_name: str = "clean-vb100-v1",
    min_unsigned_pe_std: int = 0,
    min_unsigned_pe_hard: int = 0,
) -> dict[str, Any]:
    """Deterministically partition candidates into vendor-disjoint cal & vb100 sets."""
    out_abs = Path(os.path.abspath(str(out_dir)))
    if os.path.lexists(str(out_abs)) and _is_reparse_or_symlink(out_abs):
        raise BuildCorpusError("--out-dir darf kein Symlink/Reparse-Point sein.")
    for parent in out_abs.parents:
        if os.path.lexists(str(parent)) and _is_reparse_or_symlink(parent):
            raise BuildCorpusError("Elternpfad von --out-dir ist ein Symlink/Reparse-Point.")
    if _is_inside_repo(out_abs):
        raise BuildCorpusError("--out-dir darf niemals innerhalb des Git-Repositories liegen.")
    for opt_name, val in (
        ("--cal-max-mb", cal_max_mb),
        ("--vb100-max-mb", vb100_max_mb),
        ("--min-cal-files", min_cal_files),
        ("--min-vb100-files", min_vb100_files),
    ):
        if isinstance(val, bool) or not isinstance(val, int):
            raise BuildCorpusError(f"{opt_name} muss ein Integer sein.")
    if cal_max_mb <= 0 or vb100_max_mb <= 0 or vb100_max_mb > 900:
        raise BuildCorpusError("--vb100-max-mb muss in 1..900 liegen (<= 900 MiB Ingest-Budget).")
    if min_cal_files < 0 or min_vb100_files < 0:
        raise BuildCorpusError("--min-cal-files und --min-vb100-files muessen >= 0 sein.")

    excl_hashes, excl_vgs = _load_excluded_manifests(exclude_manifests)

    # Ensure clean target directories
    cal_dir = out_abs / "clean-cal-v1"
    vb_dir = out_abs / vb100_name
    vb_std_dir = (
        out_abs / f"{vb100_name}-std"
        if vb100_name != "clean-vb100-v1"
        else out_abs / "clean-vb100-std"
    )
    vb_hard_dir = (
        out_abs / f"{vb100_name}-hardpe"
        if vb100_name != "clean-vb100-v1"
        else out_abs / "clean-vb100-hardpe"
    )
    check_dirs = (
        (vb_dir, vb_std_dir, vb_hard_dir)
        if vb100_only
        else (cal_dir, vb_dir, vb_std_dir, vb_hard_dir)
    )
    for d in check_dirs:
        if os.path.lexists(str(d)):
            if _is_reparse_or_symlink(d):
                raise BuildCorpusError(f"Zielverzeichnis ist ein Symlink: {d}")
            if d.is_dir() and any(d.iterdir()):
                raise BuildCorpusError(f"Zielverzeichnis existiert bereits und ist nicht leer: {d}")

    cal_t = dict(cal_targets or DEFAULT_CAL_TARGETS)
    vb_t = dict(vb100_targets or DEFAULT_VB100_TARGETS)

    deduped = [
        c
        for c in _deduplicate_candidates(candidates)
        if c.sha256.lower() not in excl_hashes and c.vendor_group not in excl_vgs
    ]
    if vb100_only:
        cal_sel: list[Candidate] = []
        vb_pool = deduped
    else:
        vg_assign = _assign_vendor_groups(deduped, seed=seed, cal_targets=cal_t, vb100_targets=vb_t)
        cal_pool = [c for c in deduped if vg_assign[c.vendor_group] == "cal"]
        vb_pool = [c for c in deduped if vg_assign[c.vendor_group] == "vb100"]
        cal_sel = _select_for_split(
            cal_pool, targets=cal_t, max_total_bytes=cal_max_mb * 1024 * 1024, seed=f"{seed}:cal"
        )

    vb_sel = _select_for_split(
        vb_pool,
        targets=vb_t,
        max_total_bytes=vb100_max_mb * 1024 * 1024,
        seed=f"{seed}:vb100",
        prefer_oss_ext_pe=(min_unsigned_pe_std > 0 or min_unsigned_pe_hard > 0),
    )

    # Hard fail-closed post-conditions (AMTSO & anti-leakage guarantees)
    cal_hashes = {c.sha256 for c in cal_sel}
    vb_hashes = {c.sha256 for c in vb_sel}
    if cal_hashes & vb_hashes:
        raise BuildCorpusError("SHA-256-Ueberlappung zwischen clean-cal-v1 und clean-vb100-v1!")
    if (cal_hashes | vb_hashes) & excl_hashes:
        raise BuildCorpusError("SHA-256-Ueberlappung mit --exclude-manifest!")

    cal_vgs = {c.vendor_group for c in cal_sel}
    vb_vgs = {c.vendor_group for c in vb_sel}
    if cal_vgs & vb_vgs:
        raise BuildCorpusError(
            f"Vendor-Group-Leakage zwischen clean-cal-v1 und clean-vb100-v1: {cal_vgs & vb_vgs}"
        )
    if (cal_vgs | vb_vgs) & excl_vgs:
        raise BuildCorpusError("Vendor-Group-Ueberlappung mit --exclude-manifest!")

    vb_total_bytes = sum(c.size_bytes for c in vb_sel)
    if vb_total_bytes > vb100_max_mb * 1024 * 1024:
        raise BuildCorpusError(f"{vb100_name} ueberschreitet {vb100_max_mb} MiB: {vb_total_bytes} Bytes")
    if not vb100_only and len(cal_sel) < min_cal_files:
        raise BuildCorpusError(
            f"clean-cal-v1 hat nur {len(cal_sel)} Dateien (< min_cal_files={min_cal_files})."
        )
    if len(vb_sel) < min_vb100_files:
        raise BuildCorpusError(
            f"{vb100_name} hat nur {len(vb_sel)} Dateien (< min_vb100_files={min_vb100_files})."
        )

    pre_opsec_view = {
        "seed": seed,
        "vendor_groups": sorted({c.vendor_group for c in (*cal_sel, *vb_sel)}),
        "source_tags": sorted({c.source_tag for c in (*cal_sel, *vb_sel)}),
    }
    pre_leaks = find_opsec_leaks(json.dumps(pre_opsec_view, ensure_ascii=False))
    if pre_leaks:
        raise BuildCorpusError(
            f"OpSec-Pruefung fuer build_manifest.json fehlgeschlagen: {pre_leaks}"
        )

    out_abs.mkdir(parents=True, exist_ok=True)
    cal_records = [] if vb100_only else _write_candidate_set(cal_dir, cal_sel)
    vb_records = _write_candidate_set(vb_dir, vb_sel)

    uns_std_cnt, uns_hard_cnt = _verify_unsigned_pe_counts(
        vb_dir,
        vb_records,
        require_verified=(min_unsigned_pe_std > 0 or min_unsigned_pe_hard > 0),
    )
    if uns_std_cnt < min_unsigned_pe_std:
        raise BuildCorpusError(
            f"{vb100_name} hat nur {uns_std_cnt} unsignierte Standard-PEs (< {min_unsigned_pe_std})."
        )
    if uns_hard_cnt < min_unsigned_pe_hard:
        raise BuildCorpusError(
            f"{vb100_name} hat nur {uns_hard_cnt} unsignierte Hard-Benign-PEs (< {min_unsigned_pe_hard})."
        )

    vb_std_items = [c for c in vb_sel if c.tier == "std"]
    vb_hard_items = [c for c in vb_sel if c.tier == "hard_pe"]
    if emit_vb100_splits:
        if vb_std_items:
            _write_candidate_set(vb_std_dir, vb_std_items)
        if vb_hard_items:
            _write_candidate_set(vb_hard_dir, vb_hard_items)

    def _summarize(recs: list[dict[str, Any]]) -> dict[str, Any]:
        cat_counts = Counter(r["category"] for r in recs)
        tier_counts = Counter(r["tier"] for r in recs)
        tier_bytes: dict[str, int] = defaultdict(int)
        for r in recs:
            tier_bytes[r["tier"]] += int(r["size_bytes"])
        return {
            "total_files": len(recs),
            "total_bytes": sum(int(r["size_bytes"]) for r in recs),
            "total_mib": round(sum(int(r["size_bytes"]) for r in recs) / (1024 * 1024), 2),
            "real_files": sum(1 for r in recs if not r["synthetic"]),
            "synthetic_files": sum(1 for r in recs if r["synthetic"]),
            "vendor_groups_count": len({r["vendor_group"] for r in recs}),
            "by_category": dict(sorted(cat_counts.items())),
            "by_tier_files": dict(sorted(tier_counts.items())),
            "by_tier_bytes": dict(sorted(tier_bytes.items())),
        }

    manifest_doc: dict[str, Any] = {
        "schema_version": 1,
        "created_utc": datetime.now(UTC).strftime("%Y-%m-%d"),
        "seed": seed,
        "disjointness_verified": {
            "sha256_overlap": 0,
            "vendor_group_overlap": 0,
            "vb100_within_900_mib": vb_total_bytes <= 900 * 1024 * 1024,
        },
        "exclusion_and_unsigned_audit": {
            "excluded_manifests_count": len(exclude_manifests),
            "excluded_sha256_overlap": 0,
            "excluded_vendor_group_overlap": 0,
            "unsigned_pe_std_verified": uns_std_cnt,
            "unsigned_pe_hard_verified": uns_hard_cnt,
        },
        "clean_cal_v1": {
            "summary": _summarize(cal_records),
            "files": cal_records,
        },
        "clean_vb100_v1": {
            "summary": _summarize(vb_records),
            "splits_emitted": bool(emit_vb100_splits),
            "std_files": len(vb_std_items),
            "hardpe_files": len(vb_hard_items),
            "files": vb_records,
        },
    }

    opsec_view = {
        "schema_version": manifest_doc["schema_version"],
        "created_utc": manifest_doc["created_utc"],
        "seed": manifest_doc["seed"],
        "disjointness_verified": manifest_doc["disjointness_verified"],
        "clean_cal_v1_summary": manifest_doc["clean_cal_v1"]["summary"],
        "clean_vb100_v1_summary": manifest_doc["clean_vb100_v1"]["summary"],
        "vendor_groups": sorted(
            {r["vendor_group"] for r in (*cal_records, *vb_records)}
        ),
        "source_tags": sorted(
            {r["source_tag"] for r in (*cal_records, *vb_records)}
        ),
    }
    leaks = find_opsec_leaks(json.dumps(opsec_view, ensure_ascii=False))
    if leaks:
        raise BuildCorpusError(f"OpSec-Pruefung fuer build_manifest.json fehlgeschlagen: {leaks}")
    manifest_text = json.dumps(manifest_doc, ensure_ascii=False, indent=2) + "\n"

    manifest_path = out_abs / "build_manifest.json"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()
    (out_abs / "build_manifest.sha256").write_text(f"{manifest_sha}  build_manifest.json\n", encoding="utf-8")
    return manifest_doc


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Build vendor-disjoint clean-cal-v1 & clean-vb100-v1 corpora (offline)."
    )
    ap.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory strictly outside the Git repository (e.g. C:\\MalazData\\clean_sets)",
    )
    ap.add_argument("--seed", default="malaz-qa005-v1")
    ap.add_argument("--cal-max-mb", type=int, default=350)
    ap.add_argument("--vb100-max-mb", type=int, default=DEFAULT_VB100_MAX_MB)
    ap.add_argument("--min-cal-files", type=int, default=380)
    ap.add_argument("--min-vb100-files", type=int, default=1000)
    ap.add_argument("--no-vb100-splits", action="store_true")
    ap.add_argument("--no-synthetic-fill", action="store_true")
    ap.add_argument("--vb100-only", action="store_true")
    ap.add_argument("--vb100-name", default="clean-vb100-v1")
    ap.add_argument("--exclude-manifest", type=Path, action="append", default=[])
    ap.add_argument("--extra-oss-dir", type=Path, action="append", default=[])
    ap.add_argument("--min-unsigned-pe-std", type=int, default=0)
    ap.add_argument("--min-unsigned-pe-hard", type=int, default=0)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        candidates = collect_default_windows_candidates(
            include_synthetic_fill=(not args.no_synthetic_fill),
            seed=args.seed,
            extra_oss_dirs=args.extra_oss_dir,
        )
        doc = build_clean_corpora(
            args.out_dir,
            candidates,
            seed=args.seed,
            cal_max_mb=args.cal_max_mb,
            vb100_max_mb=args.vb100_max_mb,
            min_cal_files=args.min_cal_files,
            min_vb100_files=args.min_vb100_files,
            emit_vb100_splits=(not args.no_vb100_splits),
            exclude_manifests=args.exclude_manifest,
            vb100_only=args.vb100_only,
            vb100_name=args.vb100_name,
            min_unsigned_pe_std=args.min_unsigned_pe_std,
            min_unsigned_pe_hard=args.min_unsigned_pe_hard,
        )
    except BuildCorpusError as exc:
        print(f"FEHLER: {exc}", file=sys.stderr)
        return 2

    cal_s = doc["clean_cal_v1"]["summary"]
    vb_s = doc["clean_vb100_v1"]["summary"]
    print(
        f"Clean-Sets OK: clean-cal-v1={cal_s['total_files']} files ({cal_s['total_mib']} MiB, "
        f"{cal_s['vendor_groups_count']} vendors) | "
        f"clean-vb100-v1={vb_s['total_files']} files ({vb_s['total_mib']} MiB, "
        f"{vb_s['vendor_groups_count']} vendors, std={doc['clean_vb100_v1']['std_files']}, "
        f"hardpe={doc['clean_vb100_v1']['hardpe_files']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
