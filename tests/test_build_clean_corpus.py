"""Unit tests for scripts/build_clean_corpus.py (Spec 018 § 7.2 / QA-005)."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_clean_corpus as bcc  # noqa: E402

from malaz.analysis.clamav import ClamAVScanner  # noqa: E402
from malaz.analysis.windows_av import WindowsDefenderScanner  # noqa: E402
from malaz.core.dispatcher import Dispatcher  # noqa: E402
from malaz.core.lnk import parse_lnk  # noqa: E402
from malaz.lab.opsec import find_opsec_leaks  # noqa: E402
from malaz.models import RiskLevel  # noqa: E402


@pytest.fixture
def tmp_path():
    """Always stage outside the repo even when CI runs pytest with --basetemp=.pytest-tmp/ci."""
    with tempfile.TemporaryDirectory(prefix="malaz_clean_test_") as td:
        yield Path(td)


def _make_pool(tmp_path: Path) -> list[bcc.Candidate]:
    """Build a synthetic multi-vendor candidate pool (std + hard_pe tiers)."""
    src_dir = tmp_path / "sources"
    src_dir.mkdir(parents=True, exist_ok=True)

    cands: list[bcc.Candidate] = []
    # 12 distinct vendor groups with 4 std files each (48 std files)
    for v_idx in range(12):
        vg = f"vendor_std_{v_idx:02d}"
        cat = "pe_signed_sys" if v_idx < 6 else "pe_oss_unsigned"
        for f_idx in range(4):
            p = src_dir / f"{vg}_{f_idx}.dll"
            raw = f"MZ_CLEAN_STUB_{vg}_{f_idx}".encode() + bytes(512 + f_idx * 17)
            p.write_bytes(raw)
            sha, sz = bcc._sha256_file(p)
            cands.append(
                bcc.Candidate(
                    sha256=sha,
                    size_bytes=sz,
                    ext=".dll",
                    category=cat,
                    tier="std",
                    vendor_group=vg,
                    source_tag="unit_test",
                    src_path=p,
                )
            )

    # 8 distinct hard_pe vendor groups with 2 files each (simulated ~64 KiB for fast tests)
    for v_idx in range(8):
        vg = f"vendor_hard_{v_idx:02d}"
        for f_idx in range(2):
            raw = (f"MZ_HARD_{vg}_{f_idx}_".encode() * 4096)[: 64 * 1024]
            cands.append(
                bcc.Candidate(
                    sha256=bcc.hashlib.sha256(raw).hexdigest(),
                    size_bytes=len(raw),
                    ext=".exe",
                    category="hard_benign_pe",
                    tier="hard_pe",
                    vendor_group=vg,
                    source_tag="unit_hard",
                    raw_bytes=raw,
                )
            )

    # Add deterministic synthetic docs/scripts across remaining categories
    cands.extend(
        bcc._generate_deterministic_clean_candidates(
            counts_by_cat={
                "pdf_real": 12,
                "office_real": 12,
                "js_and_scripts": 12,
                "html_svg": 10,
                "archives_images": 9,
                "email_shortcuts": 9,
                "benign_frozen_misc": 6,
            }
        )
    )
    return cands


def test_build_clean_corpora_vendor_and_hash_disjointness(tmp_path: Path) -> None:
    pool = _make_pool(tmp_path)
    out_dir = tmp_path / "clean_out"
    doc = bcc.build_clean_corpora(
        out_dir,
        pool,
        seed="unit-seed-1",
        cal_targets={
            "pe_signed_sys": 8,
            "pe_oss_unsigned": 8,
            "pdf_real": 4,
            "office_real": 4,
            "js_and_scripts": 4,
            "html_svg": 4,
            "archives_images": 3,
            "email_shortcuts": 3,
            "benign_frozen_misc": 3,
            "hard_benign_pe": 4,
        },
        vb100_targets={
            "pe_signed_sys": 12,
            "pe_oss_unsigned": 12,
            "pdf_real": 6,
            "office_real": 6,
            "js_and_scripts": 6,
            "html_svg": 4,
            "archives_images": 4,
            "email_shortcuts": 4,
            "benign_frozen_misc": 3,
            "hard_benign_pe": 8,
        },
        cal_max_mb=50,
        vb100_max_mb=50,
        min_cal_files=20,
        min_vb100_files=40,
        emit_vb100_splits=True,
    )

    cal_files = doc["clean_cal_v1"]["files"]
    vb_files = doc["clean_vb100_v1"]["files"]
    assert len(cal_files) >= 20
    assert len(vb_files) >= 40

    # Strict SHA-256 disjointness
    cal_shas = {f["sha256"] for f in cal_files}
    vb_shas = {f["sha256"] for f in vb_files}
    assert cal_shas.isdisjoint(vb_shas)

    # Strict vendor/project disjointness (no sibling leakage)
    cal_vgs = {f["vendor_group"] for f in cal_files}
    vb_vgs = {f["vendor_group"] for f in vb_files}
    assert cal_vgs.isdisjoint(vb_vgs)
    assert doc["disjointness_verified"] == {
        "sha256_overlap": 0,
        "vendor_group_overlap": 0,
        "vb100_within_900_mib": True,
    }

    # Split directories match exact std + hardpe partition
    std_disk = list((out_dir / "clean-vb100-std").rglob("*"))
    std_disk_files = [p for p in std_disk if p.is_file()]
    hard_disk_files = [p for p in (out_dir / "clean-vb100-hardpe").rglob("*") if p.is_file()]
    vb_disk_files = [p for p in (out_dir / "clean-vb100-v1").rglob("*") if p.is_file()]
    assert len(std_disk_files) == doc["clean_vb100_v1"]["std_files"]
    assert len(hard_disk_files) == doc["clean_vb100_v1"]["hardpe_files"]
    assert len(std_disk_files) + len(hard_disk_files) == len(vb_disk_files)

    # OpSec check on written manifest
    saved = json.loads((out_dir / "build_manifest.json").read_text(encoding="utf-8"))
    assert find_opsec_leaks(json.dumps(saved["clean_vb100_v1"]["summary"])) == []
    assert (out_dir / "build_manifest.sha256").is_file()


def test_build_clean_corpora_deterministic_for_same_seed(tmp_path: Path) -> None:
    pool = _make_pool(tmp_path)
    targets = {"pe_signed_sys": 6, "pdf_real": 4, "hard_benign_pe": 4}
    doc1 = bcc.build_clean_corpora(
        tmp_path / "run1",
        pool,
        seed="fixed-seed",
        cal_targets=targets,
        vb100_targets=targets,
        min_cal_files=5,
        min_vb100_files=5,
    )
    doc2 = bcc.build_clean_corpora(
        tmp_path / "run2",
        pool,
        seed="fixed-seed",
        cal_targets=targets,
        vb100_targets=targets,
        min_cal_files=5,
        min_vb100_files=5,
    )
    assert [f["sha256"] for f in doc1["clean_cal_v1"]["files"]] == [
        f["sha256"] for f in doc2["clean_cal_v1"]["files"]
    ]
    assert [f["sha256"] for f in doc1["clean_vb100_v1"]["files"]] == [
        f["sha256"] for f in doc2["clean_vb100_v1"]["files"]
    ]


def test_build_clean_corpora_rejects_repo_path_and_invalid_budget(tmp_path: Path) -> None:
    pool = _make_pool(tmp_path)
    # Path inside repository -> fail-closed
    with pytest.raises(bcc.BuildCorpusError, match="Git-Repositories"):
        bcc.build_clean_corpora(ROOT / ".scratch" / "forbidden_clean_out", pool)

    # Budget > 900 MiB -> fail-closed
    with pytest.raises(bcc.BuildCorpusError, match="900"):
        bcc.build_clean_corpora(tmp_path / "over_budget", pool, vb100_max_mb=950)

    # Non-empty existing target dir -> fail-closed
    nonempty = tmp_path / "nonempty"
    (nonempty / "clean-cal-v1").mkdir(parents=True)
    (nonempty / "clean-cal-v1" / "existing.txt").write_text("x", encoding="utf-8")
    with pytest.raises(bcc.BuildCorpusError, match="nicht leer"):
        bcc.build_clean_corpora(nonempty, pool, min_cal_files=1, min_vb100_files=1)


def test_build_clean_corpora_enforces_byte_budget(tmp_path: Path) -> None:
    # Create 20 x 256 KiB = 5 MiB candidates across 20 vendor groups, cap vb100 to 1 MiB
    cands = []
    for i in range(20):
        raw = (f"BLK_{i:03d}_".encode() * 32768)[: 256 * 1024]
        cands.append(
            bcc.Candidate(
                sha256=bcc.hashlib.sha256(raw).hexdigest(),
                size_bytes=len(raw),
                ext=".exe",
                category="hard_benign_pe",
                tier="hard_pe",
                vendor_group=f"vg_{i:02d}",
                source_tag="cap_test",
                raw_bytes=raw,
            )
        )
    doc = bcc.build_clean_corpora(
        tmp_path / "capped",
        cands,
        seed="cap-seed",
        cal_targets={"hard_benign_pe": 3},
        vb100_targets={"hard_benign_pe": 15},
        cal_max_mb=2,
        vb100_max_mb=1,
        min_cal_files=1,
        min_vb100_files=1,
    )
    assert doc["clean_vb100_v1"]["summary"]["total_bytes"] <= 1 * 1024 * 1024
    assert doc["clean_vb100_v1"]["summary"]["total_files"] <= 4


def _assert_balanced_js_delimiters(js_text: str) -> None:
    """Verify balanced {}, (), [] outside single-quoted JS string literals."""
    stack: list[str] = []
    pairs = {"}": "{", ")": "(", "]": "["}
    in_sq = False
    escaped = False
    for ch in js_text:
        if in_sq:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                in_sq = False
            continue
        if ch == "'":
            in_sq = True
        elif ch in "{([":
            stack.append(ch)
        elif ch in "})]":
            assert stack and stack[-1] == pairs[ch], f"Unbalanced delimiter {ch!r} in JS"
            stack.pop()
    assert not in_sq, "Unterminated single-quoted string literal in JS"
    assert not stack, f"Unclosed delimiters in JS: {stack}"


def test_deterministic_clean_generators_produce_valid_formats(tmp_path: Path) -> None:
    pdf_raw = bcc._build_clean_pdf(1, with_form=True)
    assert pdf_raw.startswith(b"%PDF-1.7")
    assert b"/AcroForm" in pdf_raw
    assert b"%%EOF" in pdf_raw

    docx_raw = bcc._build_clean_docx(2)
    with zipfile.ZipFile(bcc.io.BytesIO(docx_raw)) as zf:
        assert "word/document.xml" in zf.namelist()

    xlsx_raw = bcc._build_clean_xlsx(3)
    with zipfile.ZipFile(bcc.io.BytesIO(xlsx_raw)) as zf:
        assert "xl/worksheets/sheet1.xml" in zf.namelist()

    tgz_raw = bcc._build_clean_targz(4)
    with tarfile.open(fileobj=bcc.io.BytesIO(tgz_raw), mode="r:gz") as tf:
        assert any(m.name.endswith("NOTES.txt") for m in tf.getmembers())

    iso_raw = bcc._build_clean_iso(5)
    assert iso_raw[16 * 2048 : 16 * 2048 + 6] == b"\x01CD001"
    assert b"README.TXT;1" in iso_raw

    # MS-SHLLINK: exact 0x4C header, StringData at offset 0x4C, parsed cleanly & GREEN in Malaz
    lnk_raw = bcc._build_clean_lnk(6)
    assert lnk_raw[:4] == b"\x4c\x00\x00\x00"
    assert len(lnk_raw) > 0x4C
    expected_rel = ".\\manual_0006.txt"
    expected_wd = "C:\\Docs"
    assert struct.unpack_from("<H", lnk_raw, 0x4C)[0] == len(expected_rel)
    lnk_info = parse_lnk(lnk_raw)
    assert lnk_info.valid is True
    assert lnk_info.relative_path == expected_rel
    assert lnk_info.working_dir == expected_wd
    assert not lnk_info.has_arguments

    disp = Dispatcher(
        av_scanner=WindowsDefenderScanner(enabled=False),
        clam_scanner=ClamAVScanner(enabled=False),
    )
    lnk_file = tmp_path / "clean_0006.lnk"
    lnk_file.write_bytes(lnk_raw)
    lnk_res = disp.scan_path(lnk_file)
    assert lnk_res.detected_type == "lnk"
    assert lnk_res.risk_level == RiskLevel.GREEN

    jar_raw = bcc._build_clean_jar(7)
    with zipfile.ZipFile(bcc.io.BytesIO(jar_raw)) as zf:
        assert "META-INF/MANIFEST.MF" in zf.namelist()

    # Clean JS: valid balanced braces/parens/brackets, zero stray "{{"/"}}", GREEN in Malaz
    js_raw = bcc._build_clean_js(8)
    js_text = js_raw.decode("utf-8")
    assert "decodeURIComponent" in js_text
    assert "{{" not in js_text and "}}" not in js_text
    _assert_balanced_js_delimiters(js_text)
    js_file = tmp_path / "clean_0008.js"
    js_file.write_bytes(js_raw)
    js_res = disp.scan_path(js_file)
    assert js_res.detected_type == "js"
    assert js_res.risk_level == RiskLevel.GREEN

    assert b"decodeURIComponent" in bcc._build_clean_html(9)
    assert b"<svg" in bcc._build_clean_svg(10)
    assert b"<script" not in bcc._build_clean_svg(10).lower()
    assert json.loads(json.dumps({"ok": True}))["ok"] is True


def test_zip_generators_are_deterministic_across_wall_clock_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All ZIP-based builders must emit byte- and SHA-256-identical output across wall-clock shifts."""
    builders = (
        ("docx", lambda: bcc._build_clean_docx(2)),
        ("xlsx", lambda: bcc._build_clean_xlsx(3)),
        ("zip", lambda: bcc._build_clean_zip(4)),
        ("jar", lambda: bcc._build_clean_jar(7)),
    )
    t0 = 1_770_000_000.0

    monkeypatch.setattr(time, "time", lambda: t0)
    snap_t0 = {name: fn() for name, fn in builders}

    monkeypatch.setattr(time, "time", lambda: t0 + 3600.0)
    snap_t1 = {name: fn() for name, fn in builders}

    for name, raw0 in snap_t0.items():
        raw1 = snap_t1[name]
        assert raw0 == raw1, f"{name} builder output drifted across wall-clock shift"
        assert hashlib.sha256(raw0).hexdigest() == hashlib.sha256(raw1).hexdigest()
        with zipfile.ZipFile(bcc.io.BytesIO(raw0)) as zf:
            infos = zf.infolist()
            assert infos
            for zi in infos:
                assert zi.date_time == (2026, 1, 1, 0, 0, 0)
                assert zi.compress_type == zipfile.ZIP_DEFLATED
                assert zi.create_system == 3
                assert zi.external_attr == (0o600 << 16)


def test_vendor_group_prevents_libs_git_and_numbered_series_leakage() -> None:
    # Python package + companion *.libs directory must share identical vendor_group
    assert bcc._derive_vendor_group("py_venv", ("pikepdf", "_core.pyd"), "_core") == "oss_pkg:pikepdf"
    assert (
        bcc._derive_vendor_group("py_venv", ("pikepdf.libs", "qpdf.dll"), "qpdf") == "oss_pkg:pikepdf"
    )
    assert (
        bcc._derive_vendor_group("py_venv", ("site-packages", "numpy.libs", "openblas.dll"), "openblas")
        == "oss_pkg:numpy"
    )

    # Git-for-Windows / MSYS2 subtrees must not split across cal and vb100
    assert (
        bcc._derive_vendor_group("git_mingw", ("usr", "bin"), "bash")
        == bcc._derive_vendor_group("git_mingw", ("mingw64", "bin"), "git")
        == "app_git_mingw"
    )

    # Numbered sibling series (foto00/foto01, irs882/irs941) stay in one group
    assert (
        bcc._derive_vendor_group("fp_jpg", (), "foto00")
        == bcc._derive_vendor_group("fp_jpg", (), "foto07")
        == "fp_jpg:foto"
    )
    assert (
        bcc._derive_vendor_group("fp_pdf_form", (), "irs882")
        == bcc._derive_vendor_group("fp_pdf_form", (), "irs941")
        == "fp_pdf_form:irs"
    )


def test_scan_root_candidates_rejects_git_lfs_stubs_and_bad_magic(tmp_path: Path) -> None:
    src = tmp_path / "fp_png"
    src.mkdir()
    # 130-byte Git-LFS pointer masquerading as .png -> MUST be skipped
    (src / "lfs_stub.png").write_bytes(
        b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 12345\n"
    )
    # Plain text masquerading as .pdf -> MUST be skipped
    (src / "fake.pdf").write_bytes(b"not a real pdf header " * 10)
    # Real PNG header -> accepted
    valid_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 160
    (src / "real.png").write_bytes(valid_png)

    cands = bcc._scan_root_candidates(
        src,
        category="benign_frozen_misc",
        tier="std",
        base_tag="fp_png",
        allowed_exts=frozenset({".png", ".pdf"}),
        min_bytes=64,
        max_bytes=1024 * 1024,
        recursive=True,
        max_scan=20,
    )
    assert len(cands) == 1
    assert cands[0].src_path is not None and cands[0].src_path.name == "real.png"


def test_build_clean_corpora_opsec_failure_writes_no_files(tmp_path: Path) -> None:
    cands = []
    for i in range(4):
        raw = f"CLEAN_OPSEC_{i}".encode() * 32
        # Inject an explicit email-like vendor_group or seed to trigger OpSec guard
        cands.append(
            bcc.Candidate(
                sha256=bcc.hashlib.sha256(raw).hexdigest(),
                size_bytes=len(raw),
                ext=".txt",
                category="benign_frozen_misc",
                tier="std",
                vendor_group=f"vg_{i}",
                source_tag="unit",
                raw_bytes=raw,
            )
        )
    out_dir = tmp_path / "opsec_blocked"
    with pytest.raises(bcc.BuildCorpusError, match="OpSec"):
        bcc.build_clean_corpora(
            out_dir,
            cands,
            seed="C:\\" + "Users\\PrivatePerson\\secret",
            cal_targets={"benign_frozen_misc": 1},
            vb100_targets={"benign_frozen_misc": 1},
            min_cal_files=1,
            min_vb100_files=1,
        )
    assert not out_dir.exists()


def test_vb100_only_exclude_manifest_and_seed_synthetics(tmp_path: Path) -> None:
    """Spec 021b: --exclude-manifest, --vb100-only & --seed synthetics yield 0 overlap."""
    from scripts import build_clean_corpus as bcc

    cands_v1 = bcc._generate_deterministic_clean_candidates(
        counts_by_cat={"pdf_real": 8, "html_svg": 8},
        seed="malaz-qa005-v1",
    )
    out1 = tmp_path / "run_v1"
    doc1 = bcc.build_clean_corpora(
        out1,
        cands_v1,
        seed="malaz-qa005-v1",
        cal_targets={"pdf_real": 2, "html_svg": 2},
        vb100_targets={"pdf_real": 4, "html_svg": 4},
        min_cal_files=2,
        min_vb100_files=4,
    )
    m1 = out1 / "build_manifest.json"
    assert m1.is_file()

    # Second run with new seed + --exclude-manifest + --vb100-only must have 0 overlap
    cands_v2 = cands_v1 + bcc._generate_deterministic_clean_candidates(
        counts_by_cat={"pdf_real": 8, "html_svg": 8},
        seed="malaz-det006b-v2",
    )
    out2 = tmp_path / "run_v2"
    doc2 = bcc.build_clean_corpora(
        out2,
        cands_v2,
        seed="malaz-det006b-v2",
        vb100_targets={"pdf_real": 6, "html_svg": 6},
        min_vb100_files=8,
        exclude_manifests=[m1],
        vb100_only=True,
        vb100_name="clean-vb100-v2",
    )
    assert not (out2 / "clean-cal-v1").exists()
    assert (out2 / "clean-vb100-v2").is_dir()
    v1_hashes = {r["sha256"] for r in doc1["clean_cal_v1"]["files"] + doc1["clean_vb100_v1"]["files"]}
    v1_vgs = {r["vendor_group"] for r in doc1["clean_cal_v1"]["files"] + doc1["clean_vb100_v1"]["files"]}
    v2_hashes = {r["sha256"] for r in doc2["clean_vb100_v1"]["files"]}
    v2_vgs = {r["vendor_group"] for r in doc2["clean_vb100_v1"]["files"]}
    assert not (v1_hashes & v2_hashes)
    assert not (v1_vgs & v2_vgs)
    assert doc2["exclusion_and_unsigned_audit"]["excluded_manifests_count"] == 1


def test_verify_unsigned_pe_counts_fails_closed_on_powershell_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spec 021b: Authenticode verification failure must fail closed when unsigned quota > 0."""
    from types import SimpleNamespace

    from scripts import build_clean_corpus as bcc

    pe_dir = tmp_path / "pe_oss_unsigned"
    pe_dir.mkdir()
    (pe_dir / "sample.exe").write_bytes(b"MZ" + b"\x00" * 64)
    records = [{"name": "sample.exe", "category": "pe_oss_unsigned", "tier": "std"}]

    monkeypatch.setattr(bcc.shutil, "which", lambda _name: "powershell.exe")
    monkeypatch.setattr(
        bcc.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="err"),
    )
    with pytest.raises(bcc.BuildCorpusError, match="Authenticode"):
        bcc._verify_unsigned_pe_counts(tmp_path, records, require_verified=True)
