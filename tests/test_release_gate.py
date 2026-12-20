import zipfile
from pathlib import Path

import pytest

from scripts import check_release


def test_release_gate_rejects_runtime_log_and_secret(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    (root / "malaz.log").write_text("harmless", encoding="utf-8")
    (root / "config.py").write_text(
        'TOKEN = "' + "123456789" + ":" + "a" * 40 + '"\n', encoding="utf-8"
    )
    findings = check_release.scan_directory(root)
    assert any(item.kind == "forbidden-runtime-file" for item in findings)
    assert any(item.kind == "telegram-token" for item in findings)
    assert all("123456789" not in item.detail for item in findings)


def test_release_gate_allows_clean_binary_directory(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    (root / "Malaz.exe").write_bytes(b"MZ")
    (root / "rules").mkdir()
    (root / "rules" / "default.yar").write_text("rule x { condition: false }", encoding="utf-8")
    assert check_release.scan_directory(root) == []


def test_release_gate_rejects_private_path_in_archive(tmp_path):
    archive_path = tmp_path / "public.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        win_priv = "C:\\Users\\" + "AliceDev\\secret.txt"
        archive.writestr("src/demo.py", f'path = r"{win_priv}"\n')
    findings = check_release.scan_archive(archive_path, source=True)
    assert any(item.kind == "developer-path" for item in findings)


def test_release_gate_rejects_handover_case_insensitively(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    (root / "HANDOVER.md").write_text("local report", encoding="utf-8")
    assert any(
        item.kind == "forbidden-runtime-file"
        for item in check_release.scan_directory(root, source=True)
    )

    archive_path = tmp_path / "source.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("HANDOVER.md", "local report")
    assert any(
        item.kind == "forbidden-runtime-file"
        for item in check_release.scan_archive(archive_path, source=True)
    )


def test_history_grep_parser_strips_ref_and_excludes_tests():
    finding = check_release._parse_history_grep_line(
        "abc123:src/app.py:7:secret", "abc123"
    )
    test_finding = check_release._parse_history_grep_line(
        "abc123:tests/test_secret.py:3:secret", "abc123"
    )
    assert finding is not None
    assert finding.path == "abc123:src/app.py:7"
    assert test_finding is None


def test_release_gate_rejects_missing_directory_target(tmp_path):
    """A gate that cannot read its target must block, not pass.

    Before the fix a typo in the build script made ``rglob`` yield nothing and
    the gate printed "Release gate passed".
    """
    findings = check_release.scan_directory(tmp_path / "fehlt")
    assert [item.kind for item in findings] == ["invalid-target"]


def test_release_gate_main_fails_on_missing_or_non_directory_target(tmp_path, capsys):
    missing = tmp_path / "fehlt"
    assert check_release.main(["--directory", str(missing)]) == 1
    assert "RELEASE BLOCKED" in capsys.readouterr().out

    not_a_dir = tmp_path / "paket.zip"
    not_a_dir.write_bytes(b"PK")
    assert check_release.main(["--directory", str(not_a_dir)]) == 1
    assert "RELEASE BLOCKED" in capsys.readouterr().out


def test_release_gate_main_fails_on_missing_archive(tmp_path):
    assert check_release.main(["--archive", str(tmp_path / "fehlt.zip")]) == 1


@pytest.mark.parametrize(
    "name", ["deploy.ps1", "module.psm1", "lokale_regel.yar", "run.cmd", "install.sh"]
)
def test_release_gate_scans_script_and_rule_content(tmp_path, name):
    """These suffixes were not in the text set, so their content escaped the
    secret/private-path scan entirely."""
    root = tmp_path / "package"
    root.mkdir()
    (root / name).write_text(
        "path = \"" + "C:\\Users\\" + "AliceDev\\secret.txt\"\n", encoding="utf-8"
    )
    findings = check_release.scan_directory(root)
    assert any(item.kind == "developer-path" for item in findings), name


def test_release_gate_detects_feed_dirs_at_any_archive_depth(tmp_path):
    """The third-party feeds must be caught below a top-level ``rules/`` too.

    A prefix test only matched entries rooted exactly at ``rules/yara/...``;
    inside a release ZIP the same directories sit under ``Malaz/rules/...``.
    """
    archive_path = tmp_path / "public.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "Malaz/rules/yara/external/feed.yar", "rule x { condition: false }"
        )
        archive.writestr(
            "Malaz/rules/yara/signature_base/bundle.yarc", b"compiled"
        )
        archive.writestr(
            "Malaz/rules/yara/eigene.yar", "rule y { condition: false }"
        )
    findings = check_release.scan_archive(archive_path)
    forbidden = {
        item.path
        for item in findings
        if item.kind == "forbidden-runtime-file"
    }
    assert forbidden == {
        "Malaz/rules/yara/external/feed.yar",
        "Malaz/rules/yara/signature_base/bundle.yarc",
    }


# -- Quality Gate und FP-Check: ein Gate muss bei null Pruefungen scheitern --


def test_quality_gate_passes_the_coverage_threshold_to_pytest():
    """BUG-087: ``min_cover_pct`` war nur Deklaration, nie durchgesetzt.

    docs/INSTALLATION.md promises "pytest incl. coverage report (70% threshold)", der
    Schritt lief aber ohne ``--cov-fail-under``: ein Lauf mit 12 % Coverage
    meldete „ALLE PRÜFUNGEN BESTANDEN".
    """
    from scripts import run_quality_checks as quality

    step = next(s for s in quality.STEPS if "pytest" in s["name"].lower())
    assert step.get("min_cover_pct") == 70
    assert "--cov-fail-under=70" in quality._step_args(step)


def test_quality_gate_fails_when_no_step_is_selected(monkeypatch):
    """BUG-088: ``--only tpyo`` uebersprang alles und meldete Erfolg.

    ``run_step`` gab fuer jeden uebersprungenen Schritt 0 zurueck; die
    ``failures``-Liste blieb leer -> Exit 0. Jetzt zaehlt das Gate die
    tatsaechlich gelaufenen Schritte.
    """
    from scripts import run_quality_checks as quality

    def darf_nicht_laufen(*_args, **_kwargs):
        raise AssertionError("kein Schritt haette laufen duerfen")

    monkeypatch.setattr(quality.subprocess, "run", darf_nicht_laufen)
    assert quality.main(["--only", "tpyo"]) == 1


def test_quality_gate_runs_the_selected_step_with_the_threshold(monkeypatch):
    from types import SimpleNamespace

    from scripts import run_quality_checks as quality

    seen: list[list[str]] = []

    def fake_run(args, **_kwargs):
        seen.append(list(args))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(quality.subprocess, "run", fake_run)
    assert quality.main(["--only", "pytest"]) == 0
    assert len(seen) == 1, seen
    assert "--cov-fail-under=70" in seen[0]


def test_fp_check_measures_files_directly_in_the_base_dir(tmp_path):
    """BUG-083: ein flaches Verzeichnis ergab 0 Messungen.

    ``messen`` iterierte nur ``basis.iterdir()``-UNTERORDNER; Dateien direkt
    unter ``basis`` wurden nie gescannt, ``main`` meldete „Keine einzige ROT."
    mit Exit 0 — ein Freispruch ohne eine einzige gepruefte Datei.
    """
    from malaz import models
    from scripts import run_fp_check

    flat = tmp_path / "flat"
    flat.mkdir()
    (flat / "direkt.txt").write_bytes(b"x")
    nested = flat / "docx"
    nested.mkdir()
    (nested / "innen.txt").write_bytes(b"y")

    gemessen = list(run_fp_check._mess_dateien(flat))
    assert [(art, datei.name) for art, datei in gemessen] == [
        ("docx", "innen.txt"),
        ("(direkt)", "direkt.txt"),
    ]
    # Und die Messung zaehlt sie (Fake-Dispatcher, keine echten Engines).
    class _Fake:
        def __init__(self, **_kwargs):
            pass

        def scan_path(self, path):
            return models.ScanResult(
                path=str(path), detected_type="text", risk_level=models.RiskLevel.GREEN
            )

    import malaz.core.dispatcher as core_dispatcher

    original = core_dispatcher.Dispatcher
    core_dispatcher.Dispatcher = _Fake  # type: ignore[assignment]
    try:
        count, red = run_fp_check.messen(flat)
    finally:
        core_dispatcher.Dispatcher = original  # type: ignore[assignment]
    assert count == 2, count
    assert red == 0


def test_fp_check_exits_nonzero_when_nothing_was_measured(tmp_path, capsys):
    from malaz import models
    from scripts import run_fp_check

    leer = tmp_path / "leer"
    leer.mkdir()

    class _Fake:
        def __init__(self, **_kwargs):
            pass

        def scan_path(self, path):
            return models.ScanResult(path=str(path), risk_level=models.RiskLevel.GREEN)

    import malaz.core.dispatcher as core_dispatcher

    original = core_dispatcher.Dispatcher
    core_dispatcher.Dispatcher = _Fake  # type: ignore[assignment]
    try:
        rc = run_fp_check.main(["--nur-messen", "--verzeichnis", str(leer)])
    finally:
        core_dispatcher.Dispatcher = original  # type: ignore[assignment]
    assert rc == 2, capsys.readouterr()


def test_release_gate_detects_generic_unix_path_and_lab_ip_but_allows_placeholders(tmp_path):
    root = tmp_path / "src_pkg"
    root.mkdir()
    unix_priv = "/home/" + "alicedev/secret.txt"
    lab_ip = "192.168." + "178.42"
    (root / "leak.md").write_text(
        f"See {unix_priv} on host {lab_ip}\n",
        encoding="utf-8",
    )
    (root / "safe.md").write_text(
        "Placeholders: C:\\Users\\<Benutzer>\\Downloads, C:\\Users\\...\\AppData, "
        "C:\\Users\\alex\\demo.pdf, /home/alex/demo.pdf, "
        "https://github.com/Users/foo/bar\n",
        encoding="utf-8",
    )
    findings = check_release.scan_directory(root, source=True)
    by_file_kind = {(f.path, f.kind) for f in findings}
    assert ("leak.md", "developer-unix-path") in by_file_kind
    assert ("leak.md", "private-lab-ip") in by_file_kind
    assert not any(f.path == "safe.md" for f in findings), findings


def test_release_gate_source_allows_only_five_yara_attribution_docs(tmp_path):
    archive_path = tmp_path / "source.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "Malaz-1.0.0/rules/yara/external/LICENSE-MIT-ReversingLabs.txt", "MIT"
        )
        archive.writestr(
            "Malaz-1.0.0/rules/yara/external/README-externe-regeln.txt", "README"
        )
        archive.writestr(
            "Malaz-1.0.0/rules/yara/signature_base/LICENSE-DRL-1.1.txt", "DRL"
        )
        archive.writestr(
            "Malaz-1.0.0/rules/yara/signature_base/LICENSES-EINZELREGELN.txt", "CC"
        )
        archive.writestr(
            "Malaz-1.0.0/rules/yara/signature_base/README-signature-base.txt", "README"
        )
        archive.writestr("Malaz-1.0.0/rules/yara/malaz_custom.yar", "rule a { condition: false }")

    assert check_release.scan_archive(archive_path, source=True) == []
    # In binary mode (source=False), even the attribution docs in feed folders must not ship.
    bin_findings = check_release.scan_archive(archive_path, source=False)
    assert len(bin_findings) == 5

    # Any .yar/.yarc or non-allowlisted file under external/ or signature_base/ must still block!
    dirty_zip = tmp_path / "dirty_source.zip"
    with zipfile.ZipFile(dirty_zip, "w") as archive:
        archive.writestr("Malaz-1.0.0/rules/yara/external/feed.yar", "rule x { condition: false }")
        archive.writestr("Malaz-1.0.0/rules/yara/signature_base/bundle.yarc", b"compiled")
        archive.writestr("Malaz-1.0.0/rules/yara/external/extra.txt", "unexpected")
    dirty_findings = check_release.scan_archive(dirty_zip, source=True)
    assert {f.path for f in dirty_findings} == {
        "Malaz-1.0.0/rules/yara/external/feed.yar",
        "Malaz-1.0.0/rules/yara/signature_base/bundle.yarc",
        "Malaz-1.0.0/rules/yara/external/extra.txt",
    }


def test_source_release_gate_rejects_internal_governance_and_design_files(tmp_path):
    """GOV-003: internal agent/PM/design files must never ship in source archives."""
    for rel in (
        ".agents/plugins/x/plugin.json",
        "MOC.md",
        "AGENTS.md",
        "PROJECT_BOARD.md",
        ".gitlab-ci.yml",
        "docs/designs/001-spec.md",
    ):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("internal\n", encoding="utf-8")

    findings = check_release.scan_directory(tmp_path, source=True)
    flagged = {f.path for f in findings if f.kind == "forbidden-runtime-file"}
    assert flagged == {
        ".agents/plugins/x/plugin.json",
        "MOC.md",
        "AGENTS.md",
        "PROJECT_BOARD.md",
        ".gitlab-ci.yml",
        "docs/designs/001-spec.md",
    }
def test_tree_ref_rejects_internal_and_non_ascii_paths(tmp_path):
    """T3 & T4: --tree-ref inspects Git commit trees (incl. non-ASCII via -z) fail-closed."""
    import subprocess
    import sys
    from pathlib import Path

    import pytest

    git = check_release._git_exe(tmp_path)
    subprocess.run(
        [git, "init", "-b", "main", str(tmp_path)], check=True, capture_output=True
    )
    subprocess.run([git, "-C", str(tmp_path), "config", "user.name", "t"], check=True)
    subprocess.run([git, "-C", str(tmp_path), "config", "user.email", "t@t"], check=True)

    (tmp_path / "README.md").write_text("# Clean\n", encoding="utf-8")
    subprocess.run([git, "-C", str(tmp_path), "add", "README.md"], check=True)
    subprocess.run(
        [git, "-C", str(tmp_path), "commit", "-m", "clean"], check=True, capture_output=True
    )
    assert check_release.scan_tree_ref(tmp_path, "main") == []

    (tmp_path / "AGENTS.md").write_text("internal\n", encoding="utf-8")
    (tmp_path / ".gitlab-ci.yml").write_text("stages: []\n", encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "03_übersicht.md").write_text("de\n", encoding="utf-8")
    subprocess.run([git, "-C", str(tmp_path), "add", "."], check=True)
    subprocess.run(
        [git, "-C", str(tmp_path), "commit", "-m", "dirty"], check=True, capture_output=True
    )

    findings = check_release.scan_tree_ref(tmp_path, "HEAD")
    flagged = {(f.path, f.kind) for f in findings}
    assert ("AGENTS.md", "forbidden-public-path") in flagged
    assert (".gitlab-ci.yml", "forbidden-public-path") in flagged
    assert ("docs/03_übersicht.md", "forbidden-public-path") in flagged

    bad = check_release.scan_tree_ref(tmp_path, "refs/tags/does-not-exist")
    assert len(bad) == 1 and bad[0].kind == "invalid-target"

    prefixed_zip = tmp_path / "prefixed.zip"
    with zipfile.ZipFile(prefixed_zip, "w") as zf:
        zf.writestr("Malaz-1.0.0/docs/03_risk.md", "de\n")
        zf.writestr("Malaz-1.0.0/scripts/make_public_export.bat", "@echo off\n")
    arch_findings = check_release.scan_archive(prefixed_zip, source=True)
    assert {f.path for f in arch_findings} == {
        "Malaz-1.0.0/docs/03_risk.md",
        "Malaz-1.0.0/scripts/make_public_export.bat",
    }

    with pytest.raises(SystemExit) as exc:
        check_release.main(["--tree-ref", "main", "--archive", str(prefixed_zip)])
    assert exc.value.code == 2

    proc = subprocess.run(
        [sys.executable, str(Path(check_release.__file__).resolve()), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0 and "--tree-ref" in proc.stdout


def test_release_gate_validates_bundled_ml_model_and_license(tmp_path):
    """Spec 024: rules/models/ must contain pinned PE+PDF+Script <=3MiB .npz models + both licenses."""
    root = tmp_path / "pkg"
    models = root / "rules" / "models"
    models.mkdir(parents=True)
    (models / "pe_ember2024_v1.npz").write_bytes(b"PK\x03\x04" + b"\x00" * 32)
    # Missing remaining models & licenses -> blocked
    findings_incomplete = check_release.scan_directory(root)
    assert sum(1 for f in findings_incomplete if f.kind == "ml-model-license-missing") == 4
    assert any(f.kind == "ml-model-count" for f in findings_incomplete)

    # All 5 expected models + all 4 license files -> passes non-require check
    (models / "pdf_ember2024_v1.npz").write_bytes(b"PK\x03\x04" + b"\x01" * 32)
    (models / "pdf_struct_ml_v1.npz").write_bytes(b"PK\x03\x04" + b"\x03" * 32)
    (models / "pdf_decomp_ml_v1.npz").write_bytes(b"PK\x03\x04" + b"\x04" * 32)
    (models / "script_ml_v1.npz").write_bytes(b"PK\x03\x04" + b"\x02" * 32)
    (models / "LICENSE-Apache-2.0-EMBER2024.txt").write_text("Apache-2.0", encoding="utf-8")
    (models / "LICENSE-RIT-PDFMal-2026.txt").write_text("MIT", encoding="utf-8")
    (models / "LICENSE-PDF-Decomp-ML.txt").write_text("GPL-3.0-or-later", encoding="utf-8")
    # Missing LICENSE-Script-ML.txt alone still blocks
    findings_no_script_lic = check_release.scan_directory(root)
    assert [f.path for f in findings_no_script_lic if f.kind == "ml-model-license-missing"] == [
        "rules/models/LICENSE-Script-ML.txt"
    ]
    (models / "LICENSE-Script-ML.txt").write_text("GPL-3.0-or-later", encoding="utf-8")
    assert check_release.scan_directory(root) == []

    # --require-ml-model enforces exact pinned SHA-256 on dummy bytes -> 5 mismatches!
    findings_pin = check_release.scan_directory(root, require_ml_model=True)
    assert sum(1 for f in findings_pin if f.kind == "ml-model-sha256-mismatch") == 5

    # Extra unexpected .npz -> blocked
    (models / "extra.npz").write_bytes(b"PK\x03\x04")
    findings_extra = check_release.scan_directory(root)
    assert any(f.kind == "ml-model-count" for f in findings_extra)

    # --require-ml-model blocks release directory missing rules/models/ completely
    empty_pkg = tmp_path / "empty_pkg"
    empty_pkg.mkdir()
    (empty_pkg / "Malaz.exe").write_bytes(b"MZ")
    assert check_release.main(["--directory", str(empty_pkg), "--require-ml-model"]) == 1

    # Deeply nested fake rules/models/ path must not masquerade as top-level rules/models/
    sneaky = tmp_path / "sneaky"
    (sneaky / "foo" / "bar" / "rules" / "models").mkdir(parents=True)
    (sneaky / "foo" / "bar" / "rules" / "models" / "evil.npz").write_bytes(b"PK\x03\x04")
    findings_sneaky = check_release.scan_directory(sneaky)
    assert any(f.kind == "unexpected-ml-model" for f in findings_sneaky)


def test_release_gate_decoy_npz_cannot_mask_tampered_model_pin(tmp_path):
    """A valid decoy .npz elsewhere must never mask a tampered rules/models/*.npz pin."""
    import zipfile

    from malaz import config as malaz_config

    pe_bytes = (malaz_config.RULES_DIR / "models" / "pe_ember2024_v1.npz").read_bytes()
    pdf_bytes = (malaz_config.RULES_DIR / "models" / "pdf_ember2024_v1.npz").read_bytes()
    pdf_struct_bytes = (malaz_config.RULES_DIR / "models" / "pdf_struct_ml_v1.npz").read_bytes()
    pdf_decomp_bytes = (malaz_config.RULES_DIR / "models" / "pdf_decomp_ml_v1.npz").read_bytes()
    script_bytes = (malaz_config.RULES_DIR / "models" / "script_ml_v1.npz").read_bytes()

    root = tmp_path / "pkg"
    models = root / "rules" / "models"
    models.mkdir(parents=True)
    (models / "pe_ember2024_v1.npz").write_bytes(pe_bytes)
    (models / "pdf_ember2024_v1.npz").write_bytes(b"TAMPERED_PDF_MODEL")
    (models / "pdf_struct_ml_v1.npz").write_bytes(pdf_struct_bytes)
    (models / "pdf_decomp_ml_v1.npz").write_bytes(pdf_decomp_bytes)
    (models / "script_ml_v1.npz").write_bytes(script_bytes)
    (models / "LICENSE-Apache-2.0-EMBER2024.txt").write_text("Apache-2.0", encoding="utf-8")
    (models / "LICENSE-Script-ML.txt").write_text("GPL-3.0-or-later", encoding="utf-8")
    (models / "LICENSE-RIT-PDFMal-2026.txt").write_text("MIT", encoding="utf-8")
    (models / "LICENSE-PDF-Decomp-ML.txt").write_text("GPL-3.0-or-later", encoding="utf-8")
    decoy = root / "zz_decoy"
    decoy.mkdir()
    (decoy / "pdf_ember2024_v1.npz").write_bytes(pdf_bytes)

    dir_findings = check_release.scan_directory(root, require_ml_model=True)
    dir_kinds = {f.kind for f in dir_findings}
    assert "ml-model-sha256-mismatch" in dir_kinds
    assert "unexpected-ml-model" in dir_kinds

    zip_path = tmp_path / "pkg.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("pkg/rules/models/pe_ember2024_v1.npz", pe_bytes)
        zf.writestr("pkg/rules/models/pdf_ember2024_v1.npz", b"TAMPERED_PDF_MODEL")
        zf.writestr("pkg/rules/models/pdf_struct_ml_v1.npz", pdf_struct_bytes)
        zf.writestr("pkg/rules/models/pdf_decomp_ml_v1.npz", pdf_decomp_bytes)
        zf.writestr("pkg/rules/models/script_ml_v1.npz", script_bytes)
        zf.writestr("pkg/rules/models/LICENSE-Apache-2.0-EMBER2024.txt", "Apache-2.0")
        zf.writestr("pkg/rules/models/LICENSE-Script-ML.txt", "GPL-3.0-or-later")
        zf.writestr("pkg/rules/models/LICENSE-RIT-PDFMal-2026.txt", "MIT")
        zf.writestr("pkg/rules/models/LICENSE-PDF-Decomp-ML.txt", "GPL-3.0-or-later")
        zf.writestr("pkg/zz_decoy/pdf_ember2024_v1.npz", pdf_bytes)

    zip_findings = check_release.scan_archive(zip_path, require_ml_model=True)
    zip_kinds = {f.kind for f in zip_findings}
    assert "ml-model-sha256-mismatch" in zip_kinds
    assert "unexpected-ml-model" in zip_kinds

    # Duplicate normalized model entry inside archive must be flagged
    dup_zip = tmp_path / "dup.zip"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("pkg/rules/models/pe_ember2024_v1.npz", pe_bytes)
        zf.writestr("pkg/rules/models/pdf_ember2024_v1.npz", pdf_bytes)
        zf.writestr("rules/models/pdf_ember2024_v1.npz", b"TAMPERED_DUP")
        zf.writestr("pkg/rules/models/pdf_struct_ml_v1.npz", pdf_struct_bytes)
        zf.writestr("pkg/rules/models/pdf_decomp_ml_v1.npz", pdf_decomp_bytes)
        zf.writestr("pkg/rules/models/script_ml_v1.npz", script_bytes)
        zf.writestr("pkg/rules/models/LICENSE-Apache-2.0-EMBER2024.txt", "Apache-2.0")
        zf.writestr("pkg/rules/models/LICENSE-Script-ML.txt", "GPL-3.0-or-later")
        zf.writestr("pkg/rules/models/LICENSE-RIT-PDFMal-2026.txt", "MIT")
        zf.writestr("pkg/rules/models/LICENSE-PDF-Decomp-ML.txt", "GPL-3.0-or-later")
    dup_findings = check_release.scan_archive(dup_zip, require_ml_model=True)
    assert any(f.kind == "ml-model-duplicate" for f in dup_findings)


def _patch_zip_entry_header(
    zip_path: Path, entry_name: str, new_file_size: int, *, new_crc: int | None = None
) -> None:
    """Patch LFH and CDH uncompressed_size (and optional CRC-32) for one ZIP entry."""
    import struct

    raw = bytearray(zip_path.read_bytes())
    target_bytes = entry_name.encode("utf-8")

    lfh_pos = raw.find(b"PK\x03\x04")
    patched_lfh = False
    while lfh_pos != -1:
        fname_len = struct.unpack_from("<H", raw, lfh_pos + 26)[0]
        if raw[lfh_pos + 30 : lfh_pos + 30 + fname_len] == target_bytes:
            if new_crc is not None:
                struct.pack_into("<I", raw, lfh_pos + 14, new_crc)
            struct.pack_into("<I", raw, lfh_pos + 22, new_file_size)
            patched_lfh = True
            break
        lfh_pos = raw.find(b"PK\x03\x04", lfh_pos + 4)

    cdh_pos = raw.find(b"PK\x01\x02")
    patched_cdh = False
    while cdh_pos != -1:
        fname_len = struct.unpack_from("<H", raw, cdh_pos + 28)[0]
        if raw[cdh_pos + 46 : cdh_pos + 46 + fname_len] == target_bytes:
            if new_crc is not None:
                struct.pack_into("<I", raw, cdh_pos + 16, new_crc)
            struct.pack_into("<I", raw, cdh_pos + 24, new_file_size)
            patched_cdh = True
            break
        cdh_pos = raw.find(b"PK\x01\x02", cdh_pos + 4)

    assert patched_lfh and patched_cdh
    zip_path.write_bytes(bytes(raw))


def test_release_gate_ml_model_spoofed_zip_size_and_missing_sha_fail_closed(tmp_path):
    """M1: Spoofed ZIP file_size, forged CRC, corrupt entry, and omitted SHA-256 fail closed."""
    import zlib

    from malaz import config as malaz_config

    pe_bytes = (malaz_config.RULES_DIR / "models" / "pe_ember2024_v1.npz").read_bytes()
    pdf_bytes = (malaz_config.RULES_DIR / "models" / "pdf_ember2024_v1.npz").read_bytes()
    pdf_struct_bytes = (malaz_config.RULES_DIR / "models" / "pdf_struct_ml_v1.npz").read_bytes()
    pdf_decomp_bytes = (malaz_config.RULES_DIR / "models" / "pdf_decomp_ml_v1.npz").read_bytes()
    script_bytes = (malaz_config.RULES_DIR / "models" / "script_ml_v1.npz").read_bytes()
    oversized = b"\x00" * (check_release._ML_MODEL_MAX_BYTES + 4096)
    target_entry = "pkg/rules/models/pdf_ember2024_v1.npz"

    # 1. Spoofed file_size=100 on >3 MiB decompressed payload fails closed under both modes.
    zip_path = tmp_path / "spoofed_size.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pkg/rules/models/pe_ember2024_v1.npz", pe_bytes)
        zf.writestr(target_entry, oversized)
        zf.writestr("pkg/rules/models/pdf_struct_ml_v1.npz", pdf_struct_bytes)
        zf.writestr("pkg/rules/models/pdf_decomp_ml_v1.npz", pdf_decomp_bytes)
        zf.writestr("pkg/rules/models/script_ml_v1.npz", script_bytes)
        zf.writestr("pkg/rules/models/LICENSE-Apache-2.0-EMBER2024.txt", "Apache-2.0")
        zf.writestr("pkg/rules/models/LICENSE-Script-ML.txt", "GPL-3.0-or-later")
        zf.writestr("pkg/rules/models/LICENSE-RIT-PDFMal-2026.txt", "MIT")
        zf.writestr("pkg/rules/models/LICENSE-PDF-Decomp-ML.txt", "GPL-3.0-or-later")
    _patch_zip_entry_header(zip_path, target_entry, 100)

    with zipfile.ZipFile(zip_path, "r") as zf:
        assert zf.getinfo(target_entry).file_size == 100 <= check_release._ML_MODEL_MAX_BYTES

    zip_findings = check_release.scan_archive(zip_path, require_ml_model=True)
    zip_kinds = {f.kind for f in zip_findings}
    assert "ml-model-too-large" in zip_kinds
    assert "ml-model-sha256-missing" in zip_kinds

    no_req_findings = check_release.scan_archive(zip_path, require_ml_model=False)
    assert any(f.kind == "ml-model-too-large" for f in no_req_findings)

    # 2. Spoofed file_size=100 on valid in-cap pdf_bytes (header mismatch) fails closed.
    hdr_mismatch_zip = tmp_path / "header_mismatch.zip"
    with zipfile.ZipFile(hdr_mismatch_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pkg/rules/models/pe_ember2024_v1.npz", pe_bytes)
        zf.writestr(target_entry, pdf_bytes)
        zf.writestr("pkg/rules/models/pdf_struct_ml_v1.npz", pdf_struct_bytes)
        zf.writestr("pkg/rules/models/pdf_decomp_ml_v1.npz", pdf_decomp_bytes)
        zf.writestr("pkg/rules/models/script_ml_v1.npz", script_bytes)
        zf.writestr("pkg/rules/models/LICENSE-Apache-2.0-EMBER2024.txt", "Apache-2.0")
        zf.writestr("pkg/rules/models/LICENSE-Script-ML.txt", "GPL-3.0-or-later")
        zf.writestr("pkg/rules/models/LICENSE-RIT-PDFMal-2026.txt", "MIT")
        zf.writestr("pkg/rules/models/LICENSE-PDF-Decomp-ML.txt", "GPL-3.0-or-later")
    _patch_zip_entry_header(hdr_mismatch_zip, target_entry, 100)

    hdr_req_kinds = {
        f.kind for f in check_release.scan_archive(hdr_mismatch_zip, require_ml_model=True)
    }
    assert "ml-model-corrupt" in hdr_req_kinds
    assert "ml-model-sha256-missing" in hdr_req_kinds
    assert any(
        f.kind == "ml-model-corrupt"
        for f in check_release.scan_archive(hdr_mismatch_zip, require_ml_model=False)
    )

    # 3. Valid model prefix + >3 MiB bomb with forged file_size and forged prefix CRC fails closed.
    prefix_bomb_zip = tmp_path / "prefix_bomb.zip"
    with zipfile.ZipFile(prefix_bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pkg/rules/models/pe_ember2024_v1.npz", pe_bytes)
        zf.writestr(target_entry, pdf_bytes + oversized)
        zf.writestr("pkg/rules/models/pdf_struct_ml_v1.npz", pdf_struct_bytes)
        zf.writestr("pkg/rules/models/pdf_decomp_ml_v1.npz", pdf_decomp_bytes)
        zf.writestr("pkg/rules/models/script_ml_v1.npz", script_bytes)
        zf.writestr("pkg/rules/models/LICENSE-Apache-2.0-EMBER2024.txt", "Apache-2.0")
        zf.writestr("pkg/rules/models/LICENSE-Script-ML.txt", "GPL-3.0-or-later")
        zf.writestr("pkg/rules/models/LICENSE-RIT-PDFMal-2026.txt", "MIT")
        zf.writestr("pkg/rules/models/LICENSE-PDF-Decomp-ML.txt", "GPL-3.0-or-later")
    _patch_zip_entry_header(
        prefix_bomb_zip,
        target_entry,
        len(pdf_bytes),
        new_crc=zlib.crc32(pdf_bytes) & 0xFFFFFFFF,
    )
    prefix_kinds = {
        f.kind for f in check_release.scan_archive(prefix_bomb_zip, require_ml_model=True)
    }
    assert "ml-model-too-large" in prefix_kinds
    assert "ml-model-sha256-missing" in prefix_kinds

    # 4. Bad CRC on in-cap model returns structured ml-model-corrupt instead of crashing.
    bad_crc_zip = tmp_path / "bad_crc.zip"
    with zipfile.ZipFile(bad_crc_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pkg/rules/models/pe_ember2024_v1.npz", pe_bytes)
        zf.writestr(target_entry, pdf_bytes)
        zf.writestr("pkg/rules/models/pdf_struct_ml_v1.npz", pdf_struct_bytes)
        zf.writestr("pkg/rules/models/pdf_decomp_ml_v1.npz", pdf_decomp_bytes)
        zf.writestr("pkg/rules/models/script_ml_v1.npz", script_bytes)
        zf.writestr("pkg/rules/models/LICENSE-Apache-2.0-EMBER2024.txt", "Apache-2.0")
        zf.writestr("pkg/rules/models/LICENSE-Script-ML.txt", "GPL-3.0-or-later")
        zf.writestr("pkg/rules/models/LICENSE-RIT-PDFMal-2026.txt", "MIT")
        zf.writestr("pkg/rules/models/LICENSE-PDF-Decomp-ML.txt", "GPL-3.0-or-later")
    _patch_zip_entry_header(bad_crc_zip, target_entry, len(pdf_bytes), new_crc=0xDEADBEEF)
    bad_crc_kinds = {
        f.kind for f in check_release.scan_archive(bad_crc_zip, require_ml_model=True)
    }
    assert "ml-model-corrupt" in bad_crc_kinds
    assert "ml-model-sha256-missing" in bad_crc_kinds

    # 5. Direct call to _check_ml_model_entries(require_model=True) without npz_sha256 fails closed.
    valid_entries = [
        ("rules/models/pe_ember2024_v1.npz", 1024),
        ("rules/models/pdf_ember2024_v1.npz", 1024),
        ("rules/models/pdf_struct_ml_v1.npz", 1024),
        ("rules/models/pdf_decomp_ml_v1.npz", 1024),
        ("rules/models/script_ml_v1.npz", 1024),
        ("rules/models/LICENSE-Apache-2.0-EMBER2024.txt", 128),
        ("rules/models/LICENSE-Script-ML.txt", 128),
        ("rules/models/LICENSE-RIT-PDFMal-2026.txt", 128),
        ("rules/models/LICENSE-PDF-Decomp-ML.txt", 128),
    ]
    missing_sha_findings = check_release._check_ml_model_entries(
        valid_entries, require_model=True
    )
    missing_sha_paths = {
        f.path for f in missing_sha_findings if f.kind == "ml-model-sha256-missing"
    }
    assert missing_sha_paths == {
        "rules/models/pe_ember2024_v1.npz",
        "rules/models/pdf_ember2024_v1.npz",
        "rules/models/pdf_struct_ml_v1.npz",
        "rules/models/pdf_decomp_ml_v1.npz",
        "rules/models/script_ml_v1.npz",
    }

    # 6. Oversized entry already reported via ml-model-size is not duplicated as ml-model-sha256-missing.
    pinned = check_release._pinned_ml_model_sha256s()
    oversized_entries = [
        ("rules/models/pe_ember2024_v1.npz", 1024),
        ("rules/models/pdf_ember2024_v1.npz", check_release._ML_MODEL_MAX_BYTES + 1),
        ("rules/models/pdf_struct_ml_v1.npz", 1024),
        ("rules/models/pdf_decomp_ml_v1.npz", 1024),
        ("rules/models/script_ml_v1.npz", 1024),
        ("rules/models/LICENSE-Apache-2.0-EMBER2024.txt", 128),
        ("rules/models/LICENSE-Script-ML.txt", 128),
        ("rules/models/LICENSE-RIT-PDFMal-2026.txt", 128),
        ("rules/models/LICENSE-PDF-Decomp-ML.txt", 128),
    ]
    oversized_findings = check_release._check_ml_model_entries(
        oversized_entries,
        require_model=True,
        npz_sha256={
            "pe_ember2024_v1.npz": pinned["pe_ember2024_v1.npz"],
            "pdf_struct_ml_v1.npz": pinned["pdf_struct_ml_v1.npz"],
            "pdf_decomp_ml_v1.npz": pinned["pdf_decomp_ml_v1.npz"],
            "script_ml_v1.npz": pinned["script_ml_v1.npz"],
        },
    )
    assert [f.kind for f in oversized_findings] == ["ml-model-size"]
