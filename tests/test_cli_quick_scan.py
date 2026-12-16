"""Tests for Paket B: CLI ``--quick-scan`` allowlist, ``--`` parsing, drive normalizer & QLockFile."""

from __future__ import annotations

from pathlib import Path

import pytest
from PySide6.QtCore import QLockFile
from PySide6.QtWidgets import QApplication

import malaz.__main__ as main_mod
from malaz import config


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (['E:"'], [r"E:\\"]),
        (['E: "'], [r"E:\\"]),
        (['c:   "'], [r"c:\\"]),
        ([r"C:\Temp\file.pdf"], [r"C:\Temp\file.pdf"]),
        ([r"E:\folder"], [r"E:\folder"]),
        (["-weird-name"], ["-weird-name"]),
        (["--cli"], ["--cli"]),
        (['C:\\path\\quote"name.txt'], ['C:\\path\\quote"name.txt']),
    ],
)
def test_normalize_explorer_paths(raw: list[str], expected: list[str]) -> None:
    # Single backslash for drive root in expected
    norm_expected = [e.replace("\\\\", "\\") if e.endswith("\\\\") else e for e in expected]
    assert main_mod.normalize_explorer_paths(raw) == norm_expected


@pytest.mark.parametrize(
    "argv",
    [
        ["--quick-scan"],
        ["--quick-scan", "--lang", "en"],
        ["--quick-scan", "--cli", "a.pdf", "--", "b.pdf"],
        ["--quick-scan", "--evaluate", "bad", "good", "--", "a.pdf"],
        ["--quick-scan", "--status", "--", "a.pdf"],
        ["--quick-scan", "--clamav-status", "--", "a.pdf"],
        ["--quick-scan", "--clamav-update-check", "--", "a.pdf"],
        ["--quick-scan", "--static-only", "--", "a.pdf"],
        ["--quick-scan", "--report", "out.html", "--", "a.pdf"],
    ],
)
def test_quick_scan_cli_rejects_conflicts_and_empty_files(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main_mod.main(argv)
    assert exc.value.code == 2


def test_quick_scan_double_dash_treats_option_like_names_as_files(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    received: list[tuple[list[str], str | None]] = []

    def _fake_run(targets: list[str], *, lang_override: str | None = None) -> int:
        received.append((list(targets), lang_override))
        return 0

    monkeypatch.setattr(main_mod, "run_quick_scan", _fake_run)

    assert main_mod.main(["--quick-scan", "--", "--cli"]) == 0
    assert capsys.readouterr().err == ""
    assert main_mod.main(["--quick-scan", "--lang", "en", "--", "-weird-name"]) == 0
    assert capsys.readouterr().err == ""

    assert received == [
        (["--cli"], None),
        (["-weird-name"], "en"),
    ]


def test_warn_ignored_options_handles_quick_scan_explicitly(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import argparse

    clean_args = argparse.Namespace(
        files=["a.pdf"],
        lang="en",
        report=None,
        csv=None,
        json=None,
        static_only=False,
        with_av=False,
        no_remediate=False,
    )
    main_mod._warn_ignored_options(clean_args, "quick_scan")
    assert capsys.readouterr().err == ""

    dirty_args = argparse.Namespace(
        files=["a.pdf"],
        lang=None,
        report="out.html",
        csv=None,
        json=None,
        static_only=True,
        with_av=False,
        no_remediate=False,
    )
    main_mod._warn_ignored_options(dirty_args, "quick_scan")
    err = capsys.readouterr().err
    assert "--quick-scan" in err
    assert "--report" in err
    assert "--static-only" in err


def test_quick_scan_qlockfile_blocks_parallel_second_instance(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    lock_path = tmp_path / "quick_scan.lock"
    first_lock = QLockFile(str(lock_path))
    first_lock.setStaleLockTime(0)
    assert first_lock.tryLock(0) is True

    shown_messages: list[tuple[str, str]] = []
    popup_created = [False]

    monkeypatch.setattr(
        "malaz.gui.display.show_message_box",
        lambda _parent, title, text, **_kw: (shown_messages.append((title, text)), 0)[1],
    )

    def _forbid_popup(*_a, **_kw):
        popup_created[0] = True
        raise AssertionError("Second instance must not open QuickScanPopup while lock is held")

    monkeypatch.setattr("malaz.gui.quick_scan_popup.QuickScanPopup", _forbid_popup)

    try:
        rc = main_mod.run_quick_scan([str(tmp_path / "sample.txt")], lang_override="de")
        assert rc == 0
        assert popup_created[0] is False
        assert len(shown_messages) == 1
        assert "läuft bereits" in shown_messages[0][1]
    finally:
        first_lock.unlock()
