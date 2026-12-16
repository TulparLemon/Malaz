"""Tests for Paket B: QuickScanPopup, QuickScanWorker, and MainWindow handoff."""

from __future__ import annotations

from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from malaz.analysis.clamav import ClamAVScanner
from malaz.analysis.windows_av import WindowsDefenderScanner
from malaz.core.dispatcher import Dispatcher
from malaz.gui.main_window import MainWindow
from malaz.gui.quick_scan_popup import QuickScanPopup
from malaz.models import Indicator, QuickScanResult, RiskLevel, ScanResult, Severity
from malaz.workers.quick_scan_worker import QuickScanWorker


def _make_result(
    path: str,
    *,
    score: int,
    risk: RiskLevel,
    indicators: list[Indicator] | None = None,
) -> ScanResult:
    return ScanResult(
        path=path,
        size=128,
        detected_type="pdf",
        score=score,
        risk_level=risk,
        indicators=list(indicators or []),
    )


def test_single_file_incomplete_green_shows_banner_and_never_green(qapp: QApplication) -> None:
    inc_res = _make_result(
        r"C:\tmp\big.pdf",
        score=0,
        risk=RiskLevel.GREEN,
        indicators=[
            Indicator(
                rule_id="CORE_READ_TRUNCATED",
                title="Datei nur teilweise gelesen",
                detail="Nur Präfix geprüft",
                severity=Severity.INFO,
                weight=0,
            )
        ],
    )
    popup = QuickScanPopup([inc_res.path], auto_start=False)
    try:
        popup.show_quick_result(QuickScanResult(results=(inc_res,), target_kind="file"))
        assert "UNVOLLSTÄNDIG" in popup.verdict_label.text()
        assert "GRÜN" not in popup.verdict_label.text()
        assert not popup.incomplete_banner.isHidden()
        assert "Nicht vollständig geprüft" in popup.incomplete_label.text()
    finally:
        popup.close()


def test_single_file_red_preserves_drl11_author_and_bidi_masking(qapp: QApplication) -> None:
    bidi_path = "C:\\tmp\\invoice\u202efdp.exe"
    red_res = _make_result(
        bidi_path,
        score=95,
        risk=RiskLevel.RED,
        indicators=[
            Indicator(
                rule_id="YARA_MAL_TEST",
                title="YARA: MAL_TestRule",
                detail="Regel aus signature_base\nAutor: Florian Roth",
                severity=Severity.CRITICAL,
                weight=50,
            )
        ],
    )
    popup = QuickScanPopup([bidi_path], auto_start=False)
    try:
        assert "\u202e" not in popup.target_label.text()
        popup.show_quick_result(QuickScanResult(results=(red_res,), target_kind="file"))
        assert "ROT" in popup.verdict_label.text()
        assert "Florian Roth" in popup.findings_label.text()
        assert "\u202e" not in popup.summary_label.text()
    finally:
        popup.close()


def test_folder_four_state_counters_and_completeness_signals(qapp: QApplication) -> None:
    r_bad = _make_result("a.exe", score=90, risk=RiskLevel.RED)
    r_warn = _make_result("b.pdf", score=30, risk=RiskLevel.YELLOW)
    r_inc_green = _make_result(
        "c.bin",
        score=0,
        risk=RiskLevel.GREEN,
        indicators=[
            Indicator(
                rule_id="PDF_LINK_CAPPED",
                title="Link-Limit erreicht",
                detail="Gekappt",
                severity=Severity.INFO,
                weight=0,
            )
        ],
    )
    r_ok = _make_result("d.txt", score=0, risk=RiskLevel.GREEN)

    qres = QuickScanResult(
        results=(r_bad, r_warn, r_inc_green, r_ok),
        target_kind="dir",
        truncated=True,
        io_errors=2,
        missing_paths=(r"C:\tmp\gone.pdf",),
        cancelled=False,
        total_discovered=251,
    )
    popup = QuickScanPopup([r"C:\tmp"], auto_start=False)
    try:
        popup.show_quick_result(qres)
        # Canonical 4-state counters: r_inc_green MUST land in Unvollständig (1), NOT Grün (1)!
        assert popup.counters_label.text() == "Rot: 1 · Gelb: 1 · Unvollständig: 1 · Grün: 1"
        assert not popup.incomplete_banner.isHidden()
        banner = popup.incomplete_label.text()
        assert "Schnellscan-Limit" in banner
        assert "2 Ordner/Datei(en)" in banner
        assert "1 Zielpfad(e)" in banner
    finally:
        popup.close()


def test_empty_folder_missing_path_and_cancelled_with_red_hit(qapp: QApplication) -> None:
    # 1. Empty folder -> neutral, NEVER GRÜN
    popup = QuickScanPopup([r"C:\empty"], auto_start=False)
    try:
        popup.show_quick_result(QuickScanResult(results=(), target_kind="dir"))
        assert "Keine prüfbaren Dateien" in popup.verdict_label.text()
        assert "GRÜN" not in popup.verdict_label.text()
    finally:
        popup.close()

    # 2. Missing path -> error, NEVER GRÜN
    popup2 = QuickScanPopup([r"C:\missing.pdf"], auto_start=False)
    try:
        popup2.show_quick_result(
            QuickScanResult(
                results=(),
                target_kind="file",
                missing_paths=(r"C:\missing.pdf",),
            )
        )
        assert "nicht lesbar" in popup2.verdict_label.text()
        assert "GRÜN" not in popup2.verdict_label.text()
        assert not popup2.incomplete_banner.isHidden()
    finally:
        popup2.close()

    # 3. Cancelled mid-folder keeps already-found RED hit visible, NEVER GRÜN
    r_bad = _make_result("evil.exe", score=100, risk=RiskLevel.RED)
    popup3 = QuickScanPopup([r"C:\folder"], auto_start=False)
    try:
        popup3.show_quick_result(
            QuickScanResult(
                results=(r_bad,),
                target_kind="dir",
                cancelled=True,
                total_discovered=10,
            )
        )
        assert "Abgebrochen" in popup3.verdict_label.text()
        assert "1 gefährliche" in popup3.verdict_label.text()
        assert "GRÜN" not in popup3.verdict_label.text()
        assert not popup3.incomplete_banner.isHidden()
    finally:
        popup3.close()


def test_handoff_show_before_close_no_double_scan_and_strong_reference(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    r_warn = _make_result("suspect.pdf", score=40, risk=RiskLevel.YELLOW)
    qres = QuickScanResult(
        results=(r_warn,),
        target_kind="dir",
        truncated=True,
        io_errors=1,
        missing_paths=(r"C:\tmp\missing.txt",),
        total_discovered=251,
    )

    events: list[str] = []
    handoff_windows: list[MainWindow] = []
    scan_started = [0]

    disp = Dispatcher(
        av_scanner=WindowsDefenderScanner(enabled=False),
        clam_scanner=ClamAVScanner(enabled=False),
    )

    popup_box: list[QuickScanPopup] = []

    def _on_handoff(qr: QuickScanResult) -> None:
        mw = MainWindow(dispatcher=disp)
        orig_on_scan = mw._on_scan
        monkeypatch.setattr(
            mw,
            "_on_scan",
            lambda: (scan_started.__setitem__(0, scan_started[0] + 1), orig_on_scan()),
        )
        orig_show = mw.show
        monkeypatch.setattr(mw, "show", lambda: (events.append("mw.show"), orig_show()))
        mw.load_precomputed_results(qr)
        handoff_windows.append(mw)
        mw.show()
        events.append("popup.close")
        popup_box[0].close()

    popup = QuickScanPopup([r"C:\tmp"], on_open_details=_on_handoff, auto_start=False)
    popup_box.append(popup)
    popup.show()
    popup.show_quick_result(qres)

    # First click triggers handoff and disables button against double-click
    popup.btn_open_details.click()
    assert popup.btn_open_details.isEnabled() is False
    popup.btn_open_details.click()  # second click is ignored

    assert events == ["mw.show", "popup.close"]
    assert len(handoff_windows) == 1
    assert scan_started[0] == 0

    mw = handoff_windows[0]
    try:
        assert mw._injected_dispatcher is True
        assert len(mw._results) == 1
        assert mw._batch_truncated is True
        assert not mw.summary._trunc_banner.isHidden()
        assert "Schnellscan-Limit" in mw.summary._trunc_lbl.text()
    finally:
        mw.close()


def test_close_event_escalates_cancel_wait_then_hard_shutdown_on_own_pool(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    popup = QuickScanPopup([r"C:\tmp\a.txt"], auto_start=False)
    events: list[str] = []

    class _FakeWorker:
        def cancel(self) -> None:
            events.append("worker.cancel")

    wait_calls = [0]

    def _fake_wait(ms: int) -> bool:
        wait_calls[0] += 1
        events.append(f"pool.wait({ms})")
        return wait_calls[0] >= 2  # first wait times out -> triggers hard shutdown

    monkeypatch.setattr(popup._pool, "waitForDone", _fake_wait)
    monkeypatch.setattr(
        "malaz.procio.request_hard_shutdown",
        lambda: events.append("hard_shutdown"),
    )
    popup._worker = _FakeWorker()  # type: ignore[assignment]
    popup._running = True
    popup.close()

    assert events == ["worker.cancel", "pool.wait(2000)", "hard_shutdown", "pool.wait(2000)"]


def test_quick_scan_worker_caps_files_and_records_missing_paths(tmp_path: Path) -> None:
    folder = tmp_path / "batch"
    folder.mkdir()
    for i in range(5):
        (folder / f"f{i}.txt").write_text(f"hello {i}", encoding="utf-8")
    missing = tmp_path / "does_not_exist.pdf"

    disp = Dispatcher(
        av_scanner=WindowsDefenderScanner(enabled=False),
        clam_scanner=ClamAVScanner(enabled=False),
    )
    worker = QuickScanWorker([str(folder), str(missing)], dispatcher=disp, max_files=2)
    collected: list[QuickScanResult] = []
    worker.signals.finished.connect(collected.append)
    worker.run()

    assert len(collected) == 1
    qr = collected[0]
    assert qr.target_kind == "multi"
    assert len(qr.results) == 2
    assert qr.truncated is True
    assert qr.cancelled is False
    assert qr.missing_paths == (str(missing),)
    worker2 = QuickScanWorker([str(missing), str(folder)], dispatcher=disp, max_files=2)
    collected2: list[QuickScanResult] = []
    worker2.signals.finished.connect(collected2.append)
    worker2.run()
    qr2 = collected2[0]
    assert qr2.missing_paths == (str(missing),)
    assert qr2.truncated is True
    assert len(qr2.results) == 2


def test_extract_drl_author_strips_matched_strings_suffix() -> None:
    from malaz.gui.quick_scan_popup import _extract_drl_author

    ind = Indicator(
        rule_id="YARA_sigbase_rule",
        title="Rule hit",
        detail="Malware family rule\nAutor: Florian Roth | Treffer: $s1, $s2",
        severity=Severity.HIGH,
        weight=40,
        source="yara",
    )
    assert _extract_drl_author(ind) == "Florian Roth"


def test_single_file_with_io_errors_never_displays_green(qapp, tmp_path: Path) -> None:
    clean = ScanResult(path=str(tmp_path / "clean.txt"), score=0, risk_level=RiskLevel.GREEN)
    qr = QuickScanResult(results=(clean,), target_kind="file", io_errors=1, total_discovered=1)
    popup = QuickScanPopup([clean.path], auto_start=False)
    try:
        popup.show_quick_result(qr)
        assert "GRÜN" not in popup.verdict_label.text()
        assert "GREEN" not in popup.verdict_label.text()
        assert not popup.incomplete_banner.isHidden()
    finally:
        popup.close()


def test_mainwindow_handoff_clears_notes_and_displays_zero_result_missing(qapp, tmp_path: Path) -> None:
    from malaz.gui.main_window import _PAGE_BATCH, MainWindow
    from malaz.i18n import set_language

    disp = Dispatcher(
        av_scanner=WindowsDefenderScanner(enabled=False),
        clam_scanner=ClamAVScanner(enabled=False),
    )
    mw = MainWindow(dispatcher=disp)
    try:
        # 1. Zero scanned files + missing_paths must still show _PAGE_BATCH with banner
        qr_missing = QuickScanResult(
            results=(),
            target_kind="file",
            missing_paths=(str(tmp_path / "missing.exe"),),
        )
        mw.load_precomputed_results(qr_missing)
        assert mw._pages.currentIndex() == _PAGE_BATCH
        assert not mw.summary._trunc_banner.isHidden()

        # Live language switch retranslates the handed-off completeness banner
        set_language("en")
        mw.retranslate()
        assert "not found" in mw.summary._trunc_lbl.text().lower()
        set_language("de")
        mw.retranslate()

        # 2. Clearing the list removes stale quick-scan incomplete notes
        mw._on_clear()
        assert mw._batch_incomplete_notes == []
        assert mw._last_quick_result is None
        assert mw.summary._trunc_banner.isHidden()
    finally:
        mw.close()
