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


def test_is_symlink_or_junction_allows_onedrive_cloud_but_blocks_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import stat
    from types import SimpleNamespace

    from malaz.core import toolpath

    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    cloud_file = tmp_path / "cloud_doc.pdf"
    junction_dir = tmp_path / "junction_dir"
    win_symlink = tmp_path / "win_link.txt"
    posix_symlink = tmp_path / "posix_link.txt"

    fake_stats = {
        os.path.normcase(str(cloud_file)): SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_file_attributes=reparse_attr,
            st_reparse_tag=0x9000101A,  # IO_REPARSE_TAG_CLOUD_1 (OneDrive Files On-Demand)
        ),
        os.path.normcase(str(junction_dir)): SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755,
            st_file_attributes=reparse_attr,
            st_reparse_tag=0xA0000003,  # IO_REPARSE_TAG_MOUNT_POINT
        ),
        os.path.normcase(str(win_symlink)): SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_file_attributes=reparse_attr,
            st_reparse_tag=0xA000000C,  # IO_REPARSE_TAG_SYMLINK
        ),
        os.path.normcase(str(posix_symlink)): SimpleNamespace(
            st_mode=stat.S_IFLNK | 0o777,
            st_file_attributes=0,
            st_reparse_tag=0,
        ),
    }
    monkeypatch.setattr(os, "lstat", lambda p: fake_stats[os.path.normcase(str(p))])

    # OneDrive cloud placeholder is scanned (NOT a symlink/junction), while strict
    # install-path guard is_path_reparse_or_symlink still rejects all reparse points.
    assert toolpath.is_symlink_or_junction(cloud_file) is False
    assert toolpath.is_path_reparse_or_symlink(cloud_file) is True

    # Real symlinks and NTFS junctions are caught by is_symlink_or_junction.
    assert toolpath.is_symlink_or_junction(junction_dir) is True
    assert toolpath.is_symlink_or_junction(win_symlink) is True
    assert toolpath.is_symlink_or_junction(posix_symlink) is True


def test_quick_scan_worker_scans_cloud_files_and_surfaces_skipped_links(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import stat
    from types import SimpleNamespace

    from malaz.gui.main_window import MainWindow

    folder = tmp_path / "onedrive_folder"
    folder.mkdir()
    cloud_file = folder / "invoice.txt"
    cloud_file.write_text("clean cloud document", encoding="utf-8")
    link_file = folder / "linked.txt"
    link_file.write_text("target", encoding="utf-8")
    junc_dir = folder / "junction_sub"
    junc_dir.mkdir()
    (junc_dir / "nested.txt").write_text("must not descend", encoding="utf-8")

    real_lstat = os.lstat
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    cloud_key = os.path.normcase(str(cloud_file))
    link_key = os.path.normcase(str(link_file))
    junc_key = os.path.normcase(str(junc_dir))

    def _mock_lstat(p):
        key = os.path.normcase(str(p))
        if key == cloud_key:
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644,
                st_file_attributes=reparse_attr,
                st_reparse_tag=0x9000101A,  # IO_REPARSE_TAG_CLOUD_1
            )
        if key == link_key:
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644,
                st_file_attributes=reparse_attr,
                st_reparse_tag=0xA000000C,  # IO_REPARSE_TAG_SYMLINK
            )
        if key == junc_key:
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o755,
                st_file_attributes=reparse_attr,
                st_reparse_tag=0xA0000003,  # IO_REPARSE_TAG_MOUNT_POINT
            )
        return real_lstat(p)

    monkeypatch.setattr(os, "lstat", _mock_lstat)

    disp = Dispatcher(
        av_scanner=WindowsDefenderScanner(enabled=False),
        clam_scanner=ClamAVScanner(enabled=False),
    )
    worker = QuickScanWorker([str(folder)], dispatcher=disp)
    collected: list[QuickScanResult] = []
    worker.signals.finished.connect(collected.append)
    worker.run()

    assert len(collected) == 1
    qr = collected[0]
    assert [Path(r.path).name for r in qr.results] == ["invoice.txt"]
    assert qr.skipped_links == 2

    # §3.1: Folder with skipped symlinks/junctions MUST NOT appear as GRÜN/GREEN
    popup = QuickScanPopup([str(folder)], auto_start=False)
    try:
        popup.show_quick_result(qr)
        assert "GRÜN" not in popup.verdict_label.text()
        assert "GREEN" not in popup.verdict_label.text()
        assert not popup.incomplete_banner.isHidden()
        assert "2" in popup.incomplete_label.text()
    finally:
        popup.close()

    # Folder containing ONLY skipped links (0 scanned files) also never shows GRÜN
    popup_only_links = QuickScanPopup([str(folder)], auto_start=False)
    try:
        popup_only_links.show_quick_result(
            QuickScanResult(results=(), target_kind="dir", skipped_links=1)
        )
        assert "GRÜN" not in popup_only_links.verdict_label.text()
        assert not popup_only_links.incomplete_banner.isHidden()
    finally:
        popup_only_links.close()

    # MainWindow handoff also preserves skipped_links completeness banner
    mw = MainWindow(dispatcher=disp)
    try:
        mw.load_precomputed_results(qr)
        assert not mw.summary._trunc_banner.isHidden()
        assert "2" in mw.summary._trunc_lbl.text()
    finally:
        mw.close()


def test_quick_scan_popup_close_event_drains_pool_even_after_on_finished(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M3: closing right after _on_finished must still waitForDone before dropping _worker."""
    popup = QuickScanPopup(["dummy.pdf"], auto_start=False)
    events: list[str] = []

    class _DummySignals:
        class _Sig:
            def disconnect(self, _slot) -> None:
                pass

        progress = _Sig()
        status = _Sig()
        finished = _Sig()

    class _DummyWorker:
        signals = _DummySignals()

        def cancel(self) -> None:
            events.append("worker.cancel")

    def _fake_wait(ms: int) -> bool:
        assert popup._worker is not None
        events.append(f"pool.wait({ms})")
        return True

    monkeypatch.setattr(popup._pool, "waitForDone", _fake_wait)
    popup._worker = _DummyWorker()  # type: ignore[assignment]
    popup._running = False  # Simulates _on_finished having already flipped _running=False
    popup.close()

    assert events == ["pool.wait(2000)"]
    assert popup._worker is None


def test_quick_scan_popup_retains_worker_on_timeout_and_drains_on_restart(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M3: closeEvent retains timed-out worker; start_scan drains before restarting."""
    from malaz import procio
    from malaz.gui import quick_scan_popup as popup_mod

    retained_before = len(popup_mod._RETAINED_WORKERS)
    popup = QuickScanPopup(["dummy.pdf"], auto_start=False)

    class _DummySignals:
        class _Sig:
            def disconnect(self, _slot) -> None:
                pass

        progress = _Sig()
        status = _Sig()
        finished = _Sig()

    class _DummyWorker:
        signals = _DummySignals()

        def cancel(self) -> None:
            pass

    started: list[object] = []
    hard_shutdowns: list[bool] = []
    monkeypatch.setattr(popup._pool, "waitForDone", lambda _ms: False)
    monkeypatch.setattr(popup._pool, "start", lambda w: started.append(w))
    monkeypatch.setattr(procio, "request_hard_shutdown", lambda: hard_shutdowns.append(True))

    dummy = _DummyWorker()
    popup._worker = dummy  # type: ignore[assignment]
    popup._running = False

    # Re-entering start_scan when prior worker hasn't drained must abort cleanly
    popup.start_scan()
    assert started == []
    assert popup._worker is dummy

    # Closing when both waitForDone calls time out retains the worker against premature GC
    popup.close()
    assert hard_shutdowns == [True]
    assert popup._worker is None
    assert len(popup_mod._RETAINED_WORKERS) == retained_before + 1
    assert popup_mod._RETAINED_WORKERS[-1] is dummy
    popup_mod._RETAINED_WORKERS.pop()


def test_quick_scan_worker_real_ntfs_junctions_intact_and_broken(
    tmp_path: Path,
) -> None:
    """Real Windows NTFS junctions (intact + broken) are skipped & surfaced via skipped_links."""
    import subprocess
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows-only real NTFS junction test")

    from malaz.core import toolpath

    outside = tmp_path / "outside_target"
    outside.mkdir()
    (outside / "secret.txt").write_text("must not descend", encoding="utf-8")

    vanishing = tmp_path / "vanishing_target"
    vanishing.mkdir()

    scan_dir = tmp_path / "scan_dir"
    scan_dir.mkdir()
    (scan_dir / "normal.txt").write_text("regular file", encoding="utf-8")

    junc_intact = scan_dir / "junc_intact"
    junc_broken = scan_dir / "junc_broken"
    try:
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_intact), str(outside)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_broken), str(vanishing)],
            check=True,
            capture_output=True,
        )
        vanishing.rmdir()  # Make junc_broken a real dangling NTFS junction

        assert toolpath.is_symlink_or_junction(junc_intact) is True
        assert toolpath.is_symlink_or_junction(junc_broken) is True
        assert toolpath.is_symlink_or_junction(scan_dir / "normal.txt") is False

        worker = QuickScanWorker([str(scan_dir)])
        files, kind, truncated, io_errors, missing, total, skipped = worker._discover_files()
        assert kind == "dir"
        assert [Path(f).name for f in files] == ["normal.txt"]
        assert truncated is False
        assert io_errors == 0
        assert missing == []
        assert total == 1
        assert skipped == 2
    finally:
        for j in (junc_intact, junc_broken):
            subprocess.run(["cmd", "/c", "rmdir", str(j)], capture_output=True)


def test_quick_scan_worker_unreadable_cloud_file_surfaces_core_error(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Offline OneDrive placeholder that fails open() must surface CORE_ERROR (never GRÜN)."""
    import builtins
    import errno
    import os
    import stat
    from types import SimpleNamespace

    folder = tmp_path / "cloud_offline"
    folder.mkdir()
    offline_file = folder / "offline_doc.pdf"
    offline_file.write_bytes(b"%PDF-1.4\n%%EOF\n")

    real_lstat = os.lstat
    real_open = builtins.open
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    target_key = os.path.normcase(str(offline_file))

    def _mock_lstat(p):
        if os.path.normcase(str(p)) == target_key:
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644,
                st_file_attributes=reparse_attr,
                st_reparse_tag=0x9000101A,  # IO_REPARSE_TAG_CLOUD_1
            )
        return real_lstat(p)

    def _mock_open(file, *args, **kwargs):
        if os.path.normcase(str(file)) == target_key:
            raise OSError(errno.EACCES, "Cloud file provider is not running")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _mock_lstat)
    monkeypatch.setattr(builtins, "open", _mock_open)

    disp = Dispatcher(
        av_scanner=WindowsDefenderScanner(enabled=False),
        clam_scanner=ClamAVScanner(enabled=False),
    )
    worker = QuickScanWorker([str(folder)], dispatcher=disp)
    collected: list[QuickScanResult] = []
    worker.signals.finished.connect(collected.append)
    worker.run()

    assert len(collected) == 1
    qr = collected[0]
    assert qr.skipped_links == 0
    assert len(qr.results) == 1
    res = qr.results[0]
    assert any(ind.rule_id == "CORE_ERROR" for ind in res.all_indicators())

    popup = QuickScanPopup([str(folder)], auto_start=False)
    try:
        popup.show_quick_result(qr)
        assert "GRÜN" not in popup.verdict_label.text()
        assert "GREEN" not in popup.verdict_label.text()
    finally:
        popup.close()
