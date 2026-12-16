"""Tests for Paket C/D: offline packs orchestrator, YARA single-source fallback & dialog."""

from __future__ import annotations

import io
import threading
import zipfile
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from malaz import config
from malaz.core import offline_packs, yara_engine, yara_signature_base, yara_update
from malaz.core.dispatcher import Dispatcher
from malaz.gui.main_window import MainWindow
from malaz.gui.offline_packs_dialog import OfflinePacksDialog


def _simple_rule_zip(member_path: str, rule_name: str, token: str) -> bytes:
    buf = io.BytesIO()
    rule_text = (
        f'rule {rule_name} {{\n'
        f'  meta: author = "UnitTest"\n'
        f'  strings: $a = "{token}"\n'
        f'  condition: $a\n'
        f'}}\n'
    ).encode()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member_path, rule_text)
    return buf.getvalue()


def test_offline_packs_status_partial_selection_and_partial_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DIE_USER_DIR", tmp_path / "tools" / "die")
    monkeypatch.setattr(config, "USER_YARA_FEEDS_DIR", tmp_path / "rules" / "yara")
    monkeypatch.setattr(config, "YARA_EXTERNAL_DIR", tmp_path / "app" / "yara" / "external")
    monkeypatch.setattr(
        config, "YARA_SIGNATURE_BASE_DIR", tmp_path / "app" / "yara" / "signature_base"
    )
    monkeypatch.setattr(config, "DIE_CANDIDATES", ())
    monkeypatch.setattr("malaz.core.die_update.which_absolute", lambda _n: None)

    statuses = offline_packs.get_offline_packs_status()
    assert len(statuses) == 3
    assert all(not s.installed for s in statuses)

    from malaz.core.die_update import DieUpdateResult
    from malaz.core.yara_update import YaraUpdateResult

    monkeypatch.setattr(
        offline_packs,
        "install_die",
        lambda **_kw: DieUpdateResult(ok=True, version="4.0.0", files_extracted=5),
    )
    monkeypatch.setattr(
        offline_packs,
        "update_external_rules",
        lambda **_kw: YaraUpdateResult(ok=False, error="network down"),
    )

    res = offline_packs.install_offline_packs(
        [offline_packs.PACK_ID_DIE, offline_packs.PACK_ID_YARA_RL]
    )
    assert res.succeeded == [offline_packs.PACK_ID_DIE]
    assert offline_packs.PACK_ID_YARA_RL in res.failed
    assert res.cancelled is False
    assert res.skipped_due_to_cancel == []


def test_chunk_level_cancel_across_all_three_packs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cancelling mid-stream aborts chunk reading cleanly in all 3 pack downloaders."""

    class _ChunkedResp:
        def __init__(self, url: str, cancel: threading.Event) -> None:
            self._url = url
            self._cancel = cancel
            self._reads = 0
            self.headers = {"Content-Length": "1048576"}

        def geturl(self) -> str:
            return self._url

        def read(self, _n: int = -1) -> bytes:
            self._reads += 1
            if self._reads == 2:
                self._cancel.set()
            return b"A" * 1024

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    # 1. ReversingLabs YARA chunk cancel
    ev_rl = threading.Event()
    monkeypatch.setattr(
        yara_update,
        "urlopen",
        lambda _req, timeout=120: _ChunkedResp(config.YARA_UPDATE_URL, ev_rl),
    )
    r_rl = yara_update.update_external_rules(cancel_event=ev_rl)
    assert r_rl.ok is False and r_rl.cancelled is True

    # 2. signature-base YARA chunk cancel
    ev_sb = threading.Event()
    monkeypatch.setattr(
        yara_signature_base,
        "urlopen",
        lambda _req, timeout=120: _ChunkedResp(config.YARA_SIGNATURE_BASE_URL, ev_sb),
    )
    r_sb = yara_signature_base.update_signature_base_rules(cancel_event=ev_sb)
    assert r_sb.ok is False and r_sb.cancelled is True

    # 3. Orchestrator stops remaining packs after cancel
    ev_all = threading.Event()
    called: list[str] = []

    def _fake_die(**kw):
        called.append("die")
        kw["cancel_event"].set()
        from malaz.core.die_update import DieUpdateResult

        return DieUpdateResult(ok=False, cancelled=True, error="Abgebrochen")

    monkeypatch.setattr(offline_packs, "install_die", _fake_die)
    monkeypatch.setattr(
        offline_packs,
        "update_external_rules",
        lambda **_kw: called.append("rl"),  # type: ignore[func-returns-value]
    )
    out = offline_packs.install_offline_packs(
        [offline_packs.PACK_ID_DIE, offline_packs.PACK_ID_YARA_RL, offline_packs.PACK_ID_YARA_SB],
        cancel_event=ev_all,
    )
    assert out.cancelled is True
    assert called == ["die"]
    assert out.skipped_due_to_cancel == [
        offline_packs.PACK_ID_DIE,
        offline_packs.PACK_ID_YARA_RL,
        offline_packs.PACK_ID_YARA_SB,
    ]


def test_yara_permission_error_falls_back_to_user_dir_and_single_source_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_rules = tmp_path / "program_files_rules" / "yara"
    app_ext = app_rules / "external"
    app_ext.mkdir(parents=True)
    user_yara = tmp_path / "localappdata" / "rules" / "yara"

    monkeypatch.setattr(config, "YARA_RULES_DIR", app_rules)
    monkeypatch.setattr(config, "YARA_EXTERNAL_DIR", app_ext)
    monkeypatch.setattr(config, "USER_YARA_FEEDS_DIR", user_yara)
    monkeypatch.setattr(config, "YARA_FEED_DIRS", ("external",))

    # Plant an older rule in Program Files external/
    (app_ext / "old_rule.yar").write_text(
        'rule Shared_Probe_Hit { strings: $a = "MALAZ_SINGLE_SRC_TOKEN" condition: $a }\n',
        encoding="utf-8",
    )

    # Simulate read-only Program Files directory -> PermissionError triggers USER_YARA_FEEDS_DIR fallback
    monkeypatch.setattr(
        yara_engine,
        "_is_dir_writable",
        lambda p: p != app_ext,
    )
    fake_zip = _simple_rule_zip(
        "repo-develop/yara/malware/new_rule.yara",
        "Shared_Probe_Hit",
        "MALAZ_SINGLE_SRC_TOKEN",
    )
    monkeypatch.setattr(yara_update, "_download", lambda _url: fake_zip)

    res = yara_update.update_external_rules()
    assert res.ok is True
    user_ext = user_yara / "external"
    assert yara_engine.has_yara_feed_files(user_ext)

    # Strict single-source precedence: user dir wins, Program Files dir is NOT loaded -> 0 duplicates!
    assert yara_engine.resolve_active_yara_feed_dir("external") == user_ext
    engine = yara_engine.YaraEngine()
    outcome = engine.scan_with_status(b"payload MALAZ_SINGLE_SRC_TOKEN end")
    hit_names = [m.rule for m in outcome.matches if m.rule == "Shared_Probe_Hit"]
    assert len(hit_names) == 1


def test_offline_packs_dialog_and_deferred_reload_during_active_scan(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Dialog disables install button when 0 checkboxes selected, emits updated on partial success
    infos = [
        offline_packs.OfflinePackInfo(offline_packs.PACK_ID_DIE, "MIT", 31.4, False),
        offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_RL, "MIT", 4.0, True),
        offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_SB, "DRL-1.1", 14.0, False),
    ]
    dlg = OfflinePacksDialog(
        status_provider=lambda: infos,
        install_runner=lambda sel, **_kw: offline_packs.OfflinePacksResult(
            succeeded=[sel[0]], failed={"other": "err"}
        ),
    )
    try:
        # Uncheck all -> install button disabled
        for chk in dlg._checkboxes.values():
            chk.setChecked(False)
        assert dlg.btn_install.isEnabled() is False

        # Check 1 -> enabled
        dlg._checkboxes[offline_packs.PACK_ID_DIE].setChecked(True)
        assert dlg.btn_install.isEnabled() is True

        updated_hits: list[bool] = []
        dlg.updated.connect(lambda: updated_hits.append(True))
        dlg._on_finished(
            offline_packs.OfflinePacksResult(
                succeeded=[offline_packs.PACK_ID_DIE], failed={offline_packs.PACK_ID_YARA_SB: "err"}
            )
        )
        assert updated_hits == [True]
    finally:
        dlg.close()

    # 2. MainWindow scan-race guard: defers YARA reload while scan is active, flushes on _on_finished
    from malaz.analysis.clamav import ClamAVScanner
    from malaz.analysis.windows_av import WindowsDefenderScanner

    disp = Dispatcher(
        av_scanner=WindowsDefenderScanner(enabled=False),
        clam_scanner=ClamAVScanner(enabled=False),
    )
    mw = MainWindow(dispatcher=disp)
    try:
        reload_calls = [0]
        monkeypatch.setattr(
            mw.dispatcher.yara,
            "reload",
            lambda: reload_calls.__setitem__(0, reload_calls[0] + 1),
        )
        mw._scan_active = True
        mw._reload_yara_rules()
        assert reload_calls[0] == 0
        assert mw._pending_yara_reload is True

        # Finishing scan immediately flushes the deferred reload
        mw._on_finished(cancelled=False)
        assert mw._pending_yara_reload is False
        assert reload_calls[0] == 1
    finally:
        mw.close()


def test_offline_packs_dialog_reject_cancels_and_drains_worker(qapp) -> None:
    from malaz.gui.offline_packs_dialog import OfflinePacksDialog

    started = threading.Event()
    saw_cancel: list[bool] = []

    def _blocking_runner(selected, *, line_callback=None, progress_callback=None, cancel_event=None):
        started.set()
        if cancel_event is not None:
            cancel_event.wait(2.0)
            saw_cancel.append(cancel_event.is_set())
        return offline_packs.OfflinePacksResult(cancelled=True)

    dlg = OfflinePacksDialog(
        status_provider=lambda: [
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_DIE, "MIT", 31.4, False),
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_RL, "MIT", 4.0, True),
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_SB, "DRL-1.1", 14.0, True),
        ],
        install_runner=_blocking_runner,
    )
    try:
        dlg._on_install_clicked()
        assert started.wait(1.0)
        dlg.reject()
        assert dlg._cancel_event.is_set() is True
        assert saw_cancel == [True]
    finally:
        dlg.close()


def test_yara_update_cancels_during_compilation_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("yara/a.yar", "rule A { condition: true }")
        zf.writestr("yara/b.yar", "rule B { condition: true }")
    archive = buf.getvalue()

    ext_dir = tmp_path / "rules" / "yara" / "external"
    monkeypatch.setattr(config, "YARA_EXTERNAL_DIR", ext_dir)
    monkeypatch.setattr(yara_update, "_download", lambda _url, **_kw: archive)

    cancel_ev = threading.Event()
    compiled_calls = [0]

    def _compile_and_cancel(_content: bytes) -> bool:
        compiled_calls[0] += 1
        cancel_ev.set()
        return True

    monkeypatch.setattr(yara_update, "_compiles", _compile_and_cancel)
    res = yara_update.update_external_rules(cancel_event=cancel_ev)
    assert res.cancelled is True
    assert res.ok is False
    assert compiled_calls[0] == 1
    assert not (ext_dir / "bundle.yarc").exists()


def test_offline_packs_dialog_drains_pool_even_after_on_finished(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M3: closing right after _on_finished must still waitForDone before dropping _worker."""
    dlg = OfflinePacksDialog(
        status_provider=lambda: [
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_DIE, "MIT", 31.4, False),
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_RL, "MIT", 4.0, True),
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_SB, "DRL-1.1", 14.0, True),
        ],
    )
    events: list[str] = []

    class _DummySignals:
        class _Sig:
            def disconnect(self, _slot) -> None:
                pass

        line = _Sig()
        progress = _Sig()
        finished = _Sig()

    class _DummyWorker:
        signals = _DummySignals()

    def _fake_wait(ms: int) -> bool:
        assert dlg._worker is not None
        events.append(f"wait({ms})")
        return True

    monkeypatch.setattr(dlg._pool, "waitForDone", _fake_wait)
    dlg._worker = _DummyWorker()  # type: ignore[assignment]
    dlg._running = False  # Simulates _on_finished having already flipped _running=False
    dlg.close()

    assert events == ["wait(3000)"]
    assert dlg._worker is None


def test_offline_packs_dialog_retains_worker_on_timeout_and_blocks_restart(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M3: waitForDone timeout retains QRunnable ref and refuses overlapping restart."""
    from malaz.gui import offline_packs_dialog as dlg_mod

    retained_before = len(dlg_mod._RETAINED_WORKERS)
    dlg = OfflinePacksDialog(
        status_provider=lambda: [
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_DIE, "MIT", 31.4, False),
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_RL, "MIT", 4.0, True),
            offline_packs.OfflinePackInfo(offline_packs.PACK_ID_YARA_SB, "DRL-1.1", 14.0, True),
        ],
    )

    class _DummySignals:
        class _Sig:
            def disconnect(self, _slot) -> None:
                pass

        line = _Sig()
        progress = _Sig()
        finished = _Sig()

    class _DummyWorker:
        signals = _DummySignals()

    started: list[object] = []
    monkeypatch.setattr(dlg._pool, "waitForDone", lambda _ms: False)
    monkeypatch.setattr(dlg._pool, "start", lambda w: started.append(w))

    dummy = _DummyWorker()
    dlg._worker = dummy  # type: ignore[assignment]
    dlg._running = False
    dlg._cancel_event.set()

    # Clicking Install while previous worker fails to drain must NOT clear cancel or start a 2nd run
    dlg._on_install_clicked()
    assert started == []
    assert dlg._cancel_event.is_set() is True
    assert dlg._worker is dummy

    # accept() also drains and retains the timed-out worker so GC cannot UAF QRunnable
    dlg.accept()
    assert dlg._worker is None
    assert len(dlg_mod._RETAINED_WORKERS) == retained_before + 1
    assert dlg_mod._RETAINED_WORKERS[-1] is dummy
    # Clean up global test artifact
    dlg_mod._RETAINED_WORKERS.pop()
