"""1-Click Offline Expansion Packs dialog (Layer 4).

Allows users to explicitly opt in to a one-time download of up to three
third-party offline packs without administrator rights:

1. Detect It Easy 4.0.0 CLI (``diec.exe``, MIT, ~31.4 MB)
2. ReversingLabs YARA rules (MIT, ~4 MB)
3. Neo23x0 ``signature-base`` YARA rules (DRL-1.1, ~14 MB)

Runs all network/extraction work on a dedicated ``QThreadPool(self)`` with
immediate chunk-level cancellation, partial-success handling, and a bounded
``closeEvent`` guard. Emits ``updated`` whenever at least one pack succeeded.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from contextlib import suppress

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..core.offline_packs import (
    PACK_ID_DIE,
    PACK_ID_YARA_RL,
    PACK_ID_YARA_SB,
    OfflinePackInfo,
    OfflinePacksResult,
    get_offline_packs_status,
    install_offline_packs,
)
from ..i18n import get_language, pick
from .display import clamp_dialog_to_screen
from .sanitize import masked_widget_text

_DIALOG_CLOSE_WAIT_MS = 3000
# Workers that timed out during close/reject stay referenced here so Python GC
# cannot destroy a setAutoDelete(False) QRunnable while QThreadPool unwinds.
_RETAINED_WORKERS: list[_PackInstallWorker] = []


class _PackWorkerSignals(QObject):
    line = Signal(str)
    progress = Signal(int, int, str)
    finished = Signal(object)


class _PackInstallWorker(QRunnable):
    def __init__(
        self,
        selected_ids: list[str],
        cancel_event: threading.Event,
        runner: Callable[..., OfflinePacksResult] = install_offline_packs,
    ) -> None:
        super().__init__()
        self._selected = list(selected_ids)
        self._cancel = cancel_event
        self._runner = runner
        self.signals = _PackWorkerSignals()
        self.setAutoDelete(False)

    def run(self) -> None:
        result = self._runner(
            self._selected,
            line_callback=self.signals.line.emit,
            progress_callback=self.signals.progress.emit,
            cancel_event=self._cancel,
        )
        self.signals.finished.emit(result)


def _pack_copy(pack_id: str, *, lang: str) -> tuple[str, str]:
    if pack_id == PACK_ID_DIE:
        return (
            pick(
                "Detect It Easy 4.0.0 (diec.exe · MIT · ~31,4 MB)",
                "Detect It Easy 4.0.0 (diec.exe · MIT · ~31.4 MB)",
                "Detect It Easy 4.0.0 (diec.exe · MIT · ~31,4 MB)",
                lang=lang,
            ),
            pick(
                "Erkennt Packer, Crypter & Compiler in EXE/DLL-Dateien (SHA-256-gepinnt, ohne Admin-Rechte).",
                (
                    "Identifies packers, crypters & compilers in EXE/DLL files "
                    "(SHA-256 pinned, no admin rights)."
                ),
                (
                    "EXE/DLL dosyalarında paketleyici, şifreleyici ve derleyicileri "
                    "tanır (SHA-256 sabitli, yönetici izni gerekmez)."
                ),
                lang=lang,
            ),
        )
    if pack_id == PACK_ID_YARA_RL:
        return (
            pick(
                "ReversingLabs YARA-Regeln (MIT · ~4 MB)",
                "ReversingLabs YARA rules (MIT · ~4 MB)",
                "ReversingLabs YARA kuralları (MIT · ~4 MB)",
                lang=lang,
            ),
            pick(
                "~1.500 geprüfte Malware-Signaturen für Programme, Dokumente & Skripte.",
                "~1,500 vetted malware signatures for executables, documents & scripts.",
                "Programlar, belgeler ve betikler için ~1.500 doğrulanmış zararlı yazılım imzası.",
                lang=lang,
            ),
        )
    return (
        pick(
            "signature-base YARA-Regeln (DRL-1.1 · ~14 MB)",
            "signature-base YARA rules (DRL-1.1 · ~14 MB)",
            "signature-base YARA kuralları (DRL-1.1 · ~14 MB)",
            lang=lang,
        ),
        pick(
            "Breites Community-Regelset (Neo23x0) inkl. Autoren-Attribution nach DRL-1.1.",
            "Broad community ruleset (Neo23x0) with DRL-1.1 author attribution preserved.",
            "DRL-1.1 yazar atfı korunmuş geniş topluluk kural seti (Neo23x0).",
            lang=lang,
        ),
    )


class OfflinePacksDialog(QDialog):
    """Modal wizard for 1-click installation of optional offline packs."""

    updated = Signal()

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        status_provider: Callable[[], list[OfflinePackInfo]] = get_offline_packs_status,
        install_runner: Callable[..., OfflinePacksResult] = install_offline_packs,
    ) -> None:
        super().__init__(parent)
        self._status_provider = status_provider
        self._install_runner = install_runner
        self._cancel_event = threading.Event()
        self._running = False
        self._worker: _PackInstallWorker | None = None
        self._last_result: OfflinePacksResult | None = None

        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(1)

        lang = get_language()
        self.setWindowTitle(
            pick(
                "Offline-Zusatzpakete einrichten",
                "Set up offline expansion packs",
                "Çevrimdışı ek paketleri kur",
                lang=lang,
            )
        )
        self.setModal(True)

        self._checkboxes: dict[str, QCheckBox] = {}
        self._badges: dict[str, QLabel] = {}
        self._build_ui(lang)
        self._refresh_statuses()
        clamp_dialog_to_screen(self, preferred_w=640, preferred_h=540, min_w=480, min_h=400)

    def _build_ui(self, lang: str) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        intro = QLabel(
            pick(
                "Diese optionalen Zusatzpakete werden einmalig direkt vom Hersteller geladen — "
                "ohne Admin-Rechte und ohne Datei-Uploads. Danach arbeitet Malaz weiter 100 % offline.",
                "These optional expansion packs are downloaded once directly from upstream — "
                "without administrator rights and with zero file uploads. "
                "Afterwards Malaz stays 100% offline.",
                "Bu isteğe bağlı ek paketler bir kez doğrudan kaynaktan indirilir — "
                "yönetici izni ve dosya yüklemesi olmadan. "
                "Sonrasında Malaz %100 çevrimdışı çalışmaya devam eder.",
                lang=lang,
            ),
            self,
        )
        intro.setObjectName("mutedLabel")
        intro.setWordWrap(True)
        intro.setTextFormat(Qt.TextFormat.PlainText)
        root.addWidget(intro)

        card = QFrame(self)
        card.setObjectName("card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(0, 0, 0, 0)
        c_lay.setSpacing(0)

        for idx, pack_id in enumerate((PACK_ID_DIE, PACK_ID_YARA_RL, PACK_ID_YARA_SB)):
            title, desc = _pack_copy(pack_id, lang=lang)
            row = QFrame(card)
            row.setObjectName("listRow")
            row.setProperty("last", "true" if idx == 2 else "false")
            r_lay = QHBoxLayout(row)
            r_lay.setContentsMargins(14, 10, 14, 10)
            r_lay.setSpacing(12)

            chk = QCheckBox(row)
            chk.toggled.connect(self._sync_install_button)
            self._checkboxes[pack_id] = chk
            r_lay.addWidget(chk, 0, Qt.AlignmentFlag.AlignTop)

            text_col = QVBoxLayout()
            text_col.setSpacing(2)
            t_lbl = QLabel(title, row)
            t_lbl.setObjectName("panelHeading")
            t_lbl.setWordWrap(True)
            t_lbl.setTextFormat(Qt.TextFormat.PlainText)
            d_lbl = QLabel(desc, row)
            d_lbl.setObjectName("mutedLabel")
            d_lbl.setWordWrap(True)
            d_lbl.setTextFormat(Qt.TextFormat.PlainText)
            text_col.addWidget(t_lbl)
            text_col.addWidget(d_lbl)
            r_lay.addLayout(text_col, 1)

            badge = QLabel("", row)
            badge.setObjectName("badgeRight")
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setTextFormat(Qt.TextFormat.PlainText)
            self._badges[pack_id] = badge
            r_lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)

            c_lay.addWidget(row)

        root.addWidget(card)

        self.progress_bar = QProgressBar(self)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.hide()
        root.addWidget(self.progress_bar)

        self.status_label = QLabel("", self)
        self.status_label.setObjectName("mutedLabel")
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        root.addWidget(self.status_label)

        self.log_view = QPlainTextEdit(self)
        self.log_view.setReadOnly(True)
        self.log_view.setMinimumHeight(110)
        root.addWidget(self.log_view, 1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_install = QPushButton(
            pick(
                "Ausgewählte installieren",
                "Install selected",
                "Seçilenleri kur",
                lang=lang,
            ),
            self,
        )
        self.btn_install.setObjectName("primaryButton")
        self.btn_install.clicked.connect(self._on_install_clicked)
        btn_row.addWidget(self.btn_install)

        self.btn_cancel = QPushButton(
            pick("Abbrechen", "Cancel", "İptal", lang=lang),
            self,
        )
        self.btn_cancel.clicked.connect(self._on_cancel_clicked)
        self.btn_cancel.setEnabled(False)
        btn_row.addWidget(self.btn_cancel)

        btn_row.addStretch(1)

        self.btn_close = QPushButton(
            pick("Schließen", "Close", "Kapat", lang=lang),
            self,
        )
        self.btn_close.clicked.connect(self.close)
        btn_row.addWidget(self.btn_close)
        root.addLayout(btn_row)

    def _refresh_statuses(self, *, reset_checks: bool = True) -> None:
        lang = get_language()
        infos = self._status_provider()
        for info in infos:
            badge = self._badges.get(info.pack_id)
            chk = self._checkboxes.get(info.pack_id)
            if badge is not None:
                if info.installed:
                    badge.setText(pick("Installiert ✓", "Installed ✓", "Kurulu ✓", lang=lang))
                    badge.setProperty("tone", "ok")
                else:
                    badge.setText(
                        pick("Nicht installiert", "Not installed", "Kurulu değil", lang=lang)
                    )
                    badge.setProperty("tone", "warn")
                badge.style().unpolish(badge)
                badge.style().polish(badge)
            if chk is not None and reset_checks:
                chk.setChecked(not info.installed)
        self._sync_install_button()

    def selected_pack_ids(self) -> list[str]:
        return [pid for pid, chk in self._checkboxes.items() if chk.isChecked()]

    def _sync_install_button(self) -> None:
        self.btn_install.setEnabled((not self._running) and bool(self.selected_pack_ids()))

    def _on_install_clicked(self) -> None:
        selected = self.selected_pack_ids()
        if self._running or not selected:
            return
        if self._worker is not None:
            if not self._pool.waitForDone(_DIALOG_CLOSE_WAIT_MS):
                return
            with suppress(Exception):
                self._worker.signals.line.disconnect(self._on_log_line)
            with suppress(Exception):
                self._worker.signals.progress.disconnect(self._on_progress)
            with suppress(Exception):
                self._worker.signals.finished.disconnect(self._on_finished)
            self._worker = None
        self._running = True
        self._cancel_event.clear()
        for chk in self._checkboxes.values():
            chk.setEnabled(False)
        self.btn_install.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.log_view.clear()
        self.progress_bar.setRange(0, len(selected))
        self.progress_bar.setValue(0)
        self.progress_bar.show()
        self.status_label.setText(
            pick(
                "Lade ausgewählte Zusatzpakete…",
                "Downloading selected packs…",
                "Seçilen paketler indiriliyor…",
            )
        )

        self._worker = _PackInstallWorker(
            selected, self._cancel_event, runner=self._install_runner
        )
        self._worker.signals.line.connect(self._on_log_line)
        self._worker.signals.progress.connect(self._on_progress)
        self._worker.signals.finished.connect(self._on_finished)
        self._pool.start(self._worker)

    def _on_cancel_clicked(self) -> None:
        if self._running:
            self._cancel_event.set()
            self.btn_cancel.setEnabled(False)
            self.status_label.setText(
                pick(
                    "Abbruch wird ausgeführt (bestehende Dateien bleiben intakt)…",
                    "Cancelling (existing files remain intact)…",
                    "İptal ediliyor (mevcut dosyalar korunur)…",
                )
            )

    def _on_log_line(self, line: str) -> None:
        self.log_view.appendPlainText(masked_widget_text(line))

    def _on_progress(self, done: int, total: int, _pack_id: str) -> None:
        if total > 0:
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(done)

    def _on_finished(self, result: OfflinePacksResult) -> None:
        self._running = False
        self._last_result = result
        for chk in self._checkboxes.values():
            chk.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self._refresh_statuses(reset_checks=False)

        lang = get_language()
        ok_n = len(result.succeeded)
        fail_n = len(result.failed)
        if result.cancelled:
            self.status_label.setText(
                pick(
                    f"Abgebrochen — {ok_n} Paket(e) installiert, übrige übersprungen.",
                    f"Cancelled — {ok_n} pack(s) installed, remaining skipped.",
                    f"İptal edildi — {ok_n} paket kuruldu, kalanlar atlandı.",
                    lang=lang,
                )
            )
        elif fail_n == 0 and ok_n > 0:
            self.status_label.setText(
                pick(
                    f"Fertig: {ok_n} Paket(e) installiert — Malaz arbeitet weiter 100 % offline.",
                    f"Done: {ok_n} pack(s) installed — Malaz continues operating 100% offline.",
                    f"Tamamlandı: {ok_n} paket kuruldu — Malaz %100 çevrimdışı çalışmaya devam eder.",
                    lang=lang,
                )
            )
        elif ok_n > 0 and fail_n > 0:
            self.status_label.setText(
                pick(
                    f"Teilerfolg: {ok_n} Paket(e) installiert, {fail_n} fehlgeschlagen (siehe Protokoll).",
                    f"Partial success: {ok_n} pack(s) installed, {fail_n} failed (see log).",
                    f"Kısmi başarı: {ok_n} paket kuruldu, {fail_n} başarısız oldu (günlüğe bakın).",
                    lang=lang,
                )
            )
        else:
            self.status_label.setText(
                pick(
                    "Installation fehlgeschlagen — bestehende Daten blieben unverändert.",
                    "Installation failed — existing data remained unchanged.",
                    "Kurulum başarısız oldu — mevcut veriler değişmedi.",
                    lang=lang,
                )
            )

        if ok_n > 0:
            self.updated.emit()

    @property
    def last_result(self) -> OfflinePacksResult | None:
        return self._last_result

    def _cancel_and_drain(self) -> None:
        if self._worker is not None:
            with suppress(Exception):
                self._worker.signals.line.disconnect(self._on_log_line)
            with suppress(Exception):
                self._worker.signals.progress.disconnect(self._on_progress)
            with suppress(Exception):
                self._worker.signals.finished.disconnect(self._on_finished)
            if self._running:
                self._cancel_event.set()
            # Always wait for the dedicated pool to finish unwinding run()
            # before dropping the last Python reference to self._worker.
            drained = self._pool.waitForDone(_DIALOG_CLOSE_WAIT_MS)
            self._running = False
            if not drained:
                _RETAINED_WORKERS.append(self._worker)
            self._worker = None
        elif self._running:
            self._cancel_event.set()
            self._pool.waitForDone(_DIALOG_CLOSE_WAIT_MS)
            self._running = False

    def accept(self) -> None:
        self._cancel_and_drain()
        super().accept()

    def reject(self) -> None:
        self._cancel_and_drain()
        super().reject()

    def closeEvent(self, event) -> None:
        self._cancel_and_drain()
        super().closeEvent(event)
