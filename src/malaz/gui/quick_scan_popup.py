"""Compact Mini-Ampel-Popup for Windows Explorer ``--quick-scan`` (Layer 4).

Displays scan progress and an honest, compact verdict (~420 x 280 px, max
420 x 360 px) in the bottom-right corner of the active cursor screen without
opening the full MainWindow. Honors Malaz's completeness invariant strictly via
``visual_state(result.risk_level, result_is_incomplete(result))`` and offers a
zero-rescan handoff ("Details in Malaz öffnen") into ``MainWindow``.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

from PySide6.QtCore import Qt, QThreadPool, Signal
from PySide6.QtGui import QCursor, QGuiApplication
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .. import branding, config
from ..core.dispatcher import Dispatcher
from ..design_tokens import visual_state
from ..i18n import (
    get_language,
    localized_incomplete_reason,
    localized_indicator_title,
    pick,
)
from ..models import Indicator, QuickScanResult, ScanResult
from ..workers.quick_scan_worker import QuickScanWorker
from .sanitize import (
    clip_text,
    collect_incomplete_reasons,
    indicator_weight,
    masked_widget_text,
    result_is_incomplete,
)
from .score_ring import ScoreRingWidget

_POPUP_WIDTH = 420
_POPUP_MIN_HEIGHT = 260
_POPUP_MAX_HEIGHT = 360
_SCREEN_MARGIN_PX = 16
_CLOSE_WAIT_MS = 2000
# Workers that timed out during closeEvent stay referenced here so Python GC
# cannot destroy a setAutoDelete(False) QRunnable while QThreadPool unwinds.
_RETAINED_WORKERS: list[QuickScanWorker] = []


def _extract_drl_author(ind: Indicator) -> str:
    """Extract DRL-1.1 YARA author attribution from an indicator detail string."""
    if not ind.rule_id.startswith("YARA_") or not ind.detail:
        return ""
    for line in ind.detail.splitlines():
        stripped = line.strip()
        if stripped.startswith("Autor:"):
            val = stripped.split(":", 1)[1]
            # generic_pipeline appends " | Treffer: ..." on the same line as Autor.
            val = val.split(" | Treffer:", 1)[0].strip()
            return val[:80]
    return ""


def _top_finding_lines(result: ScanResult, *, lang: str, limit: int = 3) -> list[str]:
    """Return up to ``limit`` localized top findings (preserving DRL-1.1 author)."""
    ranked = sorted(
        result.all_indicators(),
        key=lambda i: (indicator_weight(i), int(i.severity)),
        reverse=True,
    )
    lines: list[str] = []
    seen: set[str] = set()
    for ind in ranked:
        if indicator_weight(ind) <= 0 and not result_is_incomplete(result):
            continue
        title = masked_widget_text(localized_indicator_title(ind, lang=lang))
        author = _extract_drl_author(ind)
        if author:
            author_lbl = pick("Autor", "Author", "Yazar", lang=lang)
            entry = f"• {title} ({author_lbl}: {masked_widget_text(author)})"
        else:
            entry = f"• {title}"
        if entry in seen:
            continue
        seen.add(entry)
        lines.append(clip_text(entry, 96))
        if len(lines) >= limit:
            break
    return lines


def _format_target_header(targets: list[str], *, lang: str) -> str:
    if not targets:
        return pick("Schnellscan", "Quick Scan", "Hızlı Tarama", lang=lang)
    if len(targets) == 1:
        raw = targets[0]
        name = Path(raw).name or raw
        return clip_text(masked_widget_text(name), 48)
    first = Path(targets[0]).name or targets[0]
    extra = len(targets) - 1
    return clip_text(
        pick(
            f"{masked_widget_text(first)} (+{extra} weitere)",
            f"{masked_widget_text(first)} (+{extra} more)",
            f"{masked_widget_text(first)} (+{extra} diğer)",
            lang=lang,
        ),
        52,
    )


def build_completeness_notes(quick_result: QuickScanResult, *, lang: str) -> list[str]:
    """Build explicit §3.1 completeness warning lines for ``quick_result``."""
    notes: list[str] = []
    if quick_result.cancelled:
        done = len(quick_result.results)
        total = max(done, quick_result.total_discovered)
        notes.append(
            pick(
                f"Scan abgebrochen nach {done}/{total} Dateien — Prüfung unvollständig.",
                f"Scan cancelled after {done}/{total} files — inspection incomplete.",
                f"Tarama {done}/{total} dosya sonrası durduruldu — inceleme eksik.",
                lang=lang,
            )
        )
    if quick_result.truncated:
        notes.append(
            pick(
                f"Schnellscan-Limit erreicht (max. {config.QUICK_SCAN_MAX_FILES} Dateien) — "
                "weitere Dateien wurden nicht geprüft.",
                f"Quick-scan limit reached (max {config.QUICK_SCAN_MAX_FILES} files) — "
                "remaining files were not checked.",
                f"Hızlı tarama sınırına ulaşıldı (en fazla {config.QUICK_SCAN_MAX_FILES} dosya) — "
                "kalan dosyalar taranmadı.",
                lang=lang,
            )
        )
    if quick_result.io_errors > 0:
        notes.append(
            pick(
                f"{quick_result.io_errors} Ordner/Datei(en) konnten nicht gelesen werden.",
                f"{quick_result.io_errors} folder(s)/file(s) could not be read.",
                f"{quick_result.io_errors} klasör/dosya okunamadı.",
                lang=lang,
            )
        )
    if quick_result.skipped_links > 0:
        notes.append(
            pick(
                f"{quick_result.skipped_links} Symlink(s)/Verknüpfung(en) "
                "aus Sicherheitsgründen übersprungen.",
                f"{quick_result.skipped_links} symlink(s)/junction(s) skipped for safety.",
                f"{quick_result.skipped_links} sembolik bağ/bağlantı güvenlik nedeniyle atlandı.",
                lang=lang,
            )
        )
    if quick_result.missing_paths:
        notes.append(
            pick(
                f"{len(quick_result.missing_paths)} Zielpfad(e) nicht gefunden.",
                f"{len(quick_result.missing_paths)} target path(s) not found.",
                f"{len(quick_result.missing_paths)} hedef yol bulunamadı.",
                lang=lang,
            )
        )
    return notes


def _riskiest_result(results: tuple[ScanResult, ...]) -> ScanResult:
    order = {"bad": 3, "warn": 2, "unk": 1, "ok": 0}
    return max(
        results,
        key=lambda r: (
            order[visual_state(r.risk_level, result_is_incomplete(r))],
            r.score,
        ),
    )


class QuickScanPopup(QWidget):
    """Compact corner popup for Windows Explorer ``--quick-scan``."""

    open_details_requested = Signal(object)

    def __init__(
        self,
        targets: list[str],
        *,
        dispatcher: Dispatcher | None = None,
        max_files: int | None = None,
        on_open_details: Callable[[QuickScanResult], None] | None = None,
        auto_start: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._targets = [str(t) for t in targets]
        self._dispatcher = dispatcher
        self._max_files = max_files
        self._on_open_details_cb = on_open_details
        self._quick_result: QuickScanResult | None = None
        self._running = False
        self._worker: QuickScanWorker | None = None
        self._handoff_clicked = False

        # Dedicated single-worker pool so closeEvent never blocks unrelated jobs.
        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(1)

        lang = get_language()
        self.setWindowTitle(
            f"{config.APP_NAME} — "
            + pick("Schnellscan", "Quick Scan", "Hızlı Tarama", lang=lang)
        )
        self.setWindowIcon(branding.app_icon())
        self.setWindowFlags(
            Qt.WindowType.Window
            | Qt.WindowType.WindowCloseButtonHint
            | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setFixedWidth(_POPUP_WIDTH)
        self.setMinimumHeight(_POPUP_MIN_HEIGHT)
        self.setMaximumHeight(_POPUP_MAX_HEIGHT)

        self._build_ui(lang)
        self.resize(_POPUP_WIDTH, 280)
        self._position_bottom_right()

        if auto_start:
            self.start_scan()

    def _build_ui(self, lang: str) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # Header row
        self.target_label = QLabel(_format_target_header(self._targets, lang=lang), self)
        self.target_label.setObjectName("fileTitle")
        self.target_label.setTextFormat(Qt.TextFormat.PlainText)
        root.addWidget(self.target_label)

        # Scanning block
        self._scan_box = QWidget(self)
        sb_lay = QVBoxLayout(self._scan_box)
        sb_lay.setContentsMargins(0, 6, 0, 6)
        sb_lay.setSpacing(8)

        self.status_label = QLabel(
            pick("Starte Schnellscan…", "Starting quick scan…", "Hızlı tarama başlatılıyor…", lang=lang),
            self._scan_box,
        )
        self.status_label.setObjectName("mutedLabel")
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        sb_lay.addWidget(self.status_label)

        self.progress_bar = QProgressBar(self._scan_box)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedHeight(8)
        self.progress_bar.setTextVisible(False)
        sb_lay.addWidget(self.progress_bar)
        root.addWidget(self._scan_box)

        # Result block (hidden until finished)
        self._result_box = QWidget(self)
        rb_lay = QVBoxLayout(self._result_box)
        rb_lay.setContentsMargins(0, 0, 0, 0)
        rb_lay.setSpacing(8)

        hero = QHBoxLayout()
        hero.setSpacing(12)
        left_col = QVBoxLayout()
        left_col.setSpacing(4)

        self.verdict_label = QLabel("", self._result_box)
        self.verdict_label.setObjectName("panelHeading")
        self.verdict_label.setWordWrap(True)
        self.verdict_label.setTextFormat(Qt.TextFormat.PlainText)
        left_col.addWidget(self.verdict_label)

        self.summary_label = QLabel("", self._result_box)
        self.summary_label.setObjectName("mutedLabel")
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextFormat(Qt.TextFormat.PlainText)
        left_col.addWidget(self.summary_label)

        self.counters_label = QLabel("", self._result_box)
        self.counters_label.setObjectName("captionLabel")
        self.counters_label.setWordWrap(True)
        self.counters_label.setTextFormat(Qt.TextFormat.PlainText)
        self.counters_label.hide()
        left_col.addWidget(self.counters_label)
        hero.addLayout(left_col, 1)

        self.score_ring = ScoreRingWidget(self._result_box)
        hero.addWidget(self.score_ring, 0, Qt.AlignmentFlag.AlignVCenter)
        rb_lay.addLayout(hero)

        # Explicit §3.1 completeness warning banner
        self.incomplete_banner = QFrame(self._result_box)
        self.incomplete_banner.setObjectName("warningBanner")
        ib_lay = QVBoxLayout(self.incomplete_banner)
        ib_lay.setContentsMargins(10, 6, 10, 6)
        self.incomplete_label = QLabel("", self.incomplete_banner)
        self.incomplete_label.setObjectName("mutedLabel")
        self.incomplete_label.setWordWrap(True)
        self.incomplete_label.setTextFormat(Qt.TextFormat.PlainText)
        ib_lay.addWidget(self.incomplete_label)
        self.incomplete_banner.hide()
        rb_lay.addWidget(self.incomplete_banner)

        # Top 1-3 findings
        self.findings_label = QLabel("", self._result_box)
        self.findings_label.setObjectName("mutedLabel")
        self.findings_label.setWordWrap(True)
        self.findings_label.setTextFormat(Qt.TextFormat.PlainText)
        self.findings_label.hide()
        rb_lay.addWidget(self.findings_label)

        self._result_box.hide()
        root.addWidget(self._result_box)
        root.addStretch(1)

        # Action footer
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_open_details = QPushButton(
            pick(
                "Details in Malaz öffnen",
                "Open details in Malaz",
                "Malaz'da ayrıntıları aç",
                lang=lang,
            ),
            self,
        )
        self.btn_open_details.setObjectName("primaryButton")
        self.btn_open_details.clicked.connect(self._on_open_details_clicked)
        self.btn_open_details.hide()
        btn_row.addWidget(self.btn_open_details)

        btn_row.addStretch(1)

        self.btn_cancel = QPushButton(
            pick("Abbrechen", "Cancel", "İptal", lang=lang),
            self,
        )
        self.btn_cancel.clicked.connect(self._on_cancel_clicked)
        btn_row.addWidget(self.btn_cancel)

        self.btn_close = QPushButton(
            pick("Schließen", "Close", "Kapat", lang=lang),
            self,
        )
        self.btn_close.clicked.connect(self.close)
        self.btn_close.hide()
        btn_row.addWidget(self.btn_close)
        root.addLayout(btn_row)

    def _position_bottom_right(self) -> None:
        screen = QGuiApplication.screenAt(QCursor.pos()) or QGuiApplication.primaryScreen()
        if screen is None:
            return
        avail = screen.availableGeometry()
        x = avail.right() - self.width() - _SCREEN_MARGIN_PX
        y = avail.bottom() - self.height() - _SCREEN_MARGIN_PX
        self.move(max(avail.left(), x), max(avail.top(), y))

    @property
    def quick_result(self) -> QuickScanResult | None:
        return self._quick_result

    def start_scan(self) -> None:
        if self._running:
            return
        if self._worker is not None:
            if not self._pool.waitForDone(_CLOSE_WAIT_MS):
                return
            with suppress(Exception):
                self._worker.signals.progress.disconnect(self._on_progress)
            with suppress(Exception):
                self._worker.signals.status.disconnect(self._on_status)
            with suppress(Exception):
                self._worker.signals.finished.disconnect(self._on_finished)
            self._worker = None
        self._running = True
        self._worker = QuickScanWorker(
            self._targets,
            dispatcher=self._dispatcher,
            max_files=self._max_files,
        )
        self._worker.signals.progress.connect(self._on_progress)
        self._worker.signals.status.connect(self._on_status)
        self._worker.signals.finished.connect(self._on_finished)
        self._pool.start(self._worker)

    def _on_progress(self, current: int, total: int) -> None:
        if total > 0:
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(current)

    def _on_status(self, message: str) -> None:
        self.status_label.setText(clip_text(masked_widget_text(message), 120))

    def _on_cancel_clicked(self) -> None:
        if self._worker is not None and self._running:
            self._worker.cancel()
            self.btn_cancel.setEnabled(False)
            self.status_label.setText(
                pick("Abbruch angefordert…", "Cancellation requested…", "İptal istendi…")
            )

    def _on_open_details_clicked(self) -> None:
        if self._handoff_clicked or self._quick_result is None:
            return
        self._handoff_clicked = True
        self.btn_open_details.setEnabled(False)
        self.open_details_requested.emit(self._quick_result)
        if self._on_open_details_cb is not None:
            self._on_open_details_cb(self._quick_result)

    def _on_finished(self, quick_result: QuickScanResult) -> None:
        self._running = False
        self._quick_result = quick_result
        self.show_quick_result(quick_result)

    def show_quick_result(self, quick_result: QuickScanResult) -> None:
        """Render ``quick_result`` honestly enforcing the §3.1 completeness invariant."""
        self._quick_result = quick_result
        lang = get_language()
        self._scan_box.hide()
        self._result_box.show()
        self.btn_cancel.hide()
        self.btn_close.show()

        results = quick_result.results
        notes = build_completeness_notes(quick_result, lang=lang)
        self.counters_label.hide()
        self.findings_label.hide()
        self.incomplete_banner.hide()

        # Case 1: 0 scanned files (empty folder, missing path, I/O error, or early cancel)
        if not results:
            self.score_ring.set_score(0, "unk")
            if quick_result.cancelled:
                self.verdict_label.setText(
                    pick(
                        "Schnellscan abgebrochen",
                        "Quick scan cancelled",
                        "Hızlı tarama durduruldu",
                        lang=lang,
                    )
                )
                self.summary_label.setText(
                    pick(
                        "Vor Abschluss abgebrochen — keine Datei vollständig geprüft.",
                        "Cancelled before completion — no file was fully scanned.",
                        "Tamamlanmadan durduruldu — hiçbir dosya tam taranmadı.",
                        lang=lang,
                    )
                )
            elif quick_result.missing_paths or quick_result.io_errors > 0:
                self.verdict_label.setText(
                    pick(
                        "Datei oder Ordner nicht lesbar",
                        "File or folder could not be read",
                        "Dosya veya klasör okunamadı",
                        lang=lang,
                    )
                )
                self.summary_label.setText(
                    pick(
                        "Der ausgewählte Pfad fehlt oder ist gesperrt — nicht als sicher einstufen.",
                        "The selected path is missing or inaccessible — do not treat as clean.",
                        "Seçilen yol eksik veya erişilemiyor — temiz kabul etmeyin.",
                        lang=lang,
                    )
                )
            elif quick_result.skipped_links > 0:
                self.verdict_label.setText(
                    pick(
                        "Nur übersprungene Verknüpfungen im Ordner",
                        "Only skipped symlinks/junctions in folder",
                        "Klasörde yalnızca atlanan bağlantılar var",
                        lang=lang,
                    )
                )
                self.summary_label.setText(
                    pick(
                        "Symlinks/Junctions wurden aus Sicherheitsgründen nicht verfolgt — "
                        "nicht als sicher einstufen.",
                        "Symlinks/junctions were not followed for safety — do not treat as clean.",
                        "Sembolik bağlar/bağlantılar güvenlik nedeniyle izlenmedi — temiz kabul etmeyin.",
                        lang=lang,
                    )
                )
            else:
                self.verdict_label.setText(
                    pick(
                        "Keine prüfbaren Dateien im Ordner",
                        "No scannable files in folder",
                        "Klasörde taranabilir dosya yok",
                        lang=lang,
                    )
                )
                self.summary_label.setText(
                    pick(
                        "Der Ordner enthält keine regulären Dateien.",
                        "The selected folder contains no regular files.",
                        "Seçilen klasörde normal dosya bulunamadı.",
                        lang=lang,
                    )
                )
            if notes:
                self.incomplete_label.setText(" · ".join(notes))
                self.incomplete_banner.show()
            self.btn_open_details.setVisible(bool(notes))
            self._refit_height()
            return

        # Case 2: Single file (and not a multi/dir target)
        is_single = len(results) == 1 and quick_result.target_kind == "file"
        if is_single:
            res = results[0]
            incomplete = result_is_incomplete(res)
            state = visual_state(res.risk_level, incomplete)
            if notes and state == "ok":
                state = "unk"
            self.score_ring.set_score(res.score, state)
            self.verdict_label.setText(self._state_headline(state, lang=lang))
            self.summary_label.setText(
                clip_text(masked_widget_text(res.display_name), 56)
                + f" · {res.score}/100"
            )
            if incomplete:
                reasons = [
                    localized_incomplete_reason(r, lang=lang)
                    for r in collect_incomplete_reasons(res, limit=2)
                ]
                detail = (
                    ", ".join(reasons)
                    if reasons
                    else pick(
                        "Prüfung unvollständig",
                        "Inspection incomplete",
                        "İnceleme eksik",
                        lang=lang,
                    )
                )
                notes.insert(
                    0,
                    pick(
                        f"Nicht vollständig geprüft ({detail}) — nicht als sicher einstufen.",
                        f"Not fully inspected ({detail}) — do not treat as verified clean.",
                        f"Tam incelenemedi ({detail}) — temiz kabul etmeyin.",
                        lang=lang,
                    ),
                )
            top = _top_finding_lines(res, lang=lang, limit=3)
            if top:
                self.findings_label.setText("\n".join(top))
                self.findings_label.show()
        else:
            # Case 3: Folder or multi-file result — canonical 4-state counters!
            bad = sum(
                1 for r in results if visual_state(r.risk_level, result_is_incomplete(r)) == "bad"
            )
            warn = sum(
                1 for r in results if visual_state(r.risk_level, result_is_incomplete(r)) == "warn"
            )
            unk = sum(
                1 for r in results if visual_state(r.risk_level, result_is_incomplete(r)) == "unk"
            )
            ok = sum(
                1 for r in results if visual_state(r.risk_level, result_is_incomplete(r)) == "ok"
            )
            worst = _riskiest_result(results)
            worst_state = visual_state(worst.risk_level, result_is_incomplete(worst))
            if (notes or unk > 0) and worst_state == "ok":
                worst_state = "unk"

            self.score_ring.set_score(worst.score, worst_state)
            if quick_result.cancelled:
                done = len(results)
                total = max(done, quick_result.total_discovered)
                if bad > 0:
                    self.verdict_label.setText(
                        pick(
                            f"Abgebrochen ({done}/{total}) — {bad} gefährliche Datei(en) gefunden!",
                            f"Cancelled ({done}/{total}) — {bad} dangerous file(s) found!",
                            f"Durduruldu ({done}/{total}) — {bad} tehlikeli dosya bulundu!",
                            lang=lang,
                        )
                    )
                elif warn > 0:
                    self.verdict_label.setText(
                        pick(
                            f"Abgebrochen ({done}/{total}) — {warn} verdächtige Datei(en) gefunden",
                            f"Cancelled ({done}/{total}) — {warn} suspicious file(s) found",
                            f"Durduruldu ({done}/{total}) — {warn} şüpheli dosya bulundu",
                            lang=lang,
                        )
                    )
                else:
                    self.verdict_label.setText(
                        pick(
                            f"Abgebrochen nach {done}/{total} Dateien",
                            f"Cancelled after {done}/{total} files",
                            f"{done}/{total} dosya sonrası durduruldu",
                            lang=lang,
                        )
                    )
            else:
                self.verdict_label.setText(self._state_headline(worst_state, lang=lang))

            self.counters_label.setText(
                pick(
                    f"Rot: {bad} · Gelb: {warn} · Unvollständig: {unk} · Grün: {ok}",
                    f"Red: {bad} · Yellow: {warn} · Incomplete: {unk} · Green: {ok}",
                    f"Kırmızı: {bad} · Sarı: {warn} · Eksik: {unk} · Yeşil: {ok}",
                    lang=lang,
                )
            )
            self.counters_label.show()
            self.summary_label.setText(
                pick(
                    f"Auffälligste Datei: {clip_text(masked_widget_text(worst.display_name), 40)} "
                    f"({worst.score}/100)",
                    f"Highest risk: {clip_text(masked_widget_text(worst.display_name), 40)} "
                    f"({worst.score}/100)",
                    f"En yüksek risk: {clip_text(masked_widget_text(worst.display_name), 40)} "
                    f"({worst.score}/100)",
                    lang=lang,
                )
            )
            if unk > 0 and not quick_result.cancelled:
                notes.append(
                    pick(
                        f"{unk} Datei(en) wurden nicht vollständig geprüft.",
                        f"{unk} file(s) were not fully inspected.",
                        f"{unk} dosya tam olarak incelenemedi.",
                        lang=lang,
                    )
                )
            top = _top_finding_lines(worst, lang=lang, limit=3)
            if top:
                self.findings_label.setText("\n".join(top))
                self.findings_label.show()

        if notes:
            self.incomplete_label.setText(" · ".join(notes))
            self.incomplete_banner.show()

        self.btn_open_details.setVisible(True)
        self.btn_open_details.setEnabled(not self._handoff_clicked)
        self._refit_height()

    @staticmethod
    def _state_headline(state: str, *, lang: str) -> str:
        if state == "bad":
            return pick("ROT — Gefährlich", "RED — Dangerous", "KIRMIZI — Tehlikeli", lang=lang)
        if state == "warn":
            return pick(
                "GELB — Auffällig / Prüfen",
                "YELLOW — Suspicious / Review",
                "SARI — Şüpheli / İnceleyin",
                lang=lang,
            )
        if state == "unk":
            return pick(
                "UNVOLLSTÄNDIG — Nicht vollständig geprüft",
                "INCOMPLETE — Not fully inspected",
                "EKSİK — Tam incelenemedi",
                lang=lang,
            )
        return pick(
            "GRÜN — Keine Auffälligkeiten",
            "GREEN — No issues found",
            "YEŞİL — Tehdit bulunmadı",
            lang=lang,
        )

    def _refit_height(self) -> None:
        self.adjustSize()
        h = max(_POPUP_MIN_HEIGHT, min(_POPUP_MAX_HEIGHT, self.sizeHint().height()))
        self.resize(_POPUP_WIDTH, h)
        self._position_bottom_right()

    def closeEvent(self, event) -> None:
        if self._worker is not None:
            with suppress(Exception):
                self._worker.signals.progress.disconnect(self._on_progress)
            with suppress(Exception):
                self._worker.signals.status.disconnect(self._on_status)
            with suppress(Exception):
                self._worker.signals.finished.disconnect(self._on_finished)
            if self._running:
                self._worker.cancel()
            # Always drain the dedicated pool before dropping self._worker:
            # finished is delivered via QueuedConnection, so _on_finished can
            # flip _running=False moments before the worker thread exits run().
            drained = self._pool.waitForDone(_CLOSE_WAIT_MS)
            if not drained:
                from ..procio import request_hard_shutdown

                request_hard_shutdown()
                drained = self._pool.waitForDone(_CLOSE_WAIT_MS)
            self._running = False
            if not drained:
                _RETAINED_WORKERS.append(self._worker)
            self._worker = None
        super().closeEvent(event)
