"""Background worker for Windows Explorer ``--quick-scan`` runs (Layer 3).

Performs all path checks, non-symlink-following directory traversal, and file
scanning completely off the GUI thread so UNC targets or huge folders never
freeze the mini popup. Respects ``config.QUICK_SCAN_MAX_FILES``, records
missing paths, I/O errors, truncation, and cancellation in ``QuickScanResult``.
"""

from __future__ import annotations

import os
import stat
import threading
from pathlib import Path
from typing import Literal

from PySide6.QtCore import QObject, QRunnable, Signal

from .. import config
from ..core.dispatcher import Dispatcher
from ..core.scoring import compute_score
from ..core.toolpath import is_symlink_or_junction
from ..i18n import pick
from ..models import CAT_STRUCTURE, Indicator, QuickScanResult, ScanResult, Severity


class QuickScanSignals(QObject):
    """Signals emitted by :class:`QuickScanWorker` (received on the GUI thread)."""

    progress = Signal(int, int)
    status = Signal(str)
    file_result = Signal(object)
    finished = Signal(object)


def _uses_cold_clamscan(dispatcher: Dispatcher) -> bool:
    clam = getattr(dispatcher, "clam_scanner", None)
    if clam is None or not getattr(clam, "enabled", False):
        return False
    binary = getattr(clam, "binary", None)
    if binary is None:
        return False
    return Path(binary).stem.lower() == "clamscan"


class QuickScanWorker(QRunnable):
    """Discover and scan ``targets`` off the GUI thread, emitting ``QuickScanResult``."""

    def __init__(
        self,
        targets: list[str],
        *,
        dispatcher: Dispatcher | None = None,
        max_files: int | None = None,
    ) -> None:
        super().__init__()
        self.targets = [str(t) for t in targets]
        self._dispatcher = dispatcher
        self.max_files = (
            config.QUICK_SCAN_MAX_FILES if max_files is None else max(1, int(max_files))
        )
        self.signals = QuickScanSignals()
        self._cancelled = threading.Event()
        # Popup owns lifecycle and drains its dedicated QThreadPool before exit.
        self.setAutoDelete(False)

    def cancel(self) -> None:
        """Request cooperative cancellation (checked per directory and per file)."""
        self._cancelled.set()

    def _discover_files(
        self,
    ) -> tuple[list[str], Literal["file", "dir", "multi"], bool, int, list[str], int, int]:
        """Validate targets and walk directories safely off the GUI thread."""
        discovered: list[str] = []
        missing_paths: list[str] = []
        io_errors = 0
        skipped_links = 0
        truncated = False
        total_discovered = 0

        target_kind: Literal["file", "dir", "multi"] = (
            "multi" if len(self.targets) > 1 else "file"
        )

        def _on_walk_error(_exc: OSError) -> None:
            nonlocal io_errors
            io_errors += 1

        for idx, raw in enumerate(self.targets):
            if self._cancelled.is_set():
                break
            path = Path(raw)
            try:
                st = os.stat(path)
            except FileNotFoundError:
                missing_paths.append(raw)
                continue
            except OSError:
                io_errors += 1
                continue

            if stat.S_ISREG(st.st_mode):
                if not truncated:
                    total_discovered += 1
                    if len(discovered) < self.max_files:
                        discovered.append(str(path))
                    else:
                        truncated = True
            elif stat.S_ISDIR(st.st_mode):
                if len(self.targets) == 1 and idx == 0:
                    target_kind = "dir"
                if truncated:
                    continue
                for dirpath, dirnames, filenames in os.walk(
                    path, topdown=True, onerror=_on_walk_error, followlinks=False
                ):
                    if self._cancelled.is_set():
                        break
                    # Never descend into symlinks or NTFS junctions (while still
                    # scanning OneDrive Files On-Demand cloud placeholders normally).
                    # Record every skipped link explicitly for the §3.1 invariant.
                    safe_dirs: list[str] = []
                    for dname in sorted(dirnames):
                        cand = Path(dirpath) / dname
                        if is_symlink_or_junction(cand):
                            skipped_links += 1
                            continue
                        safe_dirs.append(dname)
                    dirnames[:] = safe_dirs

                    for fname in sorted(filenames):
                        if self._cancelled.is_set():
                            break
                        fpath = Path(dirpath) / fname
                        if is_symlink_or_junction(fpath):
                            skipped_links += 1
                            continue
                        total_discovered += 1
                        if len(discovered) < self.max_files:
                            discovered.append(str(fpath))
                        else:
                            truncated = True
                            break
                    if truncated or self._cancelled.is_set():
                        break
            else:
                io_errors += 1

        return (
            discovered,
            target_kind,
            truncated,
            io_errors,
            missing_paths,
            total_discovered,
            skipped_links,
        )

    def run(self) -> None:
        self.signals.status.emit(
            pick(
                "Prüfe Dateipfade…",
                "Checking target paths…",
                "Dosya yolları denetleniyor…",
            )
        )
        (
            files,
            target_kind,
            truncated,
            io_errors,
            missing_paths,
            total_discovered,
            skipped_links,
        ) = self._discover_files()

        if self._cancelled.is_set():
            self.signals.finished.emit(
                QuickScanResult(
                    results=(),
                    target_kind=target_kind,
                    truncated=truncated,
                    io_errors=io_errors,
                    missing_paths=tuple(missing_paths),
                    cancelled=True,
                    total_discovered=total_discovered,
                    skipped_links=skipped_links,
                )
            )
            return

        if not files:
            self.signals.finished.emit(
                QuickScanResult(
                    results=(),
                    target_kind=target_kind,
                    truncated=truncated,
                    io_errors=io_errors,
                    missing_paths=tuple(missing_paths),
                    cancelled=False,
                    total_discovered=total_discovered,
                    skipped_links=skipped_links,
                )
            )
            return

        dispatcher = self._dispatcher or Dispatcher()
        cold_clam = _uses_cold_clamscan(dispatcher)
        results: list[ScanResult] = []
        total = len(files)
        cancelled = False

        for idx, fpath in enumerate(files, start=1):
            if self._cancelled.is_set():
                cancelled = True
                break
            name = Path(fpath).name
            if cold_clam and idx == 1:
                self.signals.status.emit(
                    pick(
                        f"Prüfe {name} (ClamAV-Kaltstart ca. 15–20 s)…",
                        f"Scanning {name} (ClamAV cold start ~15–20 s)…",
                        f"Taranıyor: {name} (ClamAV soğuk başlangıç ~15–20 sn)…",
                    )
                )
            else:
                self.signals.status.emit(
                    pick(
                        f"Prüfe ({idx}/{total}): {name}",
                        f"Scanning ({idx}/{total}): {name}",
                        f"Taranıyor ({idx}/{total}): {name}",
                    )
                )
            try:
                res = dispatcher.scan_path(fpath)
            except Exception as exc:
                res = ScanResult(
                    path=fpath,
                    error=f"{type(exc).__name__}: QuickScan-Worker-Fehler",
                    indicators=[
                        Indicator(
                            rule_id="CORE_ERROR",
                            title="Scan-Worker konnte die Datei nicht prüfen",
                            detail=(
                                "Die Analyse ist unerwartet fehlgeschlagen; "
                                "die Datei wurde nicht vollständig geprüft."
                            ),
                            severity=Severity.MEDIUM,
                            category=CAT_STRUCTURE,
                            weight=25,
                            source="worker",
                        )
                    ],
                )
                breakdown = compute_score(res.all_indicators())
                res.score = breakdown.score
                res.risk_level = breakdown.risk_level
                res.anchored = breakdown.anchored
                res.av_discount = breakdown.discount

            results.append(res)
            self.signals.file_result.emit(res)
            self.signals.progress.emit(idx, total)

        if self._cancelled.is_set() and len(results) < total:
            cancelled = True

        self.signals.finished.emit(
            QuickScanResult(
                results=tuple(results),
                target_kind=target_kind,
                truncated=truncated,
                io_errors=io_errors,
                missing_paths=tuple(missing_paths),
                cancelled=cancelled,
                total_discovered=total_discovered,
                skipped_links=skipped_links,
            )
        )
