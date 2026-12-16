r"""Orchestrator for optional 1-click offline packs (Layer 2, stdlib + core).

Manages the three explicit opt-in offline expansion packs:

1. ``die`` — Detect It Easy 4.0.0 CLI (``diec.exe``, MIT, ~31.4 MB)
2. ``yara_reversinglabs`` — ReversingLabs YARA rules (MIT, ~4 MB)
3. ``yara_signature_base`` — Neo23x0 ``signature-base`` YARA rules (DRL-1.1, ~14 MB)

All three install without administrator rights (falling back to
``%LocalAppData%\Malaz`` when Malaz resides in a read-only folder such as
``C:\Program Files\Malaz``). After the one-time user-triggered download, Malaz
continues operating 100% offline.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from .. import config
from .die_update import install_die
from .yara_engine import has_yara_feed_files, resolve_active_yara_feed_dir
from .yara_signature_base import update_signature_base_rules
from .yara_update import update_external_rules

PACK_ID_DIE = "die"
PACK_ID_YARA_RL = "yara_reversinglabs"
PACK_ID_YARA_SB = "yara_signature_base"

ALL_PACK_IDS: tuple[str, ...] = (
    PACK_ID_DIE,
    PACK_ID_YARA_RL,
    PACK_ID_YARA_SB,
)


@dataclass(frozen=True)
class OfflinePackInfo:
    """Pure filesystem status of one optional offline pack."""

    pack_id: str
    license_name: str
    approx_size_mb: float
    installed: bool
    install_path: str = ""


@dataclass
class OfflinePacksResult:
    """Structured outcome of :func:`install_offline_packs`."""

    succeeded: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)
    skipped_due_to_cancel: list[str] = field(default_factory=list)
    cancelled: bool = False
    lines: list[str] = field(default_factory=list)


def _die_installed_path() -> Path | None:
    from ..analysis.die import DieScanner

    scanner = DieScanner(enabled=True)
    return scanner.binary


def _yara_feed_installed_path(feed_name: str) -> Path | None:
    active = resolve_active_yara_feed_dir(feed_name)
    if has_yara_feed_files(active):
        return active
    fallback = config.YARA_EXTERNAL_DIR if feed_name == "external" else config.YARA_SIGNATURE_BASE_DIR
    if has_yara_feed_files(fallback):
        return fallback
    return None


def get_offline_packs_status() -> list[OfflinePackInfo]:
    """Inspect installation state of all 3 offline packs (filesystem only, fast)."""
    die_bin = _die_installed_path()
    rl_dir = _yara_feed_installed_path("external")
    sb_dir = _yara_feed_installed_path("signature_base")
    return [
        OfflinePackInfo(
            pack_id=PACK_ID_DIE,
            license_name="MIT",
            approx_size_mb=31.4,
            installed=die_bin is not None,
            install_path=str(die_bin) if die_bin is not None else "",
        ),
        OfflinePackInfo(
            pack_id=PACK_ID_YARA_RL,
            license_name="MIT",
            approx_size_mb=4.0,
            installed=rl_dir is not None,
            install_path=str(rl_dir) if rl_dir is not None else "",
        ),
        OfflinePackInfo(
            pack_id=PACK_ID_YARA_SB,
            license_name="DRL-1.1",
            approx_size_mb=14.0,
            installed=sb_dir is not None,
            install_path=str(sb_dir) if sb_dir is not None else "",
        ),
    ]


def install_offline_packs(
    selected_ids: Sequence[str],
    *,
    line_callback: Callable[[str], None] | None = None,
    progress_callback: Callable[[int, int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> OfflinePacksResult:
    """Install the requested offline packs sequentially with immediate cancel support.

    ``progress_callback`` receives ``(completed_steps, total_steps, current_pack_id)``.
    Partial successes are preserved: every pack uses atomic swaps so cancelling
    mid-download never leaves half-written files on disk.
    """
    ordered: list[str] = []
    seen: set[str] = set()
    for pid in selected_ids:
        if pid in ALL_PACK_IDS and pid not in seen:
            ordered.append(pid)
            seen.add(pid)

    outcome = OfflinePacksResult()
    total = len(ordered)

    def say(line: str) -> None:
        outcome.lines.append(line)
        if line_callback is not None:
            with suppress(Exception):
                line_callback(line)

    def report(done: int, pack_id: str) -> None:
        if progress_callback is not None:
            with suppress(Exception):
                progress_callback(done, total, pack_id)

    for idx, pack_id in enumerate(ordered):
        if cancel_event is not None and cancel_event.is_set():
            outcome.cancelled = True
            outcome.skipped_due_to_cancel.extend(ordered[idx:])
            break

        report(idx, pack_id)

        if pack_id == PACK_ID_DIE:
            die_res = install_die(line_callback=say, cancel_event=cancel_event)
            if die_res.cancelled:
                outcome.cancelled = True
                outcome.skipped_due_to_cancel.extend(ordered[idx:])
                break
            if die_res.ok:
                outcome.succeeded.append(pack_id)
            else:
                outcome.failed[pack_id] = die_res.error or "Unbekannter Fehler"

        elif pack_id == PACK_ID_YARA_RL:
            rl_res = update_external_rules(line_callback=say, cancel_event=cancel_event)
            if rl_res.cancelled:
                outcome.cancelled = True
                outcome.skipped_due_to_cancel.extend(ordered[idx:])
                break
            if rl_res.ok:
                outcome.succeeded.append(pack_id)
            else:
                outcome.failed[pack_id] = rl_res.error or "Unbekannter Fehler"

        elif pack_id == PACK_ID_YARA_SB:
            sb_res = update_signature_base_rules(
                line_callback=say, cancel_event=cancel_event
            )
            if sb_res.cancelled:
                outcome.cancelled = True
                outcome.skipped_due_to_cancel.extend(ordered[idx:])
                break
            if sb_res.ok:
                outcome.succeeded.append(pack_id)
            else:
                outcome.failed[pack_id] = sb_res.error or "Unbekannter Fehler"

        report(idx + 1, pack_id)

    return outcome
