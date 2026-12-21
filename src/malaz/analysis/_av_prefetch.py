"""Shared fail-closed folder-prefetch cache helpers for AV scanners (Spec 031)."""

from __future__ import annotations

import os
import stat
import threading
from pathlib import Path

_WIN_REPARSE_ATTR = 0x400

# (st_size, st_mtime_ns, st_ino, st_ctime_ns)
FileFingerprint = tuple[int, int, int, int]


def norm_file_key(path: Path | str) -> str:
    """Return a canonical case-normalized path key for prefetch matching."""
    return os.path.normcase(os.path.realpath(str(path)))


def safe_file_fingerprint(path: Path) -> FileFingerprint | None:
    """Return a TOCTOU fingerprint for regular non-symlink/non-reparse files."""
    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode):
            return None
        if getattr(lst, "st_file_attributes", 0) & _WIN_REPARSE_ATTR:
            return None
        if not stat.S_ISREG(lst.st_mode):
            return None
        return (lst.st_size, lst.st_mtime_ns, lst.st_ino, lst.st_ctime_ns)
    except OSError:
        return None


def collect_eligible_files(
    directory: Path,
    files: list[Path],
    *,
    max_file_size: int = 0,
) -> dict[str, FileFingerprint]:
    """Return eligible regular files strictly confined inside ``directory``.

    When ``max_file_size > 0``, files with ``st_size >= max_file_size`` are
    excluded so scanners with size caps never yield false-clean prefetch hits.
    """
    root_real = norm_file_key(directory)
    eligible: dict[str, FileFingerprint] = {}
    for f in files:
        fp = safe_file_fingerprint(f)
        if fp is None:
            continue
        if max_file_size > 0 and fp[0] >= max_file_size:
            continue
        key = norm_file_key(f)
        if key == root_real or not key.startswith(root_real + os.sep):
            continue
        eligible[key] = fp
    return eligible


class PrefetchCache[T]:
    """Thread-safe TOCTOU-checked cache for batch AV scan verdicts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[FileFingerprint, T]] = {}

    def replace(self, entries: dict[str, tuple[FileFingerprint, T]]) -> None:
        with self._lock:
            self._entries = dict(entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def lookup(self, target: Path) -> T | None:
        fp = safe_file_fingerprint(target)
        if fp is None:
            return None
        key = norm_file_key(target)
        with self._lock:
            entry = self._entries.get(key)
        if entry is None:
            return None
        cached_fp, value = entry
        if cached_fp != fp:
            return None
        return value
