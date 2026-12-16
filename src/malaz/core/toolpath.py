"""PATH lookup that never resolves through the current directory.

``shutil.which`` honours every ``PATH`` entry — including empty entries (POSIX:
current directory) and relative ones such as ``.``. Measured on Windows: a
planted ``diec.exe`` in the scan directory was resolved as ``.\\diec.EXE``, and
the analysis run then executes a file that arrived with the sample. SEC-010
closed this for 7-Zip; the other tool lookups (DIE, ClamAV, capa, PowerShell,
external scanner) had the same hole.

Only ABSOLUTE ``PATH`` entries are passed through, and a non-absolute result is
rejected as well — on Windows the loader additionally resolves a bare name
against the current directory.
"""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path


def which_absolute(name: str) -> Path | None:
    """Return the absolute path of ``name`` on ``PATH``, else ``None``.

    Never returns a relative path and never searches the current directory.
    """
    entries = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        # Windows PATH entries are sometimes stored quoted; strip that first
        # so a legitimate absolute directory is not discarded as "relative".
        entry = entry.strip().strip('"')
        # Some launchers leave %VAR% references unexpanded in PATH; without
        # this they look relative and the directory would be dropped.
        entry = os.path.expandvars(entry)
        if entry and Path(entry).is_absolute():
            entries.append(entry)
    if not entries:
        return None
    found = shutil.which(name, path=os.pathsep.join(entries))
    if not found:
        return None
    candidate = Path(found)
    return candidate if candidate.is_absolute() else None


def is_unc_or_device_path(raw: str | Path) -> bool:
    r"""True for UNC shares (\server\share) or Windows device paths (\\?\, \\.\)."""
    s = str(raw or "").strip()
    return s.startswith(("\\\\", "//", "\\/", "/\\"))


# Windows reparse tags representing filesystem redirections only (symlinks &
# NTFS junctions/mount points). Storage/sync reparse points such as OneDrive
# Files On-Demand (IO_REPARSE_TAG_CLOUD*) are excluded so scanned user folders
# work normally.
_IO_REPARSE_TAG_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
_IO_REPARSE_TAG_SYMLINK = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)
_SYMLINK_OR_JUNCTION_TAGS = frozenset({_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK})


def is_path_reparse_or_symlink(path: Path) -> bool:
    """True when ``path`` is a symlink or a Windows reparse point (junction/symlink)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)


def is_symlink_or_junction(path: Path) -> bool:
    """True when ``path`` is a symlink or a Windows NTFS junction/mount point.

    Unlike :func:`is_path_reparse_or_symlink`, non-redirection Windows reparse
    points such as OneDrive Files On-Demand cloud placeholders
    (``IO_REPARSE_TAG_CLOUD*``) return ``False`` so scanned user folders are
    not silently skipped.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return bool(reparse_tag and reparse_tag in _SYMLINK_OR_JUNCTION_TAGS)


def has_reparse_point_in_ancestry(path: Path, *, stop_at: Path | None = None) -> bool:
    """True if ``path`` or any existing ancestor (up to ``stop_at``) is a symlink/reparse point."""
    cur = Path(os.path.abspath(str(path)))
    stop_norm = os.path.normcase(os.path.abspath(str(stop_at))) if stop_at is not None else None
    while True:
        if is_path_reparse_or_symlink(cur):
            return True
        if stop_norm is not None and os.path.normcase(str(cur)) == stop_norm:
            return False
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent
