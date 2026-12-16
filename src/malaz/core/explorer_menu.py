r"""Windows Explorer right-click context-menu management (HKCU, admin-free).

Layer 2 (100% Python standard library — zero PySide6/GUI/worker imports).

Registers or removes ``Mit Malaz prüfen`` (localized DE/EN/TR) exclusively under
``HKEY_CURRENT_USER`` using explicit ``REG_SZ`` values (never ``REG_EXPAND_SZ``):

* ``HKCU\Software\Classes\*\shell\MalazScan``
  - ``(Default)`` = localized label
  - ``Icon`` = ``<exe_path>,0`` (unquoted per Windows ``PathParseIconLocation``)
  - ``MultiSelectModel`` = ``Single`` (defense against multi-select fork storms)
  - ``command\(Default)`` = ``"<exe_path>" --quick-scan -- "%1"``
* ``HKCU\Software\Classes\Directory\shell\MalazScan``
  - ``(Default)`` = localized label
  - ``Icon`` = ``<exe_path>,0``
  - ``MultiSelectModel`` = ``Single``
  - ``command\(Default)`` = ``"<exe_path>" --quick-scan -- "%V"``

Explicitly does NOT register ``Directory\Background\shell`` or ``Drive\shell``.
"""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .. import config
from ..i18n import pick
from .toolpath import (
    has_reparse_point_in_ancestry,
    is_path_reparse_or_symlink,
    is_unc_or_device_path,
)

MENU_KEY_NAME = "MalazScan"
FILE_SHELL_SUBKEY = r"Software\Classes\*\shell\MalazScan"
DIR_SHELL_SUBKEY = r"Software\Classes\Directory\shell\MalazScan"
FILE_COMMAND_SUBKEY = FILE_SHELL_SUBKEY + r"\command"
DIR_COMMAND_SUBKEY = DIR_SHELL_SUBKEY + r"\command"

_DISALLOWED_EXE_CHARS = frozenset('"%,\r\n\x00')
_INVALID_VALUE_TYPE_SENTINEL = "\x00__MALAZ_NON_REG_SZ__"


class RegistryBackend(Protocol):
    """Abstract HKCU registry backend so tests never touch real host keys."""

    def is_supported(self) -> bool: ...

    def read_value(self, subkey: str, value_name: str = "") -> str | None: ...

    def write_sz(self, subkey: str, value_name: str, data: str) -> None: ...

    def delete_tree(self, subkey: str) -> None: ...


class InMemoryRegistryBackend:
    """In-memory HKCU stub for deterministic tests and non-Windows environments."""

    def __init__(self, *, supported: bool = True) -> None:
        self._supported = supported
        self.values: dict[tuple[str, str], str] = {}
        self.value_types: dict[tuple[str, str], str] = {}

    def is_supported(self) -> bool:
        return self._supported

    @staticmethod
    def _norm(subkey: str, value_name: str = "") -> tuple[str, str]:
        return (subkey.strip("\\").lower(), value_name.lower())

    def read_value(self, subkey: str, value_name: str = "") -> str | None:
        key = self._norm(subkey, value_name)
        if key not in self.values:
            return None
        if self.value_types.get(key, "REG_SZ") != "REG_SZ":
            return _INVALID_VALUE_TYPE_SENTINEL
        return self.values[key]

    def write_sz(self, subkey: str, value_name: str, data: str) -> None:
        if not self._supported:
            raise OSError("Windows-Registry auf diesem System nicht unterstützt")
        key = self._norm(subkey, value_name)
        self.values[key] = str(data)
        self.value_types[key] = "REG_SZ"

    def delete_tree(self, subkey: str) -> None:
        prefix = subkey.strip("\\").lower()
        to_delete = [
            k
            for k in self.values
            if k[0] == prefix or k[0].startswith(prefix + "\\")
        ]
        for k in to_delete:
            self.values.pop(k, None)
            self.value_types.pop(k, None)


class _WinRegBackend:
    """Production HKCU backend via stdlib ``winreg`` (Windows only)."""

    def is_supported(self) -> bool:
        return sys.platform == "win32"

    def read_value(self, subkey: str, value_name: str = "") -> str | None:
        if sys.platform != "win32":
            return None
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
                val, vtype = winreg.QueryValueEx(key, value_name)
                if vtype != winreg.REG_SZ or not isinstance(val, str):
                    return _INVALID_VALUE_TYPE_SENTINEL
                return val
        except FileNotFoundError:
            return None
        except OSError:
            return None

    def write_sz(self, subkey: str, value_name: str, data: str) -> None:
        if sys.platform != "win32":
            raise OSError("Windows-Registry nur unter Windows verfügbar")
        import winreg

        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE
        ) as key:
            # Explicit REG_SZ — never REG_EXPAND_SZ!
            winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, str(data))

    def delete_tree(self, subkey: str) -> None:
        if sys.platform != "win32":
            return
        import winreg

        def _delete_recursive(path: str) -> None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    path,
                    0,
                    winreg.KEY_READ | winreg.KEY_WRITE,
                ) as key:
                    subkeys: list[str] = []
                    idx = 0
                    while True:
                        try:
                            subkeys.append(winreg.EnumKey(key, idx))
                            idx += 1
                        except OSError:
                            break
                for child in subkeys:
                    _delete_recursive(f"{path}\\{child}")
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
            except FileNotFoundError:
                return

        _delete_recursive(subkey)


_active_backend: RegistryBackend | None = None


def set_registry_backend(backend: RegistryBackend | None) -> None:
    """Override the process-wide registry backend (``None`` restores default)."""
    global _active_backend
    _active_backend = backend


def get_registry_backend() -> RegistryBackend:
    """Return the active registry backend (production ``winreg`` by default)."""
    if _active_backend is not None:
        return _active_backend
    return _WinRegBackend()


@dataclass(frozen=True)
class ExplorerMenuStatus:
    """Current state of the Explorer right-click registration."""

    supported: bool
    registered: bool
    command_path: str | None = None
    stale_path: bool = False
    inconsistent: bool = False
    label: str | None = None


def localized_menu_label(lang: str | None = None) -> str:
    """Localized Windows Explorer context-menu entry text."""
    return pick("Mit Malaz prüfen", "Scan with Malaz", "Malaz ile tara", lang=lang)


def resolve_menu_executable() -> Path | None:
    """Return the ``Malaz.exe`` path suitable for Explorer registration, else ``None``.

    Detects both PyInstaller/cx_Freeze (``sys.frozen``) and Nuitka standalone
    (``__compiled__``). In a source checkout, falls back to a built
    ``dist/Malaz-Standalone/Malaz.exe`` (or ``dist/Malaz.exe``) and never
    registers a bare ``python.exe`` interpreter.
    """
    if getattr(sys, "frozen", False) or "__compiled__" in globals():
        exe = Path(sys.executable)
        return exe if exe.suffix.lower() == ".exe" and exe.is_file() else None
    candidates = (
        config.PROJECT_ROOT / "dist" / "Malaz-Standalone" / "Malaz.exe",
        config.PROJECT_ROOT / "dist" / "Malaz.exe",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _check_path_chars(raw_text: str) -> None:
    for ch in raw_text:
        if ch in _DISALLOWED_EXE_CHARS or ord(ch) < 32 or ord(ch) == 0x7F:
            raise ValueError(
                "Ungültiges Zeichen im Pfad zu Malaz.exe "
                "(Anführungszeichen, %, Komma oder Steuerzeichen sind unzulässig)."
            )


def _validate_exe_path(exe_path: Path | str) -> Path:
    """Strictly validate ``exe_path`` before writing into HKCU shell commands."""
    raw_input = "" if exe_path is None else str(exe_path)
    _check_path_chars(raw_input)
    raw = raw_input.strip()
    if not raw:
        raise ValueError("Kein Pfad zu Malaz.exe angegeben.")
    if is_unc_or_device_path(raw):
        raise ValueError("Netzwerk- oder Gerätepfade (UNC) sind für das Kontextmenü unzulässig.")

    path = Path(raw)
    if path.suffix.lower() != ".exe":
        raise ValueError("Kontextmenü-Ziel muss eine reguläre .exe-Datei sein.")
    if is_path_reparse_or_symlink(path) or has_reparse_point_in_ancestry(path):
        raise ValueError(
            "Symlinks oder Windows-Reparse-Points (Junctions) im Pfad zu Malaz.exe "
            "sind unzulässig."
        )
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"Malaz.exe wurde nicht gefunden: {path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Malaz.exe ist keine reguläre Datei.")

    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"Malaz.exe konnte nicht aufgelöst werden: {path}") from exc
    resolved_str = str(resolved)
    if is_unc_or_device_path(resolved_str):
        raise ValueError("Aufgelöster Pfad zu Malaz.exe ist ein UNC-/Gerätepfad.")
    _check_path_chars(resolved_str)
    if resolved.suffix.lower() != ".exe":
        raise ValueError("Aufgelöstes Kontextmenü-Ziel muss eine .exe-Datei sein.")
    if is_path_reparse_or_symlink(resolved) or has_reparse_point_in_ancestry(resolved):
        raise ValueError("Aufgelöster Pfad enthält einen Symlink oder Reparse-Point.")
    return resolved


def build_menu_entries(exe_path: Path | str) -> tuple[str, str, str]:
    """Return ``(icon_value, file_command, dir_command)`` for a validated ``Malaz.exe``."""
    validated = _validate_exe_path(exe_path)
    exe_str = str(validated)
    # Windows PathParseIconLocation expects unquoted "<path>,0".
    icon_value = f"{exe_str},0"
    # Hard "--" prevents option injection from filenames like "--cli" or "-weird".
    file_cmd = f'"{exe_str}" --quick-scan -- "%1"'
    dir_cmd = f'"{exe_str}" --quick-scan -- "%V"'
    return icon_value, file_cmd, dir_cmd


def _extract_command_exe(command: str | None) -> str | None:
    """Extract the leading executable path from a Windows shell command string."""
    if not command:
        return None
    text = command.strip()
    if not text:
        return None
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return text[1:end]
        return None
    return text.split(None, 1)[0]


def _command_matches_contract(command: str | None, placeholder: str) -> bool:
    if not command:
        return False
    exe = _extract_command_exe(command)
    if not exe:
        return False
    expected = f'"{exe}" --quick-scan -- "{placeholder}"'
    return command.strip() == expected


def get_explorer_menu_status(*, backend: RegistryBackend | None = None) -> ExplorerMenuStatus:
    """Inspect HKCU Explorer menu registration without modifying any keys."""
    be = backend or get_registry_backend()
    if not be.is_supported():
        return ExplorerMenuStatus(supported=False, registered=False)

    file_cmd = be.read_value(FILE_COMMAND_SUBKEY, "")
    dir_cmd = be.read_value(DIR_COMMAND_SUBKEY, "")
    file_label = be.read_value(FILE_SHELL_SUBKEY, "")
    dir_label = be.read_value(DIR_SHELL_SUBKEY, "")
    file_msm = be.read_value(FILE_SHELL_SUBKEY, "MultiSelectModel")
    dir_msm = be.read_value(DIR_SHELL_SUBKEY, "MultiSelectModel")
    file_icon = be.read_value(FILE_SHELL_SUBKEY, "Icon")
    dir_icon = be.read_value(DIR_SHELL_SUBKEY, "Icon")

    raw_values = (
        file_cmd,
        dir_cmd,
        file_label,
        dir_label,
        file_msm,
        dir_msm,
        file_icon,
        dir_icon,
    )
    has_wrong_type = any(v == _INVALID_VALUE_TYPE_SENTINEL for v in raw_values)
    if has_wrong_type:
        file_cmd = None if file_cmd == _INVALID_VALUE_TYPE_SENTINEL else file_cmd
        dir_cmd = None if dir_cmd == _INVALID_VALUE_TYPE_SENTINEL else dir_cmd
        file_label = None if file_label == _INVALID_VALUE_TYPE_SENTINEL else file_label
        dir_label = None if dir_label == _INVALID_VALUE_TYPE_SENTINEL else dir_label
        file_msm = None if file_msm == _INVALID_VALUE_TYPE_SENTINEL else file_msm
        dir_msm = None if dir_msm == _INVALID_VALUE_TYPE_SENTINEL else dir_msm
        file_icon = None if file_icon == _INVALID_VALUE_TYPE_SENTINEL else file_icon
        dir_icon = None if dir_icon == _INVALID_VALUE_TYPE_SENTINEL else dir_icon

    has_file = bool(file_cmd)
    has_dir = bool(dir_cmd)
    has_orphan = any((file_label, dir_label, file_msm, dir_msm, file_icon, dir_icon))
    if not has_file and not has_dir:
        return ExplorerMenuStatus(
            supported=True,
            registered=False,
            inconsistent=has_orphan or has_wrong_type,
            label=file_label or dir_label,
        )

    file_exe = _extract_command_exe(file_cmd)
    dir_exe = _extract_command_exe(dir_cmd)
    chosen_exe = file_exe or dir_exe

    inconsistent = has_wrong_type
    if has_file != has_dir:
        inconsistent = True
    else:
        if not file_exe or not dir_exe or os.path.normcase(file_exe) != os.path.normcase(dir_exe):
            inconsistent = True
        if not _command_matches_contract(file_cmd, "%1") or not _command_matches_contract(
            dir_cmd, "%V"
        ):
            inconsistent = True
        if file_msm != "Single" or dir_msm != "Single":
            inconsistent = True
        expected_icon = f"{chosen_exe},0" if chosen_exe else ""
        if file_icon != expected_icon or dir_icon != expected_icon:
            inconsistent = True
        if not file_label or not dir_label:
            inconsistent = True

    stale = True
    if chosen_exe:
        try:
            _validate_exe_path(chosen_exe)
            stale = False
        except ValueError:
            stale = True

    return ExplorerMenuStatus(
        supported=True,
        registered=has_file and has_dir,
        command_path=chosen_exe,
        stale_path=stale,
        inconsistent=inconsistent,
        label=file_label or dir_label,
    )


def register_explorer_menu(
    exe_path: Path | str | None = None,
    *,
    lang: str | None = None,
    backend: RegistryBackend | None = None,
) -> ExplorerMenuStatus:
    """Register ``Mit Malaz prüfen`` for files and folders under HKCU."""
    be = backend or get_registry_backend()
    if not be.is_supported():
        raise OSError("Windows-Explorer-Kontextmenü wird nur unter Windows unterstützt.")

    target = Path(exe_path) if exe_path is not None else resolve_menu_executable()
    if target is None:
        raise FileNotFoundError(
            "Malaz.exe wurde nicht gefunden (bitte zuerst die Standalone-Version "
            "Malaz.exe starten oder mit scripts/build_nuitka.bat bauen)."
        )

    icon_value, file_cmd, dir_cmd = build_menu_entries(target)
    label = localized_menu_label(lang=lang)

    be.write_sz(FILE_SHELL_SUBKEY, "", label)
    be.write_sz(FILE_SHELL_SUBKEY, "Icon", icon_value)
    be.write_sz(FILE_SHELL_SUBKEY, "MultiSelectModel", "Single")
    be.write_sz(FILE_COMMAND_SUBKEY, "", file_cmd)

    be.write_sz(DIR_SHELL_SUBKEY, "", label)
    be.write_sz(DIR_SHELL_SUBKEY, "Icon", icon_value)
    be.write_sz(DIR_SHELL_SUBKEY, "MultiSelectModel", "Single")
    be.write_sz(DIR_COMMAND_SUBKEY, "", dir_cmd)

    return get_explorer_menu_status(backend=be)


def unregister_explorer_menu(*, backend: RegistryBackend | None = None) -> ExplorerMenuStatus:
    """Remove Malaz Explorer right-click entries completely from HKCU."""
    be = backend or get_registry_backend()
    if not be.is_supported():
        return ExplorerMenuStatus(supported=False, registered=False)
    be.delete_tree(FILE_SHELL_SUBKEY)
    be.delete_tree(DIR_SHELL_SUBKEY)
    return get_explorer_menu_status(backend=be)


def refresh_explorer_menu_label(
    *,
    lang: str | None = None,
    backend: RegistryBackend | None = None,
) -> bool:
    """Update the localized context-menu label in both HKCU keys if registered."""
    be = backend or get_registry_backend()
    status = get_explorer_menu_status(backend=be)
    if not status.supported or not status.registered or status.inconsistent or status.stale_path:
        return False
    label = localized_menu_label(lang=lang)
    be.write_sz(FILE_SHELL_SUBKEY, "", label)
    be.write_sz(DIR_SHELL_SUBKEY, "", label)
    return True
