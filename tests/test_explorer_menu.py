"""Tests for Paket A: Windows Explorer right-click menu management (HKCU, admin-free)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from malaz.core import explorer_menu


def _make_fake_exe(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"MZ\x90\x00fake-malaz-exe")
    return path


def test_register_status_and_unregister_contract(tmp_path: Path) -> None:
    exe = _make_fake_exe(tmp_path / "Malaz-Standalone" / "Malaz.exe")
    backend = explorer_menu.InMemoryRegistryBackend(supported=True)

    st0 = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st0.supported is True
    assert st0.registered is False
    assert st0.stale_path is False
    assert st0.inconsistent is False

    st = explorer_menu.register_explorer_menu(exe, lang="de", backend=backend)
    assert st.supported is True
    assert st.registered is True
    assert st.stale_path is False
    assert st.inconsistent is False
    assert st.label == "Mit Malaz prüfen"
    assert st.command_path == str(exe.resolve())

    # Verify exact registry keys, REG_SZ types, unquoted Icon, MultiSelectModel=Single, "--"
    file_sub = explorer_menu.FILE_SHELL_SUBKEY
    dir_sub = explorer_menu.DIR_SHELL_SUBKEY
    file_cmd_sub = explorer_menu.FILE_COMMAND_SUBKEY
    dir_cmd_sub = explorer_menu.DIR_COMMAND_SUBKEY

    assert backend.read_value(file_sub, "") == "Mit Malaz prüfen"
    assert backend.read_value(dir_sub, "") == "Mit Malaz prüfen"
    assert backend.read_value(file_sub, "Icon") == f"{exe.resolve()},0"
    assert backend.read_value(dir_sub, "Icon") == f"{exe.resolve()},0"
    assert not (backend.read_value(file_sub, "Icon") or "").startswith('"')
    assert backend.read_value(file_sub, "MultiSelectModel") == "Single"
    assert backend.read_value(dir_sub, "MultiSelectModel") == "Single"
    assert backend.read_value(file_cmd_sub, "") == f'"{exe.resolve()}" --quick-scan -- "%1"'
    assert backend.read_value(dir_cmd_sub, "") == f'"{exe.resolve()}" --quick-scan -- "%V"'
    assert all(vtype == "REG_SZ" for vtype in backend.value_types.values())

    # Unregister removes everything cleanly
    st_off = explorer_menu.unregister_explorer_menu(backend=backend)
    assert st_off.registered is False
    assert backend.values == {}


def test_language_refresh_updates_both_keys(tmp_path: Path) -> None:
    exe = _make_fake_exe(tmp_path / "Malaz.exe")
    backend = explorer_menu.InMemoryRegistryBackend(supported=True)
    explorer_menu.register_explorer_menu(exe, lang="de", backend=backend)

    assert explorer_menu.refresh_explorer_menu_label(lang="en", backend=backend) is True
    assert backend.read_value(explorer_menu.FILE_SHELL_SUBKEY, "") == "Scan with Malaz"
    assert backend.read_value(explorer_menu.DIR_SHELL_SUBKEY, "") == "Scan with Malaz"

    assert explorer_menu.refresh_explorer_menu_label(lang="tr", backend=backend) is True
    assert backend.read_value(explorer_menu.FILE_SHELL_SUBKEY, "") == "Malaz ile tara"
    assert backend.read_value(explorer_menu.DIR_SHELL_SUBKEY, "") == "Malaz ile tara"

    # When not registered, refresh returns False without writing keys
    explorer_menu.unregister_explorer_menu(backend=backend)
    assert explorer_menu.refresh_explorer_menu_label(lang="en", backend=backend) is False
    assert backend.values == {}


def test_stale_path_and_inconsistent_detection(tmp_path: Path) -> None:
    exe = _make_fake_exe(tmp_path / "Malaz.exe")
    backend = explorer_menu.InMemoryRegistryBackend(supported=True)
    explorer_menu.register_explorer_menu(exe, lang="de", backend=backend)

    # Deleting Malaz.exe simulates moved USB stick -> stale_path=True
    exe.unlink()
    st_stale = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st_stale.registered is True
    assert st_stale.stale_path is True

    # Half-registered (only file key present) -> inconsistent=True
    exe2 = _make_fake_exe(tmp_path / "Malaz2.exe")
    explorer_menu.register_explorer_menu(exe2, lang="de", backend=backend)
    backend.delete_tree(explorer_menu.DIR_SHELL_SUBKEY)
    st_half = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st_half.registered is False
    assert st_half.inconsistent is True

    # Missing MultiSelectModel or missing "--" -> inconsistent=True
    explorer_menu.register_explorer_menu(exe2, lang="de", backend=backend)
    backend.write_sz(explorer_menu.FILE_SHELL_SUBKEY, "MultiSelectModel", "Player")
    assert explorer_menu.get_explorer_menu_status(backend=backend).inconsistent is True

    explorer_menu.register_explorer_menu(exe2, lang="de", backend=backend)
    backend.write_sz(explorer_menu.FILE_COMMAND_SUBKEY, "", f'"{exe2.resolve()}" "%1"')
    assert explorer_menu.get_explorer_menu_status(backend=backend).inconsistent is True


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        r"\\evil-server\share\Malaz.exe",
        "//evil-server/share/Malaz.exe",
        r"\\?\C:\Malaz\Malaz.exe",
        r'C:\bad"dir\Malaz.exe',
        r"C:\bad%TEMP%\Malaz.exe",
        r"C:\bad,dir\Malaz.exe",
        "C:\\bad\ndir\\Malaz.exe",
        "C:\\bad\rdir\\Malaz.exe",
        "C:\\bad\x00dir\\Malaz.exe",
        r"C:\Malaz\not_an_exe.bat",
    ],
)
def test_validate_exe_path_rejects_unsafe_paths(bad_path: str) -> None:
    with pytest.raises(ValueError):
        explorer_menu._validate_exe_path(bad_path)


def test_validate_exe_path_rejects_reparse_point_and_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = _make_fake_exe(tmp_path / "sub" / "Malaz.exe")
    # Simulate reparse point on exe directly
    monkeypatch.setattr(
        explorer_menu,
        "is_path_reparse_or_symlink",
        lambda p: os.path.normcase(str(p)) == os.path.normcase(str(exe)),
    )
    with pytest.raises(ValueError, match=r"Reparse-Point|Symlink"):
        explorer_menu._validate_exe_path(exe)

    # Simulate reparse point on parent directory
    monkeypatch.setattr(explorer_menu, "is_path_reparse_or_symlink", lambda _p: False)
    monkeypatch.setattr(explorer_menu, "has_reparse_point_in_ancestry", lambda _p: True)
    with pytest.raises(ValueError, match=r"Reparse-Point|Symlink"):
        explorer_menu._validate_exe_path(exe)


def test_unsupported_backend_degrades_gracefully(tmp_path: Path) -> None:
    exe = _make_fake_exe(tmp_path / "Malaz.exe")
    backend = explorer_menu.InMemoryRegistryBackend(supported=False)
    st = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st.supported is False
    assert st.registered is False
    with pytest.raises(OSError):
        explorer_menu.register_explorer_menu(exe, backend=backend)


def test_resolve_menu_executable_never_returns_python_exe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(explorer_menu.config, "PROJECT_ROOT", tmp_path)
    assert explorer_menu.resolve_menu_executable() is None

    built = _make_fake_exe(tmp_path / "dist" / "Malaz-Standalone" / "Malaz.exe")
    assert explorer_menu.resolve_menu_executable() == built


def test_validate_exe_path_rejects_trailing_control_chars(tmp_path: Path) -> None:
    exe = _make_fake_exe(tmp_path / "Malaz.exe")
    for suffix in ("\r\n", "\n", "\r", "\t", "\x00"):
        with pytest.raises(ValueError):
            explorer_menu._validate_exe_path(str(exe) + suffix)


def test_orphan_shell_key_without_command_is_reported_inconsistent() -> None:
    backend = explorer_menu.InMemoryRegistryBackend(supported=True)
    backend.write_sz(explorer_menu.FILE_SHELL_SUBKEY, "", "Mit Malaz prüfen")
    st = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st.supported is True
    assert st.registered is False
    assert st.inconsistent is True


def test_non_reg_sz_values_are_flagged_inconsistent(tmp_path: Path) -> None:
    exe = _make_fake_exe(tmp_path / "Malaz.exe")
    backend = explorer_menu.InMemoryRegistryBackend(supported=True)
    explorer_menu.register_explorer_menu(exe, lang="de", backend=backend)

    # Tamper only file command to REG_EXPAND_SZ -> registered=False, inconsistent=True
    cmd_key = backend._norm(explorer_menu.FILE_COMMAND_SUBKEY, "")
    backend.value_types[cmd_key] = "REG_EXPAND_SZ"
    st_cmd = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st_cmd.registered is False
    assert st_cmd.inconsistent is True

    # Tamper ALL entries to REG_EXPAND_SZ -> still inconsistent=True, never clean/unregistered
    for key in list(backend.value_types):
        backend.value_types[key] = "REG_EXPAND_SZ"
    st_all = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st_all.registered is False
    assert st_all.inconsistent is True
    assert st_all.label is None
    assert st_all.command_path is None


def test_winreg_backend_rejects_reg_expand_sz(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows-only winreg test")
    import winreg

    class _FakeKey:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(winreg, "OpenKey", lambda *_a, **_kw: _FakeKey())

    # REG_SZ accepted cleanly
    monkeypatch.setattr(winreg, "QueryValueEx", lambda _k, _v: ("Mit Malaz prüfen", winreg.REG_SZ))
    be = explorer_menu._WinRegBackend()
    assert be.read_value(explorer_menu.FILE_SHELL_SUBKEY, "") == "Mit Malaz prüfen"

    # REG_EXPAND_SZ rejected as invalid type sentinel (treated as inconsistent)
    monkeypatch.setattr(
        winreg, "QueryValueEx", lambda _k, _v: (r'"%TEMP%\evil.exe" "%1"', winreg.REG_EXPAND_SZ)
    )
    assert (
        be.read_value(explorer_menu.FILE_COMMAND_SUBKEY, "")
        == explorer_menu._INVALID_VALUE_TYPE_SENTINEL
    )


def test_refresh_label_skips_inconsistent_and_stale_entries(tmp_path: Path) -> None:
    exe = _make_fake_exe(tmp_path / "Malaz.exe")
    backend = explorer_menu.InMemoryRegistryBackend(supported=True)
    explorer_menu.register_explorer_menu(exe, lang="de", backend=backend)

    # Tamper (Default) label to REG_EXPAND_SZ -> refresh MUST NOT overwrite or clear inconsistency
    label_key = backend._norm(explorer_menu.FILE_SHELL_SUBKEY, "")
    backend.value_types[label_key] = "REG_EXPAND_SZ"
    assert explorer_menu.refresh_explorer_menu_label(lang="en", backend=backend) is False
    st_tampered = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st_tampered.inconsistent is True
    assert backend.value_types[label_key] == "REG_EXPAND_SZ"

    # Restore clean entry, then delete dir label -> missing label is inconsistent & refresh refuses
    explorer_menu.register_explorer_menu(exe, lang="de", backend=backend)
    dir_label_key = backend._norm(explorer_menu.DIR_SHELL_SUBKEY, "")
    backend.values.pop(dir_label_key, None)
    st_missing_lbl = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st_missing_lbl.inconsistent is True
    assert explorer_menu.refresh_explorer_menu_label(lang="en", backend=backend) is False

    # Restore clean entry, then move/delete Malaz.exe -> stale_path=True & refresh refuses
    explorer_menu.register_explorer_menu(exe, lang="de", backend=backend)
    exe.unlink()
    st_stale = explorer_menu.get_explorer_menu_status(backend=backend)
    assert st_stale.stale_path is True
    assert explorer_menu.refresh_explorer_menu_label(lang="en", backend=backend) is False


def test_winreg_backend_rejects_reg_dword(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows-only winreg test")
    import winreg

    class _FakeKey:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(winreg, "OpenKey", lambda *_a, **_kw: _FakeKey())
    monkeypatch.setattr(winreg, "QueryValueEx", lambda _k, _v: (42, winreg.REG_DWORD))
    be = explorer_menu._WinRegBackend()
    assert (
        be.read_value(explorer_menu.FILE_COMMAND_SUBKEY, "")
        == explorer_menu._INVALID_VALUE_TYPE_SENTINEL
    )
