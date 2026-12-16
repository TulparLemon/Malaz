"""Tests for Paket C: hardened Detect It Easy 4.0.0 downloader & DieScanner verification."""

from __future__ import annotations

import hashlib
import io
import os
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

from malaz import config
from malaz.analysis import die as die_mod
from malaz.core import die_update


def _build_zip(entries: list[tuple[str, bytes, int, int]]) -> bytes:
    """Build an in-memory ZIP from ``(name, data, flag_bits, external_attr)`` tuples."""
    buf = io.BytesIO()
    flag_map: dict[str, int] = {}
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, flag_bits, external_attr in entries:
            info = zipfile.ZipInfo(name)
            info.external_attr = external_attr
            zf.writestr(info, data)
            if flag_bits:
                flag_map[name] = flag_bits
    raw = bytearray(buf.getvalue())
    # ZipFile.writestr resets flag_bits; patch Central Directory & Local File Header flags directly.
    if flag_map:
        import struct

        for name, bits in flag_map.items():
            nb = name.encode("utf-8")
            # Patch Central Directory header (PK, flags at offset +8)
            idx = 0
            while True:
                pos = raw.find(b"PK\x01\x02", idx)
                if pos == -1:
                    break
                nlen = struct.unpack_from("<H", raw, pos + 28)[0]
                if bytes(raw[pos + 46 : pos + 46 + nlen]) == nb:
                    cur = struct.unpack_from("<H", raw, pos + 8)[0]
                    struct.pack_into("<H", raw, pos + 8, cur | bits)
                idx = pos + 4
    return bytes(raw)


def _make_valid_die_zip(*, prefix: str = "") -> tuple[bytes, str, str]:
    diec_bytes = b"MZ\x90\x00fake-diec-4.0.0"
    entries = [
        (f"{prefix}diec.exe", diec_bytes, 0, 0),
        (f"{prefix}die.exe", b"MZ-gui-must-not-extract", 0, 0),
        (f"{prefix}diel.exe", b"MZ-lite-must-not-extract", 0, 0),
        (f"{prefix}die-update.exe", b"MZ-upd-must-not-extract", 0, 0),
        (f"{prefix}Qt5Core.dll", b"MZ-qt5core", 0, 0),
        (f"{prefix}LICENSE.txt", b"MIT License", 0, 0),
        (f"{prefix}db/PE/test.sg", b"init('packer', 'UPX');", 0, 0),
        (f"{prefix}db_custom/custom.sg", b"// custom", 0, 0),
        (f"{prefix}info/en.txt", b"info", 0, 0),
        (f"{prefix}platforms/qwindows.dll", b"MZ-gui-plugin", 0, 0),
    ]
    raw = _build_zip(entries)
    return raw, hashlib.sha256(raw).hexdigest(), hashlib.sha256(diec_bytes).hexdigest()


class _FakeResponse:
    def __init__(self, payload: bytes, final_url: str, *, chunk_pause: float = 0.0) -> None:
        self._stream = io.BytesIO(payload)
        self._url = final_url
        self._pause = chunk_pause
        self.headers = {"Content-Length": str(len(payload))}

    def geturl(self) -> str:
        return self._url

    def read(self, n: int = -1) -> bytes:
        if self._pause > 0:
            time.sleep(self._pause)
        return self._stream.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:
    def __init__(self, response: _FakeResponse) -> None:
        self._response = response

    def open(self, req, timeout=None):
        return self._response


def test_opener_has_no_forbidden_handlers() -> None:
    opener = die_update.build_die_opener()
    handler_types = tuple(type(h) for h in opener.handlers)
    assert urllib.request.HTTPSHandler in handler_types
    assert set(opener.handle_open.keys()) == {"https", "unknown"}
    assert urllib.request.HTTPHandler not in handler_types
    assert urllib.request.FTPHandler not in handler_types
    assert urllib.request.FileHandler not in handler_types
    assert urllib.request.DataHandler not in handler_types


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/horsicq/DIE-engine/releases/download/4.0.0/die_win64_4.0.0.zip",
        "file:///C:/Windows/win.ini",
        "ftp://github.com/die.zip",
        "https://evil.example.com/die.zip",
        "https://github.com:8443/horsicq/DIE-engine/releases/download/4.0.0/die.zip",
        "https://github.com:443@evil.com/die.zip",
        "https://user:pass@github.com/die.zip",
        "https://github.com/horsicq/../evil/die.zip",
        "https://github.com/horsicq/%2e%2e/evil/die.zip",
        "https://github.com/horsicq\\die.zip",
    ],
)
def test_validate_die_url_rejects_unsafe_targets(bad_url: str) -> None:
    with pytest.raises(ValueError):
        die_update.validate_die_url(bad_url)


def test_redirect_handler_enforces_allowlist_and_hop_limit() -> None:
    handler = die_update._AllowlistedRedirectHandler(max_hops=3)
    req = urllib.request.Request(config.DIE_RELEASE_URL)

    # Allowed relative and cross-host redirects up to 3 hops
    r1 = handler.redirect_request(
        req, None, 302, "Found", {}, "https://objects.githubusercontent.com/asset/1"
    )
    assert r1.full_url == "https://objects.githubusercontent.com/asset/1"
    r2 = handler.redirect_request(
        r1, None, 302, "Found", {}, "/asset/2"
    )
    assert r2.full_url == "https://objects.githubusercontent.com/asset/2"
    r3 = handler.redirect_request(
        r2, None, 302, "Found", {}, "https://release-assets.githubusercontent.com/asset/3"
    )
    assert r3.full_url == "https://release-assets.githubusercontent.com/asset/3"

    # 4th hop rejected
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(
            r3, None, 302, "Found", {}, "https://github.com/asset/4"
        )

    # Disallowed redirect host / port / userinfo rejected
    h2 = die_update._AllowlistedRedirectHandler(max_hops=3)
    with pytest.raises(ValueError):
        h2.redirect_request(req, None, 302, "Found", {}, "https://evil.com/die.zip")
    with pytest.raises(ValueError):
        h2.redirect_request(req, None, 302, "Found", {}, "https://github.com:8443/die.zip")
    with pytest.raises(ValueError):
        h2.redirect_request(req, None, 302, "Found", {}, "https://github.com:443@evil.com/die.zip")


@pytest.mark.parametrize("prefix", ["", "die_win64_4.0.0/"])
def test_install_die_happy_path_allowlist_and_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
) -> None:
    raw, zip_sha, diec_sha = _make_valid_die_zip(prefix=prefix)
    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DIE_USER_DIR", tmp_path / "tools" / "die")
    monkeypatch.setattr(config, "DIE_RELEASE_SHA256", zip_sha)
    monkeypatch.setattr(config, "DIE_DIEC_EXE_SHA256", diec_sha)

    res = die_update.install_die(opener=_FakeOpener(_FakeResponse(raw, config.DIE_RELEASE_URL)))
    assert res.ok is True
    assert res.cancelled is False
    target = config.DIE_USER_DIR
    assert (target / "diec.exe").is_file()
    assert (target / "Qt5Core.dll").is_file()
    assert (target / "LICENSE.txt").is_file()
    assert (target / "db" / "PE" / "test.sg").is_file()
    assert (target / "db_custom" / "custom.sg").is_file()
    assert (target / "info" / "en.txt").is_file()
    # GUI binaries and Qt GUI plugins must NEVER be extracted
    assert not (target / "die.exe").exists()
    assert not (target / "diel.exe").exists()
    assert not (target / "die-update.exe").exists()
    assert not (target / "platforms" / "qwindows.dll").exists()


def test_install_die_rejects_one_bit_sha256_mismatch_before_zip_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw, zip_sha, diec_sha = _make_valid_die_zip()
    bad_raw = bytearray(raw)
    bad_raw[-1] ^= 0x01  # 1-bit flip
    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DIE_USER_DIR", tmp_path / "tools" / "die")
    monkeypatch.setattr(config, "DIE_RELEASE_SHA256", zip_sha)
    monkeypatch.setattr(config, "DIE_DIEC_EXE_SHA256", diec_sha)

    zip_opened = False

    def _boom(*_a, **_kw):
        nonlocal zip_opened
        zip_opened = True
        raise AssertionError("ZipFile must never open on SHA-256 mismatch")

    monkeypatch.setattr(zipfile, "ZipFile", _boom)
    res = die_update.install_die(
        opener=_FakeOpener(_FakeResponse(bytes(bad_raw), config.DIE_RELEASE_URL))
    )
    assert res.ok is False
    assert "SHA-256" in res.error
    assert zip_opened is False


def test_install_die_cancel_and_wall_clock_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw, zip_sha, diec_sha = _make_valid_die_zip()
    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DIE_USER_DIR", tmp_path / "tools" / "die")
    monkeypatch.setattr(config, "DIE_RELEASE_SHA256", zip_sha)
    monkeypatch.setattr(config, "DIE_DIEC_EXE_SHA256", diec_sha)

    # Pre-set cancel event stops immediately
    cancel = threading.Event()
    cancel.set()
    res = die_update.install_die(
        cancel_event=cancel,
        opener=_FakeOpener(_FakeResponse(raw, config.DIE_RELEASE_URL)),
    )
    assert res.ok is False
    assert res.cancelled is True

    # Wall-clock timeout against Slowloris
    monkeypatch.setattr(die_update, "_STREAM_CHUNK_BYTES", 8)
    big_raw = raw + b"\x00" * 128
    monkeypatch.setattr(config, "DIE_RELEASE_SHA256", hashlib.sha256(big_raw).hexdigest())
    clock = [0.0]

    def _fake_monotonic() -> float:
        clock[0] += 5.0
        return clock[0]

    monkeypatch.setattr(die_update.time, "monotonic", _fake_monotonic)
    res_to = die_update.install_die(
        timeout_seconds=1.0,
        opener=_FakeOpener(_FakeResponse(big_raw, config.DIE_RELEASE_URL)),
    )
    assert res_to.ok is False
    assert "TimeoutError" in res_to.error


@pytest.mark.parametrize(
    "bad_entry",
    [
        ("../evil.dll", b"x", 0, 0),
        ("db/../../evil.dll", b"x", 0, 0),
        ("diec.exe:evil", b"x", 0, 0),
        ("diec.exe.", b"x", 0, 0),
        ("diec.exe ", b"x", 0, 0),
        ("db/a.sg", b"x", 0x1, 0),  # encrypted
        ("db/link", b"target", 0, 0o120777 << 16),  # symlink
    ],
)
def test_extract_rejects_malicious_zip_members(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_entry: tuple[str, bytes, int, int]
) -> None:
    diec_bytes = b"MZ-diec"
    raw = _build_zip([("diec.exe", diec_bytes, 0, 0), bad_entry])
    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DIE_USER_DIR", tmp_path / "tools" / "die")
    monkeypatch.setattr(config, "DIE_DIEC_EXE_SHA256", hashlib.sha256(diec_bytes).hexdigest())

    with pytest.raises(ValueError):
        die_update._extract_verified_die_zip(io.BytesIO(raw), config.DIE_USER_DIR)


def test_extract_rejects_case_collision_and_uncompressed_bomb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    diec_bytes = b"MZ-diec"
    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DIE_USER_DIR", tmp_path / "tools" / "die")
    monkeypatch.setattr(config, "DIE_DIEC_EXE_SHA256", hashlib.sha256(diec_bytes).hexdigest())

    raw_coll = _build_zip(
        [("diec.exe", diec_bytes, 0, 0), ("db/test.sg", b"a", 0, 0), ("db/TEST.sg", b"b", 0, 0)]
    )
    with pytest.raises(ValueError, match="Case-Kollision"):
        die_update._extract_verified_die_zip(io.BytesIO(raw_coll), config.DIE_USER_DIR)

    # Uncompressed size bomb
    monkeypatch.setattr(config, "DIE_RELEASE_MAX_UNCOMPRESSED_BYTES", 1024)
    raw_bomb = _build_zip([("diec.exe", diec_bytes, 0, 0), ("db/big.sg", b"A" * 4096, 0, 0)])
    with pytest.raises(ValueError, match="Größenlimit"):
        die_update._extract_verified_die_zip(io.BytesIO(raw_bomb), config.DIE_USER_DIR)


def test_replace_tree_retry_and_rollback_on_winerror32(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "die"
    target.mkdir()
    (target / "old.txt").write_text("old-version", encoding="utf-8")

    staged = tmp_path / ".die.staging-1"
    staged.mkdir()
    (staged / "new.txt").write_text("new-version", encoding="utf-8")

    attempts = [0]
    real_replace_tree = die_update.replace_tree

    def _flaky(s: Path, t: Path) -> None:
        attempts[0] += 1
        if attempts[0] < 3:
            err = PermissionError("sharing violation")
            err.winerror = 32  # type: ignore[attr-defined]
            raise err
        real_replace_tree(s, t)

    monkeypatch.setattr(die_update, "replace_tree", _flaky)
    monkeypatch.setattr(die_update, "_SWAP_RETRY_DELAY_SECONDS", 0.001)

    die_update._replace_tree_with_retry(staged, target)
    assert attempts[0] == 3
    assert (target / "new.txt").read_text(encoding="utf-8") == "new-version"

    # Permanent lock preserves old tree and raises clear PermissionError
    staged2 = tmp_path / ".die.staging-2"
    staged2.mkdir()
    (staged2 / "newer.txt").write_text("newer", encoding="utf-8")

    def _always_locked(_s: Path, _t: Path) -> None:
        err = PermissionError("still locked")
        err.winerror = 32  # type: ignore[attr-defined]
        raise err

    monkeypatch.setattr(die_update, "replace_tree", _always_locked)
    with pytest.raises(PermissionError, match="gesperrt"):
        die_update._replace_tree_with_retry(staged2, target)
    assert (target / "new.txt").read_text(encoding="utf-8") == "new-version"


def test_die_scanner_user_dir_pin_fail_closed_and_cache_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    die_dir = tmp_path / "tools" / "die"
    die_dir.mkdir(parents=True)
    user_diec = die_dir / "diec.exe"
    payload = b"MZ-verified-diec-payload"
    user_diec.write_bytes(payload)
    valid_pin = hashlib.sha256(payload).hexdigest()

    monkeypatch.setattr(config, "USER_DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DIE_USER_DIR", die_dir)
    monkeypatch.setattr(config, "DIE_CANDIDATES", ())
    monkeypatch.setattr(die_mod, "which_absolute", lambda _n: None)
    die_mod.clear_user_diec_cache()

    # Empty pin -> fail-closed skip!
    monkeypatch.setattr(config, "DIE_DIEC_EXE_SHA256", "")
    assert die_mod.DieScanner(enabled=True).binary is None

    # Valid pin -> located & cached
    monkeypatch.setattr(config, "DIE_DIEC_EXE_SHA256", valid_pin)
    scanner = die_mod.DieScanner(enabled=True)
    assert scanner.binary == user_diec

    # Passing cwd=DIE_USER_DIR to run_tool prevents DLL hijacking from scan folder
    captured_cwd: list[str | None] = []

    def _fake_run_tool(args, timeout=None, input=None, env=None, cwd=None):
        captured_cwd.append(str(cwd) if cwd is not None else None)
        return (0, b'{"detects":[{"filetype":"PE64","values":[{"type":"packer","name":"UPX"}]}]}', b"")

    monkeypatch.setattr(die_mod, "run_tool", _fake_run_tool)
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ-sample")
    res = scanner.scan_path(sample)
    assert res.scanned is True
    assert captured_cwd == [str(die_dir)]

    # Tampering the binary (size or mtime change) immediately invalidates the cache -> fail-closed!
    tampered = b"MZ-TAMPERED-DIEC-PAYLOAD-DIFFERENT-LEN"
    user_diec.write_bytes(tampered)
    os.utime(user_diec, (time.time() + 10, time.time() + 10))
    assert die_mod.DieScanner(enabled=True).binary is None
    res_tampered = scanner.scan_path(sample)
    assert res_tampered.scanned is False
    assert "fail-closed" in (res_tampered.skipped_reason or "")


def test_build_die_opener_rejects_non_https_schemes_fail_closed() -> None:
    opener = die_update.build_die_opener()
    for bad_url in (
        "http://127.0.0.1/die.zip",
        "ftp://github.com/die.zip",
        "file:///C:/Windows/win.ini",
        "data:text/plain,hello",
    ):
        with pytest.raises(urllib.error.URLError):
            opener.open(bad_url)
