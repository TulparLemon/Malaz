"""Unit tests for Spec 031: fail-closed batch AV folder prefetch (PERF-001)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from malaz.analysis import clamav, windows_av
from malaz.evaluation import _scan_dir


def _make_files(tmp_path: Path, names: tuple[str, ...]) -> list[Path]:
    d = tmp_path / "samples"
    d.mkdir()
    out = []
    for n in names:
        p = d / n
        p.write_bytes(b"hello-" + n.encode())
        out.append(p)
    return out


def test_defender_prefetch_clean_all_cached(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt", "b.txt"))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    sc.disable_remediation = True

    calls = []

    def fake_run_tool(args, timeout=None):
        calls.append(args)
        return (0, f"Scanning {d} found no threats.\n".encode(), b"")

    monkeypatch.setattr(windows_av, "run_tool", fake_run_tool)
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)

    assert sc.prefetch_directory(d, files) == 2
    assert len(calls) == 1
    assert "-DisableRemediation" in calls[0]

    for f in files:
        r = sc.scan_path(f)
        assert r.scanned is True and r.threat_found is False
    # Zero per-file subprocess calls!
    assert len(calls) == 1


def test_defender_prefetch_threats_parsed_and_remaining_clean(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("bad.exe", "doc.docx", "clean.txt"))
    d = tmp_path / "samples"
    bad, doc, clean = files
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    sc.disable_remediation = True

    out = (
        f"Scanning {d} found 2 threats.\n"
        "Threat                  : Trojan:Win32/TestA\n"
        f"    file                : {bad}\n"
        "Threat                  : Exploit:Office/TestB\n"
        f"    file                : {doc}->(Ole Stream)\n"
    )
    monkeypatch.setattr(windows_av, "run_tool", lambda args, timeout=None: (2, out.encode(), b""))
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)

    assert sc.prefetch_directory(d, files) == 3
    assert sc.scan_path(bad).threat_found is True
    assert "Trojan:Win32/TestA" in sc.scan_path(bad).detail
    assert sc.scan_path(doc).threat_found is True
    assert sc.scan_path(clean).clean is True


def test_defender_prefetch_fail_closed_when_threat_count_mismatch(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("bad.exe", "maybe_bad.exe"))
    d = tmp_path / "samples"
    bad, maybe = files
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    sc.disable_remediation = True

    # Claims 2 threats, only 1 parseable -> MUST NOT cache maybe_bad as clean!
    out = (
        f"Scanning {d} found 2 threats.\n"
        "Threat                  : Trojan:Win32/TestA\n"
        f"    file                : {bad}\n"
    )
    calls = []

    def fake_run_tool(args, timeout=None):
        calls.append(args)
        if args[args.index("-File") + 1] == str(d.resolve()):
            return (2, out.encode(), b"")
        return (2, f"Scanning {maybe} found 1 threats.\n".encode(), b"")

    monkeypatch.setattr(windows_av, "run_tool", fake_run_tool)
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)

    assert sc.prefetch_directory(d, files) == 1
    assert sc.scan_path(bad).threat_found is True
    assert len(calls) == 1
    # Unverified file must fall back to per-file scan!
    assert sc.scan_path(maybe).threat_found is True
    assert len(calls) == 2


def test_defender_prefetch_discards_on_truncation_timeout_or_skip(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")

    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (0, b"found no threats", b"")
    )
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: True)
    assert sc.prefetch_directory(d, files) == 0

    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (0, b"Scan was skipped", b"")
    )
    assert sc.prefetch_directory(d, files) == 0

    def boom(args, timeout=None):
        raise subprocess.TimeoutExpired(args, timeout)

    monkeypatch.setattr(windows_av, "run_tool", boom)
    assert sc.prefetch_directory(d, files) == 0


def test_defender_prefetch_toctou_invalidates_changed_file(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    calls = []

    def fake_run_tool(args, timeout=None):
        calls.append(args)
        if len(calls) == 1:
            return (0, f"Scanning {d} found no threats.\n".encode(), b"")
        return (2, b"found 1 threats", b"")

    monkeypatch.setattr(windows_av, "run_tool", fake_run_tool)
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)

    assert sc.prefetch_directory(d, files) == 1
    files[0].write_bytes(b"MODIFIED-PAYLOAD-DIFFERENT-SIZE")
    r = sc.scan_path(files[0])
    assert r.threat_found is True
    assert len(calls) == 2


def test_clamav_prefetch_exact_lines_and_size_guard(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("ok.txt", "bad.exe", "missing.txt", "big.bin"))
    d = tmp_path / "samples"
    ok_f, bad_f, missing_f, big_f = files
    big_f.write_bytes(b"X" * 2048)

    sc = clamav.ClamAVScanner(enabled=False)
    sc.enabled = True
    sc.binary = Path("C:/Fake/clamdscan.exe")
    sc._clamd_conf_used = None
    monkeypatch.setattr(sc, "_daemon_size_limit", lambda: 1024)

    out = f"{ok_f}: OK\n{bad_f}: Eicar-Test-Signature FOUND\n{big_f}: OK\n"
    monkeypatch.setattr(clamav, "run_tool", lambda args, timeout=None: (1, out.encode(), b""))
    monkeypatch.setattr(clamav, "tool_output_truncated", lambda _p: False)

    assert sc.prefetch_directory(d, files) == 2
    assert sc.scan_path(ok_f).clean is True
    r_bad = sc.scan_path(bad_f)
    assert r_bad.threat_found is True and r_bad.threat_name == "Eicar-Test-Signature"
    # oversized file MUST NOT be cached as OK!
    assert sc._lookup_prefetch(big_f) is None
    # file missing from output MUST NOT be cached as OK!
    assert sc._lookup_prefetch(missing_f) is None


def test_clamav_prefetch_discards_on_truncation_or_daemon_loss(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = clamav.ClamAVScanner(enabled=False)
    sc.enabled = True
    sc.binary = Path("C:/Fake/clamdscan.exe")
    monkeypatch.setattr(sc, "_daemon_size_limit", lambda: 0)

    out = f"{files[0]}: OK\n"
    monkeypatch.setattr(clamav, "run_tool", lambda args, timeout=None: (0, out.encode(), b""))
    monkeypatch.setattr(clamav, "tool_output_truncated", lambda _p: True)
    assert sc.prefetch_directory(d, files) == 0

    monkeypatch.setattr(clamav, "tool_output_truncated", lambda _p: False)
    monkeypatch.setattr(
        clamav,
        "run_tool",
        lambda args, timeout=None: (2, b"ERROR: Could not connect to clamd", b""),
    )
    assert sc.prefetch_directory(d, files) == 0


def test_evaluation_scan_dir_calls_prefetch_and_clears(tmp_path):
    _make_files(tmp_path, ("a.txt", "b.txt"))
    d = tmp_path / "samples"
    events = []

    class FakeDispatcher:
        def prefetch_av(self, directory, fls):
            events.append(("prefetch", directory, len(fls)))

        def scan_path(self, path):
            events.append(("scan", path.name))
            return path.name

        def clear_av_prefetch(self):
            events.append(("clear",))

    res, truncated = _scan_dir(FakeDispatcher(), d)
    assert truncated is False
    assert res == ["a.txt", "b.txt"]
    assert events[0] == ("prefetch", d, 2)
    assert events[-1] == ("clear",)
