"""Unit tests for Spec 031: fail-closed batch AV folder prefetch (PERF-001)."""

from __future__ import annotations

import contextlib
import os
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
    monkeypatch.setattr(sc, "_daemon_size_limit", lambda: 1024 * 1024)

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


def test_defender_prefetch_containerfile_plus_file_does_not_mask_unparsed_threat(
    tmp_path, monkeypatch
):
    files = _make_files(tmp_path, ("archive.zip", "other.exe"))
    d = tmp_path / "samples"
    arc, other = files
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    sc.disable_remediation = True

    # 1 threat block with both containerfile: and file:, while summary says 2 threats!
    out = (
        f"Scanning {d} found 2 threats.\n"
        "Threat                  : Trojan:Win32/ZipDrop\n"
        f"    containerfile       : {arc}\n"
        f"    file                : {arc}->inner.exe\n"
    )
    monkeypatch.setattr(windows_av, "run_tool", lambda args, timeout=None: (2, out.encode(), b""))
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)

    assert sc.prefetch_directory(d, files) == 1
    assert sc.scan_path(arc).threat_found is True
    # other.exe MUST NOT be cached as clean!
    assert sc._lookup_prefetch(other) is None


def test_defender_prefetch_unresolved_path_and_arrow_filename(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("arrow.txt", "clean.txt"))
    d = tmp_path / "samples"
    arrow_f, clean_f = files
    # 1) Literal '->' path in eligible (POSIX) resolves full path before splitting
    lit = "/tmp/dir/a->b.txt"
    lit_key = windows_av.norm_file_key(lit)
    assert windows_av._resolve_mpcmdrun_path(lit, {lit_key: (1, 1, 1, 1)}) == lit_key
    # Nested container path falls back to outer eligible path
    arc_key = windows_av.norm_file_key(str(arrow_f))
    assert (
        windows_av._resolve_mpcmdrun_path(f"{arrow_f}->inner.exe", {arc_key: (1, 1, 1, 1)})
        == arc_key
    )
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    sc.disable_remediation = True
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)

    # 2) Unresolved path outside eligible -> MUST NOT cache clean_f as clean!
    out_unres = (
        f"Scanning {d} found 1 threats.\n"
        "Threat                  : Trojan:Win32/Outside\n"
        "    file                : C:\\Elsewhere\\mystery.exe\n"
    )
    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (2, out_unres.encode(), b"")
    )
    assert sc.prefetch_directory(d, files) == 0
    assert sc._lookup_prefetch(clean_f) is None


def test_defender_prefetch_rc2_with_found_zero_threats_caches_nothing(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt", "b.txt"))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (2, b"found 0 threats", b"")
    )
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    assert sc.prefetch_directory(d, files) == 0


def test_defender_prefetch_toctou_same_size_changed_mtime(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (0, b"found no threats", b"")
    )
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    assert sc.prefetch_directory(d, files) == 1
    st = files[0].stat()
    os.utime(files[0], ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
    assert sc._lookup_prefetch(files[0]) is None


def test_clamscan_prefetch_enforces_max_filesize_limit(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("small.txt", "exact.bin"))
    d = tmp_path / "samples"
    small_f, exact_f = files
    exact_f.write_bytes(b"Z" * 1024)

    monkeypatch.setattr(clamav.config, "MB", 1024)
    monkeypatch.setattr(clamav.config, "CLAMAV_DAEMON_MAX_FILE_SIZE", 1024)
    monkeypatch.setattr(clamav.config, "CLAMAV_SCAN_MAX_SIZE", 2048)

    sc = clamav.ClamAVScanner(enabled=False)
    sc.enabled = True
    sc.binary = Path("C:/Fake/clamscan.exe")
    out = f"{small_f}: OK\n{exact_f}: OK\n"
    monkeypatch.setattr(clamav, "run_tool", lambda args, timeout=None: (0, out.encode(), b""))
    monkeypatch.setattr(clamav, "tool_output_truncated", lambda _p: False)

    # exact_f has size == limit (1024) -> strictly excluded!
    assert sc.prefetch_directory(d, files) == 1
    assert sc.scan_path(small_f).clean is True
    assert sc._lookup_prefetch(exact_f) is None


def test_clamav_prefetch_discards_on_db_load_failure(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = clamav.ClamAVScanner(enabled=False)
    sc.enabled = True
    sc.binary = Path("C:/Fake/clamscan.exe")
    monkeypatch.setattr(
        clamav,
        "run_tool",
        lambda args, timeout=None: (
            0,
            f"{files[0]}: OK\n".encode(),
            b"LibClamAV Error: problem parsing database",
        ),
    )
    monkeypatch.setattr(clamav, "tool_output_truncated", lambda _p: False)
    assert sc.prefetch_directory(d, files) == 0


def test_prefetch_confinement_rejects_outside_file(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("inside.txt",))
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside")
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (0, b"found no threats", b"")
    )
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    assert sc.prefetch_directory(d, [*files, outside]) == 1
    assert sc._lookup_prefetch(outside) is None


def test_evaluation_scan_dir_clears_prefetch_even_when_prefetch_raises(tmp_path):
    _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    cleared = []

    class BoomDispatcher:
        def prefetch_av(self, directory, fls):
            raise RuntimeError("boom")

        def scan_path(self, path):
            return path.name

        def clear_av_prefetch(self):
            cleared.append(True)

    with contextlib.suppress(RuntimeError):
        _scan_dir(BoomDispatcher(), d)
    assert cleared == [True]


def test_defender_prefetch_folder_name_spoof_cannot_mask_threat(tmp_path, monkeypatch):
    spoof_dir = tmp_path / "found 1 threats"
    spoof_dir.mkdir()
    bad = spoof_dir / "bad.exe"
    other = spoof_dir / "other.exe"
    bad.write_bytes(b"bad")
    other.write_bytes(b"other")
    files = [bad, other]

    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    sc.disable_remediation = True

    # Folder name echoes 'found 1 threats', real summary says 2 threats, only 1 block parsed!
    out = (
        f"Scanning {spoof_dir} found 2 threats.\n"
        "Threat                  : Trojan:Win32/Real\n"
        f"    file                : {bad}\n"
    )
    monkeypatch.setattr(windows_av, "run_tool", lambda args, timeout=None: (2, out.encode(), b""))
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)

    assert sc.prefetch_directory(spoof_dir, files) == 1
    assert sc.scan_path(bad).threat_found is True
    assert sc._lookup_prefetch(other) is None


def test_defender_prefetch_failure_clears_stale_cache(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (0, b"found no threats", b"")
    )
    assert sc.prefetch_directory(d, files) == 1
    assert sc._lookup_prefetch(files[0]) is not None
    # Follow-up failure must clear previous cache entry!
    monkeypatch.setattr(
        windows_av, "run_tool", lambda args, timeout=None: (0, b"Scan was skipped", b"")
    )
    assert sc.prefetch_directory(d, files) == 0
    assert sc._lookup_prefetch(files[0]) is None


def test_clamav_prefetch_rejects_newline_filename_and_zero_daemon_limit(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = clamav.ClamAVScanner(enabled=False)
    sc.enabled = True
    sc.binary = Path("C:/Fake/clamdscan.exe")
    # Zero/unknown daemon limit -> fail-closed skip
    monkeypatch.setattr(sc, "_daemon_size_limit", lambda: 0)
    assert sc.prefetch_directory(d, files) == 0
    # Valid limit, but newline path injection in files -> fail-closed skip
    monkeypatch.setattr(sc, "_daemon_size_limit", lambda: 1024 * 1024)
    assert sc.prefetch_directory(d, [Path(f"{d}/evil\n{files[0]}: OK")]) == 0


def test_clamav_prefetch_existing_test_uses_nonzero_limit(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("ok.txt",))
    d = tmp_path / "samples"
    sc = clamav.ClamAVScanner(enabled=False)
    sc.enabled = True
    sc.binary = Path("C:/Fake/clamdscan.exe")
    monkeypatch.setattr(sc, "_daemon_size_limit", lambda: 1024 * 1024)
    monkeypatch.setattr(
        clamav, "run_tool", lambda args, timeout=None: (0, f"{files[0]}: OK\n".encode(), b"")
    )
    monkeypatch.setattr(clamav, "tool_output_truncated", lambda _p: False)
    assert sc.prefetch_directory(d, files) == 1


def test_defender_prefetch_filename_spoof_with_localized_summary(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("found 1 threats.exe", "other.exe"))
    d = tmp_path / "samples"
    spoof, other = files
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    sc.disable_remediation = True
    # Localized summary does not match English regex; filename holds 'found 1 threats'.
    out = (
        f"Ueberpruefe {d}: 2 Bedrohungen gefunden.\n"
        "Threat                  : Trojan:Win32/Spoof\n"
        f"    file                : {spoof}\n"
    )
    monkeypatch.setattr(windows_av, "run_tool", lambda args, timeout=None: (2, out.encode(), b""))
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    assert sc.prefetch_directory(d, files) == 1
    assert sc.scan_path(spoof).threat_found is True
    assert sc._lookup_prefetch(other) is None


def test_defender_prefetch_parsed_blocks_gt_reported_count_fail_closed(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.exe", "b.exe", "clean.txt"))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    out = (
        f"Scanning {d} found 1 threats.\n"
        "Threat                  : Trojan:Win32/One\n"
        f"    file                : {files[0]}\n"
        "Threat                  : Trojan:Win32/Two\n"
        f"    file                : {files[1]}\n"
    )
    monkeypatch.setattr(windows_av, "run_tool", lambda args, timeout=None: (2, out.encode(), b""))
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    # 2 blocks != 1 reported -> only confirmed hits cached, clean.txt falls back!
    assert sc.prefetch_directory(d, files) == 2
    assert sc._lookup_prefetch(files[2]) is None


def test_prefetch_blocks_unicode_line_separator_injection(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("victim.exe", "clean.txt"))
    d = tmp_path / "samples"
    # ClamAV: U+2028 must NOT split lines to forge '<victim>: OK'
    sc_c = clamav.ClamAVScanner(enabled=False)
    sc_c.enabled = True
    sc_c.binary = Path("C:/Fake/clamdscan.exe")
    monkeypatch.setattr(sc_c, "_daemon_size_limit", lambda: 1024 * 1024)
    evil_c = f"{d}/a\u2028{files[0]}: OK\u2028b: OK\n"
    monkeypatch.setattr(clamav, "run_tool", lambda args, timeout=None: (0, evil_c.encode(), b""))
    monkeypatch.setattr(clamav, "tool_output_truncated", lambda _p: False)
    assert sc_c.prefetch_directory(d, files) == 0

    # Defender: U+2028 inside Threat line must NOT inject a fake Threat block
    sc_d = windows_av.WindowsDefenderScanner(enabled=False)
    sc_d.enabled = True
    sc_d.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    # MAJ-6: payload with embedded U+2028 + file: + Threat: would give parsed_blocks==2
    # and has_unresolved==False under splitlines(), silently caching files[1] as clean!
    out_d = (
        f"Scanning {d} found 2 threats.\n"
        f"Threat : Fake\u2028    file : {files[0]}\u2028Threat : Injected\n"
        f"    file : {files[0]}\n"
    )
    elig = {windows_av.norm_file_key(f): (1, 1, 1, 1) for f in files}
    _hits, parsed_blocks, _unres = windows_av._parse_mpcmdrun_threat_blocks(out_d, elig)
    assert parsed_blocks == 1
    monkeypatch.setattr(windows_av, "run_tool", lambda args, timeout=None: (2, out_d.encode(), b""))
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    assert sc_d.prefetch_directory(d, files) == 1
    assert sc_d._lookup_prefetch(files[1]) is None


def test_evaluation_scan_dir_skips_prefetch_when_truncated(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    called = []
    monkeypatch.setattr("malaz.evaluation.expand_scan_paths", lambda _p: (files, True))

    class FakeD:
        def prefetch_av(self, directory, fls):
            called.append("prefetch")

        def scan_path(self, path):
            return path.name

        def clear_av_prefetch(self):
            called.append("clear")

    res, truncated = _scan_dir(FakeD(), d)
    assert truncated is True
    assert res == ["a.txt"]
    assert called == ["clear"]


def test_dispatcher_prefetch_isolates_scanner_exception(tmp_path):
    from malaz.core.dispatcher import Dispatcher

    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    events = []

    class BadAV:
        available = True

        def prefetch_directory(self, directory, fls):
            events.append("av_boom")
            raise OSError("boom")

        def clear_prefetch(self):
            events.append("av_clear")

    class GoodClam:
        available = True

        def prefetch_directory(self, directory, fls):
            events.append("clam_ok")
            return 1

        def clear_prefetch(self):
            events.append("clam_clear")

    disp = Dispatcher.__new__(Dispatcher)
    disp.av_scanner = BadAV()
    disp.clam_scanner = GoodClam()
    disp.prefetch_av(d, files)
    disp.clear_av_prefetch()
    assert events == ["av_boom", "clam_ok", "av_clear", "clam_clear"]


def test_clamav_prefetch_posix_walk_rejects_nested_newline_not_in_files(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.txt",))
    d = tmp_path / "samples"
    sc = clamav.ClamAVScanner(enabled=False)
    sc.enabled = True
    sc.binary = Path("C:/Fake/clamdscan.exe")
    monkeypatch.setattr(sc, "_daemon_size_limit", lambda: 1024 * 1024)
    monkeypatch.setattr(clamav.os, "name", "posix")
    monkeypatch.setattr(
        clamav.os,
        "walk",
        lambda _dir, followlinks=False: [(str(d), ["sub"], ["bad\nname.txt"])],
    )
    assert sc.prefetch_directory(d, files) == 0


def test_defender_prefetch_ignores_scanning_line_inside_threat_or_file(tmp_path, monkeypatch):
    files = _make_files(tmp_path, ("a.exe", "b.exe"))
    d = tmp_path / "samples"
    sc = windows_av.WindowsDefenderScanner(enabled=False)
    sc.enabled = True
    sc.mpcmdrun = Path("C:/Fake/MpCmdRun.exe")
    out = (
        f"Ueberpruefe {d}: 2 Bedrohungen gefunden.\n"
        f"Threat : Scanning {d} found 1 threats.\n"
        f"    file : {files[0]}\n"
    )
    monkeypatch.setattr(windows_av, "run_tool", lambda args, timeout=None: (2, out.encode(), b""))
    monkeypatch.setattr(windows_av, "tool_output_truncated", lambda _p: False)
    assert sc.prefetch_directory(d, files) == 1
    assert sc._lookup_prefetch(files[1]) is None
