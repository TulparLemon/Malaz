"""T3 + T4 tests for lab_guard -ProxmoxGuest, sandbox_inner.ps1 & run_lab_proxmox.py (Spec 018)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import http.server
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
import pyzipper
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import lab_ingest  # noqa: E402
import run_lab_proxmox  # noqa: E402

LAB_GUARD = ROOT / "scripts" / "lab_guard.ps1"
SANDBOX_INNER = ROOT / "scripts" / "sandbox_inner.ps1"
POWERSHELL = shutil.which("powershell.exe") or "powershell.exe"


@pytest.fixture
def tmp_path():
    """Stage outside repo even when CI runs pytest with --basetemp=.pytest-tmp/ci."""
    with tempfile.TemporaryDirectory(prefix="malaz_pve_test_") as td:
        yield Path(td)


def _ps_env() -> dict[str, str]:
    env = dict(os.environ)
    for k in list(env):
        if k.lower() == "psmodulepath":
            env.pop(k)
    return env


def _run_ps(
    script: Path,
    args: list[str],
    *,
    timeout: int = 120,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = _ps_env()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [
            POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            *args,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )


def _write_aes_zip(path: Path, member: str, data: bytes, pw: bytes = b"infected") -> None:
    with pyzipper.AESZipFile(
        path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
    ) as zf:
        zf.setpassword(pw)
        zf.writestr(member, data)


def _stage_minimal_corpus(tmp_path: Path, *, benign_ext: str = ".abcdefghij") -> tuple[Path, Path, str]:
    """Create a staged corpus (including a 75-char benign filename) via lab_ingest."""
    raw_bad = tmp_path / "raw_bad"
    raw_good = tmp_path / "raw_good"
    staging = tmp_path / "staging"
    raw_bad.mkdir()
    raw_good.mkdir()

    _write_aes_zip(raw_bad / "m1.zip", "payload.pdf", b"%PDF-1.7\nmalicious_dummy\n%%EOF\n")
    (raw_good / f"clean_doc{benign_ext}").write_bytes(b"Harmloser Inhalt fuer Labortest.\n")

    rc = lab_ingest.main(
        [
            "--bad-zips",
            str(raw_bad),
            "--benign-dir",
            str(raw_good),
            "--staging-dir",
            str(staging),
            "--corpus-id",
            "pve-unit-test",
            "--test-ratio",
            "0.0",
        ]
    )
    assert rc == 0
    manifest_path = staging / "input_ro" / "manifest.json"
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    return staging, manifest_path, manifest_sha


def _make_bundle_stubs(bundle_dir: Path, *, malaz_cs: str, sevenz_cs: str) -> None:
    """Compile real Win32 console stubs via PowerShell Add-Type for T3."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    helper = bundle_dir / "_compile_stubs.ps1"
    helper.write_text(
        f"""
Add-Type -TypeDefinition @'
{malaz_cs}
'@ -OutputAssembly '{bundle_dir / "Malaz.exe"}' -OutputType ConsoleApplication
Add-Type -TypeDefinition @'
{sevenz_cs}
'@ -OutputAssembly '{bundle_dir / "7za.exe"}' -OutputType ConsoleApplication
""",
        encoding="utf-8",
    )
    res = _run_ps(helper, [])
    helper.unlink(missing_ok=True)
    assert res.returncode == 0, f"stub compile failed: {res.stderr}"


# ---------------------------------------------------------------------------
# T3: PowerShell lab_guard.ps1 -ProxmoxGuest & sandbox_inner.ps1 (Windows)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell scripts target Windows")
def test_t3_lab_guard_proxmox_guest_pass_fail_and_conflict(tmp_path: Path):
    _staging, manifest_path, manifest_sha = _stage_minimal_corpus(tmp_path)
    out_dir = tmp_path / "out_ok"
    out_dir.mkdir()
    state_p = tmp_path / "state.json"

    good_state = {
        "adapters": [],
        "default_routes": [],
        "dns_servers": [],
        "dns_resolves": False,
        "shared_folders": [],
        "usb_storage": [],
        "is_admin": False,
        "defender_rtp_disabled": True,
        "eicar_ondemand_ok": True,
    }
    state_p.write_text(json.dumps(good_state), encoding="utf-8")

    guard_out = out_dir / "guard.json"
    res = _run_ps(
        LAB_GUARD,
        [
            "-ProxmoxGuest",
            "-ExpectDefenderRtpOff",
            "-StatePath",
            str(state_p),
            "-ManifestPath",
            str(manifest_path),
            "-ManifestSha256",
            manifest_sha,
            "-OutputDir",
            str(out_dir),
            "-JsonOut",
            str(guard_out),
        ],
    )
    assert res.returncode == 0, res.stderr + res.stdout
    raw_bytes = guard_out.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf")  # UTF-8 without BOM
    g = json.loads(raw_bytes.decode("utf-8"))
    assert g["ok"] is True
    assert g["source"] == "proxmox_simulated"
    ids = {c["id"]: c["status"] for c in g["checks"]}
    assert ids["not_admin"] == "pass"
    assert ids["defender_rtp_disabled"] == "pass"
    assert ids["eicar_ondemand_ok"] == "pass"
    assert "vm_identity" not in ids

    # Admin user -> must FAIL
    out_admin = tmp_path / "out_admin"
    out_admin.mkdir()
    bad_state = dict(good_state, is_admin=True)
    state_p.write_text(json.dumps(bad_state), encoding="utf-8")
    res_admin = _run_ps(
        LAB_GUARD,
        [
            "-ProxmoxGuest",
            "-ExpectDefenderRtpOff",
            "-StatePath",
            str(state_p),
            "-ManifestPath",
            str(manifest_path),
            "-ManifestSha256",
            manifest_sha,
            "-OutputDir",
            str(out_admin),
        ],
    )
    assert res_admin.returncode == 1

    # RTP not disabled -> must FAIL
    out_rtp = tmp_path / "out_rtp"
    out_rtp.mkdir()
    state_p.write_text(json.dumps(dict(good_state, defender_rtp_disabled=False)), encoding="utf-8")
    res_rtp = _run_ps(
        LAB_GUARD,
        [
            "-ProxmoxGuest",
            "-ExpectDefenderRtpOff",
            "-StatePath",
            str(state_p),
            "-ManifestPath",
            str(manifest_path),
            "-ManifestSha256",
            manifest_sha,
            "-OutputDir",
            str(out_rtp),
        ],
    )
    assert res_rtp.returncode == 1

    # Conflicting switches -SandboxGuest + -ProxmoxGuest -> must FAIL
    out_conf = tmp_path / "out_conf"
    out_conf.mkdir()
    res_conf = _run_ps(
        LAB_GUARD,
        [
            "-SandboxGuest",
            "-ProxmoxGuest",
            "-StatePath",
            str(state_p),
            "-ManifestPath",
            str(manifest_path),
            "-ManifestSha256",
            manifest_sha,
            "-OutputDir",
            str(out_conf),
        ],
    )
    assert res_conf.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell scripts target Windows")
def test_t3_sandbox_inner_proxmox_with_av_no_remediate_and_output_sha256(tmp_path: Path):
    staging, manifest_path, manifest_sha = _stage_minimal_corpus(tmp_path, benign_ext=".abcdefghij")
    in_dir = staging / "input_ro"
    manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    # Confirm we actually exercise a 75-char benign filename (<64-hex>.abcdefghij)
    benign_entry = next(e for e in manifest_obj["files"] if e["label"] == "benign")
    assert len(benign_entry["name"]) == 75
    mal_entry = next(e for e in manifest_obj["files"] if e["label"] == "malicious")

    shutil.copyfile(LAB_GUARD, in_dir / "lab_guard.ps1")
    run_id = "a" * 32
    (in_dir / "sandbox_cfg.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "guest_mode": "proxmox",
                "engine_profile": "with_av",
                "no_remediate": True,
                "run_id": run_id,
                "manifest_sha256": manifest_sha,
                "zip_password": "infected",
                "auto_shutdown": False,
            }
        ),
        encoding="utf-8",
    )

    state_p = tmp_path / "guard_state.json"
    state_p.write_text(
        json.dumps(
            {
                "adapters": [],
                "default_routes": [],
                "dns_servers": [],
                "dns_resolves": False,
                "shared_folders": [],
                "usb_storage": [],
                "is_admin": False,
                "defender_rtp_disabled": True,
                "eicar_ondemand_ok": True,
            }
        ),
        encoding="utf-8",
    )

    # Compile tiny Win32 console stubs for 7za.exe and Malaz.exe
    mal_payload_hex = (b"%PDF-1.7\nmalicious_dummy\n%%EOF\n").hex()
    sevenz_cs = f"""
using System;
using System.IO;
public class Program {{
    public static int Main(string[] args) {{
        if (args.Length > 0 && args[0] == "l") {{
            Console.WriteLine("Path = archive.zip");
            Console.WriteLine("----------");
            Console.WriteLine("Path = payload.pdf");
            Console.WriteLine("Folder = -");
            Console.WriteLine("Attributes = A");
            return 0;
        }}
        if (args.Length > 0 && args[0] == "e") {{
            string outDir = "";
            foreach (var a in args) {{
                if (a.StartsWith("-o")) outDir = a.Substring(2);
            }}
            Directory.CreateDirectory(outDir);
            string hex = "{mal_payload_hex}";
            byte[] raw = new byte[hex.Length / 2];
            for (int i = 0; i < raw.Length; i++)
                raw[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            File.WriteAllBytes(Path.Combine(outDir, "payload.pdf"), raw);
            return 0;
        }}
        return 1;
    }}
}}
"""
    malaz_cs = f"""
using System;
using System.IO;
using System.Text;
public class Program {{
    public static int Main(string[] args) {{
        bool hasWithAv = false;
        bool hasNoRem = false;
        string csvPath = "";
        string jsonPath = "";
        for (int i = 0; i < args.Length; i++) {{
            if (args[i] == "--with-av") hasWithAv = true;
            if (args[i] == "--no-remediate") hasNoRem = true;
            if (args[i] == "--csv" && i + 1 < args.Length) csvPath = args[i + 1];
            if (args[i] == "--json" && i + 1 < args.Length) jsonPath = args[i + 1];
        }}
        string labMode = Environment.GetEnvironmentVariable("MALAZ_LAB_MODE") ?? "";
        if (!hasWithAv || !hasNoRem || labMode != "1") return 9;
        var enc = new UTF8Encoding(false);
        string csv = "Gruppe,Datei,Typ,Urteil,Score,Top-Findings,Ungeprueft,Datei_ID\\n"
            + "bad,{mal_entry['name']},pdf,ROT,85,PDF_JS,,{mal_entry['name']}\\n"
            + "good,{benign_entry['name']},txt,GR\\u00dcN,0,,,{benign_entry['name']}\\n";
        File.WriteAllText(csvPath, csv, enc);
        string b64 = "eyJzY2hlbWEiOiAibWFsYXouZXZhbHVhdGlvbi8xIiwgIm1vZGUiOiB7Indp"
            + "dGhfYXYiOiB0cnVlLCAiZGlzYWJsZV9yZW1lZGlhdGlvbiI6IHRydWUsICJhdl9l"
            + "bmdpbmVzIjogImRlZmVuZGVyK2NsYW1hdiJ9fQ==";
        File.WriteAllBytes(jsonPath, Convert.FromBase64String(b64));
        return 0;
    }}
}}
"""
    bundle_dir = tmp_path / "bundle"
    _make_bundle_stubs(bundle_dir, malaz_cs=malaz_cs, sevenz_cs=sevenz_cs)

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    res = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir",
            str(in_dir),
            "-MalazDir",
            str(bundle_dir),
            "-OutDir",
            str(out_dir),
            "-WorkDir",
            str(tmp_path / "work"),
            "-TmpDir",
            str(tmp_path / "tmp"),
            "-GuardStatePath",
            str(state_p),
        ],
    )
    assert res.returncode == 0, res.stderr + res.stdout

    done = json.loads((out_dir / "DONE.json").read_text(encoding="utf-8"))
    assert done["status"] == "ok"
    assert done["engine_profile"] == "with_av"
    assert done["guest_mode"] == "proxmox"
    assert done["run_id"] == run_id
    assert done["av_engines"] == "defender+clamav"
    assert done["manifest_sha256"] == manifest_sha
    for fname in ("guard.json", "results.csv", "eval.json"):
        actual_sha = hashlib.sha256((out_dir / fname).read_bytes()).hexdigest()
        assert done["output_sha256"][fname] == actual_sha
        assert done["output_sha256"][fname].islower()

    # Invalid combo: sandbox + with_av -> custody_failed (Exit 3)
    out_bad = tmp_path / "out_bad_combo"
    out_bad.mkdir()
    (in_dir / "sandbox_cfg.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "guest_mode": "sandbox",
                "engine_profile": "with_av",
                "manifest_sha256": manifest_sha,
                "zip_password": "infected",
                "auto_shutdown": False,
            }
        ),
        encoding="utf-8",
    )
    res_bad = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir",
            str(in_dir),
            "-MalazDir",
            str(bundle_dir),
            "-OutDir",
            str(out_bad),
            "-WorkDir",
            str(tmp_path / "work2"),
            "-TmpDir",
            str(tmp_path / "tmp2"),
            "-GuardStatePath",
            str(state_p),
        ],
    )
    assert res_bad.returncode == 3
    done_bad = json.loads((out_bad / "DONE.json").read_text(encoding="utf-8"))
    assert done_bad["status"] == "custody_failed"

    # Invalid combo: static_only + no_remediate=True -> custody_failed (Exit 3)
    out_nr = tmp_path / "out_static_norem"
    out_nr.mkdir()
    (in_dir / "sandbox_cfg.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "guest_mode": "proxmox",
                "engine_profile": "static_only",
                "no_remediate": True,
                "run_id": run_id,
                "manifest_sha256": manifest_sha,
                "zip_password": "infected",
                "auto_shutdown": False,
            }
        ),
        encoding="utf-8",
    )
    res_nr = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir), "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_nr), "-WorkDir", str(tmp_path / "work3"),
            "-TmpDir", str(tmp_path / "tmp3"), "-GuardStatePath", str(state_p),
        ],
    )
    assert res_nr.returncode == 3
    assert json.loads((out_nr / "DONE.json").read_text(encoding="utf-8"))["status"] == "custody_failed"

    # Invalid run_id in proxmox mode -> custody_failed (Exit 3)
    out_rid = tmp_path / "out_bad_runid"
    out_rid.mkdir()
    (in_dir / "sandbox_cfg.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "guest_mode": "proxmox",
                "engine_profile": "static_only",
                "run_id": "not-32-hex!",
                "manifest_sha256": manifest_sha,
                "zip_password": "infected",
                "auto_shutdown": False,
            }
        ),
        encoding="utf-8",
    )
    res_rid = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir), "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_rid), "-WorkDir", str(tmp_path / "work4"),
            "-TmpDir", str(tmp_path / "tmp4"), "-GuardStatePath", str(state_p),
        ],
    )
    assert res_rid.returncode == 3
    assert json.loads((out_rid / "DONE.json").read_text(encoding="utf-8"))["status"] == "custody_failed"


# ---------------------------------------------------------------------------
# T4: run_lab_proxmox.py against real TLS Mock-PVE-9 HTTP Server
# ---------------------------------------------------------------------------


def _generate_localhost_cert(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_p = tmp_path / "pve_ca.pem"
    key_p = tmp_path / "pve_key.pem"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_p, key_p


class _MockPveState:
    def __init__(self, expected_token: str) -> None:
        self.expected_token = expected_token
        self.calls: list[tuple[str, str]] = []
        self.vm_running = False
        self.uploaded_isos: set[str] = {"malaz_run_staleorphan.iso"}
        self.guest_files: dict[str, bytes] = {}
        self.done_polls_before_ready = 2
        self.done_poll_count = 0
        self.exec_cmds: list[list[str]] = []
        self.exec_pid_seq = 100
        self.exec_rc_override: int | None = None
        self.upid_fail_on: str | None = None
        self.fail_second_rollback = False
        self.rollback_count = 0
        self.file_reads: list[str] = []
        self.truncate_file: str | None = None
        self.mutate_done_on_second_read = False
        self.done_read_after_ready = 0
        self.storage_avail = 2 * 1024 * 1024 * 1024
        self.captured_run_id: str | None = None


def _start_mock_pve(
    state: _MockPveState, cert_p: Path, key_p: Path
) -> tuple[http.server.ThreadingHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            if self.headers.get("Authorization") != state.expected_token:
                self._send_json(401, {"data": None})
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            state.calls.append(("GET", parsed.path))

            if parsed.path.endswith("/status/current"):
                self._send_json(200, {"data": {"status": "running" if state.vm_running else "stopped"}})
                return
            if parsed.path.endswith("/storage/lab-iso/status"):
                self._send_json(200, {"data": {"avail": state.storage_avail}})
                return
            if parsed.path.endswith("/storage/lab-iso/content"):
                items = [{"volid": f"lab-iso:iso/{n}"} for n in sorted(state.uploaded_isos)]
                self._send_json(200, {"data": items})
                return
            if "/tasks/" in parsed.path and parsed.path.endswith("/status"):
                upid = urllib.parse.unquote(parsed.path.split("/tasks/")[1].split("/status")[0])
                fail_hit = bool(state.upid_fail_on and state.upid_fail_on in upid)
                if state.fail_second_rollback and "rollback" in upid and state.rollback_count >= 2:
                    fail_hit = True
                exitstatus = "ERROR: simulated failure" if fail_hit else "OK"
                self._send_json(200, {"data": {"status": "stopped", "exitstatus": exitstatus}})
                return
            if parsed.path.endswith("/agent/exec-status"):
                rc = state.exec_rc_override if state.exec_rc_override is not None else 0
                self._send_json(200, {"data": {"exited": 1, "exitcode": rc, "out-data": "Running\n"}})
                return
            if parsed.path.endswith("/agent/file-read"):
                # Must pass decode=0 per Spec 018!
                assert qs.get("decode") == ["0"], f"missing decode=0: {self.path}"
                fpath = qs["file"][0]
                fname = fpath.split("\\")[-1]
                state.file_reads.append(fname)
                if fname == "DONE.json" and state.done_poll_count < state.done_polls_before_ready:
                    state.done_poll_count += 1
                    self._send_json(500, {"data": None, "message": "file not found yet"})
                    return
                if fname not in state.guest_files:
                    self._send_json(500, {"data": None, "message": f"missing {fname}"})
                    return
                raw = state.guest_files[fname]
                if fname == "DONE.json":
                    state.done_read_after_ready += 1
                    if state.mutate_done_on_second_read and state.done_read_after_ready >= 3:
                        raw = raw + b" "
                data: dict[str, Any] = {
                    "content": base64.b64encode(raw).decode("ascii")
                }
                if state.truncate_file == fname:
                    data["truncated"] = 1
                self._send_json(200, {"data": data})
                return
            self._send_json(404, {"data": None})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            parsed = urllib.parse.urlsplit(self.path)
            state.calls.append(("POST", parsed.path))

            if parsed.path.endswith("/status/stop"):
                state.vm_running = False
                self._send_json(200, {"data": "UPID:pve:stop"})
                return
            if parsed.path.endswith("/rollback"):
                state.rollback_count += 1
                self._send_json(200, {"data": "UPID:pve:rollback"})
                return
            if parsed.path.endswith("/storage/lab-iso/upload"):
                m = re.search(rb'filename="([^"]+)"', body)
                assert m is not None
                fname = m.group(1).decode("utf-8")
                state.uploaded_isos.add(fname)
                self._send_json(200, {"data": "UPID:pve:upload"})
                return
            if parsed.path.endswith("/status/start"):
                state.vm_running = True
                self._send_json(200, {"data": "UPID:pve:start"})
                return
            if parsed.path.endswith("/agent/ping"):
                self._send_json(200, {"data": {"result": {}}})
                return
            if parsed.path.endswith("/agent/exec"):
                payload = json.loads(body.decode("utf-8"))
                state.exec_cmds.append(payload["command"])
                state.exec_pid_seq += 1
                self._send_json(200, {"data": {"pid": state.exec_pid_seq}})
                return
            self._send_json(404, {"data": None})

        def do_PUT(self) -> None:
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length) if length > 0 else b""
            parsed = urllib.parse.urlsplit(self.path)
            state.calls.append(("PUT", parsed.path))
            self._send_json(200, {"data": None})

        def do_DELETE(self) -> None:
            if not self._check_auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            state.calls.append(("DELETE", parsed.path))
            if "/storage/lab-iso/content/" in parsed.path:
                volid = urllib.parse.unquote(parsed.path.split("/content/")[1])
                fname = volid.split("/", 1)[1]
                state.uploaded_isos.discard(fname)
                self._send_json(200, {"data": "UPID:pve:delete"})
                return
            self._send_json(404, {"data": None})

    import re

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _setup_pve_test_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path, Path, Path, Path, str, list[dict[str, Any]]]:
    staging, manifest_path, manifest_sha = _stage_minimal_corpus(tmp_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "Malaz.exe").write_bytes(b"MZ_FAKE_MALAZ_EXE")
    (bundle / "7za.exe").write_bytes(b"MZ_FAKE_7ZA")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    token_p = tmp_path / "pve_token"
    tok = "PVEAPIToken=malaz-lab@pve!runner=11111111-2222-3333-4444-555555555555\n"
    token_p.write_text(tok, encoding="utf-8")
    cert_p, _ = _generate_localhost_cert(tmp_path)

    # Speed up polling in unit tests
    monkeypatch.setattr(run_lab_proxmox, "UPID_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(run_lab_proxmox, "QGA_PING_INTERVAL", 0.01)
    monkeypatch.setattr(run_lab_proxmox, "DONE_POLL_INTERVAL", 0.01)

    return staging, bundle, out_dir, token_p, cert_p, manifest_sha, manifest["files"]


def test_t4_proxmox_happy_path_decode0_utf8_gruen_and_postprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    staging, bundle, out_dir, token_p, cert_p, manifest_sha, entries = _setup_pve_test_env(
        tmp_path, monkeypatch
    )
    key_p = tmp_path / "pve_key.pem"
    state = _MockPveState(token_p.read_text(encoding="utf-8").strip())

    mal_name = next(e["name"] for e in entries if e["label"] == "malicious")
    good_name = next(e["name"] for e in entries if e["label"] == "benign")

    def fake_build_iso(stage_dir: Path, iso_path: Path) -> None:
        cfg = json.loads((stage_dir / "input_ro" / "sandbox_cfg.json").read_text(encoding="utf-8"))
        state.captured_run_id = cfg["run_id"]
        guard_bytes = json.dumps({"ok": True, "source": "proxmox_live", "checks": []}).encode("utf-8")
        # Include UTF-8 umlaut GRÜN to prove decode=0 preserves exact bytes & SHA-256!
        csv_bytes = (
            f"{run_lab_proxmox.EXPECTED_CSV_HEADER}\n"
            f"bad,{mal_name},pdf,ROT,85,AV_DEFENDER,,{mal_name}\n"
            f"good,{good_name},txt,GRÜN,0,,,{good_name}\n"
        ).encode()
        done_bytes = json.dumps(
            {
                "schema_version": 1,
                "status": "ok",
                "engine_profile": "with_av",
                "guest_mode": "proxmox",
                "run_id": cfg["run_id"],
                "av_engines": "defender+clamav",
                "defender_sig_version": "1.465.64.0",
                "defender_sig_date_utc": dt.datetime.now(dt.UTC).date().isoformat(),
                "clamav_sig_version": "daily.cld",
                "clamav_sig_date_utc": dt.datetime.now(dt.UTC).date().isoformat(),
                "isolation_preflight": {"die": False, "yara_ext": False, "feeds": 0},
                "manifest_sha256": manifest_sha,
                "output_sha256": {
                    "guard.json": hashlib.sha256(guard_bytes).hexdigest(),
                    "results.csv": hashlib.sha256(csv_bytes).hexdigest(),
                },
            }
        ).encode()
        state.guest_files = {
            "guard.json": guard_bytes,
            "results.csv": csv_bytes,
            "DONE.json": done_bytes,
        }
        iso_path.write_bytes(b"ISO_STUB_CONTENT" * 5000)  # > 64 KiB -> tests multi-chunk stream

    monkeypatch.setattr(run_lab_proxmox, "build_run_iso", fake_build_iso)
    srv, port = _start_mock_pve(state, cert_p, key_p)
    try:
        rc = run_lab_proxmox.main(
            [
                "--staging-dir",
                str(staging),
                "--malaz-bundle-dir",
                str(bundle),
                "--output-dir",
                str(out_dir),
                "--engine-profile",
                "with_av",
                "--pve-host",
                "127.0.0.1",
                "--pve-port",
                str(port),
                "--pve-node",
                "pve",
                "--vmid",
                "200",
                "--pve-token-file",
                str(token_p),
                "--pve-ca-cert",
                str(cert_p),
                "--build-sha",
                "deadbeef" * 5,
            ]
        )
    finally:
        srv.shutdown()

    assert rc == 0
    # Orphan ISO + Run ISO must both be deleted; VM stopped & rolled back twice (pre + finally)
    assert len(state.uploaded_isos) == 0
    assert state.vm_running is False
    rollback_calls = [c for c in state.calls if c[1].endswith("/rollback")]
    assert len(rollback_calls) == 2
    assert any("taskkill.exe" in cmd[0] for cmd in state.exec_cmds)

    # Verify UTF-8 GRÜN preserved byte-for-byte & Spec 017 lab_meta + ai_triage_dev generated
    assert "GRÜN" in (out_dir / "results.csv").read_text(encoding="utf-8")
    meta = json.loads((out_dir / "lab_meta.json").read_text(encoding="utf-8"))
    assert meta["schema_version"] == 1
    assert meta["engine_profile"] == "with_av"
    assert meta["av_engines"] == "defender+clamav"
    assert meta["av_signatures_stale"] is False
    assert meta["sandbox_status"] == "ok"
    assert (out_dir / "report.json").is_file()
    triage = json.loads((out_dir / "ai_triage_dev.json").read_text(encoding="utf-8"))
    assert triage["schema"] == "malaz.ai_triage_dev/1"
    assert triage["totals_dev"]["malicious_detected_red"] == 1
    assert triage["totals_dev"]["benign_clean"] == 1


@pytest.mark.parametrize(
    "fault_mode,expected_rc",
    [
        ("truncated", 4),
        ("sha_mismatch", 4),
        ("nul_byte", 4),
        ("guard_false", 4),
        ("done_mutated", 4),
        ("custody_failed", 3),
        ("run_id_mismatch", 4),
        ("upid_rollback_fail", 4),
        ("post_scan_rollback_fail", 4),
    ],
)
def test_t4_proxmox_fail_closed_and_guaranteed_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault_mode: str,
    expected_rc: int,
):
    staging, bundle, out_dir, token_p, cert_p, manifest_sha, entries = _setup_pve_test_env(
        tmp_path, monkeypatch
    )
    key_p = tmp_path / "pve_key.pem"
    state = _MockPveState(token_p.read_text(encoding="utf-8").strip())
    mal_name = next(e["name"] for e in entries if e["label"] == "malicious")

    if fault_mode == "upid_rollback_fail":
        state.upid_fail_on = "rollback"
    if fault_mode == "post_scan_rollback_fail":
        state.fail_second_rollback = True
    if fault_mode == "truncated":
        state.truncate_file = "results.csv"
    if fault_mode == "done_mutated":
        state.mutate_done_on_second_read = True

    def fake_build_iso(stage_dir: Path, iso_path: Path) -> None:
        cfg = json.loads((stage_dir / "input_ro" / "sandbox_cfg.json").read_text(encoding="utf-8"))
        guard_ok = fault_mode != "guard_false"
        guard_bytes = json.dumps({"ok": guard_ok, "checks": []}).encode("utf-8")
        csv_bytes = (
            f"{run_lab_proxmox.EXPECTED_CSV_HEADER}\n"
            f"bad,{mal_name},pdf,ROT,80,RULE,,{mal_name}\n"
        ).encode()
        if fault_mode == "nul_byte":
            csv_bytes = csv_bytes + b"\x00"
        csv_hash = hashlib.sha256(csv_bytes).hexdigest()
        if fault_mode == "sha_mismatch":
            csv_hash = "0" * 64

        status = "custody_failed" if fault_mode == "custody_failed" else "ok"
        out_hashes: dict[str, str] = {"guard.json": hashlib.sha256(guard_bytes).hexdigest()}
        guest_files: dict[str, bytes] = {"guard.json": guard_bytes}
        if status == "ok":
            out_hashes["results.csv"] = csv_hash
            guest_files["results.csv"] = csv_bytes

        done_bytes = json.dumps(
            {
                "schema_version": 1,
                "status": status,
                "engine_profile": "static_only",
                "run_id": ("f" * 32 if fault_mode == "run_id_mismatch" else cfg["run_id"]),
                "av_engines": "disabled",
                "isolation_preflight": {"die": False, "yara_ext": False, "feeds": 0},
                "manifest_sha256": manifest_sha,
                "output_sha256": out_hashes,
            }
        ).encode()
        guest_files["DONE.json"] = done_bytes
        state.guest_files = guest_files
        iso_path.write_bytes(b"ISO_STUB")

    monkeypatch.setattr(run_lab_proxmox, "build_run_iso", fake_build_iso)
    srv, port = _start_mock_pve(state, cert_p, key_p)
    try:
        rc = run_lab_proxmox.main(
            [
                "--staging-dir",
                str(staging),
                "--malaz-bundle-dir",
                str(bundle),
                "--output-dir",
                str(out_dir),
                "--engine-profile",
                "static_only",
                "--pve-host",
                "127.0.0.1",
                "--pve-port",
                str(port),
                "--pve-token-file",
                str(token_p),
                "--pve-ca-cert",
                str(cert_p),
            ]
        )
    finally:
        srv.shutdown()

    assert rc == expected_rc
    assert state.vm_running is False
    if fault_mode != "upid_rollback_fail":
        assert len(state.uploaded_isos) == 0
    if fault_mode == "custody_failed":
        assert "results.csv" not in state.file_reads
        meta = json.loads((out_dir / "lab_meta.json").read_text(encoding="utf-8"))
        assert meta["sandbox_status"] == "custody_failed"
        assert not (out_dir / "report.json").exists()
    elif fault_mode == "post_scan_rollback_fail":
        assert state.rollback_count == 2
        assert not (out_dir / "lab_meta.json").exists()
        assert not (out_dir / "report.json").exists()
    else:
        assert not (out_dir / "report.json").exists()


def test_t4_preflight_only_succeeds_without_pve_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    staging, bundle, out_dir, _tok, _cert, _sha, _entries = _setup_pve_test_env(
        tmp_path, monkeypatch
    )
    rc = run_lab_proxmox.main(
        [
            "--staging-dir",
            str(staging),
            "--malaz-bundle-dir",
            str(bundle),
            "--output-dir",
            str(out_dir),
            "--engine-profile",
            "static_only",
            "--preflight-only",
            "--skip-iso-build",
        ]
    )
    assert rc == 0


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell scripts target Windows")
def test_t3_proxmox_guest_launch_writes_done_on_missing_iso(tmp_path: Path):
    out_dir = tmp_path / "out_boot"
    out_dir.mkdir()
    missing_root = tmp_path / "nonexistent_iso_root"
    res = _run_ps(
        ROOT / "scripts" / "proxmox_guest_launch.ps1",
        ["-OverrideRoot", str(missing_root), "-OutDir", str(out_dir)],
    )
    assert res.returncode == 1
    done = json.loads((out_dir / "DONE.json").read_text(encoding="utf-8"))
    assert done["status"] == "error"
    assert "bootstrap_failed" in done["error"]


def test_t4_sevenz_dir_trust_boundary_and_clamav_stale_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    staging, bundle, out_dir, token_p, cert_p, manifest_sha, entries = _setup_pve_test_env(
        tmp_path, monkeypatch
    )
    sevenz_dir = tmp_path / "admin_7z"
    sevenz_dir.mkdir()
    (sevenz_dir / "7za.exe").write_bytes(b"ADMIN_7ZA")

    # 1. Bundle still has 7za.exe alongside --sevenz-dir -> MUST fail preflight (Exit 2)
    rc_bad = run_lab_proxmox.main(
        [
            "--staging-dir", str(staging), "--malaz-bundle-dir", str(bundle),
            "--sevenz-dir", str(sevenz_dir), "--output-dir", str(out_dir),
            "--engine-profile", "static_only", "--preflight-only", "--skip-iso-build",
        ]
    )
    assert rc_bad == 2

    # 2. Remove 7za.exe from untrusted bundle -> --sevenz-dir succeeds & copies admin 7za.exe
    (bundle / "7za.exe").unlink()
    key_p = tmp_path / "pve_key.pem"
    state = _MockPveState(token_p.read_text(encoding="utf-8").strip())
    mal_name = next(e["name"] for e in entries if e["label"] == "malicious")
    staged_has_admin_7z = {"ok": False}

    def fake_build_iso(stage_dir: Path, iso_path: Path) -> None:
        staged_has_admin_7z["ok"] = (
            (stage_dir / "malaz" / "7za.exe").read_bytes() == b"ADMIN_7ZA"
        )
        cfg = json.loads((stage_dir / "input_ro" / "sandbox_cfg.json").read_text(encoding="utf-8"))
        guard_b = json.dumps({"ok": True, "checks": []}).encode()
        csv_b = (
            f"{run_lab_proxmox.EXPECTED_CSV_HEADER}\n"
            f"bad,{mal_name},pdf,ROT,80,AV_CLAM,,{mal_name}\n"
        ).encode()
        # Missing clamav_sig_date_utc while av_engines="defender+clamav" -> av_signatures_stale MUST be True!
        done_b = json.dumps(
            {
                "schema_version": 1,
                "status": "ok",
                "engine_profile": "with_av",
                "run_id": cfg["run_id"],
                "av_engines": "defender+clamav",
                "defender_sig_date_utc": dt.datetime.now(dt.UTC).date().isoformat(),
                "clamav_sig_date_utc": "",
                "isolation_preflight": {"die": False, "yara_ext": False, "feeds": 0},
                "manifest_sha256": manifest_sha,
                "output_sha256": {
                    "guard.json": hashlib.sha256(guard_b).hexdigest(),
                    "results.csv": hashlib.sha256(csv_b).hexdigest(),
                },
            }
        ).encode()
        state.guest_files = {"guard.json": guard_b, "results.csv": csv_b, "DONE.json": done_b}
        iso_path.write_bytes(b"ISO")

    monkeypatch.setattr(run_lab_proxmox, "build_run_iso", fake_build_iso)
    srv, port = _start_mock_pve(state, cert_p, key_p)
    try:
        rc = run_lab_proxmox.main(
            [
                "--staging-dir", str(staging), "--malaz-bundle-dir", str(bundle),
                "--sevenz-dir", str(sevenz_dir), "--output-dir", str(out_dir),
                "--engine-profile", "with_av", "--pve-host", "127.0.0.1",
                "--pve-port", str(port), "--pve-token-file", str(token_p),
                "--pve-ca-cert", str(cert_p), "--skip-postprocess",
            ]
        )
    finally:
        srv.shutdown()

    assert rc == 0
    assert staged_has_admin_7z["ok"] is True
    meta = json.loads((out_dir / "lab_meta.json").read_text(encoding="utf-8"))
    assert meta["av_signatures_stale"] is True


def test_t4_qga_timeout_guarantees_stop_rollback_and_iso_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    staging, bundle, out_dir, token_p, cert_p, _sha, _entries = _setup_pve_test_env(
        tmp_path, monkeypatch
    )
    key_p = tmp_path / "pve_key.pem"
    state = _MockPveState(token_p.read_text(encoding="utf-8").strip())
    state.done_polls_before_ready = 999  # DONE.json never appears

    def fake_build_iso(_stage: Path, iso_path: Path) -> None:
        iso_path.write_bytes(b"ISO")

    monkeypatch.setattr(run_lab_proxmox, "build_run_iso", fake_build_iso)
    monkeypatch.setattr(
        run_lab_proxmox,
        "_wait_for_done",
        lambda *_a, **_kw: (_ for _ in ()).throw(run_lab_proxmox.IntegrityError("timeout")),
    )
    srv, port = _start_mock_pve(state, cert_p, key_p)
    try:
        rc = run_lab_proxmox.main(
            [
                "--staging-dir", str(staging), "--malaz-bundle-dir", str(bundle),
                "--output-dir", str(out_dir), "--engine-profile", "static_only",
                "--pve-host", "127.0.0.1", "--pve-port", str(port),
                "--pve-token-file", str(token_p), "--pve-ca-cert", str(cert_p),
            ]
        )
    finally:
        srv.shutdown()

    assert rc == 4
    assert state.vm_running is False
    assert state.rollback_count == 2
    assert len(state.uploaded_isos) == 0


def test_t4_r2_case_insensitive_sevenz_sig_stale_and_preflight_iso_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    staging, bundle, out_dir, _tok, _cert, _sha, _entries = _setup_pve_test_env(
        tmp_path, monkeypatch
    )
    sevenz_dir = tmp_path / "admin_7z_r2"
    sevenz_dir.mkdir()
    (sevenz_dir / "7za.exe").write_bytes(b"ADMIN_7ZA")
    (bundle / "7za.exe").unlink()
    # Uppercase untrusted 7Z.EXE must be rejected case-insensitively even on Linux!
    (bundle / "7Z.EXE").write_bytes(b"UNTRUSTED_UPPER")
    rc_upper = run_lab_proxmox.main(
        [
            "--staging-dir", str(staging), "--malaz-bundle-dir", str(bundle),
            "--sevenz-dir", str(sevenz_dir), "--output-dir", str(out_dir),
            "--engine-profile", "static_only", "--preflight-only", "--skip-iso-build",
        ]
    )
    assert rc_upper == 2
    (bundle / "7Z.EXE").unlink()

    # PreflightError from build_run_iso in --preflight-only must exit 2 cleanly (no traceback)
    def _boom(_stage: Path, _iso: Path) -> None:
        raise run_lab_proxmox.PreflightError("xorriso missing")

    monkeypatch.setattr(run_lab_proxmox, "build_run_iso", _boom)
    rc_iso_err = run_lab_proxmox.main(
        [
            "--staging-dir", str(staging), "--malaz-bundle-dir", str(bundle),
            "--sevenz-dir", str(sevenz_dir), "--output-dir", str(out_dir),
            "--engine-profile", "static_only", "--preflight-only",
        ]
    )
    assert rc_iso_err == 2

    # MAJOR-2: _is_sig_stale fails closed for disabled/none/unknown even with fresh date
    today = dt.datetime.now(dt.UTC).date()
    fresh = today.isoformat()
    for non_active in ("disabled", "none", "unknown"):
        assert (
            run_lab_proxmox._is_sig_stale(
                fresh, fresh, engine_profile="with_av", av_engines=non_active, today_utc=today
            )
            is True
        )


def test_t4_stage_iso_tree_handles_readonly_sources_and_normalizes_posix_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Neon BLOCKER #1: _stage_iso_tree must copy read-only bundles/corpora with writable
    modes (0o700 dirs, 0o600 files on POSIX, never copystat 0o550/0o440) and clean up cleanly.
    """
    input_ro = tmp_path / "ro_corpus" / "input_ro"
    (input_ro / "bad_zips").mkdir(parents=True)
    (input_ro / "benign").mkdir(parents=True)
    manifest_f = input_ro / "manifest.json"
    manifest_f.write_text('{"files": []}\n', encoding="utf-8")
    zip_f = input_ro / "bad_zips" / "0001_test.zip"
    zip_f.write_bytes(b"PK\x03\x04fake")

    bundle_dir = tmp_path / "ro_bundle"
    (bundle_dir / "lib").mkdir(parents=True)
    malaz_f = bundle_dir / "Malaz.exe"
    malaz_f.write_bytes(b"MZ_RO")
    dll_f = bundle_dir / "lib" / "runtime.dll"
    dll_f.write_bytes(b"DLL_RO")

    sevenz_dir = tmp_path / "admin_7z"
    sevenz_dir.mkdir()
    (sevenz_dir / "7za.exe").write_bytes(b"7ZA_RO")

    # Mark source files read-only (FILE_ATTRIBUTE_READONLY on Windows, 0o444 on POSIX)
    ro_files = [manifest_f, zip_f, malaz_f, dll_f]
    for f in ro_files:
        os.chmod(f, 0o444)

    chmod_calls: list[tuple[Path, int]] = []

    def _rec_chmod(path: object, mode: int) -> None:
        chmod_calls.append((Path(str(path)), mode))

    monkeypatch.setattr(run_lab_proxmox, "_is_posix", lambda: True)
    monkeypatch.setattr(os, "chmod", _rec_chmod)
    try:
        with tempfile.TemporaryDirectory(prefix="malaz_stage_ro_") as stage_str:
            stage_dir = Path(stage_str)
            run_lab_proxmox._stage_iso_tree(
                stage_dir,
                input_ro=input_ro,
                malaz_bundle_dir=bundle_dir,
                scripts_dir=ROOT / "scripts",
                engine_profile="static_only",
                manifest_sha256="a" * 64,
                zip_password="infected",
                run_id="0" * 32,
                sevenz_dir=sevenz_dir,
            )
            assert (stage_dir / "malaz" / "Malaz.exe").read_bytes() == b"MZ_RO"
            assert (stage_dir / "malaz" / "7za.exe").read_bytes() == b"7ZA_RO"
            assert (stage_dir / "input_ro" / "sandbox_cfg.json").is_file()
            assert (stage_dir / "input_ro" / "sandbox_inner.ps1").is_file()
            assert (stage_dir / "input_ro" / "lab_guard.ps1").is_file()
            # Ensure staged files are writable (not read-only) so TemporaryDirectory exits cleanly
            assert os.access(stage_dir / "malaz" / "Malaz.exe", os.W_OK)
            assert os.access(stage_dir / "input_ro" / "manifest.json", os.W_OK)
        # Verify POSIX chmod normalization: dirs=0o700, files=0o600, never 0o550/0o440
        modes_used = {mode for _, mode in chmod_calls}
        assert 0o700 in modes_used
        assert 0o600 in modes_used
        assert 0o550 not in modes_used
        assert 0o440 not in modes_used
    finally:
        monkeypatch.undo()
        for f in ro_files:
            os.chmod(f, 0o644)


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell scripts target Windows")
def test_t3_lab_guard_loopback_dns_filter_and_mpcmdrun_version_sort(tmp_path: Path):
    """Neon BLOCKER #3: Win11 24H2 Loopback Pseudo-Interface 1 fec0:: DNS servers must be
    filtered out in BOTH Get-ProxmoxGuestLiveState and Get-SandboxGuestLiveState, and
    Find-MpCmdRunExe must sort platform versions numerically rather than lexicographically.
    """
    plat_root = tmp_path / "ProgramData" / "Microsoft" / "Windows Defender" / "Platform"
    for ver in ("4.18.9999.1-0", "4.18.10000.1-0", "invalid-folder"):
        d = plat_root / ver
        d.mkdir(parents=True)
        (d / "MpCmdRun.exe").write_bytes(b"MZ")

    harness = tmp_path / "ps_harness.ps1"
    harness.write_text(
        f"""Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$guardPath = {str(LAB_GUARD)!r}
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $guardPath, [ref]$tokens, [ref]$errors
)
if ($errors.Count -gt 0) {{ throw "Parse errors in lab_guard.ps1" }}
$fnNames = @(
    'Get-PlatformSortVersion',
    'Find-MpCmdRunExe',
    'Get-ProxmoxGuestLiveState',
    'Get-SandboxGuestLiveState'
)
$fnType = [System.Management.Automation.Language.FunctionDefinitionAst]
foreach ($fnName in $fnNames) {{
    $fnAst = $ast.Find({{ param($n) $n -is $fnType -and $n.Name -eq $fnName }}, $true)
    if ($null -eq $fnAst) {{ throw "Missing function $fnName" }}
    Invoke-Expression $fnAst.Extent.Text
}}

# Mock cmdlets to simulate Win11 24H2 air-gapped guest with Loopback fec0:: DNS
$loopAddrs = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')
$script:MockDns = @(
    [pscustomobject]@{{
        InterfaceAlias  = 'Loopback Pseudo-Interface 1'
        InterfaceIndex  = 1
        ServerAddresses = $loopAddrs
    }}
)
function Get-NetAdapter {{ @() }}
function Get-NetRoute {{ @() }}
function Get-DnsClientServerAddress {{ $script:MockDns }}
function Get-CimInstance {{ @() }}
function Get-SmbShare {{ @() }}

$ExpectDefenderRtpOff = $false
$SkipEicar = $true
$pveState = Get-ProxmoxGuestLiveState
$sbxState = Get-SandboxGuestLiveState

# Also prove a real non-loopback DNS server IS still caught
$script:MockDns += [pscustomobject]@{{
    InterfaceAlias  = 'Ethernet0'
    InterfaceIndex  = 5
    ServerAddresses = @('192.0.2.53')
}}
$pveLeak = Get-ProxmoxGuestLiveState
$sbxLeak = Get-SandboxGuestLiveState

$env:ProgramData = {str(tmp_path / 'ProgramData')!r}
$mpPath = Find-MpCmdRunExe

[ordered]@{{
    pve_clean_dns = @($pveState.dns_servers)
    sbx_clean_dns = @($sbxState.dns_servers)
    pve_leak_dns  = @($pveLeak.dns_servers)
    sbx_leak_dns  = @($sbxLeak.dns_servers)
    mp_path       = $mpPath
}} | ConvertTo-Json -Depth 4
""",
        encoding="utf-8",
    )
    res = _run_ps(harness, [])
    assert res.returncode == 0, res.stderr + res.stdout
    data = json.loads(res.stdout)
    assert data["pve_clean_dns"] == []
    assert data["sbx_clean_dns"] == []
    assert data["pve_leak_dns"] == ["192.0.2.53"]
    assert data["sbx_leak_dns"] == ["192.0.2.53"]
    assert "4.18.10000.1-0" in data["mp_path"]

    # Also confirm sandbox_inner.ps1 uses -ProxmoxGuest in log label and launch.ps1 sets TEMP/TMP
    inner_text = (ROOT / "scripts" / "sandbox_inner.ps1").read_text(encoding="utf-8-sig")
    assert "'-ProxmoxGuest'" in inner_text
    launch_text = (ROOT / "scripts" / "proxmox_guest_launch.ps1").read_text(encoding="utf-8-sig")
    assert "$env:TEMP = $TmpDir" in launch_text
    assert "$env:TMP = $TmpDir" in launch_text


def test_t4_copy_tree_writable_fails_closed_on_walk_error_and_reparse_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Completeness & symlink/reparse safety: _copy_tree_writable must fail closed on
    unreadable subdirectories (os.walk onerror), reparse points/junctions, and non-regular files.
    """
    src = tmp_path / "src_tree"
    sub = src / "sub"
    sub.mkdir(parents=True)
    f = sub / "sample.bin"
    f.write_bytes(b"data")

    # 1. os.walk onerror callback must raise PreflightError instead of silently skipping dirs
    def _walk_with_err(
        _top: object, *, topdown: bool = True, onerror: object = None, followlinks: bool = False
    ):
        assert callable(onerror)
        onerror(PermissionError("unreadable subdir"))
        return iter(())

    monkeypatch.setattr(os, "walk", _walk_with_err)
    with pytest.raises(run_lab_proxmox.PreflightError, match="unreadable directory"):
        run_lab_proxmox._copy_tree_writable(src, tmp_path / "dst_walk_err")
    monkeypatch.undo()

    # 2. Reparse point / NTFS junction on inner subdir must raise PreflightError
    real_reparse = run_lab_proxmox._is_symlink_or_reparse
    monkeypatch.setattr(
        run_lab_proxmox,
        "_is_symlink_or_reparse",
        lambda p: True if p == sub else real_reparse(p),
    )
    with pytest.raises(run_lab_proxmox.PreflightError, match="symlink/reparse"):
        run_lab_proxmox._copy_tree_writable(src, tmp_path / "dst_reparse")
    monkeypatch.undo()

    # 3. Non-regular file (e.g. FIFO/special mode) must raise PreflightError
    import stat as _stat

    real_lstat = os.lstat

    class _FakeFifoStat:
        st_mode = _stat.S_IFIFO | 0o600
        st_file_attributes = 0

    monkeypatch.setattr(
        os,
        "lstat",
        lambda p: _FakeFifoStat() if Path(str(p)) == f else real_lstat(p),
    )
    with pytest.raises(run_lab_proxmox.PreflightError, match="non-regular file"):
        run_lab_proxmox._copy_tree_writable(src, tmp_path / "dst_fifo")


def test_build_run_iso_xorriso_cli_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """build_run_iso must invoke xorriso 1.5.x compatible mkisofs flags (no -udf or --)."""
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / ("a" * 64 + ".abcdefghij")).write_text("benign", encoding="utf-8")
    iso_path = tmp_path / "run.iso"

    captured: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(list(cmd))
        iso_path.write_bytes(b"ISO_OK")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(
        run_lab_proxmox.shutil,
        "which",
        lambda name: "/usr/bin/xorriso" if name == "xorriso" else None,
    )
    monkeypatch.setattr(run_lab_proxmox.subprocess, "run", _fake_run)

    run_lab_proxmox.build_run_iso(stage, iso_path)

    assert len(captured) == 1
    cmd = captured[0]
    assert "-udf" not in cmd
    assert "--" not in cmd
    assert cmd[:10] == [
        "/usr/bin/xorriso",
        "-as",
        "mkisofs",
        "-iso-level",
        "3",
        "-J",
        "-joliet-long",
        "-V",
        "MALAZLAB",
        "-o",
    ]
    assert cmd[10] == str(iso_path)
    assert cmd[11] == str(stage.resolve())


@pytest.mark.parametrize("bad_name", ["7z.exe", "7Z.DLL", "7za.exe", "7zr.exe", "sub/7Z.EXE"])
def test_t4_stage_iso_tree_rejects_sevenz_names_in_bundle_when_sevenz_dir_set(
    tmp_path: Path, bad_name: str
):
    """M1: _stage_iso_tree must reject untrusted 7-Zip binaries in malaz_bundle_dir
    when sevenz_dir is set (closes bundles_dir 7z.exe-shadowing TOCTOU).
    """
    input_ro = tmp_path / "corpus" / "input_ro"
    input_ro.mkdir(parents=True)
    (input_ro / "manifest.json").write_text('{"files": []}\n', encoding="utf-8")

    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    (bundle_dir / "Malaz.exe").write_bytes(b"MZ")
    bad_path = bundle_dir / bad_name
    bad_path.parent.mkdir(parents=True, exist_ok=True)
    bad_path.write_bytes(b"UNTRUSTED_7Z")

    sevenz_dir = tmp_path / "admin_7z"
    sevenz_dir.mkdir()
    (sevenz_dir / "7za.exe").write_bytes(b"ADMIN_7ZA")

    stage_dir = tmp_path / "stage"
    with pytest.raises(run_lab_proxmox.PreflightError, match="untrusted"):
        run_lab_proxmox._stage_iso_tree(
            stage_dir,
            input_ro=input_ro,
            malaz_bundle_dir=bundle_dir,
            scripts_dir=ROOT / "scripts",
            engine_profile="static_only",
            manifest_sha256="a" * 64,
            zip_password="infected",
            run_id="0" * 32,
            sevenz_dir=sevenz_dir,
        )


def test_t4_stage_iso_tree_allows_bundle_7z_when_sevenz_dir_none(tmp_path: Path):
    """M1 companion: when sevenz_dir is None, legitimate bundle 7za.exe is still copied."""
    input_ro = tmp_path / "corpus" / "input_ro"
    input_ro.mkdir(parents=True)
    (input_ro / "manifest.json").write_text('{"files": []}\n', encoding="utf-8")

    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    (bundle_dir / "Malaz.exe").write_bytes(b"MZ")
    (bundle_dir / "7za.exe").write_bytes(b"BUNDLE_7ZA")

    stage_dir = tmp_path / "stage"
    run_lab_proxmox._stage_iso_tree(
        stage_dir,
        input_ro=input_ro,
        malaz_bundle_dir=bundle_dir,
        scripts_dir=ROOT / "scripts",
        engine_profile="static_only",
        manifest_sha256="a" * 64,
        zip_password="infected",
        run_id="0" * 32,
        sevenz_dir=None,
    )
    assert (stage_dir / "malaz" / "7za.exe").read_bytes() == b"BUNDLE_7ZA"


def test_t4_startup_order_stop_rollback_before_orphan_cleanup_and_postprocess_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """M6 + Nit: vm_stop -> vm_rollback -> cleanup_orphan_isos, and postprocessing uses -I -B."""
    staging, bundle, out_dir, token_p, cert_p, manifest_sha, entries = _setup_pve_test_env(
        tmp_path, monkeypatch
    )
    key_p = tmp_path / "pve_key.pem"
    state = _MockPveState(token_p.read_text(encoding="utf-8").strip())
    # Simulate a crashed VM left running with an orphan ISO mounted
    state.vm_running = True
    mal_name = next(e["name"] for e in entries if e["label"] == "malicious")
    ben_name = next(e["name"] for e in entries if e["label"] == "benign")

    def fake_build_iso(stage_dir: Path, iso_path: Path) -> None:
        cfg = json.loads((stage_dir / "input_ro" / "sandbox_cfg.json").read_text(encoding="utf-8"))
        guard_bytes = json.dumps({"ok": True, "checks": []}).encode("utf-8")
        csv_bytes = (
            f"{run_lab_proxmox.EXPECTED_CSV_HEADER}\n"
            f"bad,{mal_name},pdf,ROT,85,PDF_JS,,{mal_name}\n"
            f"good,{ben_name},txt,GRÜN,0,,,{ben_name}\n"
        ).encode()
        done_bytes = json.dumps(
            {
                "schema_version": 1,
                "status": "ok",
                "engine_profile": "static_only",
                "guest_mode": "proxmox",
                "run_id": cfg["run_id"],
                "av_engines": "disabled",
                "isolation_preflight": {"die": False, "yara_ext": False, "feeds": 0},
                "manifest_sha256": manifest_sha,
                "output_sha256": {
                    "guard.json": hashlib.sha256(guard_bytes).hexdigest(),
                    "results.csv": hashlib.sha256(csv_bytes).hexdigest(),
                },
            }
        ).encode("utf-8")
        state.guest_files = {
            "DONE.json": done_bytes,
            "guard.json": guard_bytes,
            "results.csv": csv_bytes,
        }
        iso_path.write_bytes(b"ISO_STUB")

    monkeypatch.setattr(run_lab_proxmox, "build_run_iso", fake_build_iso)

    real_run = subprocess.run
    postprocess_cmds: list[list[str]] = []

    def _spy_run(cmd: list[str], *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        if any(str(c).endswith(("realworld_report.py", "lab_ai_export.py")) for c in cmd):
            postprocess_cmds.append([str(c) for c in cmd])
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(run_lab_proxmox.subprocess, "run", _spy_run)

    srv, port = _start_mock_pve(state, cert_p, key_p)
    try:
        rc = run_lab_proxmox.main(
            [
                "--staging-dir", str(staging),
                "--malaz-bundle-dir", str(bundle),
                "--output-dir", str(out_dir),
                "--engine-profile", "static_only",
                "--pve-host", "127.0.0.1",
                "--pve-port", str(port),
                "--pve-node", "pve",
                "--vmid", "200",
                "--pve-token-file", str(token_p),
                "--pve-ca-cert", str(cert_p),
            ]
        )
    finally:
        srv.shutdown()

    assert rc == 0
    # Assert M6 strict startup order: POST /status/stop -> POST /rollback -> GET/DELETE orphan ISO
    idx_stop = next(i for i, c in enumerate(state.calls) if c[0] == "POST" and c[1].endswith("/status/stop"))
    idx_rollback = next(i for i, c in enumerate(state.calls) if c[0] == "POST" and c[1].endswith("/rollback"))
    idx_orphan_list = next(
        i for i, c in enumerate(state.calls) if c[0] == "GET" and c[1].endswith("/content")
    )
    idx_orphan_del = next(
        i for i, c in enumerate(state.calls) if c[0] == "DELETE" and "malaz_run_staleorphan.iso" in c[1]
    )
    assert idx_stop < idx_rollback < idx_orphan_list < idx_orphan_del

    # Assert postprocessing uses -I -B on both helper scripts
    assert len(postprocess_cmds) == 2
    for cmd in postprocess_cmds:
        assert cmd[1:3] == ["-I", "-B"]


def test_t4_taskkill_proxmox_api_error_logs_warning(capsys: pytest.CaptureFixture[str]):
    """Nit: ProxmoxApiError during pre-fetch taskkill must log a warning to stderr."""
    guard_bytes = json.dumps({"ok": True, "checks": []}).encode("utf-8")
    csv_bytes = f"{run_lab_proxmox.EXPECTED_CSV_HEADER}\n".encode()
    done_bytes = json.dumps(
        {
            "schema_version": 1,
            "status": "ok",
            "engine_profile": "static_only",
            "run_id": "a" * 32,
            "isolation_preflight": {"die": False, "yara_ext": False, "feeds": 0},
            "manifest_sha256": "b" * 64,
            "output_sha256": {
                "guard.json": hashlib.sha256(guard_bytes).hexdigest(),
                "results.csv": hashlib.sha256(csv_bytes).hexdigest(),
            },
        }
    ).encode("utf-8")
    files = {
        r"C:\lab_out\DONE.json": done_bytes,
        r"C:\lab_out\guard.json": guard_bytes,
        r"C:\lab_out\results.csv": csv_bytes,
    }

    class _StubClient:
        def agent_exec_wait(self, _vmid: int, _cmd: list[str]) -> dict[str, Any]:
            raise run_lab_proxmox.ProxmoxApiError("qga exec busy", status_code=500)

        def agent_file_read_bytes(self, _vmid: int, path: str) -> bytes:
            return files[path]

    rc, done_obj, collected = run_lab_proxmox._fetch_and_validate_outputs(
        _StubClient(),  # type: ignore[arg-type]
        202,
        guest_out_dir=r"C:\lab_out",
        expected_manifest_sha="b" * 64,
        expected_engine_profile="static_only",
        expected_run_id="a" * 32,
        fetch_eval_json=False,
    )
    assert rc == 0
    assert done_obj["status"] == "ok"
    assert set(collected) == {"DONE.json", "guard.json", "results.csv"}
    err = capsys.readouterr().err
    assert "taskkill labrunner failed" in err
    assert "qga exec busy" in err


def test_t4_copy_tree_writable_rejects_sevenz_dir_and_uses_nofollow_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """M1 + CWE-367: directory named 7z.exe rejected, and O_NOFOLLOW open blocks late symlink swap."""
    src_dir = tmp_path / "bundle_with_dir"
    (src_dir / "7Z.EXE").mkdir(parents=True)
    with pytest.raises(run_lab_proxmox.PreflightError, match="untrusted"):
        run_lab_proxmox._copy_tree_writable(
            src_dir, tmp_path / "dst1", reject_names=run_lab_proxmox._SEVENZ_NAMES
        )

    # Simulate a late ELOOP from os.open(..., O_NOFOLLOW) even if pre-check passed
    src_file_dir = tmp_path / "bundle_toctou"
    src_file_dir.mkdir()
    victim = src_file_dir / "helper.dll"
    victim.write_bytes(b"DLL")

    real_open = run_lab_proxmox.os.open

    def _eloop_open(path: str, flags: int, *args: Any, **kwargs: Any) -> int:
        if Path(path) == victim:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        return real_open(path, flags, *args, **kwargs)

    import errno

    monkeypatch.setattr(run_lab_proxmox.os, "open", _eloop_open)
    with pytest.raises(run_lab_proxmox.PreflightError, match="rejected"):
        run_lab_proxmox._copy_tree_writable(src_file_dir, tmp_path / "dst2")


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell GUI-subsystem test requires Windows")
def test_t3_sandbox_inner_gui_subsystem_wait_quoting_and_missing_csv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PE GUI-subsystem stub proves WaitForExit, ExitCode, quoting, and fail-closed CSV check."""
    staging, manifest_path, manifest_sha = _stage_minimal_corpus(tmp_path)
    in_dir = staging / "input_ro"
    manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    mal_entry = next(e for e in manifest_obj["files"] if e["label"] == "malicious")
    benign_entry = next(e for e in manifest_obj["files"] if e["label"] == "benign")

    shutil.copyfile(LAB_GUARD, in_dir / "lab_guard.ps1")
    run_id = "b" * 32
    (in_dir / "sandbox_cfg.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "guest_mode": "proxmox",
                "engine_profile": "static_only",
                "no_remediate": False,
                "run_id": run_id,
                "manifest_sha256": manifest_sha,
                "zip_password": "infected",
                "auto_shutdown": False,
            }
        ),
        encoding="utf-8",
    )

    state_p = tmp_path / "guard_state.json"
    state_p.write_text(
        json.dumps(
            {
                "adapters": [],
                "default_routes": [],
                "dns_servers": [],
                "dns_resolves": False,
                "shared_folders": [],
                "usb_storage": [],
                "is_admin": False,
                "defender_rtp_disabled": True,
                "eicar_ondemand_ok": True,
            }
        ),
        encoding="utf-8",
    )

    bundle_dir = tmp_path / "malaz bundle with spaces"
    bundle_dir.mkdir()
    mal_payload_hex = (b"%PDF-1.7\nmalicious_dummy\n%%EOF\n").hex()
    sevenz_cs = f"""
using System;
using System.IO;
public class Program {{
    public static int Main(string[] args) {{
        if (args.Length > 0 && args[0] == "l") {{
            Console.WriteLine("Path = archive.zip");
            Console.WriteLine("----------");
            Console.WriteLine("Path = payload.pdf");
            Console.WriteLine("Folder = -");
            Console.WriteLine("Attributes = A");
            return 0;
        }}
        if (args.Length > 0 && args[0] == "e") {{
            string outDir = "";
            foreach (var a in args) {{
                if (a.StartsWith("-o")) outDir = a.Substring(2);
            }}
            Directory.CreateDirectory(outDir);
            string hex = "{mal_payload_hex}";
            byte[] raw = new byte[hex.Length / 2];
            for (int i = 0; i < raw.Length; i++)
                raw[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            File.WriteAllBytes(Path.Combine(outDir, "payload.pdf"), raw);
            return 0;
        }}
        return 1;
    }}
}}
"""
    gui_malaz_cs = f"""
using System;
using System.IO;
using System.Text;
using System.Threading;
public class Program {{
    public static int Main(string[] args) {{
        string csvPath = "";
        string jsonPath = "";
        for (int i = 0; i < args.Length; i++) {{
            if (args[i] == "--csv" && i + 1 < args.Length) csvPath = args[i + 1];
            if (args[i] == "--json" && i + 1 < args.Length) jsonPath = args[i + 1];
        }}
        string mode = Environment.GetEnvironmentVariable("MALAZ_TEST_GUI_MODE") ?? "ok";
        Thread.Sleep(400);
        if (mode == "nonzero") return 7;
        if (mode == "missing_csv") return 0;
        if (mode == "empty_csv") {{
            File.WriteAllBytes(csvPath, new byte[0]);
            return 0;
        }}
        var enc = new UTF8Encoding(false);
        string csv = "Gruppe,Datei,Typ,Urteil,Score,Top-Findings,Ungeprueft,Datei_ID\\n"
            + "bad,{mal_entry['name']},pdf,ROT,85,PDF_JS,,{mal_entry['name']}\\n"
            + "good,{benign_entry['name']},txt,GR\\u00dcN,0,,,{benign_entry['name']}\\n";
        File.WriteAllText(csvPath, csv, enc);
        string jb64 = "eyJzY2hlbWEiOiJtYWxhei5ldmFsdWF0aW9uLzEiLCJtb2RlIjp7ImF2X2Vu"
            + "Z2luZXMiOiJkaXNhYmxlZCJ9fQ==";
        File.WriteAllBytes(jsonPath, Convert.FromBase64String(jb64));
        return 0;
    }}
}}
"""
    helper = tmp_path / "compile_gui_stubs.ps1"
    helper.write_text(
        f"""
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
{gui_malaz_cs}
'@ -OutputAssembly '{bundle_dir / "Malaz.exe"}' -OutputType WindowsApplication
Add-Type -TypeDefinition @'
{sevenz_cs}
'@ -OutputAssembly '{bundle_dir / "7za.exe"}' -OutputType ConsoleApplication
""",
        encoding="utf-8",
    )
    comp = _run_ps(helper, [])
    helper.unlink(missing_ok=True)
    assert comp.returncode == 0, f"GUI stub compile failed: {comp.stderr}"

    def _run_case(mode: str, tag: str) -> tuple[subprocess.CompletedProcess[str], Path]:
        monkeypatch.setenv("MALAZ_TEST_GUI_MODE", mode)
        out_dir = tmp_path / f"out {tag} with spaces"
        work_dir = tmp_path / f"work {tag} with spaces"
        out_dir.mkdir()
        work_dir.mkdir()
        res = _run_ps(
            SANDBOX_INNER,
            [
                "-InDir",
                str(in_dir),
                "-MalazDir",
                str(bundle_dir),
                "-OutDir",
                str(out_dir),
                "-WorkDir",
                str(work_dir),
                "-TmpDir",
                str(tmp_path / f"tmp {tag}"),
                "-GuardStatePath",
                str(state_p),
            ],
        )
        return res, out_dir

    # 1. GUI-subsystem EXE sleeps 400ms then writes results.csv to spaced OutDir -> must wait & succeed
    res_ok, out_ok = _run_case("ok", "ok")
    assert res_ok.returncode == 0, res_ok.stderr + res_ok.stdout
    done_ok = json.loads((out_ok / "DONE.json").read_text(encoding="utf-8"))
    assert done_ok["status"] == "ok"
    csv_bytes = (out_ok / "results.csv").read_bytes()
    assert done_ok["output_sha256"]["results.csv"] == hashlib.sha256(csv_bytes).hexdigest()

    # 2. GUI-subsystem EXE returns exit code 7 -> must propagate into eval_failed / exit 3
    res_nz, out_nz = _run_case("nonzero", "nz")
    assert res_nz.returncode == 3
    done_nz = json.loads((out_nz / "DONE.json").read_text(encoding="utf-8"))
    assert done_nz["status"] == "eval_failed"
    assert "code 7" in str(done_nz.get("error") or "")

    # 3. GUI-subsystem EXE exits 0 without writing results.csv -> fail closed eval_failed / exit 3
    res_miss, out_miss = _run_case("missing_csv", "miss")
    assert res_miss.returncode == 3
    done_miss = json.loads((out_miss / "DONE.json").read_text(encoding="utf-8"))
    assert done_miss["status"] == "eval_failed"
    assert "results.csv" in str(done_miss.get("error") or "")

    # 4. GUI-subsystem EXE writes 0-byte results.csv -> fail closed eval_failed / exit 3
    res_empty, out_empty = _run_case("empty_csv", "empty")
    assert res_empty.returncode == 3
    done_empty = json.loads((out_empty / "DONE.json").read_text(encoding="utf-8"))
    assert done_empty["status"] == "eval_failed"


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell scripts target Windows")
def test_lab003_sandbox_inner_isolation_preflight_and_full_offline_staging(tmp_path: Path):
    """LAB-003: pre-flight isolation fails closed on contamination; full_offline stages LabExtras safely."""
    staging, manifest_path, manifest_sha = _stage_minimal_corpus(tmp_path, benign_ext=".txt")
    in_dir = staging / "input_ro"
    manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    mal_entry = next(e for e in manifest_obj["files"] if e["label"] == "malicious")
    benign_entry = next(e for e in manifest_obj["files"] if e["label"] == "benign")
    shutil.copyfile(LAB_GUARD, in_dir / "lab_guard.ps1")

    state_p = tmp_path / "guard_state.json"
    state_p.write_text(
        json.dumps(
            {
                "adapters": [],
                "default_routes": [],
                "dns_servers": [],
                "dns_resolves": False,
                "shared_folders": [],
                "usb_storage": [],
                "is_admin": False,
                "defender_rtp_disabled": True,
                "eicar_ondemand_ok": True,
            }
        ),
        encoding="utf-8",
    )

    mal_payload_hex = (b"%PDF-1.7\nmalicious_dummy\n%%EOF\n").hex()
    sevenz_cs = f"""
using System;
using System.IO;
public class Program {{
    public static int Main(string[] args) {{
        if (args.Length > 0 && args[0] == "l") {{
            Console.WriteLine("Path = archive.zip");
            Console.WriteLine("----------");
            Console.WriteLine("Path = payload.pdf");
            Console.WriteLine("Folder = -");
            Console.WriteLine("Attributes = A");
            return 0;
        }}
        if (args.Length > 0 && args[0] == "e") {{
            string outDir = "";
            foreach (var a in args) {{
                if (a.StartsWith("-o")) outDir = a.Substring(2);
            }}
            Directory.CreateDirectory(outDir);
            string hex = "{mal_payload_hex}";
            byte[] raw = new byte[hex.Length / 2];
            for (int i = 0; i < raw.Length; i++)
                raw[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            File.WriteAllBytes(Path.Combine(outDir, "payload.pdf"), raw);
            return 0;
        }}
        return 1;
    }}
}}
"""
    # Stub records its own exe dir, PATH, and staged yara/feed presence into probe.json
    probe_json = str(tmp_path / "malaz_probe.json")
    malaz_cs = f"""
using System;
using System.IO;
using System.Text;
public class Program {{
    public static int Main(string[] args) {{
        string csvPath = "";
        string jsonPath = "";
        bool hasWithAv = false;
        bool hasNoRem = false;
        for (int i = 0; i < args.Length; i++) {{
            if (args[i] == "--with-av") hasWithAv = true;
            if (args[i] == "--no-remediate") hasNoRem = true;
            if (args[i] == "--csv" && i + 1 < args.Length) csvPath = args[i + 1];
            if (args[i] == "--json" && i + 1 < args.Length) jsonPath = args[i + 1];
        }}
        string exeDir = AppDomain.CurrentDomain.BaseDirectory;
        bool hasExt = File.Exists(Path.Combine(exeDir, "rules", "yara", "external", "bundle.yarc"));
        bool hasSig = File.Exists(Path.Combine(exeDir, "rules", "yara", "signature_base", "bundle.yarc"));
        string lad = Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? "";
        bool hasUrls = File.Exists(Path.Combine(lad, "Malaz", "hashes", "urls.sha256"));
        bool hasBlock = File.Exists(Path.Combine(lad, "Malaz", "hashes", "blocklist.sha256"));
        string pathVal = Environment.GetEnvironmentVariable("PATH") ?? "";
        string labMode = Environment.GetEnvironmentVariable("MALAZ_LAB_MODE") ?? "";
        string probe = hasWithAv + "|" + hasNoRem + "|" + labMode + "|"
            + hasExt + "|" + hasSig + "|" + hasUrls + "|" + hasBlock + "|"
            + exeDir + "|" + pathVal;
        File.WriteAllText(@"{probe_json}", probe, new UTF8Encoding(false));
        var enc = new UTF8Encoding(false);
        string csv = "Gruppe,Datei,Typ,Urteil,Score,Top-Findings,Ungeprueft,Datei_ID\\n"
            + "bad,{mal_entry['name']},pdf,ROT,85,PDF_JS,,{mal_entry['name']}\\n"
            + "good,{benign_entry['name']},txt,GR\\u00dcN,0,,,{benign_entry['name']}\\n";
        File.WriteAllText(csvPath, csv, enc);
        string b64 = "eyJzY2hlbWEiOiAibWFsYXouZXZhbHVhdGlvbi8xIiwgIm1vZGUiOiB7Indp"
            + "dGhfYXYiOiB0cnVlLCAiZGlzYWJsZV9yZW1lZGlhdGlvbiI6IHRydWUsICJhdl9l"
            + "bmdpbmVzIjogImRlZmVuZGVyK2NsYW1hdiJ9fQ==";
        File.WriteAllBytes(jsonPath, Convert.FromBase64String(b64));
        return 0;
    }}
}}
"""
    bundle_dir = tmp_path / "bundle"
    _make_bundle_stubs(bundle_dir, malaz_cs=malaz_cs, sevenz_cs=sevenz_cs)
    (bundle_dir / "rules" / "yara").mkdir(parents=True, exist_ok=True)
    clean_localappdata = tmp_path / "clean_lad"
    clean_localappdata.mkdir()
    missing_die_cand = str(tmp_path / "nonexistent_die" / "diec.exe")
    clean_env = {
        "LOCALAPPDATA": str(clean_localappdata),
        "PATH": r"C:\Windows\System32;C:\Windows",
    }

    def _write_cfg(profile: str, *, guest_mode: str = "proxmox", no_rem: bool = False) -> None:
        (in_dir / "sandbox_cfg.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "guest_mode": guest_mode,
                    "engine_profile": profile,
                    "no_remediate": no_rem,
                    "run_id": "b" * 32,
                    "manifest_sha256": manifest_sha,
                    "zip_password": "infected",
                    "auto_shutdown": False,
                }
            ),
            encoding="utf-8",
        )

    # 1. Clean static_only passes functional isolation check
    _write_cfg("static_only", no_rem=False)
    out_clean = tmp_path / "out_clean"
    out_clean.mkdir()
    res_clean = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_clean),
            "-WorkDir", str(tmp_path / "work_clean"),
            "-TmpDir", str(tmp_path / "tmp_clean"),
            "-GuardStatePath", str(state_p),
            "-DieCandidatesOverride", missing_die_cand,
            "-EnforceIsolationCheck",
        ],
        extra_env=clean_env,
    )
    clean_diag = (
        (out_clean / "DONE.json").read_text(encoding="utf-8")
        if (out_clean / "DONE.json").exists()
        else (res_clean.stderr + res_clean.stdout)
    )
    assert res_clean.returncode == 0, clean_diag
    done_clean = json.loads((out_clean / "DONE.json").read_text(encoding="utf-8"))
    assert done_clean["isolation_preflight"] == {"die": False, "yara_ext": False, "feeds": 0}
    assert "Isolation pre-flight: die=false, yara_ext=false, feeds=0" in (
        out_clean / "sandbox.log"
    ).read_text(encoding="utf-8")

    # 2. Contaminated DIE candidate fails closed (custody_failed, exit 3)
    planted_die = tmp_path / "planted_die" / "diec.exe"
    planted_die.parent.mkdir()
    planted_die.write_bytes(b"MZ")
    out_die = tmp_path / "out_die"
    out_die.mkdir()
    res_die = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_die),
            "-WorkDir", str(tmp_path / "work_die"),
            "-TmpDir", str(tmp_path / "tmp_die"),
            "-GuardStatePath", str(state_p),
            "-DieCandidatesOverride", str(planted_die),
            "-EnforceIsolationCheck",
        ],
        extra_env=clean_env,
    )
    assert res_die.returncode == 3
    done_die = json.loads((out_die / "DONE.json").read_text(encoding="utf-8"))
    assert done_die["status"] == "custody_failed"
    assert done_die["isolation_preflight"]["die"] is True

    # 3. Contaminated LOCALAPPDATA feed file fails closed
    dirty_lad = tmp_path / "dirty_lad"
    (dirty_lad / "Malaz" / "hashes").mkdir(parents=True)
    (dirty_lad / "Malaz" / "hashes" / "urls.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
    out_feed = tmp_path / "out_feed"
    out_feed.mkdir()
    res_feed = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_feed),
            "-WorkDir", str(tmp_path / "work_feed"),
            "-TmpDir", str(tmp_path / "tmp_feed"),
            "-GuardStatePath", str(state_p),
            "-DieCandidatesOverride", missing_die_cand,
            "-EnforceIsolationCheck",
        ],
        extra_env={**clean_env, "LOCALAPPDATA": str(dirty_lad)},
    )
    assert res_feed.returncode == 3, (out_feed / "DONE.json").read_text(encoding="utf-8")
    done_feed = json.loads((out_feed / "DONE.json").read_text(encoding="utf-8"))
    assert done_feed["status"] == "custody_failed"
    assert done_feed["isolation_preflight"]["feeds"] == 1

    # 3b. Contaminated DIE in PATH fails closed
    path_die_dir = tmp_path / "path_die_bin"
    path_die_dir.mkdir()
    (path_die_dir / "diec.exe").write_bytes(b"MZ")
    out_path_die = tmp_path / "out_path_die"
    out_path_die.mkdir()
    res_path_die = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_path_die),
            "-WorkDir", str(tmp_path / "work_path_die"),
            "-TmpDir", str(tmp_path / "tmp_path_die"),
            "-GuardStatePath", str(state_p),
            "-DieCandidatesOverride", missing_die_cand,
            "-EnforceIsolationCheck",
        ],
        extra_env={**clean_env, "PATH": f"{clean_env['PATH']};{path_die_dir}"},
    )
    assert res_path_die.returncode == 3
    done_path_die = json.loads((out_path_die / "DONE.json").read_text(encoding="utf-8"))
    assert done_path_die["status"] == "custody_failed"
    assert done_path_die["isolation_preflight"]["die"] is True

    # 3c. Contaminated YARA external feed in MalazDir fails closed
    (bundle_dir / "rules" / "yara" / "external").mkdir(parents=True)
    (bundle_dir / "rules" / "yara" / "external" / "bundle.yarc").write_bytes(b"YARC")
    out_yara = tmp_path / "out_yara"
    out_yara.mkdir()
    try:
        res_yara = _run_ps(
            SANDBOX_INNER,
            [
                "-InDir", str(in_dir),
                "-MalazDir", str(bundle_dir),
                "-OutDir", str(out_yara),
                "-WorkDir", str(tmp_path / "work_yara"),
                "-TmpDir", str(tmp_path / "tmp_yara"),
                "-GuardStatePath", str(state_p),
                "-DieCandidatesOverride", missing_die_cand,
                "-EnforceIsolationCheck",
            ],
            extra_env=clean_env,
        )
        assert res_yara.returncode == 3
        done_yara = json.loads((out_yara / "DONE.json").read_text(encoding="utf-8"))
        assert done_yara["status"] == "custody_failed"
        assert done_yara["isolation_preflight"]["yara_ext"] is True
    finally:
        shutil.rmtree(bundle_dir / "rules" / "yara" / "external", ignore_errors=True)

    # 3d. Hidden .yar file in MalazDir\rules\yara\external also fails closed (-Force)
    (bundle_dir / "rules" / "yara" / "external").mkdir(parents=True)
    hidden_yar = bundle_dir / "rules" / "yara" / "external" / "hidden.yar"
    hidden_yar.write_text("rule hidden_test { condition: false }\n", encoding="utf-8")
    attr_res = subprocess.run(
        ["attrib.exe", "+H", str(hidden_yar)], capture_output=True, text=True, check=False
    )
    assert attr_res.returncode == 0, attr_res.stderr + attr_res.stdout
    out_yara_hidden = tmp_path / "out_yara_hidden"
    out_yara_hidden.mkdir()
    try:
        res_yh = _run_ps(
            SANDBOX_INNER,
            [
                "-InDir", str(in_dir),
                "-MalazDir", str(bundle_dir),
                "-OutDir", str(out_yara_hidden),
                "-WorkDir", str(tmp_path / "work_yara_hidden"),
                "-TmpDir", str(tmp_path / "tmp_yara_hidden"),
                "-GuardStatePath", str(state_p),
                "-DieCandidatesOverride", missing_die_cand,
                "-EnforceIsolationCheck",
            ],
            extra_env=clean_env,
        )
        assert res_yh.returncode == 3
        done_yh = json.loads((out_yara_hidden / "DONE.json").read_text(encoding="utf-8"))
        assert done_yh["status"] == "custody_failed"
        assert done_yh["isolation_preflight"]["yara_ext"] is True
    finally:
        subprocess.run(["attrib.exe", "-H", str(hidden_yar)], capture_output=True, check=False)
        shutil.rmtree(bundle_dir / "rules" / "yara" / "external", ignore_errors=True)

    # 3e. .yar file inside a hidden subdirectory of MalazDir\rules\yara\external also fails closed (-Force)
    hidden_sub = bundle_dir / "rules" / "yara" / "external" / "hidden_sub"
    hidden_sub.mkdir(parents=True)
    (hidden_sub / "nested.yar").write_text("rule nested_hidden { condition: false }\n", encoding="utf-8")
    attr_sub = subprocess.run(
        ["attrib.exe", "+H", str(hidden_sub)], capture_output=True, text=True, check=False
    )
    assert attr_sub.returncode == 0, attr_sub.stderr + attr_sub.stdout
    out_yara_hsub = tmp_path / "out_yara_hsub"
    out_yara_hsub.mkdir()
    try:
        res_yhs = _run_ps(
            SANDBOX_INNER,
            [
                "-InDir", str(in_dir),
                "-MalazDir", str(bundle_dir),
                "-OutDir", str(out_yara_hsub),
                "-WorkDir", str(tmp_path / "work_yara_hsub"),
                "-TmpDir", str(tmp_path / "tmp_yara_hsub"),
                "-GuardStatePath", str(state_p),
                "-DieCandidatesOverride", missing_die_cand,
                "-EnforceIsolationCheck",
            ],
            extra_env=clean_env,
        )
        assert res_yhs.returncode == 3
        done_yhs = json.loads((out_yara_hsub / "DONE.json").read_text(encoding="utf-8"))
        assert done_yhs["status"] == "custody_failed"
        assert done_yhs["isolation_preflight"]["yara_ext"] is True
    finally:
        subprocess.run(["attrib.exe", "-H", str(hidden_sub)], capture_output=True, check=False)
        shutil.rmtree(bundle_dir / "rules" / "yara" / "external", ignore_errors=True)

    # 4. full_offline rejected in sandbox guest_mode
    _write_cfg("full_offline", guest_mode="sandbox", no_rem=True)
    out_sb = tmp_path / "out_sb"
    out_sb.mkdir()
    res_sb = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_sb),
            "-WorkDir", str(tmp_path / "work_sb"),
            "-TmpDir", str(tmp_path / "tmp_sb"),
            "-GuardStatePath", str(state_p),
        ],
        extra_env=clean_env,
    )
    assert res_sb.returncode == 3
    assert json.loads((out_sb / "DONE.json").read_text(encoding="utf-8"))["status"] == "custody_failed"

    # 5. full_offline happy path stages bundle into WorkDir\malaz, overlays YARA/feeds, adds DIE to PATH
    extras_dir = tmp_path / "LabExtras"
    (extras_dir / "die").mkdir(parents=True)
    (extras_dir / "die" / "diec.exe").write_bytes(b"MZ")
    (extras_dir / "yara" / "external").mkdir(parents=True)
    (extras_dir / "yara" / "external" / "bundle.yarc").write_bytes(b"YARC")
    (extras_dir / "yara" / "signature_base").mkdir(parents=True)
    (extras_dir / "yara" / "signature_base" / "bundle.yarc").write_bytes(b"YARC")
    (extras_dir / "feeds").mkdir(parents=True)
    (extras_dir / "feeds" / "urls.sha256").write_text("a" * 64 + "\n", encoding="utf-8")
    (extras_dir / "feeds" / "domains.txt").write_text("evil.example\n", encoding="utf-8")
    (extras_dir / "feeds" / "netze.txt").write_text("198.51.100.0/24\n", encoding="utf-8")

    _write_cfg("full_offline", guest_mode="proxmox", no_rem=True)
    full_lad = tmp_path / "full_lad"
    full_lad.mkdir()
    out_full = tmp_path / "out_full"
    out_full.mkdir()
    work_full = tmp_path / "work_full"
    res_full = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_full),
            "-WorkDir", str(work_full),
            "-TmpDir", str(tmp_path / "tmp_full"),
            "-GuardStatePath", str(state_p),
            "-LabExtrasDir", str(extras_dir),
        ],
        extra_env={**clean_env, "LOCALAPPDATA": str(full_lad)},
    )
    assert res_full.returncode == 0, res_full.stderr + res_full.stdout
    done_full = json.loads((out_full / "DONE.json").read_text(encoding="utf-8"))
    assert done_full["status"] == "ok"
    assert done_full["engine_profile"] == "full_offline"
    assert done_full["av_engines"] == "defender+clamav"
    assert done_full["extras_loaded"] == {
        "die": True,
        "yara_external": True,
        "yara_signature_base": True,
        "feeds": 3,
    }
    probe_parts = (tmp_path / "malaz_probe.json").read_text(encoding="utf-8").split("|")
    assert probe_parts[:7] == ["True", "True", "1", "True", "True", "True", "False"]
    assert str(work_full / "malaz").lower() in probe_parts[7].lower()
    assert str(extras_dir / "die").lower() in probe_parts[8].lower()
    # Original read-only bundle_dir must remain untouched!
    assert not (bundle_dir / "rules" / "yara" / "external").exists()

    # 5b. full_offline prepends LabExtras\die to PATH (takes precedence over existing PATH)
    assert probe_parts[8].lower().startswith(str(extras_dir / "die").lower())

    # 5c. Isolation pre-flight catches unexpanded %VAR% in PATH, PATHEXT (diec.cmd),
    # and ignores malformed PATH segments without crashing.
    _write_cfg("static_only", no_rem=False)
    env_die_dir = tmp_path / "env_var_die"
    env_die_dir.mkdir()
    (env_die_dir / "diec.exe").write_bytes(b"MZ")
    out_env_die = tmp_path / "out_env_die"
    out_env_die.mkdir()
    res_env_die = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_env_die),
            "-WorkDir", str(tmp_path / "work_env_die"),
            "-TmpDir", str(tmp_path / "tmp_env_die"),
            "-GuardStatePath", str(state_p),
            "-DieCandidatesOverride", missing_die_cand,
            "-EnforceIsolationCheck",
        ],
        extra_env={
            **clean_env,
            "MALAZ_TEST_DIE_DIR": str(env_die_dir),
            "PATH": f"%MALAZ_TEST_DIE_DIR%;{clean_env['PATH']}",
        },
    )
    assert res_env_die.returncode == 3
    done_env_die = json.loads((out_env_die / "DONE.json").read_text(encoding="utf-8"))
    assert done_env_die["status"] == "custody_failed"
    assert done_env_die["isolation_preflight"]["die"] is True

    cmd_die_dir = tmp_path / "cmd_die"
    cmd_die_dir.mkdir()
    (cmd_die_dir / "diec.cmd").write_text("@echo off\n", encoding="utf-8")
    out_cmd_die = tmp_path / "out_cmd_die"
    out_cmd_die.mkdir()
    res_cmd_die = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_cmd_die),
            "-WorkDir", str(tmp_path / "work_cmd_die"),
            "-TmpDir", str(tmp_path / "tmp_cmd_die"),
            "-GuardStatePath", str(state_p),
            "-DieCandidatesOverride", missing_die_cand,
            "-EnforceIsolationCheck",
        ],
        extra_env={**clean_env, "PATH": f"{cmd_die_dir};{clean_env['PATH']}"},
    )
    assert res_cmd_die.returncode == 3
    done_cmd_die = json.loads((out_cmd_die / "DONE.json").read_text(encoding="utf-8"))
    assert done_cmd_die["status"] == "custody_failed"
    assert done_cmd_die["isolation_preflight"]["die"] is True

    out_bad_path = tmp_path / "out_bad_path"
    out_bad_path.mkdir()
    res_bad_path = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_bad_path),
            "-WorkDir", str(tmp_path / "work_bad_path"),
            "-TmpDir", str(tmp_path / "tmp_bad_path"),
            "-GuardStatePath", str(state_p),
            "-DieCandidatesOverride", missing_die_cand,
            "-EnforceIsolationCheck",
        ],
        extra_env={**clean_env, "PATH": f"C:\\bad|segment;{clean_env['PATH']}"},
    )
    assert res_bad_path.returncode == 0, res_bad_path.stderr + res_bad_path.stdout
    done_bad_path = json.loads((out_bad_path / "DONE.json").read_text(encoding="utf-8"))
    assert done_bad_path["isolation_preflight"] == {"die": False, "yara_ext": False, "feeds": 0}

    # 5d. full_offline fails closed if ANY of the 3 required feeds is missing
    _write_cfg("full_offline", guest_mode="proxmox", no_rem=True)
    partial_extras = tmp_path / "LabExtrasPartial"
    shutil.copytree(extras_dir, partial_extras)
    (partial_extras / "feeds" / "netze.txt").unlink()
    out_partial = tmp_path / "out_partial"
    out_partial.mkdir()
    res_partial = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_partial),
            "-WorkDir", str(tmp_path / "work_partial"),
            "-TmpDir", str(tmp_path / "tmp_partial"),
            "-GuardStatePath", str(state_p),
            "-LabExtrasDir", str(partial_extras),
        ],
        extra_env={**clean_env, "LOCALAPPDATA": str(tmp_path / "partial_lad")},
    )
    assert res_partial.returncode == 3
    done_partial = json.loads((out_partial / "DONE.json").read_text(encoding="utf-8"))
    assert done_partial["status"] == "custody_failed"
    assert "netze.txt" in str(done_partial.get("error") or "")

    # 5e. full_offline fails closed if a LabExtras subdirectory is a NTFS junction (reparse point)
    rp_extras = tmp_path / "LabExtrasReparse"
    shutil.copytree(extras_dir, rp_extras)
    real_feeds_target = tmp_path / "real_feeds_elsewhere"
    shutil.move(str(rp_extras / "feeds"), str(real_feeds_target))
    mkj = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(rp_extras / "feeds"), str(real_feeds_target)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert mkj.returncode == 0, mkj.stderr + mkj.stdout
    out_rp = tmp_path / "out_rp"
    out_rp.mkdir()
    try:
        res_rp = _run_ps(
            SANDBOX_INNER,
            [
                "-InDir", str(in_dir),
                "-MalazDir", str(bundle_dir),
                "-OutDir", str(out_rp),
                "-WorkDir", str(tmp_path / "work_rp"),
                "-TmpDir", str(tmp_path / "tmp_rp"),
                "-GuardStatePath", str(state_p),
                "-LabExtrasDir", str(rp_extras),
            ],
            extra_env={**clean_env, "LOCALAPPDATA": str(tmp_path / "rp_lad")},
        )
        assert res_rp.returncode == 3
        done_rp = json.loads((out_rp / "DONE.json").read_text(encoding="utf-8"))
        assert done_rp["status"] == "custody_failed"
        assert "reparse point" in str(done_rp.get("error") or "").lower()
    finally:
        subprocess.run(["cmd.exe", "/c", "rmdir", str(rp_extras / "feeds")], check=False)

    # 5f. full_offline fails closed if a nested entry inside LabExtras\die is a reparse point
    rp_die_extras = tmp_path / "LabExtrasDieReparse"
    shutil.copytree(extras_dir, rp_die_extras)
    real_die_db = tmp_path / "real_die_db_elsewhere"
    real_die_db.mkdir()
    (real_die_db / "sig.sg").write_text("// stub\n", encoding="utf-8")
    mkj_die = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(rp_die_extras / "die" / "db"), str(real_die_db)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert mkj_die.returncode == 0, mkj_die.stderr + mkj_die.stdout
    out_rp_die = tmp_path / "out_rp_die"
    out_rp_die.mkdir()
    try:
        res_rp_die = _run_ps(
            SANDBOX_INNER,
            [
                "-InDir", str(in_dir),
                "-MalazDir", str(bundle_dir),
                "-OutDir", str(out_rp_die),
                "-WorkDir", str(tmp_path / "work_rp_die"),
                "-TmpDir", str(tmp_path / "tmp_rp_die"),
                "-GuardStatePath", str(state_p),
                "-LabExtrasDir", str(rp_die_extras),
            ],
            extra_env={**clean_env, "LOCALAPPDATA": str(tmp_path / "rp_die_lad")},
        )
        assert res_rp_die.returncode == 3
        done_rp_die = json.loads((out_rp_die / "DONE.json").read_text(encoding="utf-8"))
        assert done_rp_die["status"] == "custody_failed"
        assert "reparse point" in str(done_rp_die.get("error") or "").lower()
    finally:
        subprocess.run(["cmd.exe", "/c", "rmdir", str(rp_die_extras / "die" / "db")], check=False)

    # 5g. full_offline fails closed with custody_failed (exit 3) on a broken junction inside LabExtras\die
    rp_die_broken = tmp_path / "LabExtrasDieBrokenReparse"
    shutil.copytree(extras_dir, rp_die_broken)
    mkj_dead = subprocess.run(
        [
            "cmd.exe",
            "/c",
            "mklink",
            "/J",
            str(rp_die_broken / "die" / "dead_db"),
            str(tmp_path / "nonexistent_die_target"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert mkj_dead.returncode == 0, mkj_dead.stderr + mkj_dead.stdout
    out_rp_dead = tmp_path / "out_rp_dead"
    out_rp_dead.mkdir()
    try:
        res_rp_dead = _run_ps(
            SANDBOX_INNER,
            [
                "-InDir", str(in_dir),
                "-MalazDir", str(bundle_dir),
                "-OutDir", str(out_rp_dead),
                "-WorkDir", str(tmp_path / "work_rp_dead"),
                "-TmpDir", str(tmp_path / "tmp_rp_dead"),
                "-GuardStatePath", str(state_p),
                "-LabExtrasDir", str(rp_die_broken),
            ],
            extra_env={**clean_env, "LOCALAPPDATA": str(tmp_path / "rp_dead_lad")},
        )
        assert res_rp_dead.returncode == 3
        done_rp_dead = json.loads((out_rp_dead / "DONE.json").read_text(encoding="utf-8"))
        assert done_rp_dead["status"] == "custody_failed"
        assert "reparse point" in str(done_rp_dead.get("error") or "").lower()
    finally:
        subprocess.run(["cmd.exe", "/c", "rmdir", str(rp_die_broken / "die" / "dead_db")], check=False)

    # 6. full_offline fails closed if forbidden blocklist.sha256 is placed in LabExtras\feeds
    (extras_dir / "feeds" / "blocklist.sha256").write_text("b" * 64 + "\n", encoding="utf-8")
    out_bad_hash = tmp_path / "out_bad_hash"
    out_bad_hash.mkdir()
    res_bad_hash = _run_ps(
        SANDBOX_INNER,
        [
            "-InDir", str(in_dir),
            "-MalazDir", str(bundle_dir),
            "-OutDir", str(out_bad_hash),
            "-WorkDir", str(tmp_path / "work_bad_hash"),
            "-TmpDir", str(tmp_path / "tmp_bad_hash"),
            "-GuardStatePath", str(state_p),
            "-LabExtrasDir", str(extras_dir),
        ],
        extra_env={**clean_env, "LOCALAPPDATA": str(tmp_path / "bad_hash_lad")},
    )
    assert res_bad_hash.returncode == 3
    done_bad_hash = json.loads((out_bad_hash / "DONE.json").read_text(encoding="utf-8"))
    assert done_bad_hash["status"] == "custody_failed"
    assert "blocklist.sha256" in str(done_bad_hash.get("error") or "")


def test_lab003_run_lab_proxmox_full_offline_profile_metadata_and_staleness(tmp_path: Path):
    """LAB-003: run_lab_proxmox treats full_offline as an AV profile (no_remediate, staleness, meta)."""
    today = dt.date(2026, 12, 15)
    fresh = "2026-12-14"
    stale = "2026-11-01"
    assert run_lab_proxmox._is_sig_stale(
        fresh, fresh, engine_profile="full_offline", av_engines="defender+clamav", today_utc=today
    ) is False
    assert run_lab_proxmox._is_sig_stale(
        stale, fresh, engine_profile="full_offline", av_engines="defender+clamav", today_utc=today
    ) is True
    assert run_lab_proxmox._is_sig_stale(
        fresh, fresh, engine_profile="full_offline", av_engines="none", today_utc=today
    ) is True

    args = run_lab_proxmox._parse_args(
        [
            "--staging-dir", str(tmp_path / "s"),
            "--malaz-bundle-dir", str(tmp_path / "b"),
            "--output-dir", str(tmp_path / "o"),
            "--engine-profile", "full_offline",
        ]
    )
    assert args.engine_profile == "full_offline"

    out_dir = tmp_path / "meta_out"
    out_dir.mkdir()
    meta_path = run_lab_proxmox._write_lab_meta(
        out_dir,
        engine_profile="full_offline",
        av_engines="defender+clamav",
        manifest_sha256="a" * 64,
        ingest_summary={"rejected_total": 0, "rejected": {}},
        sandbox_status="ok",
        build_sha="f" * 40,
        malaz_exe_sha256="c" * 64,
        done_obj={
            "defender_sig_version": "1.465.91.0",
            "defender_sig_date_utc": fresh,
            "clamav_sig_version": "daily.cld",
            "clamav_sig_date_utc": fresh,
            "extras_loaded": {
                "die": True,
                "yara_external": True,
                "yara_signature_base": True,
                "feeds": 3,
            },
        },
    )
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["engine_profile"] == "full_offline"
    assert meta["disable_remediation"] is True
    assert meta["extras_loaded"]["feeds"] == 3


def test_lab003_controller_validates_isolation_and_extras_strictly_fail_closed(tmp_path: Path):
    """LAB-003: controller rejects dirty/malformed isolation_preflight, incomplete extras_loaded,
    cross-profile mismatches, and never coerces string 'false' to True."""
    manifest_sha = "a" * 64
    run_id = "b" * 32
    guard_bytes = json.dumps({"ok": True}).encode("utf-8")
    csv_bytes = (
        run_lab_proxmox.EXPECTED_CSV_HEADER
        + "\nbad,a.exe,exe,ROT,80,PE_UNSIGNED,,a.exe\n"
    ).encode("utf-8")

    def _run_fetch(profile: str, extra_done: dict[str, object]) -> tuple[int, dict[str, object]]:
        done_obj: dict[str, object] = {
            "schema_version": 1,
            "status": "ok",
            "engine_profile": profile,
            "guest_mode": "proxmox",
            "run_id": run_id,
            "manifest_sha256": manifest_sha,
            "output_sha256": {
                "guard.json": hashlib.sha256(guard_bytes).hexdigest(),
                "results.csv": hashlib.sha256(csv_bytes).hexdigest(),
            },
            **extra_done,
        }
        done_bytes = json.dumps(done_obj).encode("utf-8")

        class _FakeClient:
            def agent_exec_wait(self, _vmid: int, _cmd: list[str], **_kw: object) -> dict[str, object]:
                return {"exited": 1, "exitcode": 0}

            def agent_file_read_bytes(self, _vmid: int, guest_path: str) -> bytes:
                if guest_path.endswith("DONE.json"):
                    return done_bytes
                if guest_path.endswith("guard.json"):
                    return guard_bytes
                if guest_path.endswith("results.csv"):
                    return csv_bytes
                raise AssertionError(guest_path)

        rc, parsed_done, _files = run_lab_proxmox._fetch_and_validate_outputs(
            _FakeClient(),  # type: ignore[arg-type]
            202,
            guest_out_dir=r"C:\lab_out",
            expected_manifest_sha=manifest_sha,
            expected_engine_profile=profile,
            expected_run_id=run_id,
            fetch_eval_json=False,
        )
        return rc, parsed_done

    clean_iso = {"die": False, "yara_ext": False, "feeds": 0}
    clean_extras = {
        "die": True,
        "yara_external": True,
        "yara_signature_base": True,
        "feeds": 3,
    }

    # Clean static_only, with_av, & full_offline succeed
    for prof in ("static_only", "with_av"):
        rc_s, _ = _run_fetch(prof, {"isolation_preflight": clean_iso})
        assert rc_s == 0
    rc_f, _ = _run_fetch("full_offline", {"extras_loaded": clean_extras})
    assert rc_f == 0

    # Missing, null, contaminated, or malformed isolation_preflight on static_only/with_av -> fail-closed
    for prof in ("static_only", "with_av"):
        for bad_done in (
            {},
            {"isolation_preflight": None},
            {"isolation_preflight": {"die": True, "yara_ext": False, "feeds": 0}},
            {"isolation_preflight": {"die": False, "yara_ext": True, "feeds": 0}},
            {"isolation_preflight": {"die": False, "yara_ext": False, "feeds": 1}},
            {"isolation_preflight": {"die": "false", "yara_ext": False, "feeds": 0}},
            {"isolation_preflight": {"die": False, "yara_ext": False, "feeds": False}},
            {"isolation_preflight": {**clean_iso, "extra": True}},
            {"isolation_preflight": clean_iso, "extras_loaded": None},
            {"isolation_preflight": clean_iso, "extras_loaded": clean_extras},
        ):
            with pytest.raises(run_lab_proxmox.IntegrityError):
                _run_fetch(prof, bad_done)

    # Missing, null, incomplete, malformed, or cross-contaminated extras_loaded on full_offline -> fail-closed
    for bad_ext in (
        {},
        {"extras_loaded": None},
        {"extras_loaded": {"die": False, "yara_external": True, "yara_signature_base": True, "feeds": 3}},
        {"extras_loaded": {"die": True, "yara_external": True, "yara_signature_base": True, "feeds": 2}},
        {"extras_loaded": {"die": "true", "yara_external": True, "yara_signature_base": True, "feeds": 3}},
        {"extras_loaded": {**clean_extras, "blocklist": True}},
        {"isolation_preflight": None, "extras_loaded": clean_extras},
        {"isolation_preflight": clean_iso, "extras_loaded": clean_extras},
    ):
        with pytest.raises(run_lab_proxmox.IntegrityError):
            _run_fetch("full_offline", bad_ext)

    # _write_lab_meta never coerces string "false" to True (drops malformed dicts)
    out_dir = tmp_path / "strict_meta"
    out_dir.mkdir()
    mp = run_lab_proxmox._write_lab_meta(
        out_dir,
        engine_profile="static_only",
        av_engines="disabled",
        manifest_sha256=manifest_sha,
        ingest_summary={"rejected_total": 0, "rejected": {}},
        sandbox_status="ok",
        build_sha="f" * 40,
        malaz_exe_sha256="c" * 64,
        done_obj={
            "isolation_preflight": {"die": "false", "yara_ext": False, "feeds": 0},
            "extras_loaded": {"die": "false", "yara_external": True, "yara_signature_base": True, "feeds": 3},
        },
    )
    meta = json.loads(mp.read_text(encoding="utf-8"))
    assert "isolation_preflight" not in meta
    assert "extras_loaded" not in meta


def test_lab003_agent_exec_wait_retries_transient_qga_timeout_only(monkeypatch: pytest.MonkeyPatch):
    """LAB-003: agent_exec_wait retries up to 3 transient HTTP 500 'got timeout' errors,
    and fails immediately on non-timeout HTTP 500 or >3 consecutive timeouts."""
    monkeypatch.setattr(run_lab_proxmox, "UPID_POLL_INTERVAL", 0.0)

    client = object.__new__(run_lab_proxmox.ProxmoxClient)
    client.node = "tulpar2"

    # Case 1: 2 transient timeouts then success
    calls = {"n": 0}

    def _req_recover(method: str, path: str, **_kw: object) -> dict[str, object]:
        if method == "POST":
            return {"pid": 42}
        calls["n"] += 1
        if calls["n"] <= 2:
            raise run_lab_proxmox.ProxmoxApiError(
                "HTTP 500: guest-exec-status failed - got timeout", status_code=500
            )
        return {"exited": 1, "exitcode": 0}

    monkeypatch.setattr(client, "request_json", _req_recover)
    res = client.agent_exec_wait(202, ["schtasks.exe"], timeout=10.0)
    assert res == {"exited": 1, "exitcode": 0}
    assert calls["n"] == 3

    # Case 2: non-timeout HTTP 500 fails immediately without retry
    calls_err = {"n": 0}

    def _req_hard500(method: str, path: str, **_kw: object) -> dict[str, object]:
        if method == "POST":
            return {"pid": 43}
        calls_err["n"] += 1
        raise run_lab_proxmox.ProxmoxApiError("HTTP 500: agent not running", status_code=500)

    monkeypatch.setattr(client, "request_json", _req_hard500)
    with pytest.raises(run_lab_proxmox.ProxmoxApiError):
        client.agent_exec_wait(202, ["schtasks.exe"], timeout=10.0)
    assert calls_err["n"] == 1

    # Case 3: >3 consecutive timeouts fail closed
    calls_to = {"n": 0}

    def _req_always_timeout(method: str, path: str, **_kw: object) -> dict[str, object]:
        if method == "POST":
            return {"pid": 44}
        calls_to["n"] += 1
        raise run_lab_proxmox.ProxmoxApiError(
            "HTTP 500: guest-exec-status failed - got timeout", status_code=500
        )

    monkeypatch.setattr(client, "request_json", _req_always_timeout)
    with pytest.raises(run_lab_proxmox.ProxmoxApiError):
        client.agent_exec_wait(202, ["schtasks.exe"], timeout=10.0)
    assert calls_to["n"] == 4


def test_proxmox_coordinated_timeout_and_sample_cap_defaults() -> None:
    """Spec 018 § 7.4: default 35-min guest timeout (< 40-min dispatch < 45-min watchdog)
    and clean-set-compatible sample caps."""
    assert run_lab_proxmox.MAX_SAMPLES_HARD_CAP == 2000
    args = run_lab_proxmox._parse_args(
        [
            "--staging-dir",
            "s",
            "--malaz-bundle-dir",
            "b",
            "--output-dir",
            "o",
            "--engine-profile",
            "static_only",
        ]
    )
    assert args.timeout_minutes == 35
    assert args.max_samples_per_run == 1500



def test_agent_file_read_retries_transient_qga_timeout(monkeypatch) -> None:
    """agent_file_read_bytes retries up to 3 transient HTTP 500 QGA timeouts."""
    import base64

    client = object.__new__(run_lab_proxmox.ProxmoxClient)
    client.node = "tulpar2"
    monkeypatch.setattr(run_lab_proxmox.time, "sleep", lambda _s: None)

    calls = {"n": 0}

    def _req_recover(method: str, path: str, **_kw: object) -> dict[str, object]:
        calls["n"] += 1
        if calls["n"] <= 2:
            raise run_lab_proxmox.ProxmoxApiError(
                "HTTP 500: guest-file-close failed - got timeout", status_code=500
            )
        return {"content": base64.b64encode(b"ok-payload").decode("ascii"), "truncated": 0}

    monkeypatch.setattr(client, "request_json", _req_recover)
    assert client.agent_file_read_bytes(202, r"C:\lab_out\DONE.json") == b"ok-payload"
    assert calls["n"] == 3

    calls_err = {"n": 0}

    def _req_not_found(method: str, path: str, **_kw: object) -> dict[str, object]:
        calls_err["n"] += 1
        raise run_lab_proxmox.ProxmoxApiError("HTTP 500: No such file", status_code=500)

    monkeypatch.setattr(client, "request_json", _req_not_found)
    with pytest.raises(run_lab_proxmox.ProxmoxApiError):
        client.agent_file_read_bytes(202, r"C:\lab_out\DONE.json")
    assert calls_err["n"] == 1
@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell isolation check runs on Windows")
def test_ux001_sandbox_inner_isolation_detects_user_die_and_yara_feeds(tmp_path: Path) -> None:
    """Spec 022 Paket C: Test-OfflineExtrasIsolation catches user DIE and YARA fallback paths."""
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    lad_clean = tmp_path / "lad_clean"
    lad_clean.mkdir()
    lad_dirty_die = tmp_path / "lad_dirty_die"
    (lad_dirty_die / "Malaz" / "tools" / "die").mkdir(parents=True)
    (lad_dirty_die / "Malaz" / "tools" / "die" / "diec.exe").write_bytes(b"MZ-diec")
    lad_dirty_yara = tmp_path / "lad_dirty_yara"
    (lad_dirty_yara / "Malaz" / "rules" / "yara" / "signature_base").mkdir(parents=True)
    (lad_dirty_yara / "Malaz" / "rules" / "yara" / "signature_base" / "bundle.yarc").write_bytes(
        b"YARA"
    )

    script_src = (ROOT / "scripts" / "sandbox_inner.ps1").read_text(encoding="utf-8")
    start = script_src.index("function Test-OfflineExtrasIsolation")
    end = script_src.index("\nfunction Write-LabLog")
    func_def = script_src[start:end]

    ps_harness = tmp_path / "probe_iso.ps1"
    ps_harness.write_text(
        func_def
        + "\n"
        + f"$env:LOCALAPPDATA = '{lad_clean}'\n"
        + "$env:PATH = ''\n"
        + f"$b = '{bundle_dir}'\n"
        + (
            f"$rClean = Test-OfflineExtrasIsolation -MalazBundleDir $b "
            f"-DieCandidates @() -LocalAppDataDirs @('{lad_clean}')\n"
        )
        + (
            f"$rDie = Test-OfflineExtrasIsolation -MalazBundleDir $b "
            f"-DieCandidates @() -LocalAppDataDirs @('{lad_dirty_die}')\n"
        )
        + (
            f"$rYara = Test-OfflineExtrasIsolation -MalazBundleDir $b "
            f"-DieCandidates @() -LocalAppDataDirs @('{lad_dirty_yara}')\n"
        )
        + "@{ clean = $rClean; die = $rDie; yara = $rYara } | ConvertTo-Json -Depth 4\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_harness)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    data = json.loads(proc.stdout)
    assert data["clean"]["die"] is False
    assert data["clean"]["yara_ext"] is False
    assert data["die"]["die"] is True
    assert data["die"]["yara_ext"] is False
    assert data["yara"]["die"] is False
    assert data["yara"]["yara_ext"] is True
