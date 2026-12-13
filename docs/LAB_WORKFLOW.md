# Malaz Isolated Real-World Malware Lab Workflow

Malaz pairs synthetic regression benchmarks ([BENCHMARKS.md](BENCHMARKS.md)) with an **offline, isolated real-world malware lab** to measure true detection recall, false-positive rates, and regressions against real samples without ever unpacking decrypted malware on the host machine.

---

## 1. Two Isolation Backends (Clear Responsibility Split)

| Backend | Script | Engine Profile | Intended Use |
| :--- | :--- | :--- | :--- |
| **Windows Sandbox (`.wsb`)** | `scripts/run_lab_sandbox.ps1` + `scripts/sandbox_inner.ps1` | `static_only` (`av_engines: "disabled"`) | Fully automated, networkless throwaway isolation for Malaz static pipelines + YARA (+ optional DIE/capa). Windows Defender real-time protection is off/offline inside Windows Sandbox by design. |
| **Offline Hyper-V VM** | `scripts/run_lab.ps1` *(unchanged)* | `with_av` | Dedicated offline analyzer VM restored from a cold checkpoint with up-to-date Windows Defender / ClamAV signatures for full AV + static evaluation. |

> **Bundle Requirement for Windows Sandbox:** Place `Malaz.exe` together with portable `7z.exe` + `7z.dll` (or standalone `7za.exe`) in a single read-only bundle folder (`-MalazBundleDir`). **7-Zip `>= 25.01` is recommended** for hardened symlink/reparse-point handling; `scripts/sandbox_inner.ps1` also performs a strict `7z l -slt` pre-extract check and never passes `-snld`.

---

## 2. End-to-End Automated Windows Sandbox Workflow (`static_only`)

### Step 1: Zero-Unpack Host Ingest (`scripts/lab_ingest.py`)
Streams password-protected malware ZIPs (AES-256 and ZipCrypto via `pyzipper`) in 64 KiB chunks directly from local staging folders without ever writing decrypted malware to disk or materialising whole files in host RAM:

```powershell
python scripts/lab_ingest.py `
  --bad-zips D:\LabDrop\bad_zips `
  --benign-dir D:\LabDrop\benign `
  --staging-dir D:\MalazLab\staging_2026_11 `
  --corpus-id realworld-2026-11 `
  --password-file D:\LabDrop\zip_pw.txt
```

- **All-or-Nothing ZIP Atomicity:** If any member fails (oversize, member limit, Zip-Slip, Unix symlink, Windows reparse point, corrupt, wrong password, unencrypted), the entire ZIP is discarded and its unpacked bytes are rolled back.
- **Two-Phase Commit:** A SHA-256 `label_conflict` (same file in both malicious and benign) exits with code `1` before writing anything into `<staging-dir>\input_ro\`.
- **Outputs:** `<staging-dir>\input_ro\manifest.json` + `manifest.sha256`, `bad_zips_sha256.json`, `ingest_summary.json` + `ingest_summary.sha256`, staged encrypted ZIPs under `bad_zips\`, and benign files under `benign\`.

### Step 2: Run Isolated Sandbox Evaluation (`scripts/run_lab_sandbox.ps1`)

For a local end-to-end smoke check without starting Windows Sandbox (writes synthetic `dryrun: true` metadata):

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File scripts/run_lab_sandbox.ps1 `
  -StagingDir D:\MalazLab\staging_2026_11 `
  -OutputDir D:\MalazLab\out_dryrun `
  -DryRun
```

For a live isolated Windows Sandbox run (interactive desktop session required; `Networking=Disable`, `vGPU=Disable`, `ProtectedClient=Enable`, `ClipboardRedirection=Disable`, `PrinterRedirection=Disable`, `AudioInput=Disable`, `VideoInput=Disable`, exact 3 `<MappedFolder>` mounts):

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File scripts/run_lab_sandbox.ps1 `
  -StagingDir D:\MalazLab\staging_2026_11 `
  -MalazBundleDir D:\MalazBundle `
  -OutputDir D:\MalazLab\out_run_01 `
  -PasswordFile D:\LabDrop\zip_pw.txt
```

- Inside the guest, `scripts/sandbox_inner.ps1` runs `scripts/lab_guard.ps1 -SandboxGuest -SkipEicar` before writing any log file, verifies ZIP SHA-256s, runs the `7z l -slt` pre-extract check, unpacks each ZIP into a fresh temp directory, verifies full chain-of-custody SHA-256 hashes (malicious + benign), executes `Malaz.exe --evaluate --static-only`, and writes `DONE.json` atomically.
- On the host, `scripts/run_lab_sandbox.ps1` waits until **all** `WindowsSandbox*` processes have exited (fail-closed Exit `4` if any remain alive), validates `<OutputDir>` through the strictly read-only `Test-LabOutputDir` filter (also callable standalone via `-VerifyOutputOnly`: Win32 `FindFirstStreamW` directory/file ADS check, 0 subfolders/reparse points, strict 5-file allowlist, 0 NUL bytes, strict UTF-8/JSON/CSV, `<= 50 MiB`, `guard.json.ok == true`), writes `lab_meta.json`, and runs `scripts/realworld_report.py` + `scripts/triage_misses.py --split dev`.

### Step 3: Compare Runs & Export OpSec-Safe Public Summary (`scripts/lab_compare.py`)

```powershell
python scripts/lab_compare.py `
  --baseline D:\MalazLab\out_baseline `
  --current D:\MalazLab\out_run_01 `
  --split test `
  --json D:\MalazLab\delta.json `
  --markdown D:\MalazLab\delta.md `
  --public-summary D:\MalazLab\public_summary.md `
  --fail-on-regression
```

- **Completeness Denominator:** `missing` and `unchecked` samples are always included in the denominators of `recall_red` and `fp_red`; `--fail-on-regression` exits `1` on any FP increase, recall drop beyond `--max-recall-drop`, or increase in `unchecked`, `missing`, or `ingest_rejected`.
- **DryRun Protection:** `--public-summary` strictly rejects any run with `dryrun: true` (Exit `2`, even if `--allow-dryrun` is passed).
- **OpSec Gate (`src/malaz/lab/opsec.py`):** Before writing `--public-summary`, `find_opsec_leaks()` rejects any hex hash (`>= 32` chars), Windows/UNC/POSIX user path, email, IPv4, URL, or host `COMPUTERNAME`/`USERNAME` leak (Exit `2`, no file written).

---

## 3. Hyper-V `with_av` Runs & `lab_meta.json` Format

`scripts/run_lab.ps1` continues to drive offline Hyper-V full-AV evaluations unchanged (producing `results.report.json` and `results.summary.json`). To compare two Hyper-V `with_av` runs with `scripts/lab_compare.py`, place `report.json` (from `scripts/realworld_report.py`) alongside a `lab_meta.json` with `engine_profile: "with_av"` and `av_engines: "defender,clamav"`:

```json
{
  "schema_version": 1,
  "run_date_utc": "2026-11-26",
  "engine_profile": "with_av",
  "av_engines": "defender,clamav",
  "dryrun": false,
  "manifest_sha256": "<64-char lowercase hex>",
  "ingest_rejected": 0,
  "ingest_rejected_detail": {},
  "sandbox_status": "ok"
}
```

`scripts/lab_compare.py` enforces identical `engine_profile` values across `--baseline` and `--current` so `static_only` and `with_av` results are never mixed silently.

---

## 4. Proxmox VE 9 Headless KVM Lab & Anti-IPI AI Triage

For headless, automated `static_only` and `with_av` evaluations without an interactive Windows Sandbox desktop session, run two dedicated KVM VMs on Proxmox VE 9 (never Proxmox LXC containers for malware staging or API tokens):

1. **Controller KVM VM (Linux):** Holds staged corpora, builds a read-only UDF + Joliet-long Run-ISO (`xorriso -as mkisofs -iso-level 3 -J -joliet-long -udf -V MALAZLAB`, preserving 68–75 char `<sha256>.<ext>` filenames), and drives the analyzer VM via `scripts/run_lab_proxmox.py`.
2. **Air-Gapped Analyzer KVM VM (Windows 11, cold snapshot `clean-baseline`, no NIC):** Runs an unprivileged Scheduled Task (`MalazLabRun`) running `scripts/proxmox_guest_launch.ps1` (installed read-only at `C:\malaz_lab\launch.ps1`), which resolves the `MALAZLAB` CD-ROM dynamically and invokes `scripts/sandbox_inner.ps1` (`guest_mode: "proxmox"`).
   - For `with_av` runs, disable Defender Real-Time Protection persistently via Group Policy registry keys (leaving on-demand `MpCmdRun.exe` enabled) and freeze current Defender/ClamAV signatures into `clean-baseline`.
   - `scripts/sandbox_inner.ps1` invokes `Malaz.exe --evaluate <bad> <good> --with-av --no-remediate` with `MALAZ_LAB_MODE=1` so parallel Defender and ClamAV scans do not race quarantine removal.
   - `scripts/lab_guard.ps1 -ProxmoxGuest -ExpectDefenderRtpOff` empirically verifies that RTP is disabled and on-demand `MpCmdRun.exe -DisableRemediation` detects EICAR without deleting it.

### Least-Privilege Proxmox VE 9 API Token (`privsep=1`)

Grant identical privileges to the dedicated user and API token (never grant `VM.Snapshot` or `VM.Monitor`):

- `/vms/<analyzer-vmid>`: `VM.Audit`, `VM.PowerMgmt`, `VM.Snapshot.Rollback`, `VM.Config.CDROM`, `VM.GuestAgent.Audit`, `VM.GuestAgent.Unrestricted`
- `/storage/<lab-iso-storage>`: `Datastore.Audit`, `Datastore.AllocateTemplate`, `Datastore.Allocate` (back `<lab-iso-storage>` with a dedicated thin LV, never host `/`)

### Phase-1 Seed Corpus & Free-Text-Free AI Triage (`scripts/make_lab_seed_corpus.py`, `scripts/lab_ai_export.py`)

Before introducing live wild samples, validate the full pipeline with a deterministic, self-generated seed corpus (benign fixtures + in-memory AES-256 EICAR + `corpus_v2` malicious fixtures):

```bash
python scripts/make_lab_seed_corpus.py --out-dir /var/lib/malaz-lab/seed_v1
python scripts/lab_ingest.py   --bad-zips /var/lib/malaz-lab/seed_v1/bad_zips   --benign-dir /var/lib/malaz-lab/seed_v1/benign_v1   --family-map /var/lib/malaz-lab/seed_v1/family_map.json   --staging-dir /var/lib/malaz-lab/staging_seed_v1   --corpus-id seed-v1
python scripts/run_lab_proxmox.py   --staging-dir /var/lib/malaz-lab/staging_seed_v1   --malaz-bundle-dir /var/lib/malaz-lab/bundles/current   --output-dir /var/lib/malaz-lab/runs/seed_01   --engine-profile with_av   --pve-host <pve-host> --pve-node <pve-node> --vmid <analyzer-vmid>   --pve-token-file /etc/malaz-lab/pve_token   --pve-ca-cert /etc/malaz-lab/pve-root-ca.pem
```

- `scripts/run_lab_proxmox.py` terminates all unprivileged guest processes before pulling outputs via Proxmox VE 9 `agent/file-read?decode=0` (lossless base64, fail-closed `truncated` check, SHA-256 verification against `DONE.json.output_sha256`, double-read `DONE.json` equality) and guarantees `stop` + `clean-baseline` rollback + Run-ISO deletion in `finally`.
- `scripts/lab_ai_export.py` converts `report.json` + `lab_meta.json` into a strictly free-text-free `ai_triage_dev.json` (`malaz.ai_triage_dev/1`, `dev` split only, including both `dev_misses` and `dev_false_positives`) so AI optimization loops never ingest attacker-controlled free text or `test`-split holdout samples.
