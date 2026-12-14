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

---

## 5. Phase-2 Automated Fetch, Family Split, Blind Holdout Gate & Guarded AI Dispatch

### Step 1: Zero-Unpack MalwareBazaar Fetch (`scripts/lab_fetch.py`)

Fetch password-protected real-world samples from MalwareBazaar API v1 strictly as an explicit opt-in (`MALAZ_LAB_FETCH_CONFIRM=1`) under the dedicated `lab-fetch` Linux user (never from inside the repository tree):

```bash
MALAZ_LAB_FETCH_CONFIRM=1 python scripts/lab_fetch.py \
  --out-dir /var/lib/malaz-lab/fetch_2026_12 \
  --file-types pdf,exe,js,ps1,html \
  --per-type 10 --max-total 50 \
  --api-key-file /etc/malaz-lab/mb_api_key \
  --proxy-url http://127.0.0.1:3128
```

- **Security Gates (Exit `2`):** Requires `MALAZ_LAB_FETCH_CONFIRM=1`, POSIX key-file permissions `0600`/`0400`, `--out-dir` outside the repository with zero symlinks/reparse points, fixed file-type allowlist (`ALLOWED_FILE_TYPES`), and strict `https://mb-api.abuse.ch/api/v1/` host allowlist.
- **Network & Streaming Bounds (Exit `3`):** TLS verification enforced, HTTP redirects rejected (`allow_redirects=False` so `Auth-Key` is never forwarded), JSON API responses capped at 16 MiB, ZIP downloads streamed in 64-KiB chunks capped at 64 MiB with local magic check (`PK\x03\x04`; HTTP-200 JSON responses like `file_not_found` are skipped cleanly).
- **Inner vs. Outer Hash Chain:** MalwareBazaar's `sha256_hash` identifies the **inner** sample payload (verified during zero-unpack streaming decryption by `scripts/lab_ingest.py`), not the outer encrypted ZIP container hash.
- **Immediate Free-Text Drop:** Discards all attacker-controlled metadata (`file_name`, `tags`, `comment`, `vendor_intel`) and writes only validated `sha256_hash` + sanitized `signature` into `family_map.json` (idempotent merge) alongside free-text-free `fetch_summary.json`.

### Step 2: Family-Grouped Holdout Split (`scripts/lab_ingest.py --split-by-family`)

Pass `--split-by-family` during ingest so all malicious samples of a known family land atomically in either `dev` or `test`, measuring true generalization to unseen families (`benign` and `unknown`-family samples continue to split per sample SHA-256, and `--previous-manifest` pins existing assignments):

```bash
python scripts/lab_ingest.py \
  --bad-zips /var/lib/malaz-lab/fetch_2026_12/zips \
  --benign-dir /var/lib/malaz-lab/benign_frozen \
  --family-map /var/lib/malaz-lab/fetch_2026_12/family_map.json \
  --staging-dir /var/lib/malaz-lab/corpora/mb-2026-12-a \
  --corpus-id mb-2026-12-a \
  --split-by-family
```

### Step 3: Blind Holdout Promotion Gate (`scripts/lab_compare.py --blind-gate`)

Run `--blind-gate --split test` exclusively as an admin / pre-merge promotion check (never exposed directly as an oracle to AI optimization loops):

```bash
python scripts/lab_compare.py \
  --baseline /var/lib/malaz-lab/runs/baseline_v1 \
  --current /var/lib/malaz-lab/runs/candidate_v2 \
  --split test \
  --blind-gate
```

- Emits strictly minimal JSON (`passed`, `split`, `engine_profile`, `recall_red_pp`, `fp_red_pp`, `delta_unchecked`, `delta_missing`, `delta_ingest_rejected`, `regression_codes`) with zero `by_family`, `by_type`, sample lists, or free-text reasons.
- Closed `regression_codes`: `FP_RED_INCREASE`, `RECALL_RED_DROP`, `UNCHECKED_INCREASE`, `MISSING_INCREASE`, `INGEST_REJECTED_INCREASE`.
- Exit codes: `0` pass, `1` regression detected, `2` invalid input/metadata/profile/corpus mismatch.

### Step 4: Multi-UID Controller Isolation & SSH Forced-Command (`scripts/lab_ai_dispatch.py`)

Separate privileges across four dedicated Linux users on the controller KVM VM with `table inet` (IPv4 + IPv6) UID-scoped `nftables` rules (`meta skuid`; block `lab-ai` from loopback proxy port `3128` as well) and a shared `malaz-lab` group with setgid directories (`chmod 2770` on `bundles_dir`/`runs_dir`/`state_dir`, `2750` on `corpora_dir`, and `umask 0027` in `fetch-and-ingest`/`run-lab-proxmox`, so `lab-runner` can read uploaded bundles (`0440`/`0550`) and frozen corpora while writing into `02770` per-run directories, and `lab-fetch` can write group-readable `--result-json` files into `state_dir`):

| Linux UID | Network Egress (`nftables`) | Secrets Accessible | Responsibility |
| :--- | :--- | :--- | :--- |
| `lab-proxy` | DNS + `443/tcp` only (enforces strict `CONNECT ^mb-api\.abuse\.ch:443$` allowlist; denies all other hosts) | **None** | Runs the local loopback allowlist CONNECT proxy (`127.0.0.1:3128`) |
| `lab-fetch` | Loopback `127.0.0.1:3128` only (zero direct internet/LAN egress) | `/etc/malaz-lab/mb_api_key` (`0400`, `lab-fetch:root`) | Runs `/opt/malaz-lab/bin/fetch-and-ingest` (`scripts/lab_fetch.py` + `scripts/lab_ingest.py --split-by-family` + authoritative daily quota check) into immutable frozen corpus snapshots |
| `lab-runner` | Proxmox VE API port (`<pve-host>:8006` only; zero internet/DNS) | `/etc/malaz-lab/pve_token` (`0400`, `lab-runner:root`) | Runs `scripts/run_lab_proxmox.py` + `scripts/lab_ai_export.py` |
| `lab-ai` | **Zero internet / zero LAN / zero DNS egress** | **None** | SSH Forced-Command entry point running `scripts/lab_ai_dispatch.py` (`/bin/sh` login shell required by OpenSSH Forced-Command with locked password; harden `sshd_config` with `AllowUsers`, `AcceptEnv none`, `MaxSessions 2`, `ClientAliveInterval 30`, `ClientAliveCountMax 3`) |

Configure `~lab-ai/.ssh/authorized_keys` with strict key restrictions:

```text
restrict,no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,command="/opt/malaz-lab/venv/bin/python -I -B /opt/malaz-lab/scripts/lab_ai_dispatch.py --config /etc/malaz-lab/ai_dispatch.json" ssh-ed25519 <AI_PUBKEY>
```

`scripts/lab_ai_dispatch.py` parses `SSH_ORIGINAL_COMMAND` with `shlex.split` (`shell=False`) and allows exactly three commands:

1. `upload-bundle <40-hex-build-sha>`: Streams a ZIP/TAR archive (`<= 250 MiB`) from stdin, rejects symlinks/reparse points/traversal/PowerShell scripts/7-Zip/lab-control files, verifies `sha256sums.txt` 1:1 including `Malaz.exe`, and commits immutably under `<bundles_dir>/<build_sha>/`.
2. `run <frozen-corpus-id> <static_only|with_av> <40-hex-build-sha>`: Delegates via narrow `sudoers` to `lab-runner` and returns only validated free-text-free `ai_triage_dev.json` (`malaz.ai_triage_dev/1`, `dev` split only).
3. `fetch <corpus-id> <file-types-csv> <limit>`: Enforces the fixed file-type allowlist, immutable target `<corpus-id>`, per-run cap (`<= 50`), and locked UTC daily quota (`<= 200`), then delegates via narrow `sudoers` to `lab-fetch` and returns only sanitized integer counts + verified `manifest_sha256` (`malaz.ai_fetch_result/1`, zero API-key or free-text exposure).
