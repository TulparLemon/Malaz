# Benchmarks & Reproducible Quality Metrics

This document records Malaz's measurable detection coverage, false-positive behavior, mutation-testing registry, and scan throughput - along with the exact offline commands to reproduce every number locally.

---

## 1. Methodology & Honest Scope

Malaz evaluates quality across **three deliberately separated layers** so synthetic fixtures are never misrepresented as real-world malware detection rates:

1. **Deterministic Synthetic Corpora (CI-verified, 100% offline):**
   Built from scratch by `scripts/make_test_corpus_extended.py`, `scripts/make_benign_corpus.py`, and `scripts/make_corpus_v2.py` (550+ fixtures covering 40+ file types, attack structures, benign counterexamples, and malformed edge cases). External AV/CLI subprocesses (`windows_defender`, `clamav`, `7zip`, `die`, `capa`) and local user threat-intel feeds are explicitly disabled/pinned via `scripts/corpus_determinism.py` so results are reproducible on any Windows 10/11 machine and verified on every CI run.
   - *Completeness scope note:* Because external tools such as 7-Zip, Windows Defender, ClamAV, DIE, and capa are intentionally disabled in this static-only profile, archive formats requiring 7-Zip (`7z`/`RAR`/`CAB`/`ISO`) and AV signature hits are not credited here.
2. **Throughput & Per-Stage Latency Reference (hardware-dependent):**
   Measured with `scripts/benchmark.py`. Timings depend on CPU speed, filesystem cache, and active engines, so latency figures are documented as reference values rather than hard CI assertions.
3. **Real-World False-Positive & Isolated Live-Malware Evaluation (external / VM-only):**
   - Real-world public benign documents: `scripts/run_fp_check.py` (opt-in download into `%LocalAppData%\Malaz\fp_korpus`, never committed to Git).
   - Live malware samples: `scripts/evaluate_corpus.py`, `scripts/realworld_report.py`, `scripts/lab_guard.ps1`, and `scripts/run_lab.ps1` (strictly inside an isolated offline VM/sandbox; live malware is never stored in this repository).

---

## 2. Deterministic Static Corpus Results (CI-Verified)

The block below is generated and verified automatically by `python scripts/run_corpus.py --check-doc docs/BENCHMARKS.md` in `.github/workflows/ci.yml`:

<!-- BENCHMARK_STATS_START -->
- **Profile:** `deterministic_static_only` (offline, no external AV/CLI subprocesses)
- **Active engines:** `static_pipelines`, `yara_builtin`
- **Intentionally disabled/pinned engines:** `windows_defender`, `clamav`, `7zip`, `die`, `capa`, `user_threat_intel_feeds`
- **Registered mutation checks:** 90 (verified separately in CI via `scripts/check_tests_bite.py`)

| Synthetic Corpus | Files | RED | YELLOW | GREEN | Crashes | Unexpected Incomplete | Key Rates (denominator = all files) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Malicious fixtures (`scripts/make_test_corpus_extended.py`) | 69 | 27 | 31 | 11 | 0 | 1 | 84.1% flagged (`RED+YELLOW`), 39.1% `RED` |
| Benign fixtures (`scripts/make_benign_corpus.py`) | 28 | 0 | 0 | 28 | 0 | 0 | 0.0% `RED` FP, 0.0% `YELLOW` |
| Broad corpus v2 - malicious (`scripts/make_corpus_v2.py`) | 283 | 193 | 90 | 0 | 0 | 37 | 100.0% flagged (`RED+YELLOW`), 68.2% `RED` |
| Broad corpus v2 - benign (`scripts/make_corpus_v2.py`) | 136 | 0 | 0 | 136 | 0 | 0 | 0.0% `RED` FP, 0.0% `YELLOW` |
| Broad corpus v2 - edge cases (`scripts/make_corpus_v2.py`) | 39 | 2 | 26 | 11 | 0 | 1 | 71.8% flagged (`RED+YELLOW`), 5.1% `RED` |
<!-- BENCHMARK_STATS_END -->

---

## 3. Throughput & Per-Stage Latency Reference

Reference measurement taken on **Windows 11 x64, Python 3.12** using `scripts/benchmark.py` in **static-only** mode (`Dispatcher()` with external AV subprocesses disabled) across a **1,922-file / 43-type** multi-format benchmark set:

- **Static throughput:** 1,922 files scanned in **283.1 s** (**147 ms/file** mean, 0 crashes).
- **Typical median (`p50`) latency (static-only):** `3-9 ms` for `PNG`/`JSON`/`LNK`/`SWF`/`ZIP`/`TAR`/`GZIP`, `18 ms` for `PDF`, `47-88 ms` for `DOC`/`DOCX`/`XLSX`, `287 ms` warm for `PE` (`notepad.exe`).
- **Optional ClamAV daemon (`scripts/start_clamd.bat` + `scripts/benchmark.py --av`):** Persistent local loopback `clamd` avoids per-file database reload overhead (~18.8 s cold `clamscan` vs. ~41 ms per file with warm `clamd`).

---

## 4. Reproduce Locally

All commands below run from the repository root with `.venv` active:

```bat
REM 1. Verify the deterministic benchmark block above (CI gate, offline)
python scripts/run_corpus.py --check-doc docs/BENCHMARKS.md

REM 2. Export machine-readable JSON for all 5 deterministic synthetic corpora
python scripts/run_corpus.py --json .scratch/benchmarks.json

REM 3. Run the mutation test suite (verifies tests actually catch injected regressions)
python scripts/check_tests_bite.py

REM 4. Measure local scan throughput and per-stage latency
python scripts/benchmark.py

REM 5. Optional: measure false positives on real public documents (opt-in network download)
python scripts/run_fp_check.py

REM 6. Optional (isolated VM only): evaluate known-bad vs. known-good directories
python scripts/evaluate_corpus.py known_bad/ known_good/ --json eval.json
```

---

## 5. Real-World & AMTSO-Oriented Lab Benchmarks

To complement deterministic synthetic fixtures without contaminating them, Malaz runs an isolated offline Proxmox KVM evaluation lab (`scripts/run_lab_proxmox.py`, `scripts/lab_ingest.py`, `scripts/lab_compare.py`, `scripts/build_clean_corpus.py`, documented in [docs/LAB_WORKFLOW.md](LAB_WORKFLOW.md)).

### 5.1 AMTSO-Oriented Methodology & Statistical Honesty

1. **Strict `dev` / `cal` / `test` separation:**
   - Malware corpora are split deterministically (`--split-by-family`) into `dev` (triage) and blind `test` (promotion gate via `scripts/lab_compare.py --blind-gate --split test`).
   - Real-world clean corpora are built offline and strictly vendor/project-disjoint (`0` SHA-256 overlap, `0` vendor-group overlap) by `scripts/build_clean_corpus.py` into **`clean-cal-v1`** (400 files, calibration) and **`clean-vb100-v1`** (1,010 files, `696.16 MiB <= 900 MiB`, blind **single-shot** evaluation holdout including 150 Hard-Benign PEs in the `2-10 MiB` tier).
   - **Single-shot holdout rule:** `clean-vb100-v1` is evaluated once per rule/model version; tuning against holdout findings marks the holdout `burned` and requires a fresh disjoint build.
2. **Retrospective Offline Detection & Attribution Transparency:**
   - Evaluations on previously collected MalwareBazaar corpora are explicitly labeled **Retrospective Offline Detection** (not prospective zero-day claims).
   - Optional third-party offline modules (`DIE`, MIT `rules/yara/external`, DRL-1.1 `rules/yara/signature_base`, offline URL/domain/IP feeds excluding hash blocklists) are measured in an isolated `full_offline` lab profile (never bundled into public GPL releases) with explicit per-engine attribution and URLhaus-delta disclosure.
3. **Completeness Invariant & Exact 95% Clopper-Pearson Confidence Intervals:**
   - Every error, missing result, or `unchecked` file (e.g., `AV_SKIPPED` when Windows Defender skips files on optical/read-only media) remains in the denominator and is reported transparently via `scripts/lab_compare.py --fp-only` (`delta_unchecked` + `unchecked_by_rule`).
   - On `n = 1,010` clean files, even `0/1,010` `RED` false positives has an exact two-sided 95% Clopper-Pearson confidence interval of **`[0.00%, 0.36%]`**. Malaz therefore reports exact counts and Clopper-Pearson 95% CIs rather than unsubstantiated sub-`0.05%` claims from small clean sets.

### 5.2 Retrospective Offline Detection Across 30 Malware File Types (Phase A Baseline)

Measured on commit `4f941ce` inside an air-gapped Windows 11 24H2 KVM VM (frozen offline signatures dated **2026-12-14**: Windows Defender `1.465.91.0`, ClamAV `main.cvd`; 145 real MalwareBazaar samples across 30 file types + 163 synthetic benign controls per corpus):

| Lab Profile | Active Engines | Flagged (`>= YELLOW`) | `RED` Recall | Benign FP (`RED` / `YELLOW`) | Notes / Attribution |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `static_only` | Built-in static pipelines + built-in YARA | **123 / 145 (84.8%)** | **78 / 145 (53.8%)** | 0 / 163 (0.0%) | `0` unchecked across all 3 corpora |
| `with_av` | Static + Defender (`--no-remediate`) + ClamAV | **126 / 145 (86.9%)** | **88 / 145 (60.7%)** | 0 / 163 (0.0%) | `+6.9 pp` `RED` over `static_only` |
| `full_offline` | `with_av` + `DIE` + external/sig-base YARA + URL/Domain/IP feeds | **126 / 145 (86.9%)** | **91 / 145 (62.8%)** | 0 / 163 (0.0%) | `+2.1 pp` `RED` via `signature_base` (DRL-1.1) & `DIE`; **0 URLhaus/feed hits (`0.0 pp` URLhaus delta)** |

Per-corpus breakdown (`mb-bench-v1`: 50 samples / 10 types; `mb-diverse-v1`: 45 samples / 10 types; `mb-diverse-v2`: 50 samples / 10 types):

| Corpus | `static_only` (`>= YELLOW` / `RED`) | `with_av` (`>= YELLOW` / `RED`) | `full_offline` (`>= YELLOW` / `RED`) |
| :--- | ---: | ---: | ---: |
| `mb-bench-v1` (50 samples) | 35/50 (70.0%) / 18/50 (36.0%) | 37/50 (74.0%) / 28/50 (56.0%) | 37/50 (74.0%) / 29/50 (58.0%) |
| `mb-diverse-v1` (45 samples) | 42/45 (93.3%) / 33/45 (73.3%) | 43/45 (95.6%) / 36/45 (80.0%) | 43/45 (95.6%) / 36/45 (80.0%) |
| `mb-diverse-v2` (50 samples) | 46/50 (92.0%) / 27/50 (54.0%) | 46/50 (92.0%) / 24/50 (48.0%) | 46/50 (92.0%) / 26/50 (52.0%) |

### 5.3 Real-World Clean-Set False-Positive Baseline (Phase C, `clean-cal-v1` & `clean-vb100-v1`)

Evaluated on commit `4f941ce` (air-gapped Windows 11 24H2 KVM VM, `scripts/lab_compare.py --fp-only`, zero crashes, zero missing results, zero ingest rejections):

| Clean Set (Role) | Profile | Files (`MiB`, Vendors) | `RED` FP (95% Clopper-Pearson CI) | `YELLOW` Warnings (95% CI) | Unchecked (`delta_unchecked`) | Runtime |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `clean-cal-v1` (Calibration) | `static_only` | 400 (`161.7 MiB`, 197) | **0 / 400 (0.00%, `[0.00%, 0.92%]`)** | 11 / 400 (2.75%, `[1.38%, 4.87%]`) | 0 (`+0`) | 9.1 min |
| `clean-cal-v1` (Calibration) | `with_av` (`defender+clamav`) | 400 (`161.7 MiB`, 197) | **0 / 400 (0.00%, `[0.00%, 0.92%]`)** | 11 / 400 (2.75%, `[1.38%, 4.87%]`) | 368 (`AV_SKIPPED` on RO-ISO) | 13.0 min |
| `clean-vb100-v1` (Blind Single-Shot, aggregated `std` 860 + `hardpe` 150) | `static_only` | **1,010** (`696.2 MiB`, 471; incl. 150 PEs `2-10 MiB`) | **0 / 1,010 (0.00%, `[0.00%, 0.36%]`)** | 23 / 1,010 (2.28%, `[1.45%, 3.40%]`) | **0 (`+0`)** | 25.7 min (`14.9 + 10.8`) |

- **Transparent FP analysis (`clean-vb100-v1`, `static_only`):** Zero `RED` false positives across 1,010 diverse benign files (including 452 Windows/OSS PEs of which 150 are `2-10 MiB` Hard-Benign binaries, 102 PDFs, 66 JS files, 52 HTML files, 37 PowerShell scripts, 21 RTFs, 20 EMLs, 18 ISOs, 16 GZIPs, 16 BATs, and 15 LNKs). The 23 `YELLOW` triage warnings consist primarily of real interactive PDF forms carrying active `/XFA` / `/JS` / `/OpenAction` structures (10 PDFs) and unsigned resource-only/utility PEs (`PE_NO_IMPORTS` + `PE_UNSIGNED`, 8 / 452 PEs = 1.77%), giving an honest pre-hardening baseline against the strict `--fp-only` release target (`0 RED / <= 1 YELLOW`).

### 5.4 Offline PE-ML Engine (`EMBER2024` Pure-NumPy GBDT, `DET-006b`)

The bundled PE-ML model (`rules/models/pe_ember2024_v1.npz`, **2.29 MiB**, 950 trees, `t_med = 0.995464`, `t_high = 0.997757`, SHA-256 `a724b207989019fef69671c4b51a91edfbbdc068223a501291a537af6a40a2a6`) is trained strictly offline on the Apache-2.0 `EMBER2024` PE dataset (`joyce8/EMBER2024` revision `3d23efef7c0f`, feature extractor `FutureComputing4AI/EMBER2024` commit `0ef753e81d98`) over **2,558 leak-free PE features** (`AuthenticodeSignature` and `DataDirectories[SECURITY]` excluded) and executed in Pure-NumPy without LightGBM/SciPy runtime dependencies.

- **Bit-exact feature & inference parity:**
  - `src/malaz/core/pe_ml_features.py` vs. upstream `thrember` across **1,000 real Windows/OSS PEs**: **`0.000e+00` maximum difference** (`0 / 1,000` divergent files across all 11 feature groups; mean runtime `91.8 ms/PE`).
  - Pure-NumPy runtime (`src/malaz/core/pe_ml.py`) vs. LightGBM 4.7.0 across **1,000 validation PEs + NaN/boundary/timestamp stress probes**: **`5.55e-16` max abs diff** (`<= 1e-6`).
  - **Signature-leakage & adversarial audit:** Mixed-benign training with 2x unsigned-benign upweighting outperformed unsigned-only benign training (Val ROC-AUC `0.99573` vs `0.97283`); top-20 gain audit confirms `header.optional.checksum` at `0.98%` and `certificate` absent; adversarial fake-cert + overlay perturbation across 20 malicious PEs yielded `mean_prob_delta = -0.0014` and **`0` `PE_ML_HIGH` -> clean flips**.

**Full Chronological `EMBER2024` Test Evaluation (`scripts/eval_ember2024_benchmark.py`, Pure-NumPy runtime, `2024-09-22` to `2024-12-14`, deduplicated by SHA-256 over 539,940 unique PEs; 540,060 upstream duplicate JSONL rows skipped):**

| Subset | Unique PEs (Benign / Malicious) | ROC-AUC | PR-AUC | `FPR_unsigned` @ `t_high` (95% CP-CI upper) | `FPR_all_raw` @ `t_high` (95% CP-CI upper) | `TPR_unsigned` @ `t_high` (`>= 60%`) | `TPR_unsigned` @ `t_med` (`>= 75%`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Win32` | 359,994 (179,994 / 180,000) | 0.99646 | 0.99677 | 0.0117% (`<= 0.0221%`) | 0.0233% (`<= 0.0315%`) | 76.13% | 79.77% |
| `Win64` | 119,993 (59,993 / 60,000) | 0.99744 | 0.99775 | 0.0360% (`<= 0.0663%`) | 0.0167% (`<= 0.0307%`) | 80.69% | 84.09% |
| `Dot_Net` | 59,953 (29,953 / 30,000) | 0.99655 | 0.99669 | 0.0876% (`<= 0.1497%`) | 0.0501% (`<= 0.0826%`) | 72.94% | 78.46% |
| **Combined Test** | **539,940** (269,940 / 270,000) | **0.99666** | **0.99695** | **0.0267% (`<= 0.0377%`)** | **0.0248% (`<= 0.0315%`)** | **76.81%** | **80.61%** |

- **`EMBER2024` Evasive Challenge Set (`6,315` total / `4,868` PE):** Pure-NumPy PE-ML alone detects **28.97%** of evasive challenge PEs at `t_high` and **31.20%** at `t_med` (unsigned PE subset: 18.29% / 19.24%), before YARA/CAPA/AV engines run.
- **All 4 release gates passed (`all_passed: true`):** `CP95(FPR_unsigned) = 0.0377% <= 0.05%`, `CP95(FPR_all_raw) = 0.0315% <= 0.05%`, `TPR_unsigned@t_med = 80.61% >= 75%`, `TPR_unsigned@t_high = 76.81% >= 60%`.

### 5.5 Post-PE-ML Real-World Ablation & Unburned Single-Shot `clean-vb100-v2`

Evaluated on the compiled Nuitka standalone bundle (`a60e90f`, PE-ML active) vs. the `4f941ce` baseline on the air-gapped Windows 11 24H2 KVM VM (`VM 202`):

**3-Corpus Real-World Malware Ablation (`145` Malware Samples across 30 File Types, `163` Benign Controls per corpus):**

| Profile | Triage Recall `>= YELLOW` (`4f941ce` -> `a60e90f`) | Strict `RED` Recall (`4f941ce` -> `a60e90f`) | Standalone `pe` Type (`n=10`, `>= YELLOW`) | `RED` FP (`0/163`) | Holdout `--blind-gate --split test` (3 corpora) |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `static_only` | 123/145 (84.8%) -> **125/145 (86.2%, `+1.4 pp`)** | 78/145 (53.8%) -> **80/145 (55.2%, `+1.4 pp`)** | 6/10 (60.0%) -> **7/10 (70.0%, `+10.0 pp`)** | **0 / 163 (0.00%)** | **3/3 PASS** (`mb-bench-v1`: `+6.67 pp` RED, `0.0 pp` FP) |
| `with_av` | 126/145 (86.9%) -> **127/145 (87.6%, `+0.7 pp`)** | 88/145 (60.7%) -> **90/145 (62.1%, `+1.4 pp`)** | 6/10 (60.0%) -> **7/10 (70.0%, `+10.0 pp`)** | **0 / 163 (0.00%)** | **3/3 PASS** (`mb-bench-v1`: `+6.67 pp` RED, `0.0 pp` FP) |
| `full_offline` | 126/145 (86.9%) -> **127/145 (87.6%, `+0.7 pp`)** | 91/145 (62.8%) -> **93/145 (64.1%, `+1.4 pp`)** | 6/10 (60.0%) -> **7/10 (70.0%, `+10.0 pp`)** | **0 / 163 (0.00%)** | **3/3 PASS** (`mb-bench-v1`: `+6.67 pp` RED, `0.0 pp` FP) |

- Per-type highlights (`static_only`): `pe` `>= YELLOW` improved `6/10 -> 7/10` (`+10.0 pp`), `7z` `>= YELLOW` improved `4/5 -> 5/5` (`+20.0 pp`), and `zip` `RED` improved `12/31 -> 14/31` (`+6.5 pp`, PE-ML scoring nested PE payloads inside archives), with zero regressions across all 20 malicious file types.

**Unburned Clean-Set Single-Shot Verification (`clean-cal-v1` + fresh vendor-disjoint `clean-vb100-v2`, `scripts/lab_compare.py --fp-only`):**

| Clean Set (Role) | Build (`Profile`) | Files (`MiB`, Fresh Vendors, Verified Unsigned PEs) | `RED` FP (95% Clopper-Pearson CI) | `YELLOW` Warnings (Delta vs `4f941ce`) | Unchecked / Errors | Gate |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| `clean-cal-v1` (Calibration) | `a60e90f` (`static_only`) | 400 (`161.7 MiB`, 197 vendors) | **0 / 400 (0.00%, `[0.00%, 0.92%]`)** | 11 / 400 (`+0.00 pp`, 0 PE-ML FPs) | 0 / 0 | **PASS** |
| `clean-vb100-v2` (Unburned Single-Shot, `std` 860 + `hardpe` 150) | `4f941ce` Baseline (`static_only`) | **1,010** (`766.7 MiB`, 481 fresh vendors; 449 PEs incl. 296 verified unsigned & 150 `2-10 MiB` Hard-PEs) | **0 / 1,010 (0.00%, `[0.00%, 0.36%]`)** | 5 / 1,010 (0.50%, `[0.16%, 1.15%]`) | 0 / 0 | Baseline |
| `clean-vb100-v2` (Unburned Single-Shot, `std` 860 + `hardpe` 150) | `a60e90f` PE-ML (`static_only`) | **1,010** (`766.7 MiB`, 481 fresh vendors; 449 PEs incl. 296 verified unsigned & 150 `2-10 MiB` Hard-PEs) | **0 / 1,010 (0.00%, `[0.00%, 0.36%]`)** | **5 / 1,010 (`+0.00 pp`, 0 PE-ML FPs)** | **0 / 0** | **PASS** |

- **Zero PE-ML false positives on unburned real-world software:** `clean-vb100-v2` has `0` SHA-256 overlap and `0` vendor overlap with `clean-cal-v1` and `clean-vb100-v1`, and explicitly includes **150 verified unsigned OSS PEs `<= 2 MiB`** plus **146 verified unsigned Hard-Benign OSS PEs `2-10 MiB`** (`clean-vb100-v2-hardpe`: **150 / 150 clean, 0 RED, 0 YELLOW**). Total runtime overhead of PE-ML across all 1,010 files was `+2.4 min` (`31.1 min` vs. `28.7 min` baseline).

### 5.6 Offline PDF-ML Engine (`EMBER2024` Pure-NumPy GBDT, `DET-007a`)

The bundled PDF-ML model (`rules/models/pdf_ember2024_v1.npz`, **0.296 MiB**, 339 trees, `t_med = 0.880192`, `t_high = 0.880193`, SHA-256 `83ff133df2bdfff01b11fa25e925897494709e7faf1744c85a25ec34b4e9b21c`) is trained strictly offline via `scripts/train_pdf_ml_model.py` on the Apache-2.0 `EMBER2024` PDF dataset (`joyce8/EMBER2024` revision `3d23efef7c0f`, feature extractor `FutureComputing4AI/EMBER2024` commit `0ef753e81d98`) over **696 format-agnostic features** (`src/malaz/core/ember_common_features.py`, zero `pefile` imports) and executed through the shared Pure-NumPy GBDT engine (`src/malaz/core/gbdt_ml.py`, `src/malaz/core/pdf_ml.py`).

- **Pinned dataset archive SHA-256 checksums:**
  - `PDF_train.zip`: `83a52378e9e5ea2478832443ff449ecba85050bbda111df074b633f822c8a2de` (52 chronological weeks, 104,000 PDFs; strict 3-way split: Weeks 1-44 train `88,000`, Weeks 45-48 early stopping `8,000`, Weeks 49-52 + `clean-cal-v1`/`corpus_v2` benign calibration `8,000 + 60`)
  - `PDF_test.zip`: `953742edb8bbe1f729f32b546c142f8600811a16652822473222e48fc9e826dc` (Weeks 53-64, 24,000 chronological PDFs: 12,000 benign + 12,000 malicious; `0` SHA-256 overlap with train)
  - `challenge.zip`: `dd215997b10596e4397d2b305d54afe9678e91e3051918262f0172b36e40baf1` (`805` PDFs with `file_type == "PDF"`; `0` SHA-256 overlap with train)
- **Feature & inference parity:**
  - `src/malaz/core/ember_common_features.py` vs. upstream `thrember` v3 across 79 real benign PDFs + synthetic edge cases: **`0.000e+00` maximum absolute difference** (`64 MiB` adversarial `b"aaaaa\x00"` string-flood bomb safely rejected in `1.20 s` via `PDF_ML_SKIPPED`).
  - LightGBM vs. Pure-NumPy (`src/malaz/core/gbdt_ml.py`) across 1,010 calibration + NaN/boundary vectors: **`6.106e-16` maximum absolute difference**.
  - Top-5 gain features: `strings.count./URI` (48.82%), `byteentropy.bin_66` (5.80%), `byteentropy.bin_70` (3.74%), `strings.count.javascript` (3.74%), `strings.count.https://` (2.84%); `general.size` gain share is only `0.48%`.
- **Single-shot unburned `EMBER2024` `PDF_test` & `challenge` evaluation:**

| Dataset | PDFs (Benign / Malicious) | ROC-AUC | PR-AUC | `FPR` @ `t_high` (95% Clopper-Pearson CI) | `TPR` @ `t_high` (`>= 70%`) | `TPR` @ `t_med` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `PDF_test` (Weeks 53-64) | **24,000** (12,000 / 12,000) | **0.99035** | **0.99249** | **12 / 12,000 = 0.1000%** (`[0.0517%, 0.1746%]`) | **84.33%** (10,120 / 12,000) | **84.33%** |
| `challenge` (`file_type == "PDF"`) | **805** (0 / 805) | - | - | - | **37.27%** (300 / 805) | **37.27%** |

- **Golden Snapshot & Scoring Calibration:** On the 560-file static golden snapshot (`scripts/make_golden_snapshot.py --check`), `PDF_ML_HIGH` (`weight=35`, never solo `RED`) + `PDF_LURE_IMAGE_LINK` (`weight=25`, mutually exclusive with `PDF_FULLPAGE_PHISHING_LINK`) lifted 38 malicious PDF fixtures with **0 / 164 benign drift**.

### 5.7 Offline Script & HTML ML Engine (Pure-NumPy GBDT, `DET-007b`)

The bundled Script & HTML ML model (`rules/models/script_ml_v1.npz`, **0.026 MiB** / 27,301 bytes, 164 trees, `t_med = 0.721054`, `t_high = 0.738488`, SHA-256 `4b25c42a8d7fe068c3f4a360df63866ac526ab385479a9e22c48c63393ac7fd0`, license `GPL-3.0-or-later` via `rules/models/LICENSE-Script-ML.txt`) is trained strictly offline via `scripts/train_script_ml_model.py` over **160 deterministic features** (`src/malaz/core/script_ml_features.py`, 7 canonical classes: `js`, `ps1`, `vbs`, `hta`, `batch`, `html`, `svg`; bounded `256 KiB + 64 KiB` Head+Tail window, identical train/serve deobfuscation path, URL/IP/Blob masking before MurmurHash3) and executed through the shared Pure-NumPy GBDT engine (`src/malaz/core/gbdt_ml.py`, `src/malaz/core/script_ml.py`, `src/malaz/pipelines/script_ml_stage.py`).

- **Zero-leakage, 100% SPDX-clean & air-gapped training data:**
  - **Malicious vectors:** Extracted strictly inside the air-gapped Windows analyzer VM into a 5-member numeric-only `.npz` (`allow_pickle=False`, zero strings, zero SHA-256 prefixes; `N = 393` scripts across `178` disjoint clusters, SHA-256 prefix `0ed6446ba3a31018`, 100% out-of-sample relative to all `271` `mb-1k-scripts` dev+test samples).
  - **Hard-Benign OSS scripts (`scripts/build_script_clean_set.py`):** `3,193` audited permissive OSS scripts (`MIT`/`Apache-2.0`/`BSD-2-Clause`/`BSD-3-Clause`/`ISC`/`PSF-2.0`; zero proprietary Windows OS files, zero overlap with `clean-vb100-v2`), vendor-group-disjoint `60% / 25% / 15%` split (`1,916` train / `798` + `93` `clean-cal-v1` + `24` `corpus_v2` = `915` calibration / `479` unburned Hard-Benign holdout).
- **5-fold group-disjoint CV, ablation, calibration & parity:**
  - **5-fold GroupKFold CV (160 dims, Block 1-5):** `ROC-AUC = 0.96890 +/- 0.03148` (`std <= 0.05`), `PR-AUC = 0.86127`.
  - **Ablation (68 dims, Block 1-4):** `ROC-AUC = 0.96585 +/- 0.03877`, `PR-AUC = 0.85250` (Block 5 hashed tokens/bigrams adds `+0.00305` ROC-AUC, `+0.00876` PR-AUC, and reduces fold std by `-0.00728`).
  - **Calibration (`915` benign / `79` malicious):** `ROC-AUC = 0.97626`, `max_cal_benign_prob = 0.65132`, `0 / 915` FP at `t_high` and `t_med`, `0` RED escalations at `t_med`, `TPR@t_high = 53.16%`, `TPR@t_med = 54.43%`.
  - **LightGBM vs. Pure-NumPy parity:** `3.192e-16` maximum absolute difference (`<= 1e-6`).
- **Unburned Hard-Benign holdout (`479` vendor-disjoint OSS scripts):** **`0 / 479` FP at `t_high`** (`0.00%`, 95% Clopper-Pearson CI `[0.00%, 0.77%]`), `0 / 479` at `t_med` (`0.00%`, `0` RED FP).
- **Golden Snapshot (`scripts/make_golden_snapshot.py --check`):** `SCRIPT_ML_HIGH` (`MEDIUM/25`, never solo `RED`) + `SCRIPT_ML_SUSPICIOUS` (`LOW/15`) lifted 16 malicious script/SVG fixtures with **0 / 164 benign drift**.
- **Unburned `clean-vb100-v2` single-shot evaluation (fresh Nuitka `Malaz.exe`, `--static-only`, `730.6 s`):** **`0 / 1,010` RED FP** (`0.00%`, 95% Clopper-Pearson CI `[0.00%, 0.36%]`), `5 / 1,010` YELLOW (`0.50%`, `+0.00 pp` Script-ML delta), **`0 / 200` real-script RED FP** (`0.00%`, CP95 `[0.00%, 1.83%]`; `199` GREEN / `1` pre-existing `GEN_SUSPICIOUS_STRINGS` YELLOW), `0` `SCRIPT_ML_HIGH`, `0` `SCRIPT_ML_SUSPICIOUS`, `0` `SCRIPT_ML_SKIPPED`, `0` `SCRIPT_ML_UNAVAILABLE`, `0` unexpected unchecked.
- **Out-of-sample live-malware evaluation (`mb-1k-scripts`, 271 completely unseen MalwareBazaar scripts = 156 `dev` + 115 blind `test`, commit `3664986`, air-gapped Windows 11 24H2 KVM analyzer VM, `0 / 107` benign `RED` FP across both profiles):**

| Profile | `dev` Split (`156` unseen scripts, `>= YELLOW` / `RED`) | `dev` Benign `RED` FP | Blind Holdout `--blind-gate --split test` (`115` unseen scripts) |
| :--- | ---: | ---: | :--- |
| `static_only` | `101/156 (64.7%, RED 73)` -> **`110/156 (70.5%, RED 91, +18 RED)`** | **0 / 107 (0.0%)** | **`passed: true`** (`recall_red_pp: +19.13 pp`, `fp_red_pp: 0.0`, `delta_unchecked: 0`, `SCRIPT_ML_HIGH` fired `102x`) |
| `full_offline` | `113/156 (72.4%, RED 96)` -> **`120/156 (76.9%, RED 100, +7 beyond Defender+ClamAV+YARA+DIE)`** | **0 / 107 (0.0%)** | **`passed: true`** (`recall_red_pp: +3.48 pp`, `fp_red_pp: 0.0`, `delta_unchecked: -5`, `SCRIPT_ML_HIGH` fired `92x`) |

### 5.8 Targeted RTF Detection Hardening (`DET-007c`, Spec `025`)

Data-driven analysis of the remaining non-PDF misses on `mb-1k-docs` (`315` real MalwareBazaar documents: `187` `dev` + `128` blind `test`, including `40` RTFs) showed that `.doc/.docx/.xls/.xlsx/.one` were already ~98% covered while RTF had `11/24` static and `8/24` `full_offline` `dev` misses. Stage 3 (`DET-007c`) hardened `src/malaz/core/rtf_extract.py` and `src/malaz/pipelines/generic_pipeline.py` purely with deterministic linear $O(N)$ Python stdlib parsing (zero new dependencies, zero model bytes):

- **Hardened RTF detectors & parsers:** Embedded ActiveX/HTML controls (`\objocx`/`\objhtml` with unescaped-backslash guard), full in-memory C-level regex coverage without 4 MiB silent truncation plus `RTF_INSPECT_LIMIT` (`MEDIUM/25`, `_INCOMPLETE_RULES`) on `>16 MiB` or `\binN` overflow, backslash-/\binN-aware root-close trailing payload check (`RTF_TRAILING_PAYLOAD`, `MEDIUM/25`), `\objdata` numeric-parameter nibble-shift fix, MS-OLEDS OLE1 `LinkedObject` (`TopicName`/`ItemName`/`NetworkName`), MSComctl/URL-Moniker CLSIDs/ProgIDs, `Ole10Native` `Package` extraction (`temp_path` extension priority + closed allowlist + explicit error on malformed length), Word remote `{\*\template ...}` injection, single-pass `\'hh`/`\uN` `\fldinst` decoding (zero `HYPERLINK` false positives), and multi-block CVE-2023-21716 `\fonttbl` overflow guard (`>= 2,000` entries).
- **Clean-set & Golden verification:** `0 / 560` golden-snapshot drift (`0 / 164` benign), `0 / 16` golden UI diffs, mutation checks #1-#81, and live `clean-vb100-v2-std` (`860` real clean files including `28` real clean RTFs, fresh Nuitka `Malaz.exe` SHA `79f5c803...`, `--static-only`): **`0 / 860` RED FP** (`0.00%`, 95% Clopper-Pearson CI `[0.00%, 0.43%]`), **`28 / 28` clean RTFs `GREEN` (`0` RED FP, `0` YELLOW FP)**, `0` unchecked, `0` errors.
- **Live MalwareBazaar `mb-1k-docs` verification (commit `7e9da47`, air-gapped Windows 11 24H2 KVM analyzer VM, `0 / 163` benign `RED` FP across both profiles):**

| Profile | `mb-1k-docs` Total (`315` docs, `da791177` -> `7e9da47`) | RTF Type Total (`40` RTFs: `24` `dev` + `16` blind `test`) | Blind Holdout `--blind-gate --split test` (`128` docs incl. `16` blind RTFs) |
| :--- | ---: | ---: | :--- |
| `static_only` | `240/315 (76.2%)` -> **`253/315 (80.3%, +13 docs)`** | `26/40 (65.0%)` -> **`37/40 (92.5%, +27.5 pp)`** (`dev`: `54.2% -> 91.7%`, blind `test`: `81.2% -> 93.8%`) | **`passed: true`** (`recall_red_pp: +0.78 pp`, `fp_red_pp: 0.0`, `delta_unchecked: 0`) |
| `full_offline` | `263/315 (83.5%)` -> **`270/315 (85.7%, +7 beyond AV+YARA+DIE)`** | `30/40 (75.0%)` -> **`37/40 (92.5%, +17.5 pp)`** (`dev`: `66.7% -> 91.7%`, blind `test`: `87.5% -> 93.8%`) | **`passed: true`** (`recall_red_pp: +0.00 pp`, `fp_red_pp: 0.0`, `delta_unchecked: -1`) |

### 5.9 PE Section Entropy Sampling & Per-Architecture ML Thresholds (`DET-008c`)

Targeted improvements derived from `mb-1k-pe` Day-1 (`73` real MalwareBazaar `dev` PEs: `27` `.exe` + `46` `.dll`, `0 / 107` benign `RED` FP) and `EMBER2024` `W47-52` validation shard analysis (`540,000` PEs; zero `test`/`challenge` peeking during calibration):

- **Head/Mid/Tail PE section entropy sampling (`pe_pipeline.py`, mutation `#80`):** Sections `> 1 MiB` sample head (`512 KiB`), middle (`256 KiB`), and tail (`256 KiB`) strictly disjointly within the exact same `1 MiB` $O(1)$ budget while preserving `PE_SECTION_ENTROPY_LIMIT`.
- **SHA-256-pinned per-architecture PE-ML thresholds (`pe_ml.py`, mutation `#81`):** Enforces strict `(magic, machine)` pairing and section-backed `IMAGE_COR20_HEADER` verification (`cb >= 72`, metadata RVA/size > 0) before selecting per-arch thresholds against `PE_ML_MODEL_SHA256`:
  - `Win32`: `t_med = 0.975267`, `t_high = 0.994500` (`EMBER2024 Win32_test` 1/10th: `71.97% -> 76.74%`, `+4.77 pp` TPR_u at `0.0502%` FPR_u; `0 / 92` real benign hits, `max = 0.0097`)
  - `Win64`: `t_med = 0.991119`, `t_high = 0.995465` (`EMBER2024 Win64_test` 1/10th: `78.04% -> 81.34%`, `+3.30 pp` TPR_u at `0.0167%` FPR_u; `0 / 260` real benign hits, `max = 0.0307`)
  - `Dot_Net`: `t_med = 0.994433`, `t_high = 0.997899` (`EMBER2024 Dot_Net_test` 1/10th: `71.89%` TPR_u at `0.0331%` FPR_u; `0 / 7` real benign hits, `max = 0.0260`; `t_high` stricter than Spec-021b global `0.997757`)
  - **Combined (`53,848` benign / `54,152` malicious unsigned test sample):** **`73.39% -> 77.23%` (`+3.84 pp` TPR_u) at `0.0409%` (`<= 0.05%`) FPR_u**, **`0 / 164` golden benign drift**, (*note: fresh `clean-eval-v3-pe` `>= 600` OSS installer holdout remains pending for Spec `028` Phase 2*), and **2 malicious PE fixture upgrades** (`malicious/no_imports.exe`: `YELLOW 20 -> 35`, `malicious/with_pdb.exe`: `GREEN 5 -> YELLOW 20`).
