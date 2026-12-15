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
- **Registered mutation checks:** 50 (verified separately in CI via `scripts/check_tests_bite.py`)

| Synthetic Corpus | Files | RED | YELLOW | GREEN | Crashes | Unexpected Incomplete | Key Rates (denominator = all files) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Malicious fixtures (`scripts/make_test_corpus_extended.py`) | 69 | 25 | 23 | 21 | 0 | 0 | 69.6% flagged (`RED+YELLOW`), 36.2% `RED` |
| Benign fixtures (`scripts/make_benign_corpus.py`) | 28 | 0 | 0 | 28 | 0 | 0 | 0.0% `RED` FP, 0.0% `YELLOW` |
| Broad corpus v2 - malicious (`scripts/make_corpus_v2.py`) | 283 | 178 | 105 | 0 | 0 | 0 | 100.0% flagged (`RED+YELLOW`), 62.9% `RED` |
| Broad corpus v2 - benign (`scripts/make_corpus_v2.py`) | 136 | 0 | 0 | 136 | 0 | 0 | 0.0% `RED` FP, 0.0% `YELLOW` |
| Broad corpus v2 - edge cases (`scripts/make_corpus_v2.py`) | 39 | 2 | 26 | 11 | 0 | 0 | 71.8% flagged (`RED+YELLOW`), 5.1% `RED` |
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
| `clean-cal-v1` (Calibration) | `with_av` (`defender+clamav`) | 400 (`161.7 MiB`, 197) | **0 / 400 (0.00%, `[0.00%, 0.92%]`)** | 11 / 400 (2.75%, `[1.38%, 4.87%]`) | 357 (`AV_SKIPPED` on RO-ISO) | 13.0 min |
| `clean-vb100-v1` (Blind Single-Shot, aggregated `std` 860 + `hardpe` 150) | `static_only` | **1,010** (`696.2 MiB`, 471; incl. 150 PEs `2-10 MiB`) | **0 / 1,010 (0.00%, `[0.00%, 0.36%]`)** | 23 / 1,010 (2.28%, `[1.45%, 3.40%]`) | **0 (`+0`)** | 25.7 min (`14.9 + 10.8`) |

- **Transparent FP analysis (`clean-vb100-v1`, `static_only`):** Zero `RED` false positives across 1,010 diverse benign files (including 452 Windows/OSS PEs of which 150 are `2-10 MiB` Hard-Benign binaries, 102 PDFs, 66 JS files, 52 HTML files, 37 PowerShell scripts, 21 RTFs, 20 EMLs, 18 ISOs, 16 GZIPs, 16 BATs, and 15 LNKs). The 23 `YELLOW` triage warnings consist primarily of real interactive PDF forms carrying active `/XFA` / `/JS` / `/OpenAction` structures (10 PDFs) and unsigned resource-only/utility PEs (`PE_NO_IMPORTS` + `PE_UNSIGNED`, 8 / 452 PEs = 1.77%), giving an honest pre-hardening baseline against the strict `--fp-only` release target (`0 RED / <= 1 YELLOW`).
