# Changelog

All notable changes to **Malaz** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Security-relevant changes are marked with **SECURITY**.

## [Unreleased]

## [2.0.0] - 2026-12-20

Major offline detection and engine release featuring **5 bundled SHA-256-pinned Pure-NumPy ML models** (`pe_ember2024_v1.npz`, `pdf_ember2024_v1.npz`, `pdf_struct_ml_v1.npz`, `pdf_decomp_ml_v1.npz`, `script_ml_v2.npz`), migration from `yara-python` to Rust **`yara-x 1.22.1`**, Explorer right-click **`--quick-scan`**, 1-click offline expansion packs, and RTF hardening.

### Measured Live Air-Gap Lab Results (isolated air-gapped Windows 11 VM, `static_only`, no AV/YARA-ext/DIE; rates count `flagged` = YELLOW+RED)
- **`clean-vb100-v2-std` (`n=860` real clean files):** **`0/860` RED-FP (`0.00%`)**, `852/860` GREEN (`99.07%`), `0` unchecked, `0` new YELLOW-FP.
- **`mb-1k-docs` (vs. pre-retrain `DET-008b` baseline):** `dev` `149/187 (79.7%) -> 154/187 (82.4%, +2.7 pp)` | blind `test` `106/128 (82.8%) -> 108/128 (84.4%, +1.6 pp)` | `0/163` RED-FP.
- **`mb-pdfs-v2` (new `n=608`):** `dev` `300/440 (68.2%)` | blind `test` `123/168 (73.2%)` (`300` `PDF_DECOMP_ML_*` hits).
- **`mb-1k-scripts` (out-of-sample, vs. pre-retrain `DET-007b` baseline):** `dev` `110/156 (70.5%) -> 114/156 (73.1%, +2.6 pp)` | blind `test` `104/115 (90.4%) -> 106/115 (92.2%, +1.8 pp)`.
- **`mb-scripts-v2` (new `n=1,113`):** `dev` `588/627 (93.8%)` | blind `test` `463/486 (95.3%)` (`763` `SCRIPT_ML_*` hits).
- **`mb-pe-d2` (new Dec-2026 PEs `n=230`):** `dev` `76/97 (78.4%)` | blind `test` `109/133 (82.0%)`.

### Changed
- **Offline Script & HTML ML v2 (`DET-008a`, Spec 026 data-retrain on Schema v1):** Upgraded `rules/models/script_ml_v1.npz` to `rules/models/script_ml_v2.npz` (`49,787 B` / `0.047 MiB`, `247` trees, `160` features, `6,229` nodes, SHA-256 `88836e743463e54e35dfb10576a08109d02005d184ca88e4259dc8ca023341d1`, `1,346` malware vectors = `3.42x` vs `v1`'s `393`, across `437` clusters = `2.46x` vs `v1`'s `178`, 5-fold GroupKFold CV `ROC-AUC = 0.9780 +/- 0.0225`, cal `ROC-AUC = 0.9852`, `0/479` hard-benign holdout FP). On unburned `clean_eval_v3_scripts` (`n=982`, 12 new OSS vendors), `RED` dropped `3 -> 1` (`0.10%`, 95% CP CI `[0.00%, 0.57%]`, remaining: 1 PowerShell module `b4ce13ba...ps1` combining heuristic + ML) and `SCRIPT_ML` flags dropped `5 -> 2`. 6 synthetic LOLBin golden fixtures lost redundant `SCRIPT_ML_HIGH` while staying `RED` (`60-90`, `0/164` benign drift).

### Added
- **Offline Decompressed `/FlateDecode` PDF-ML (`DET-009a`, Spec 029):** Added clean-room 64-dim decompressed PDF feature extractor (`src/malaz/pipelines/pdf_decomp_ml_features.py`) with strict Bomb/DoS guards and Tri-State `NaN` completeness, pure-NumPy GBDT inference (`src/malaz/core/pdf_decomp_ml.py`), SHA-256-pinned model `rules/models/pdf_decomp_ml_v1.npz` (`30,722 B`, `180` trees, `cv_roc_auc = 0.91470`, `cv_pr_auc = 0.90749`, `0/560` OOF benign FP at `t_high`), air-gap `--extract-pdf-decomp-features` CLI (`allow_pickle=False`, 4 numeric members), single-source multi-ML anti-FP cap (`<= 35` `YELLOW`) in `core/scoring.py`, global `4.5 MiB` model budget in `check_release.py`, DE/EN/TR i18n, and **90/90 mutations** (`#87-#90`).
- **Explorer Right-Click Quick-Scan (`UX-001`, Spec `022`):**
  - Added admin-free 1-click HKCU context-menu toggle in Options (`src/malaz/core/explorer_menu.py`, `REG_SZ`, unquoted `Icon`, `MultiSelectModel=Single`, hard `--` separator, automatic DE/EN/TR label sync, stale/inconsistent repair, synced `scripts/register_explorer_menu.bat`).
  - Added strict `--quick-scan` CLI mode (`src/malaz/__main__.py`) with drive-root quote normalizer (`E:"` -> `E:\`), `QLockFile` single-instance guard, off-GUI `QuickScanWorker` (`src/malaz/workers/quick_scan_worker.py`, `QUICK_SCAN_MAX_FILES = 250`, no symlink/junction following), compact corner `QuickScanPopup` (`src/malaz/gui/quick_scan_popup.py`) with 4-state counters and §3.1 completeness banners, and zero-rescan `MainWindow.load_precomputed_results(QuickScanResult)` handoff.
- **1-Click Offline Expansion Packs (`UX-001`, Spec `022`):**
  - Added hardened SHA-256-pinned **Detect It Easy 4.0.0** (MIT) downloader/extractor (`src/malaz/core/die_update.py`, allowlisted HTTPS-only `OpenerDirector`, CLI-only allowlist without GUI binaries, fail-closed `DIE_DIEC_EXE_SHA256` verification + process-local cache + safe `cwd` in `src/malaz/analysis/die.py`).
  - Added admin-free `%LocalAppData%\Malaz` fallback (`config.USER_DATA_DIR`, `config.USER_YARA_FEEDS_DIR`) with strict single-source YARA feed precedence (`resolve_active_yara_feed_dir`), immediate chunk-level cancel across all 3 packs, `OfflinePacksDialog` (`src/malaz/gui/offline_packs_dialog.py`), scan-race deferred YARA reload in `MainWindow`, and Proxmox lab isolation checks (`scripts/sandbox_inner.ps1`).
- **Offline PDF-ML & Shared Pure-NumPy GBDT Engine (`DET-007a`, Spec `023`):**
  - Extracted the shared, TOCTOU-hardened, SHA-256-pinned, ZIP-bomb-protected Pure-NumPy GBDT loader/evaluator/cache into `src/malaz/core/gbdt_ml.py` (Layer 2) and refactored `src/malaz/core/pe_ml.py` to delegate with 100% backward compatibility.
  - Extracted the 696-dim format-agnostic `thrember` v3 feature extractor into `src/malaz/core/ember_common_features.py` (zero `pefile` imports, Apache-2.0 §4(a)–(d) notice, DoS/OOM-hardened streaming `re.finditer` with resource caps and 2 MiB chunked byte-entropy).
  - Trained and bundled `rules/models/pdf_ember2024_v1.npz` (`0.296 MiB`, 339 trees, Apache-2.0 `EMBER2024` strict 3-way chronological split via `scripts/train_pdf_ml_model.py`, `ROC-AUC = 0.99035`, `FPR@t_high = 0.1000%`, `TPR@t_high = 84.33%` on 24,000 unburned `PDF_test` PDFs, `37.27%` on 805 evasive `challenge` PDFs) wired into `PdfPipeline._pdf_ml` (`PDF_ML_HIGH`, `PDF_ML_SUSPICIOUS`, `PDF_ML_SKIPPED`, `PDF_ML_UNAVAILABLE`, running independently of `_open_pdf`) with full DE/EN/TR i18n parity and multi-model SHA-256 verification in `scripts/check_release.py` and `scripts/smoke_build.py`.
  - Added `PDF_LURE_IMAGE_LINK` (`MEDIUM/25`, mutually exclusive with `PDF_FULLPAGE_PHISHING_LINK`) detecting 1-2 page textless image-lure PDFs with external links via `pdf_streams.has_pdf_text_ops` over page and `/Form` XObjects.
- **Offline Script & HTML ML (`DET-007b`, Spec `024`):**
  - Added 160-dim deterministic script/HTML/SVG feature extractor (`src/malaz/core/script_ml_features.py`, 7 canonical classes `js`/`ps1`/`vbs`/`hta`/`batch`/`html`/`svg`, `256 KiB + 64 KiB` Head+Tail window, UTF-16/BOM decoding, identical train/serve deobfuscation path, URL/IP/Blob masking before MurmurHash3), integrity-pinned Pure-NumPy runtime (`src/malaz/core/script_ml.py`), and shared disjoint pipeline stage (`src/malaz/pipelines/script_ml_stage.py`, `SCRIPT_ML_HIGH`, `SCRIPT_ML_SUSPICIOUS`, `SCRIPT_ML_SKIPPED`, `SCRIPT_ML_UNAVAILABLE`, full DE/EN/TR i18n parity).
  - Trained and bundled `rules/models/script_ml_v1.npz` (`0.026 MiB`, 164 trees, `GPL-3.0-or-later` via `rules/models/LICENSE-Script-ML.txt`, SHA-256 `4b25c42a8d7fe068c3f4a360df63866ac526ab385479a9e22c48c63393ac7fd0`, 5-fold GroupKFold `ROC-AUC = 0.96890 +/- 0.03148`, unburned 479-file Hard-Benign holdout `0/479` FP@`t_high` `CP95 [0.00%, 0.77%]`, LightGBM-vs-NumPy parity `3.192e-16`) via `scripts/build_script_clean_set.py` (100% permissive SPDX OSS scripts) and `scripts/train_script_ml_model.py`, and expanded `scripts/check_release.py` and `scripts/smoke_build.py` to verify all 3 bundled ML models (`pe_ember2024_v1.npz`, `pdf_ember2024_v1.npz`, `script_ml_v1.npz`) and both license files.
  - Verified live out-of-sample on `mb-1k-scripts` (`271` unseen MalwareBazaar scripts: `156` `dev` + `115` blind `test`, `0.0%` RED FP): `static_only` blind holdout `passed: true` (`+19.13 pp` RED, `delta_unchecked: 0`), `full_offline` blind holdout `passed: true` (`+3.48 pp` RED beyond Defender+ClamAV+YARA+DIE, `delta_unchecked: -5`), and `0/1,010` RED FP (`0/200` real scripts) on unburned `clean-vb100-v2`.
- **Targeted RTF Detection Hardening (`DET-007c`, Spec `025`):**
  - Hardened `src/malaz/core/rtf_extract.py` and `src/malaz/pipelines/generic_pipeline.py` with unescaped `\objocx`/`\objhtml` ActiveX detection, full C-level regex coverage without 4 MiB silent truncation + `RTF_INSPECT_LIMIT` (`MEDIUM/25`, `_INCOMPLETE_RULES`), backslash-/\binN-aware `RTF_TRAILING_PAYLOAD` (`MEDIUM/25`), `\objdata` numeric-parameter nibble-shift fix, MS-OLEDS OLE1 `LinkedObject`/`MSComctl`/`Ole10Native` `Package` extraction (with `temp_path` extension priority and closed allowlist), Word remote `{\*\template ...}` detection, single-pass `\'hh`/`\uN` `\fldinst` decoding (zero `HYPERLINK` FPs), and multi-block CVE-2023-21716 `\fonttbl` overflow guard with full DE/EN/TR i18n parity.
  - Verified live on `mb-1k-docs` (`40` real MalwareBazaar RTFs: `24` `dev` + `16` blind `test`, `0/163` RED FP): RTF recall rose `65.0% -> 92.5%` (`static_only`, blind `test` `passed: true` `+0.78 pp` RED) and `75.0% -> 92.5%` (`full_offline`, `+7` RTFs missed by Defender+ClamAV+YARA+DIE, blind `test` `passed: true`, `delta_unchecked: -1`), with `0/860` RED FP and `28/28` clean RTFs `GREEN` on unburned `clean-vb100-v2-std`.
- **Verification:** Added 19 mutation checks (`scripts/check_tests_bite.py`: `#61`–`#79`).
- **PE section entropy Head/Mid/Tail sampling (`DET-008c`, #80):** Sections larger than 1 MiB now sample head (512 KiB), middle (256 KiB), and tail (256 KiB) within the same 1 MiB total budget so leading zero-padding cannot hide packed payloads while preserving `PE_SECTION_ENTROPY_LIMIT` (#80).
- **Per-architecture PE-ML calibration (`DET-008c`, #81):** Applied SHA-256-pinned thresholds per PE architecture (`Win32: 0.975267/0.994500`, `Win64: 0.991119/0.995465`, `Dot_Net: 0.994433/0.997899` vs. Spec-021b global `0.995464/0.997757`; `Dot_Net t_high` is stricter, `t_med` slightly lower) calibrated on `EMBER2024` W47-52 (`+3.84 pp` overall test TPR_u at `0.041%` FPR_u, `0/359` real benign hits; added mutation #81).
- **Offline PDF structural keyword ML (`DET-008b`, #82-#84):** Added clean-room 29-keyword pure-Python structural PDF GBDT (`rules/models/pdf_struct_ml_v1.npz`, `0.068 MiB`, 180 trees, SHA-256 `8424e97e49f78478f345f9a6e29fbc7c0fce6118ac0e68b0fce86b0057560649`, MIT-licensed `RIT-PDFMal-2026` CSV data, zero `GPL-2.0` code copied; held-out test `ROC-AUC = 0.97890`, `2/2352` FP@`t_high`, `TPR@t_high = 55.10%`, `TPR@t_med = 71.43%`) wired into `PdfPipeline._pdf_struct_ml` with a strict double-ML anti-FP cap (`<= 35` YELLOW without deterministic evidence), full DE/EN/TR i18n parity, and 4-model / 3-license verification in `scripts/check_release.py` (added mutations #82-#84).
- **YARA-X engine migration (`SEC-010`, #85-#86):** Replaced legacy C `yara-python` with memory-safe Rust **`yara-x 1.22.1`** (`BSD-3-Clause`), switching precompiled rule bundles to locally generated `.yarx` with strict `<= 64 MiB` deserialization cap, `enable_includes(False)` and `ignore_module("console")` on feeds, `max_matches_per_pattern(100)`, explicit `load_error` on legacy `.yarc`-only feeds, and **`0/560` golden-snapshot drift** (**mutation checks `#85–#86`**).

## [1.3.0] - 2026-11-27

### Added
- **Modern Phishing & Container Format Detection (`DET-001`):**
  - Added `WebContentPipeline` (`src/malaz/pipelines/web_pipeline.py`) with linear HTML5/XML scanning for **HTML smuggling** (`Blob`/`createObjectURL`/Base64-embedded PE/ZIP/ISO payloads), CHM ActiveX execution, offline credential forms, meta-refresh redirects, and active **SVG** scripts/phishing (`WEB_PARSE_LIMIT` completeness cap).
  - Added static **Microsoft OneNote (`.one`)** `FileDataStoreObject` extraction (`src/malaz/core/onenote_extract.py`) with recursive child scanning and explicit parse-error markers (`ONENOTE_PARSE_ERROR`, `ONENOTE_OBJ_ERROR`).
  - Added magic-byte detection and `7-Zip` container routing for **CHM**, **VHDX**, **NTFS**, and **FAT** disk images plus 13 additional risky archive/attachment types with full DE/EN/TR localization.
- **Offline QR & MicroQR Quishing Analysis (`DET-002`):**
  - Added 100% offline QR/MicroQR decoding (`src/malaz/core/qr_scan.py`, `src/malaz/pipelines/pdf_qr.py`, Apache-2.0 `zxing-cpp==3.2.0`) across raster images (`PNG`/`JPEG`/`GIF`/`BMP`/`WebP`/`TIFF`), PDF `/XObject /Image`, `/Annots/AP`, `/Form`, `/Pattern`, and `/SMask`/`/Mask` (with decompression/dimension bomb guards), fail-closed `QR_SCAN_INCOMPLETE` detection for PDF inline `BI`/`ID` images, email attachments, and HTML/SVG/EML `data:image/` payloads.
  - Evaluates decoded QR URLs offline against local blocklists, shorteners, credential/punycode patterns, and dangerous URI schemes with linear O(N) secret redaction and `QR_SCAN_INCOMPLETE` completeness reporting.
- **Deep Static Script Deobfuscation (`DET-003`):**
  - Added 100% stdlib, strictly linear O(N), zero-execution static deobfuscators (`src/malaz/core/script_deobf.py`, `src/malaz/core/js_deobf.py`) wired into `generic_pipeline.py`, `pdf_javascript.py`, and `web_pipeline.py`:
    - **PowerShell:** backtick state machine, `[char[]]`/`[int[]]` decoding, string concatenation, safe `-f` format evaluation, Base64 + bounded GZip/Raw-Deflate decompression, and deduplicated encoded-command extraction.
    - **Windows Batch:** caret (`^`) state machine, `set` variable/substring slicing, and replacement resolution with self-reference protection.
    - **JavaScript:** ES6 `\u{...}` escapes, shared array-join merging (including `.reverse().join()`), single-level string tables, and inline `atob()` decoding (`GEN_SCRIPT_DEOBFUSCATED`, `GEN_DEOBF_LIMIT`).
- **Automated Isolated Malware Lab (`LAB-001`):**
  - Added zero-unpack 64 KiB streaming host ingest (`scripts/lab_ingest.py`) for password-protected ZIPs (AES-256 & ZipCrypto) with atomic rollback, header-spoof/Zip-Slip/symlink/junction/`zlib`/`lzma` guards, and SHA-256 manifest self-validation.
  - Added hardened Windows Sandbox orchestration (`scripts/run_lab_sandbox.ps1`, `scripts/sandbox_inner.ps1`, `scripts/lab_guard.ps1 -SandboxGuest`) with XML-DOM `.wsb` generation, `7z l -slt` pre-extract checks, SHA-256 chain of custody, and a strictly read-only, idempotent post-exit output filter (`FindFirstStreamW` NTFS ADS checks, 0 NUL bytes, strict schema/hash checks, `-VerifyOutputOnly`, `-DryRun`).
  - Added split-filtered regression comparison (`scripts/lab_compare.py`), fail-closed OPSEC leak guard (`src/malaz/lab/opsec.py`), `scripts/triage_misses.py --split`, and operational documentation (`docs/LAB_WORKFLOW.md`).
- **Community Templates & CI-Verified Benchmarks (`TRUST-001`):**
  - Added GitHub issue/PR templates (`.github/ISSUE_TEMPLATE/`, `PULL_REQUEST_TEMPLATE.md`) and deterministic 5-corpus benchmark verification (`docs/BENCHMARKS.md`, 555 benchmark fixtures via `scripts/run_corpus.py --check-doc`; 560 golden-snapshot fixtures across 45 file types).

### Changed
- **Modularized Core & Pipeline Hotspots (`ARCH-001`):** Split `core/eml_analysis.py` (`core/eml_parser.py`), `pipelines/pdf_pipeline.py` (`pdf_streams.py`, `pdf_links.py`, `pdf_javascript.py`), and `core/dispatcher.py` (`core/container_dispatch.py`) with zero behavior change, enforced by a fail-closed facade DAG gate in `scripts/arch_gate.py`.
- Removed 7 verified unused functions/classes and their unused imports across `src/malaz/`.

### Security
- **SECURITY:** Added top-level and nested Unicode BiDi/RLO filename spoofing detection (`GEN_BIDI_NAME`, `CRITICAL`/50) via pure ASCII `ord()` checks (`U+202A..U+202E`, `U+2066..U+2069`) on both `ctx.path.name` and the extracted container display-path leaf while preserving genuine Arabic/Hebrew filenames (`0.0%` benign false positives).
- **SECURITY:** Registered 8 missing incomplete/limit/timeout indicators (`PE_LIB_MISSING`, `PE_SECTION_ENTROPY_LIMIT`, `PE_SECTION_PARSE_WARN`, `PE_TLS_PARSE_WARN`, `PE_IMPORT_PARSE_WARN`, `HEIC_BOX_LIMIT`, `OFFICE_REL_TRUNCATED`, `OFFICE_XLM_TIMEOUT`) in `models._INCOMPLETE_RULES` with full DE/EN/TR parity.
- **SECURITY:** Hardened `security/safe_extract.py` to reject embedded NUL bytes (`REASON_NUL` in `ATTACK_REASONS`) and aligned `core/yara_signature_base.py` to enforce `is_safe_member_name()` matching `core/yara_update.py`.

## [1.2.0] - 2026-11-21

### Added
- **Trilingual UI & Report Localization (`UI-006`, DE / EN / TR / System):** Zero-dependency localization catalog (`src/malaz/i18n.py`, `src/malaz/i18n_catalog.py`, `src/malaz/i18n_catalog_tr.py`) covering **German (`Deutsch`)**, **English (`English`)**, and idiomatic **Turkish (`Türkçe`)** across the entire desktop GUI, 240+ canonical rule findings, and HTML/PDF reports. Supports automatic Windows LCID detection (`System`), live language switching in **Options → Language**, and ephemeral `--lang {system,de,en,tr}` CLI overrides while keeping JSON/CSV exports 100% machine-invariant and preserving the completeness invariant (`Ungeprüft` / `Unchecked` / `Taranamadı`) in all languages.
- **Reproducible Showcase Asset Generator (`scripts/make_showcase_assets.py`):** Regenerates the English README screenshots (`docs/assets/malaz-{ui,overview,light,options}.png`) and animated walkthrough (`docs/assets/malaz-demo.gif`) deterministically from the real PySide6 application.
- **PDF structural link analysis (`PDF-001`):** Extracts `/URI` targets structurally via the bounded action-graph walk (including compressed `/ObjStm` streams and UTF-16BE/LE strings without BOM), strips C0 control characters, filters format namespaces, and checks links offline against local URL/domain/IP blocklists (`PDF_LINK`, `BINARY_IOC_BLOCKED`, `PDF_LINK_CAPPED`).
- Documented the `.eml`/`.msg` workflow for sender/phishing verification and `--lang` usage in `docs/USAGE.md`.

### Fixed
- Fixed `_EngineCapsule.set_engines()` not showing dynamically created engine badges after background `_EngineProbe` completion on an already-visible window.
- Adjusted sidebar status filter chip spacing/stretch so labels (`Alle` / `All` / `Tümü` and `OK`) render without horizontal clipping in all languages.

### Changed
- Tightened `RiskLevel.GREEN.advice` so clean static results never promise safety ("bedenkenlos") and explicitly remind users that sender authenticity and business content still require verification.

## [1.1.0] - 2026-11-18

### Changed
- Reworked the PySide6 desktop GUI ("Klare Fläche v2"): token-based dark/light/system themes (`src/malaz/design_tokens.py`), zero hardcoded hex values in GUI modules, resizable master-detail layout with nested container tree, 3 uniform engine cards, custom risk ring, structured analyst datasheet (IOCs + thin single-line SHA-256), integrated Options & Auto-Update view (including session-only static-only mode), and synchronized bottom footers with safe Explorer reveal (`SHOpenFolderAndSelectItems`).
- Added automatic display and High-DPI scaling adaptation (`HighDpiScaleFactorRoundingPolicy.PassThrough`, `QScreen.availableGeometry()` clamping for main window and dialogs, `screenChanged` re-clamping, and compact responsive layout below 1080 px).

## [1.0.0] — 2026-11-05

Initial public open-source release under **`GPL-3.0-or-later`**.

### Added
- **Desktop GUI & CLI (`PySide6`):** Dark-theme drag-and-drop triage window, per-engine verdict chips (`Defender`, `ClamAV`, `YARA`), score breakdown, safe plain-text `.eml`/`.msg` viewer, headless `--cli` / recursive folder batch scanner, `--static-only` forensic sample-preservation mode, and `--status` diagnostics.
- **Format-Aware Static Pipelines:**
  - **PDF (`pipelines/pdf_pipeline.py`):** Keyword triage, `pikepdf`/qpdf stream & incremental-save analysis, bounded action-graph traversal (`/OpenAction`, `/AA`, `/Launch`), static JS deobfuscation (`core/js_deobf.py`), and invisible-text forensics.
  - **Office (`pipelines/office_pipeline.py`):** OLE/OOXML macro & auto-exec detection (`oletools`), VBA stomping (`pcodedmp`), encoded string extraction, DDE links, Excel 4.0 (`XLM`) deobfuscation (`XLMMacroDeobfuscator`), `.xlsx` formula checks (`openpyxl`), and external OOXML template/relationship detection (`core/ooxml_rels.py`).
  - **Email (`pipelines/eml_pipeline.py`):** `.eml` and `.msg` header spoofing/phishing analysis, optional DNS SPF/DMARC lookup, local & opt-in SHA-256 URL reputation, and bounded recursive attachment scanning.
  - **Executables (`pipelines/pe_pipeline.py`, `elf_pipeline.py`, `macho_pipeline.py`):** PE/ELF/Mach-O structural inspection, Authenticode metadata, RWX/overlay checks, and optional local **Detect It Easy** (`diec.exe`) and **capa** integration.
  - **Images & Containers (`pipelines/image_pipeline.py`, `archive_pipeline.py`, `generic_pipeline.py`):** Magic-byte mismatch detection, PNG/JPEG trailer checks, HEIC/AVIF box validation, recursive `ZIP`/`TAR`/`GZIP`/`BZIP2`/`XZ` and optional `7-Zip` (`7z`/`RAR`/`CAB`/`ISO`) extraction, bundled YARA rules (`malaz_default.yar`, `malaz_extended.yar`, `malaz_unix.yar`), `.lnk`/`.rtf`/`.swf` inspection, and local SHA-256/URL/domain/CIDR blocklists with HMAC-verified local feed manifests.
- **Large-File Streaming (up to 2 GB):** Full in-memory buffer up to 64 MB; chunked 8 MB `FileSource` streaming above 64 MB with explicit partial-inspection indicators (`CORE_READ_TRUNCATED`).
- **Reporting & Exports:** Self-contained, JavaScript-free HTML5 and PDF triage reports plus CSV/JSON batch exports.
- **Packaging, CI & Verification:** PEP 621 / PEP 639 `pyproject.toml`, Nuitka standalone build (`scripts/build_nuitka.bat`), CycloneDX 1.5 runtime SBOM generator (`scripts/make_sbom.py`), OpenPGP checksum signing (`scripts/sign_sums.py`), 12-step deterministic CI gate (`scripts/ci_gate.py`), 558-file golden snapshot, and 30/30 mutation test verification (`scripts/check_tests_bite.py`).

### Security
- **SECURITY:** Enforced the completeness invariant (*"unchecked is never clean"*) across parser errors, missing optional libraries, archive budgets, and AV size/time limits (`SCORE_GREEN_MAX = 19` floor, `ANCHOR_CRITICAL_SCORE = 50`).
- **SECURITY:** Hardened `ZIP`, `TAR`, `XZ`, `7-Zip`, and opt-in YARA feed updaters (`read_zip_member_bounded`, 64 MiB cumulative decompression cap) against Zip-Slip, NTFS junctions, trailing-slash directory spoofing, forged `file_size == 0` headers, and dictionary/PAX memory bombs.
- **SECURITY:** Restricted `subprocess` execution to `shell=False` with absolute binary resolution (`core/toolpath.py::which_absolute`), sanitized HTML/PDF/CSV/Bidi outputs against XSS and formula injection, and isolated runtime logs under `%LOCALAPPDATA%\Malaz\logs\malaz.log` with filename hashing (`core/log_privacy.py`).
