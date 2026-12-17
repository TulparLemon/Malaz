# System Architecture, Pipelines & Risk Scoring

## 1. Strict 7-Layer Architecture

Malaz is structured into seven unidirectional layers communicated via typed dataclasses in `src/malaz/models.py`. `scripts/arch_gate.py` enforces these import boundaries on every commit and CI run:

```text
gui/            PySide6 desktop interface (main_window, mail_panel, options_dialog, feeds_dialog)
  │
  ▼
workers/        QRunnable + QThreadPool async bridge (up to MAX_SCAN_WORKERS = 3 parallel files)
  │
  ▼
reporting/      Self-contained HTML5, PDF (QPdfWriter), CSV, and JSON report exporters
  │
  ▼
analysis/       Optional external OS-process adapters (Defender, ClamAV/clamd, DIE, capa, EDR)
  │
  ▼
pipelines/      Purely static format analyzers: analyze(AnalysisContext) -> list[Indicator]
  │
  ▼
core/           Dispatcher, magic bytes, scoring, bounded archives, YARA, FileSource, blocklists
  │
  ▼
security/       Foundational limits, Zip-Slip/junction guards, HTML/CSV/Bidi escaping
```

*(Lower layers `security`, `core`, `pipelines`, `analysis`, and `reporting` never import `gui` or `workers`; only `reporting/pdf_report.py` imports `PySide6.QtCore`/`QtGui` for headless PDF rendering.)*

### Core Data Models (`src/malaz/models.py`)

| Model | Role |
| :--- | :--- |
| `Severity` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `RiskLevel` | `GREEN` (`0–19`), `YELLOW` (`20–49`), `RED` (`50–100`) |
| `Indicator` | Single finding: `rule_id`, `title`, `detail`, `severity`, `weight`, `category`, `source` |
| `AnalysisContext` | Pipeline input: path, in-memory bytes or `FileSource`, magic-detected type, size, deadline, recursion depth |
| `EngineVerdict` | Per-engine status (`threat`, `clean`, `skipped`, `error`, `off`) displayed alongside the score |
| `ScanResult` | File hashes, size, indicators, final score, `RiskLevel`, `StageTiming` list, `engine_verdicts`, child results |

---

## 2. Format Identification & Static Pipelines

`src/malaz/core/dispatcher.py` (with bounded container unpacking in `src/malaz/core/container_dispatch.py`) identifies files by **magic bytes** (`src/malaz/core/magic.py`), including prefixed-ZIP EOCD recovery and prefixed-PDF header recovery within the first 1,024 bytes, preventing extension spoofing (`GEN_FORMAT_MISMATCH`). No pipeline ever executes inspected code.

| Pipeline | Module | Static Inspection Stages |
| :--- | :--- | :--- |
| **PDF** | `src/malaz/pipelines/pdf_pipeline.py` (`src/malaz/pipelines/pdf_streams.py`, `src/malaz/pipelines/pdf_links.py`, `src/malaz/pipelines/pdf_javascript.py`, `src/malaz/pipelines/pdf_qr.py`) | 1. Fast keyword triage (`/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/AA`, `/EmbeddedFile`, `/ObjStm`).<br>2. `pikepdf`/qpdf XREF, object-stream, incremental-save, bounded structural action-graph traversal, and `/Annots -> /A -> /URI` link extraction (including UTF-16 without BOM) checked against local blocklists (`PDF_LINK`, `BINARY_IOC_BLOCKED`, `PDF_LINK_CAPPED`).<br>3. Static JS decoding (`src/malaz/core/js_deobf.py`: `\xNN`, `\uNNNN`, `\u{NNNN}`, `unescape`, `String.fromCharCode`, array joins/`.reverse().join()`, string tables, `atob()`, string concat under shared `DeobfBudget`; emits `PDF_JS_DEOBFUSCATED` at **HIGH/50** with auto-open or **MEDIUM/30** without, and `PDF_JS_PARSE_WARN` on limit).<br>4. Content-stream layout forensics (`PDF_INVISIBLE_TEXT` render mode `3 Tr`, `PDF_COLOR_ON_COLOR`).<br>5. Offline QR/MicroQR inspection of embedded raster images, inherited `/Resources`, `/Annots/AP`, `/Form`, `/Pattern`, `/SMask`/`/Mask` under strict filter/decompression-bomb whitelists (`src/malaz/pipelines/pdf_qr.py`).<br>6. Offline Pure-NumPy PDF-ML (`src/malaz/core/pdf_ml.py`, shared engine `src/malaz/core/gbdt_ml.py`, hardened 696-dim extractor `src/malaz/core/ember_common_features.py` -> `PDF_ML_HIGH` / `PDF_ML_SUSPICIOUS`, running independently of `_open_pdf`) & textless image-lure detection (`PDF_LURE_IMAGE_LINK`, mutually exclusive with `PDF_FULLPAGE_PHISHING_LINK`). |
| **Office** | `src/malaz/pipelines/office_pipeline.py` | 1. OLE/VBA macro & auto-exec triage (`oletools`).<br>2. VBA stomping detection (`pcodedmp` P-code vs. source mismatch).<br>3. Macro hex/Base64/Dridex string decoding.<br>4. DDE command-link inspection (`msodde`).<br>5. Excel 4.0 (`XLM`) macro emulation (`XLMMacroDeobfuscator`).<br>6. `.xlsx` cell formula inspection (`openpyxl`) & external OOXML relationship/template injection (`src/malaz/core/ooxml_rels.py` → `OFFICE_REMOTE_TEMPLATE`). |
| **Email** | `src/malaz/pipelines/eml_pipeline.py` | `.eml` and `.msg` parsing (`src/malaz/core/eml_parser.py`, static analysis in `src/malaz/core/eml_analysis.py`), header/From/Reply-To spoofing, authentication results, optional DNS SPF/DMARC check, local/opt-in SHA-256 URL reputation (`MAIL_LINK_REPUTATION`), recursive attachment and unnamed inline-image scanning under strict MIME budgets, and offline QR/MicroQR scanning of HTML `data:image/` payloads (`src/malaz/core/qr_scan.py`). |
| **Executables** | `src/malaz/pipelines/pe_pipeline.py`, `elf_pipeline.py`, `macho_pipeline.py` | `pefile` header/import/section/Authenticode/overlay/RWX analysis, ELF and Mach-O structural parsing, plus parallelized optional `diec.exe` (with SHA-256 result cache and signed-PE skip optimization) and opt-in `capa`. |
| **Images** | `src/malaz/pipelines/image_pipeline.py` | Magic-byte vs. extension verification, trailing data past PNG `IEND` / JPEG `EOI`, HEIC/AVIF ISO-BMFF box validation, Pillow EXIF inspection, and offline QR/MicroQR Quishing analysis (`src/malaz/core/qr_scan.py` via `zxing-cpp`: `QR_CODE_DETECTED`, `QR_SUSPICIOUS_URL`, `QR_DANGEROUS_SCHEME`, `QR_BLOCKED_URL`, `QR_SCAN_INCOMPLETE`). |
| **Web / SVG** | `src/malaz/pipelines/web_pipeline.py` | Bounded O(N) HTML smuggling (`HTML_SMUGGLING`, `HTML_SMUGGLED_PAYLOAD`), offline credential forms, suspicious meta-refresh, CHM `hhctrl` ActiveX (`HTML_CHM_ACTIVEX`), and SVG active content/phishing (`SVG_SCRIPT`, `SVG_FOREIGN_OBJECT`, `SVG_EXTERNAL_REDIRECT`, `WEB_PARSE_LIMIT`), shared-budget offline QR/MicroQR scanning of embedded `data:image/` URIs (`src/malaz/core/qr_scan.py`), plus top-level offline Pure-NumPy Script & HTML ML (`src/malaz/pipelines/script_ml_stage.py`, `src/malaz/core/script_ml.py`, `src/malaz/core/script_ml_features.py` -> `SCRIPT_ML_HIGH` / `SCRIPT_ML_SUSPICIOUS` for `html`/`hta`/`svg`). |
| **Archives & Containers** | `src/malaz/pipelines/archive_pipeline.py` | Bounded in-process `ZIP`, `TAR`/`GZIP`/`BZIP2`/`XZ` (`core/archive.py`), `RTF` (`core/rtf_extract.py`), and OneNote `.one` `FileDataStoreObject` (`core/onenote_extract.py`), plus optional external `7-Zip` for `RAR`/`7z`/`CAB`/`ISO`/`CHM`/`VHDX`/`NTFS`/`FAT`/`DEB`/`RPM` (`core/sevenzip.py`), with Zip-Slip, ratio, entry-count, and depth caps. |
| **Generic** | `src/malaz/pipelines/generic_pipeline.py` | NumPy Shannon entropy, bundled + optional YARA rules (`src/malaz/core/yara_engine.py`), SHA-256/domain/IP/filename IOC lists, deep static PowerShell/Batch/JS/VBA deobfuscation (`src/malaz/core/script_deobf.py`, `src/malaz/core/js_deobf.py`: `GEN_SCRIPT_DEOBFUSCATED`, `GEN_DEOBF_LIMIT`, `GEN_PS_ENCODED`, `GEN_SUSPICIOUS_STRINGS`), disjoint offline Pure-NumPy Script-ML (`src/malaz/pipelines/script_ml_stage.py`, `src/malaz/core/script_ml.py` -> `SCRIPT_ML_HIGH` / `SCRIPT_ML_SUSPICIOUS` for `js`/`ps1`/`vbs`/`batch`), Windows `.lnk` parser (`src/malaz/core/lnk.py`), `.rtf`, and `.swf` (bounded LZMA). |

---

## 3. Large-File Streaming (64 MB – 2 GB)

To prevent out-of-memory crashes while still inspecting large installers, ISOs, and archives up to `MAX_FILE_SIZE = 2 GB`:

- **<= 64 MB (`MAX_READ_SIZE`):** Read into memory once and passed to all applicable pipelines.
- **> 64 MB up to 2 GB (`src/malaz/core/filesource.py`):**
  - Full-file streaming in **8 MB chunks** for SHA-256 hashing, Shannon entropy, path-based YARA scanning, and raw-byte IOC extraction.
  - Direct file-path access for `ZIP`, `PDF` (`pikepdf`), Windows Defender, and ClamAV (with explicit `CLAMAV_SIZE_LIMIT` detection above ClamAV's 100 MB cap).
  - Bounded **8 MB prefix** (`MAX_LARGE_PREFIX_SIZE`) for deep buffer-oriented parsers, accompanied by a visible `CORE_READ_TRUNCATED` indicator (`weight = 20`, `YELLOW`) whenever a stage saw only the prefix.

---

## 4. Multi-Layer Risk Scoring (`src/malaz/core/scoring.py`)

`compute_score()` aggregates indicators deterministically in seven steps:

1. **Effective Weight:** Use `indicator.weight` if set; otherwise fall back to severity base weights (`INFO = 0`, `LOW = 5`, `MEDIUM = 15`, `HIGH = 30`, `CRITICAL = 50`).
2. **Per-Rule Deduplication:** Repeated instances of the same `rule_id` count **once** at their highest effective weight.
3. **Additive Raw Score:** Sum the deduplicated weights across all distinct `rule_id`s (`raw`).
4. **AV Clean Discount:** Subtract `4` points per verified clean AV engine vote (`AV_CLEAN`, `CLAMAV_CLEAN`, `EXT_<TAG>_CLEAN`), capped at `8` points total. Skipped or errored engines (`AV_SKIPPED`, `CLAMAV_SKIPPED`) grant **zero** discount.
5. **Green Floor (`SCORE_GREEN_MAX = 19`):** If `raw > 19`, the discounted score cannot drop below `20` (`YELLOW`); clean AV votes never erase a substantive static warning or incomplete-scan indicator.
6. **Critical Anchor (`ANCHOR_CRITICAL_SCORE = 50`):** Any `CRITICAL` indicator (e.g., `CLAMAV_THREAT`, `PDF_KW_Launch`, `ARCH_ZIPSLIP`, AutoExec + shell macro, SHA-256 blocklist hit) forces `score >= 50` (`RED`).
7. **Cap:** Clamp final score to `[0, 100]`.

For archives and emails with attachments, parent items inherit elevated child risk while keeping per-item breakdowns transparent in GUI, CLI, HTML, PDF, CSV, and JSON outputs.

---

## 5. Benchmarks & Reproducible Quality Metrics

Deterministic static corpus coverage (across `scripts/make_test_corpus_extended.py`, `scripts/make_benign_corpus.py`, and `scripts/make_corpus_v2.py`), throughput/latency reference figures (`scripts/benchmark.py`), and local reproduction commands are maintained in [docs/BENCHMARKS.md](BENCHMARKS.md) and checked for drift in CI via `python scripts/run_corpus.py --check-doc docs/BENCHMARKS.md`.
