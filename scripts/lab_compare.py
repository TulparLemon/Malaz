#!/usr/bin/env python3
"""Split-filtered lab comparison, FP-only clean-set gate, and allowlisted public summary.

Implements Spec 017 § 3.4, Spec 018 § 3.6 (--blind-gate), and Spec 018 § 7.3 (--fp-only):
* Compares ``--baseline <dir>`` and ``--current <dir>`` (each requiring valid
  ``report.json`` + ``lab_meta.json``).
* ``--fp-only`` evaluates pure-clean corpora (``malicious_total == 0``),
  supports multi-run aggregation (e.g. ``clean-vb100-std`` + ``clean-vb100-hardpe``),
  aggregates ``delta_unchecked`` across all engines, computes exact 95%
  Clopper-Pearson confidence intervals (stdlib only), and enforces the hard
  gate ``benign_fp_red <= 0`` / ``benign_fp_yellow <= 1`` (and
  ``delta_unchecked == 0`` in ``static_only`` or whenever a baseline is given).
* Always includes ``missing``, ``unchecked``, and ``error`` entries in the
  denominator of ``recall_red`` and ``fp_red`` (Completeness Invariant).
* Fails closed (Exit 2) on invalid metadata, ``sandbox_status != "ok"``,
  ``dryrun == true`` without ``--allow-dryrun``, ``--public-summary`` on any
  ``dryrun == true`` run (even with ``--allow-dryrun``!), ``engine_profile``
  mismatch, or ``manifest_sha256`` mismatch without ``--allow-corpus-change``.
* Applies ``malaz.lab.opsec.find_opsec_leaks()`` before writing
  ``--public-summary``.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from malaz.core.unchecked import is_unchecked_rule  # noqa: E402
from malaz.lab.opsec import find_opsec_leaks  # noqa: E402
from malaz.lab.report import clopper_pearson_interval, wilson_interval  # noqa: E402

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_ENGINES_RE = re.compile(r"^[A-Za-z0-9_.+,-]{1,64}$")

REGRESSION_CODES: frozenset[str] = frozenset(
    {
        "FP_RED_INCREASE",
        "RECALL_RED_DROP",
        "UNCHECKED_INCREASE",
        "MISSING_INCREASE",
        "INGEST_REJECTED_INCREASE",
    }
)

FP_GATE_CODES: frozenset[str] = frozenset(
    {
        "FP_RED_EXCEEDED",
        "FP_YELLOW_EXCEEDED",
        "UNCHECKED_INCREASE",
        "MISSING_INCREASE",
        "ERROR_INCREASE",
        "INGEST_REJECTED_INCREASE",
    }
)


class CompareInputError(ValueError):
    """Fail-closed input/schema violation (maps to Exit 2)."""


def _load_json_obj(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise CompareInputError(f"{label} fehlt: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CompareInputError(f"{label} nicht lesbar: {exc}") from exc
    if not isinstance(data, dict):
        raise CompareInputError(f"{label}: JSON-Objekt erwartet")
    return data


def _load_run(run_dir: Path, label: str) -> tuple[dict[str, Any], dict[str, Any]]:
    report = _load_json_obj(run_dir / "report.json", f"{label}/report.json")
    meta = _load_json_obj(run_dir / "lab_meta.json", f"{label}/lab_meta.json")

    files = report.get("files")
    if not isinstance(files, list):
        raise CompareInputError(f"{label}/report.json: 'files'-Liste fehlt")

    # Strict lab_meta.json validation
    if not isinstance(meta.get("dryrun"), bool):
        raise CompareInputError(f"{label}/lab_meta.json: 'dryrun' muss bool sein")
    for req_str in (
        "run_date_utc",
        "engine_profile",
        "av_engines",
        "manifest_sha256",
        "sandbox_status",
    ):
        val = meta.get(req_str)
        if not isinstance(val, str) or not val.strip():
            raise CompareInputError(f"{label}/lab_meta.json: Feld '{req_str}' fehlt/leer")
    if not _DATE_RE.fullmatch(meta["run_date_utc"]):
        raise CompareInputError(f"{label}/lab_meta.json: 'run_date_utc' muss YYYY-MM-DD sein")
    if not _SHA256_RE.fullmatch(meta["manifest_sha256"].lower()):
        raise CompareInputError(f"{label}/lab_meta.json: 'manifest_sha256' ungueltig")
    rej = meta.get("ingest_rejected")
    if isinstance(rej, bool) or not isinstance(rej, int) or rej < 0:
        raise CompareInputError(f"{label}/lab_meta.json: 'ingest_rejected' muss int >= 0 sein")
    if meta["sandbox_status"] != "ok":
        raise CompareInputError(
            f"{label}: sandbox_status ist {meta['sandbox_status']!r} (erwartet 'ok')"
        )
    return report, meta


def _filter_files(files: list[dict[str, Any]], split: str) -> list[dict[str, Any]]:
    if split == "all":
        return [f for f in files if isinstance(f, dict)]
    return [f for f in files if isinstance(f, dict) and f.get("split") == split]


def _rate_and_ci(num: int, den: int) -> tuple[float | None, list[float | None]]:
    if den <= 0:
        return None, [None, None]
    lo, hi = wilson_interval(num, den)
    return num / den, [lo, hi]


def _rate_and_cp_ci(num: int, den: int) -> tuple[float | None, list[float | None]]:
    if den <= 0:
        return None, [None, None]
    lo, hi = clopper_pearson_interval(num, den)
    return num / den, [lo, hi]


def _compute_metrics(files: list[dict[str, Any]]) -> dict[str, Any]:
    mal = [f for f in files if f.get("label") == "malicious"]
    ben = [f for f in files if f.get("label") == "benign"]

    mal_red = sum(
        1 for f in mal if f.get("status") == "detected" and f.get("verdict") == "RED"
    )
    ben_red = sum(
        1 for f in ben if f.get("status") == "flagged" and f.get("verdict") == "RED"
    )
    missing = sum(1 for f in files if f.get("status") == "missing")
    unchecked = sum(1 for f in files if f.get("status") == "unchecked")

    recall_red, recall_ci = _rate_and_ci(mal_red, len(mal))
    fp_red, fp_ci = _rate_and_ci(ben_red, len(ben))

    return {
        "malicious_total": len(mal),
        "malicious_red": mal_red,
        "recall_red": recall_red,
        "recall_red_ci": recall_ci,
        "benign_total": len(ben),
        "benign_red": ben_red,
        "fp_red": fp_red,
        "fp_red_ci": fp_ci,
        "missing_results": missing,
        "unchecked": unchecked,
    }


def _bucket_rates(files: list[dict[str, Any]], key: str) -> dict[str, tuple[int, int]]:
    buckets: dict[str, list[int]] = {}
    for f in files:
        if f.get("label") != "malicious":
            continue
        val = str(f.get(key) or "unknown")
        pair = buckets.setdefault(val, [0, 0])
        pair[1] += 1
        if f.get("status") == "detected" and f.get("verdict") == "RED":
            pair[0] += 1
    return {k: (v[0], v[1]) for k, v in buckets.items()}


def _compare_buckets(
    base_files: list[dict[str, Any]], curr_files: list[dict[str, Any]], key: str
) -> dict[str, dict[str, Any]]:
    base_map = _bucket_rates(base_files, key)
    curr_map = _bucket_rates(curr_files, key)
    out: dict[str, dict[str, Any]] = {}
    for name in sorted(set(base_map) | set(curr_map)):
        in_b = name in base_map
        in_c = name in curr_map
        b_num, b_den = base_map.get(name, (0, 0))
        c_num, c_den = curr_map.get(name, (0, 0))
        b_rate = (b_num / b_den) if b_den > 0 else None
        c_rate = (c_num / c_den) if c_den > 0 else None
        if in_c and not in_b:
            status = "added"
            delta_pp = None
        elif in_b and not in_c:
            status = "removed"
            delta_pp = None
        elif b_rate is None or c_rate is None:
            status = "unchanged"
            delta_pp = None
        else:
            delta_pp = round((c_rate - b_rate) * 100.0, 2)
            if delta_pp > 0:
                status = "improved"
            elif delta_pp < 0:
                status = "regressed"
            else:
                status = "unchanged"
        out[name] = {
            "status": status,
            "n_baseline": b_den,
            "n_current": c_den,
            "recall_red_baseline": b_rate,
            "recall_red_current": c_rate,
            "recall_red_pp": delta_pp,
        }
    return out


def _delta_pp(base: float | None, curr: float | None) -> float | None:
    if base is None or curr is None:
        return None
    return round((curr - base) * 100.0, 2)


def _fmt_pct(val: float | None) -> str:
    return "N/A" if val is None else f"{val * 100.0:.2f}%"


def _fmt_ci(pair: list[float | None]) -> str:
    if pair[0] is None or pair[1] is None:
        return "N/A"
    return f"[{pair[0] * 100.0:.2f}%, {pair[1] * 100.0:.2f}%]"


def _fmt_pp(val: float | None) -> str:
    return "N/A" if val is None else f"{val:+.2f} pp"


def render_markdown(comp: dict[str, Any]) -> str:
    curr = comp["current"]
    base = comp["baseline"]
    delta = comp["delta"]
    lines = [
        f"# Malaz Lab Comparison (`{comp['split']}` split)",
        "",
        f"- **Engine profile:** `{comp['engine_profile']}` (AV engines: `{comp['av_engines']}`)",
        f"- **Baseline date:** `{base['run_date_utc']}` | **Current date:** `{curr['run_date_utc']}`",
        f"- **Regression gate:** `{'PASS' if not comp['regressed'] else 'FAIL'}`",
        "",
        "| Metric | Baseline | Current | Delta |",
        "| :--- | ---: | ---: | ---: |",
        (
            f"| Recall (RED) | {_fmt_pct(base['recall_red'])} "
            f"| {_fmt_pct(curr['recall_red'])} | {_fmt_pp(delta['recall_red_pp'])} |"
        ),
        (
            f"| False Positive (RED) | {_fmt_pct(base['fp_red'])} "
            f"| {_fmt_pct(curr['fp_red'])} | {_fmt_pp(delta['fp_red_pp'])} |"
        ),
        (
            f"| Missing results | {base['missing_results']} "
            f"| {curr['missing_results']} | {delta['delta_missing']:+d} |"
        ),
        f"| Unchecked | {base['unchecked']} | {curr['unchecked']} | {delta['delta_unchecked']:+d} |",
        (
            f"| Ingest rejected (corpus) | {base['ingest_rejected']} "
            f"| {curr['ingest_rejected']} | {delta['delta_ingest_rejected']:+d} |"
        ),
    ]
    if comp["regression_reasons"]:
        lines.extend(["", "## Regression Reasons", ""])
        for reason in comp["regression_reasons"]:
            lines.append(f"- {reason}")
    return "\n".join(lines) + "\n"


def render_public_summary(comp: dict[str, Any]) -> str:
    """Render strictly allowlisted public Markdown summary (no free-text fields)."""
    curr = comp["current"]
    run_date = str(curr["run_date_utc"])
    split = str(comp["split"])
    engine_profile = str(comp["engine_profile"])
    av_engines = str(comp["av_engines"])

    if not _DATE_RE.fullmatch(run_date):
        raise CompareInputError("Ungueltiges run_date_utc fuer public-summary")
    for field_name, val, pattern in (
        ("split", split, _SAFE_TOKEN_RE),
        ("engine_profile", engine_profile, _SAFE_TOKEN_RE),
        ("av_engines", av_engines, _SAFE_ENGINES_RE),
    ):
        if not pattern.fullmatch(val):
            raise CompareInputError(f"Ungueltiger Wert fuer {field_name} in public-summary")

    lines = [
        "# Malaz Real-World Benchmark Summary",
        "",
        f"- **Run Date (UTC):** `{run_date}`",
        f"- **Split:** `{split}`",
        f"- **Engine Profile:** `{engine_profile}`",
        f"- **AV Engines:** `{av_engines}`",
        "",
        "| Metric | Value | 95% Wilson CI |",
        "| :--- | ---: | :--- |",
        f"| Malicious Samples (`n`) | {int(curr['malicious_total'])} | - |",
        f"| Benign Samples (`n`) | {int(curr['benign_total'])} | - |",
        f"| Recall (RED) | {_fmt_pct(curr['recall_red'])} | {_fmt_ci(curr['recall_red_ci'])} |",
        f"| False Positives (RED) | {_fmt_pct(curr['fp_red'])} | {_fmt_ci(curr['fp_red_ci'])} |",
        f"| Missing Results | {int(curr['missing_results'])} | - |",
        f"| Unchecked | {int(curr['unchecked'])} | - |",
        f"| Ingest Rejected (Corpus) | {int(curr['ingest_rejected'])} | - |",
    ]
    return "\n".join(lines) + "\n"


def _parse_entry_rules(entry: dict[str, Any]) -> list[str]:
    """Validate entry['rules'] fail-closed (None -> []; non-list or non-str items -> CompareInputError)."""
    rules_raw = entry.get("rules")
    if rules_raw is None:
        return []
    if not isinstance(rules_raw, list):
        raise CompareInputError(
            f"Ungueltiges 'rules'-Feld (Liste erwartet) fuer Sample {entry.get('name')!r}: "
            f"{type(rules_raw).__name__}"
        )
    parsed: list[str] = []
    for idx, item in enumerate(rules_raw):
        if not isinstance(item, str) or not item.strip():
            raise CompareInputError(
                f"Ungueltiger Eintrag in 'rules'[{idx}] (nicht-leerer String erwartet) "
                f"fuer Sample {entry.get('name')!r}: {item!r}"
            )
        parsed.append(item)
    return parsed


def _is_entry_unchecked(entry: dict[str, Any], matched_rules: list[str]) -> bool:
    """Completeness check: true whenever status=='unchecked', unchecked==True, or an unchecked rule fired."""
    return (
        entry.get("status") == "unchecked"
        or entry.get("unchecked") is True
        or bool(matched_rules)
    )


def _aggregate_fp_runs(
    run_dirs: list[Path],
    *,
    label_prefix: str,
    split: str,
    allow_dryrun: bool,
    public_summary_requested: bool,
) -> dict[str, Any]:
    """Load and aggregate one or more pure-clean runs fail-closed."""
    if not run_dirs:
        raise CompareInputError(f"{label_prefix}: mindestens ein Run-Verzeichnis erforderlich")

    engine_profile: str | None = None
    av_engines_expected: str | None = None
    manifest_shas: list[str] = []
    seen_manifests: set[str] = set()
    run_dates: set[str] = set()
    any_dryrun = False
    ingest_rejected_total = 0

    ben: list[dict[str, Any]] = []
    seen_sample_names: set[str] = set()

    for idx, run_dir in enumerate(run_dirs, 1):
        tag = f"{label_prefix}[{idx}]"
        report, meta = _load_run(run_dir, tag)

        is_dry = bool(meta["dryrun"])
        if is_dry:
            any_dryrun = True
            if public_summary_requested:
                raise CompareInputError(
                    "--public-summary ist bei dryrun=true strikt verboten."
                )
            if not allow_dryrun:
                raise CompareInputError(
                    f"{tag} ist ein synthetischer DryRun (dryrun=true); "
                    "nutze --allow-dryrun fuer lokale Trockenlauf-Tests."
                )

        prof = str(meta["engine_profile"])
        if engine_profile is None:
            engine_profile = prof
        elif prof != engine_profile:
            raise CompareInputError(
                f"engine_profile weicht innerhalb von {label_prefix} ab: "
                f"{engine_profile!r} vs {prof!r}"
            )

        av_val = str(meta["av_engines"])
        if av_engines_expected is None:
            av_engines_expected = av_val
        elif av_val != av_engines_expected:
            raise CompareInputError(
                f"av_engines weicht innerhalb von {label_prefix} ab: "
                f"{av_engines_expected!r} vs {av_val!r}"
            )

        msha = str(meta["manifest_sha256"]).lower()
        if msha in seen_manifests:
            raise CompareInputError(
                f"Doppelte manifest_sha256 in {label_prefix} ({msha[:12]}...): "
                "Multi-Run-Aggregation verbietet doppelte Teil-Laeufe."
            )
        seen_manifests.add(msha)
        manifest_shas.append(msha)

        run_dates.add(str(meta["run_date_utc"]))
        ingest_rejected_total += int(meta["ingest_rejected"])

        raw_files = report["files"]
        for raw_idx, entry in enumerate(raw_files):
            if not isinstance(entry, dict):
                raise CompareInputError(
                    f"{tag}/report.json: files[{raw_idx}] muss ein JSON-Objekt sein"
                )
            if split != "all" and entry.get("split") != split:
                continue
            slabel = entry.get("label")
            if slabel != "benign":
                raise CompareInputError(
                    f"--fp-only akzeptiert ausschliesslich reine Clean-Korpora (label='benign'); "
                    f"gefunden {slabel!r} in {tag}"
                )
            sname_raw = entry.get("name")
            if not isinstance(sname_raw, str) or not sname_raw.strip():
                raise CompareInputError(
                    f"{tag}/report.json: Benign-Eintrag ohne gueltigen Dateinamen ('name')"
                )
            sname = sname_raw.strip()
            if sname in seen_sample_names:
                raise CompareInputError(
                    f"Ueberlappender Sample-Eintrag ueber mehrere Teil-Laeufe in "
                    f"{label_prefix}: {sname}"
                )
            seen_sample_names.add(sname)
            ben.append(entry)

    if not ben:
        raise CompareInputError(
            f"--fp-only erfordert mindestens 1 Benign-Sample im Split '{split}' ({label_prefix})."
        )

    ben_clean = 0
    ben_fp_red = 0
    ben_fp_yellow = 0
    unchecked_total = 0
    unchecked_by_rule: Counter[str] = Counter()
    errors = 0
    missing = 0

    by_type: dict[str, dict[str, int]] = {}
    flagged_samples: list[dict[str, Any]] = []
    for entry in ben:
        ftype = str(entry.get("type") or "unknown")
        bucket = by_type.setdefault(
            ftype,
            {
                "total": 0,
                "clean": 0,
                "fp_red": 0,
                "fp_yellow": 0,
                "unchecked": 0,
                "error": 0,
                "missing": 0,
            },
        )
        bucket["total"] += 1
        st = str(entry.get("status") or "")
        vd = str(entry.get("verdict") or "")
        entry_rules = _parse_entry_rules(entry)
        matched_unch = list(dict.fromkeys(r for r in entry_rules if is_unchecked_rule(r)))
        is_unch = _is_entry_unchecked(entry, matched_unch)

        if st == "clean":
            ben_clean += 1
            bucket["clean"] += 1
        elif st == "flagged":
            if vd == "RED":
                ben_fp_red += 1
                bucket["fp_red"] += 1
            elif vd == "YELLOW":
                ben_fp_yellow += 1
                bucket["fp_yellow"] += 1
            else:
                raise CompareInputError(
                    f"Unerwartetes Verdict {vd!r} fuer flagged Benign-Sample {entry.get('name')!r}"
                )
            flagged_samples.append(
                {
                    "name": str(entry.get("name") or ""),
                    "type": ftype,
                    "verdict": vd,
                    "score": entry.get("score"),
                    "rules": entry_rules,
                }
            )
        elif st == "unchecked":
            pass
        elif st == "error":
            errors += 1
            bucket["error"] += 1
        elif st == "missing":
            missing += 1
            bucket["missing"] += 1
        else:
            raise CompareInputError(
                f"Unerwarteter Status {st!r} fuer Benign-Sample {entry.get('name')!r}"
            )

        if is_unch:
            unchecked_total += 1
            bucket["unchecked"] += 1
            if matched_unch:
                for r in matched_unch:
                    unchecked_by_rule[r] += 1
            else:
                unchecked_by_rule["UNCHECKED_UNKNOWN"] += 1

    ben_fp_any = ben_fp_red + ben_fp_yellow
    fp_red_rate, fp_red_ci = _rate_and_cp_ci(ben_fp_red, len(ben))
    fp_yellow_rate, fp_yellow_ci = _rate_and_cp_ci(ben_fp_yellow, len(ben))
    fp_any_rate, fp_any_ci = _rate_and_cp_ci(ben_fp_any, len(ben))

    return {
        "run_count": len(run_dirs),
        "engine_profile": engine_profile or "",
        "av_engines": av_engines_expected or "",
        "dryrun": any_dryrun,
        "run_date_utc": max(run_dates),
        "run_dates_utc": sorted(run_dates),
        "manifest_sha256s": sorted(manifest_shas),
        "malicious_total": 0,
        "benign_total": len(ben),
        "benign_clean": ben_clean,
        "benign_fp_red": ben_fp_red,
        "benign_fp_yellow": ben_fp_yellow,
        "benign_fp_any": ben_fp_any,
        "fp_red_rate": fp_red_rate,
        "fp_red_ci_clopper_pearson": fp_red_ci,
        "fp_yellow_rate": fp_yellow_rate,
        "fp_yellow_ci_clopper_pearson": fp_yellow_ci,
        "fp_any_rate": fp_any_rate,
        "fp_any_ci_clopper_pearson": fp_any_ci,
        "unchecked": unchecked_total,
        "unchecked_by_rule": dict(sorted(unchecked_by_rule.items())),
        "errors": errors,
        "missing_results": missing,
        "ingest_rejected": ingest_rejected_total,
        "by_type": dict(sorted(by_type.items())),
        "flagged_samples": flagged_samples,
    }


def evaluate_fp_only(
    current_dirs: list[Path],
    baseline_dirs: list[Path] | None = None,
    *,
    split: str = "all",
    max_red_fp: int = 0,
    max_yellow_fp: int = 1,
    allow_corpus_change: bool = False,
    allow_dryrun: bool = False,
    fail_on_unchecked: bool = False,
    public_summary_requested: bool = False,
) -> dict[str, Any]:
    """Evaluate clean-only run(s) with Clopper-Pearson 95% CI and FP gate."""
    if split not in ("test", "dev", "all"):
        raise CompareInputError(f"Ungueltiger Split: {split!r}")
    if isinstance(max_red_fp, bool) or not isinstance(max_red_fp, int) or max_red_fp < 0:
        raise CompareInputError("--max-red-fp muss int >= 0 sein")
    if isinstance(max_yellow_fp, bool) or not isinstance(max_yellow_fp, int) or max_yellow_fp < 0:
        raise CompareInputError("--max-yellow-fp muss int >= 0 sein")

    curr = _aggregate_fp_runs(
        current_dirs,
        label_prefix="current",
        split=split,
        allow_dryrun=allow_dryrun,
        public_summary_requested=public_summary_requested,
    )

    base: dict[str, Any] | None = None
    if baseline_dirs:
        base = _aggregate_fp_runs(
            baseline_dirs,
            label_prefix="baseline",
            split=split,
            allow_dryrun=allow_dryrun,
            public_summary_requested=public_summary_requested,
        )
        if curr["engine_profile"] != base["engine_profile"]:
            raise CompareInputError(
                f"engine_profile weicht ab: baseline={base['engine_profile']!r} "
                f"vs current={curr['engine_profile']!r}"
            )
        if curr["av_engines"] != base["av_engines"]:
            raise CompareInputError(
                f"av_engines weicht ab: baseline={base['av_engines']!r} "
                f"vs current={curr['av_engines']!r}"
            )
        if curr["manifest_sha256s"] != base["manifest_sha256s"] and not allow_corpus_change:
            raise CompareInputError(
                "manifest_sha256s weichen ab (anderer Clean-Korpus); nutze --allow-corpus-change."
            )

    if base is not None:
        delta_unchecked = curr["unchecked"] - base["unchecked"]
        delta_missing = curr["missing_results"] - base["missing_results"]
        delta_errors = curr["errors"] - base["errors"]
        delta_ingest_rejected = curr["ingest_rejected"] - base["ingest_rejected"]
        fp_red_pp = _delta_pp(base["fp_red_rate"], curr["fp_red_rate"])
        fp_yellow_pp = _delta_pp(base["fp_yellow_rate"], curr["fp_yellow_rate"])
        fp_any_pp = _delta_pp(base["fp_any_rate"], curr["fp_any_rate"])
    else:
        delta_unchecked = curr["unchecked"]
        delta_missing = curr["missing_results"]
        delta_errors = curr["errors"]
        delta_ingest_rejected = curr["ingest_rejected"]
        fp_red_pp = None
        fp_yellow_pp = None
        fp_any_pp = None

    reasons: list[str] = []
    codes: list[str] = []
    if curr["benign_fp_red"] > max_red_fp:
        reasons.append(f"benign_fp_red={curr['benign_fp_red']} (> {max_red_fp})")
        codes.append("FP_RED_EXCEEDED")
    if curr["benign_fp_yellow"] > max_yellow_fp:
        reasons.append(f"benign_fp_yellow={curr['benign_fp_yellow']} (> {max_yellow_fp})")
        codes.append("FP_YELLOW_EXCEEDED")

    enforce_zero_unchecked = curr["engine_profile"] == "static_only" or fail_on_unchecked
    enforce_unchecked_delta = base is not None
    delta_unchecked_failed = enforce_unchecked_delta and delta_unchecked > 0
    zero_unchecked_failed = enforce_zero_unchecked and curr["unchecked"] > 0
    if delta_unchecked_failed or zero_unchecked_failed:
        if delta_unchecked_failed and zero_unchecked_failed:
            reasons.append(
                f"unchecked={curr['unchecked']} (> 0), delta_unchecked={delta_unchecked:+d} (> 0)"
            )
        elif delta_unchecked_failed:
            reasons.append(
                f"unchecked={curr['unchecked']}, delta_unchecked={delta_unchecked:+d} (> 0)"
            )
        else:
            reasons.append(f"unchecked={curr['unchecked']} (> 0)")
        codes.append("UNCHECKED_INCREASE")
    if delta_missing > 0:
        reasons.append(f"delta_missing={delta_missing:+d} (> 0)")
        codes.append("MISSING_INCREASE")
    if delta_errors > 0:
        reasons.append(f"delta_errors={delta_errors:+d} (> 0)")
        codes.append("ERROR_INCREASE")
    if delta_ingest_rejected > 0:
        reasons.append(f"delta_ingest_rejected={delta_ingest_rejected:+d} (> 0)")
        codes.append("INGEST_REJECTED_INCREASE")

    any_dryrun = bool(curr["dryrun"] or (base is not None and base["dryrun"]))
    return {
        "schema_version": 1,
        "mode": "fp_only",
        "passed": not bool(reasons),
        "split": split,
        "engine_profile": curr["engine_profile"],
        "av_engines": curr["av_engines"],
        "dryrun": any_dryrun,
        "thresholds": {
            "max_red_fp": max_red_fp,
            "max_yellow_fp": max_yellow_fp,
            "enforce_zero_unchecked": enforce_zero_unchecked,
            "enforce_unchecked_delta": enforce_unchecked_delta,
        },
        "current": curr,
        "baseline": base,
        "delta": {
            "fp_red_pp": fp_red_pp,
            "fp_yellow_pp": fp_yellow_pp,
            "fp_any_pp": fp_any_pp,
            "delta_unchecked": delta_unchecked,
            "delta_missing": delta_missing,
            "delta_errors": delta_errors,
            "delta_ingest_rejected": delta_ingest_rejected,
        },
        "gate_reasons": reasons,
        "gate_codes": codes,
    }


def render_fp_only_markdown(fp_doc: dict[str, Any]) -> str:
    curr = fp_doc["current"]
    delta = fp_doc["delta"]
    lines = [
        f"# Malaz Clean-Set False-Positive Report (`{fp_doc['split']}` split)",
        "",
        f"- **Engine profile:** `{fp_doc['engine_profile']}` (AV engines: `{fp_doc['av_engines']}`)",
        f"- **Aggregated runs:** `{curr['run_count']}` (UTC date: `{curr['run_date_utc']}`)",
        (
            f"- **FP Gate (`RED <= {fp_doc['thresholds']['max_red_fp']}`, "
            f"`YELLOW <= {fp_doc['thresholds']['max_yellow_fp']}`):** "
            f"`{'PASS' if fp_doc['passed'] else 'FAIL'}`"
        ),
        "",
        "| Metric | Count / Rate | 95% Clopper-Pearson CI |",
        "| :--- | ---: | :--- |",
        f"| Benign Samples (`n`) | {curr['benign_total']} | - |",
        f"| Benign Clean (`GREEN`) | {curr['benign_clean']} | - |",
        (
            f"| False Positives (`RED`) | {curr['benign_fp_red']} "
            f"({_fmt_pct(curr['fp_red_rate'])}) | "
            f"{_fmt_ci(curr['fp_red_ci_clopper_pearson'])} |"
        ),
        (
            f"| False Positives (`YELLOW`) | {curr['benign_fp_yellow']} "
            f"({_fmt_pct(curr['fp_yellow_rate'])}) | "
            f"{_fmt_ci(curr['fp_yellow_ci_clopper_pearson'])} |"
        ),
        (
            f"| False Positives (`RED+YELLOW`) | {curr['benign_fp_any']} "
            f"({_fmt_pct(curr['fp_any_rate'])}) | "
            f"{_fmt_ci(curr['fp_any_ci_clopper_pearson'])} |"
        ),
        f"| Unchecked (`delta_unchecked`) | {curr['unchecked']} ({delta['delta_unchecked']:+d}) | - |",
        f"| Errors (`delta_errors`) | {curr['errors']} ({delta['delta_errors']:+d}) | - |",
        f"| Missing (`delta_missing`) | {curr['missing_results']} ({delta['delta_missing']:+d}) | - |",
        f"| Ingest Rejected | {curr['ingest_rejected']} ({delta['delta_ingest_rejected']:+d}) | - |",
    ]
    if fp_doc["gate_reasons"]:
        lines.extend(["", "## Gate Violations", ""])
        for reason in fp_doc["gate_reasons"]:
            lines.append(f"- {reason}")
    return "\n".join(lines) + "\n"


def render_fp_only_public_summary(fp_doc: dict[str, Any]) -> str:
    """Strictly allowlisted public summary for --fp-only (zero filenames/free text)."""
    if fp_doc.get("dryrun"):
        raise CompareInputError("--public-summary ist bei dryrun=true strikt verboten.")
    curr = fp_doc["current"]
    run_date = str(curr["run_date_utc"])
    split = str(fp_doc["split"])
    engine_profile = str(fp_doc["engine_profile"])
    av_engines = str(fp_doc["av_engines"])

    if not _DATE_RE.fullmatch(run_date):
        raise CompareInputError("Ungueltiges run_date_utc fuer public-summary")
    for field_name, val, pattern in (
        ("split", split, _SAFE_TOKEN_RE),
        ("engine_profile", engine_profile, _SAFE_TOKEN_RE),
        ("av_engines", av_engines, _SAFE_ENGINES_RE),
    ):
        if not pattern.fullmatch(val):
            raise CompareInputError(f"Ungueltiger Wert fuer {field_name} in public-summary")

    lines = [
        "# Malaz Real-World Clean-Set Benchmark Summary",
        "",
        f"- **Run Date (UTC):** `{run_date}`",
        f"- **Split:** `{split}`",
        f"- **Engine Profile:** `{engine_profile}`",
        f"- **AV Engines:** `{av_engines}`",
        f"- **Aggregated Runs:** `{int(curr['run_count'])}`",
        f"- **FP Gate:** `{'PASS' if fp_doc['passed'] else 'FAIL'}`",
        "",
        "| Metric | Value | 95% Clopper-Pearson CI |",
        "| :--- | ---: | :--- |",
        f"| Benign Samples (`n`) | {int(curr['benign_total'])} | - |",
        (
            f"| False Positives (`RED`) | {int(curr['benign_fp_red'])} "
            f"({_fmt_pct(curr['fp_red_rate'])}) | "
            f"{_fmt_ci(curr['fp_red_ci_clopper_pearson'])} |"
        ),
        (
            f"| False Positives (`YELLOW`) | {int(curr['benign_fp_yellow'])} "
            f"({_fmt_pct(curr['fp_yellow_rate'])}) | "
            f"{_fmt_ci(curr['fp_yellow_ci_clopper_pearson'])} |"
        ),
        (
            f"| False Positives (`RED+YELLOW`) | {int(curr['benign_fp_any'])} "
            f"({_fmt_pct(curr['fp_any_rate'])}) | "
            f"{_fmt_ci(curr['fp_any_ci_clopper_pearson'])} |"
        ),
        f"| Unchecked | {int(curr['unchecked'])} | - |",
        f"| Errors | {int(curr['errors'])} | - |",
        f"| Missing Results | {int(curr['missing_results'])} | - |",
        f"| Ingest Rejected | {int(curr['ingest_rejected'])} | - |",
    ]
    return "\n".join(lines) + "\n"


def compare_runs(
    baseline_dir: Path,
    current_dir: Path,
    *,
    split: str = "test",
    max_recall_drop: float = 0.0,
    allow_corpus_change: bool = False,
    allow_dryrun: bool = False,
    public_summary_requested: bool = False,
) -> dict[str, Any]:
    if split not in ("test", "dev", "all"):
        raise CompareInputError(f"Ungueltiger Split: {split!r}")
    if not math.isfinite(max_recall_drop) or max_recall_drop < 0.0:
        raise CompareInputError("--max-recall-drop muss endlich und >= 0.0 sein")

    base_rep, base_meta = _load_run(baseline_dir, "baseline")
    curr_rep, curr_meta = _load_run(current_dir, "current")

    any_dryrun = bool(base_meta["dryrun"] or curr_meta["dryrun"])
    if public_summary_requested and any_dryrun:
        raise CompareInputError(
            "--public-summary ist bei dryrun=true (baseline oder current) strikt verboten."
        )
    if any_dryrun and not allow_dryrun:
        raise CompareInputError(
            "Mindestens ein Lauf ist ein synthetischer DryRun (dryrun=true); "
            "nutze --allow-dryrun fuer lokale Trockenlauf-Tests."
        )
    if curr_meta["engine_profile"] != base_meta["engine_profile"]:
        raise CompareInputError(
            f"engine_profile weicht ab: baseline={base_meta['engine_profile']!r} "
            f"vs current={curr_meta['engine_profile']!r}"
        )
    if (
        curr_meta["manifest_sha256"].lower() != base_meta["manifest_sha256"].lower()
        and not allow_corpus_change
    ):
        raise CompareInputError(
            "manifest_sha256 weicht ab (anderer Korpus); nutze --allow-corpus-change "
            "bei bewusster Korpus-Erweiterung."
        )

    base_files = _filter_files(base_rep["files"], split)
    curr_files = _filter_files(curr_rep["files"], split)
    base_m = _compute_metrics(base_files)
    curr_m = _compute_metrics(curr_files)
    base_m["run_date_utc"] = base_meta["run_date_utc"]
    base_m["ingest_rejected"] = int(base_meta["ingest_rejected"])
    curr_m["run_date_utc"] = curr_meta["run_date_utc"]
    curr_m["ingest_rejected"] = int(curr_meta["ingest_rejected"])

    recall_red_pp = _delta_pp(base_m["recall_red"], curr_m["recall_red"])
    fp_red_pp = _delta_pp(base_m["fp_red"], curr_m["fp_red"])
    delta_unchecked = curr_m["unchecked"] - base_m["unchecked"]
    delta_missing = curr_m["missing_results"] - base_m["missing_results"]
    delta_ingest_rejected = curr_m["ingest_rejected"] - base_m["ingest_rejected"]

    raw_fp_pp = (
        (curr_m["fp_red"] - base_m["fp_red"]) * 100.0
        if base_m["fp_red"] is not None and curr_m["fp_red"] is not None
        else None
    )
    raw_recall_pp = (
        (curr_m["recall_red"] - base_m["recall_red"]) * 100.0
        if base_m["recall_red"] is not None and curr_m["recall_red"] is not None
        else None
    )

    reasons: list[str] = []
    codes: list[str] = []
    if raw_fp_pp is not None and raw_fp_pp > 1e-12:
        reasons.append(f"fp_red_pp={raw_fp_pp:+.4f} pp (> 0)")
        codes.append("FP_RED_INCREASE")
    if raw_recall_pp is not None and raw_recall_pp < -(max_recall_drop + 1e-12):
        reasons.append(
            f"recall_red_pp={raw_recall_pp:+.4f} pp (< -{max_recall_drop:.2f} pp)"
        )
        codes.append("RECALL_RED_DROP")
    if delta_unchecked > 0:
        reasons.append(f"delta_unchecked={delta_unchecked:+d} (> 0)")
        codes.append("UNCHECKED_INCREASE")
    if delta_missing > 0:
        reasons.append(f"delta_missing={delta_missing:+d} (> 0)")
        codes.append("MISSING_INCREASE")
    if delta_ingest_rejected > 0:
        reasons.append(f"delta_ingest_rejected={delta_ingest_rejected:+d} (> 0)")
        codes.append("INGEST_REJECTED_INCREASE")

    return {
        "schema_version": 1,
        "split": split,
        "engine_profile": curr_meta["engine_profile"],
        "av_engines": curr_meta["av_engines"],
        "dryrun": any_dryrun,
        "baseline": base_m,
        "current": curr_m,
        "delta": {
            "recall_red_pp": recall_red_pp,
            "fp_red_pp": fp_red_pp,
            "delta_unchecked": delta_unchecked,
            "delta_missing": delta_missing,
            "delta_ingest_rejected": delta_ingest_rejected,
        },
        "by_type": _compare_buckets(base_files, curr_files, "type"),
        "by_family": _compare_buckets(base_files, curr_files, "family"),
        "regressed": bool(reasons),
        "regression_reasons": reasons,
        "regression_codes": codes,
    }


def build_blind_gate_payload(comp: dict[str, Any]) -> dict[str, Any]:
    """Build strictly minimal blind-gate JSON (zero buckets, sample lists, or free text)."""
    delta = comp["delta"]
    base_m = comp.get("baseline", {})
    curr_m = comp.get("current", {})
    if (
        delta.get("recall_red_pp") is None
        or delta.get("fp_red_pp") is None
        or int(base_m.get("malicious_total", 0)) == 0
        or int(curr_m.get("malicious_total", 0)) == 0
        or int(base_m.get("benign_total", 0)) == 0
        or int(curr_m.get("benign_total", 0)) == 0
    ):
        split_name = comp.get("split")
        raise CompareInputError(
            f"--blind-gate erfordert mindestens 1 Malicious- und 1 Benign-Sample im Split '{split_name}'."
        )
    codes = [c for c in comp.get("regression_codes", []) if c in REGRESSION_CODES]
    return {
        "passed": not bool(comp["regressed"]),
        "split": str(comp["split"]),
        "engine_profile": str(comp["engine_profile"]),
        "recall_red_pp": delta["recall_red_pp"],
        "fp_red_pp": delta["fp_red_pp"],
        "delta_unchecked": int(delta["delta_unchecked"]),
        "delta_missing": int(delta["delta_missing"]),
        "delta_ingest_rejected": int(delta["delta_ingest_rejected"]),
        "regression_codes": codes,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Compare Malaz Lab evaluation runs or clean FP sets.")
    ap.add_argument(
        "--baseline",
        type=Path,
        action="append",
        default=None,
        help="Baseline run directory (repeatable in --fp-only mode; required otherwise)",
    )
    ap.add_argument(
        "--current",
        type=Path,
        action="append",
        required=True,
        help="Current run directory (repeatable in --fp-only mode for multi-run aggregation)",
    )
    ap.add_argument("--split", choices=("test", "dev", "all"), default=None)
    ap.add_argument("--json", dest="json_out", type=Path, default=None)
    ap.add_argument("--markdown", dest="md_out", type=Path, default=None)
    ap.add_argument("--public-summary", dest="public_out", type=Path, default=None)
    ap.add_argument("--max-recall-drop", type=float, default=0.0)
    ap.add_argument("--fail-on-regression", action="store_true")
    ap.add_argument("--allow-corpus-change", action="store_true")
    ap.add_argument("--allow-dryrun", action="store_true")
    ap.add_argument(
        "--blind-gate",
        action="store_true",
        help="Emit minimal holdout-safe JSON verdict (no by_family/by_type/sample lists)",
    )
    ap.add_argument(
        "--fp-only",
        action="store_true",
        help=(
            "Evaluate pure-clean run(s) with multi-run aggregation, "
            "Clopper-Pearson 95%% CI, and FP gate"
        ),
    )
    ap.add_argument("--max-red-fp", type=int, default=0)
    ap.add_argument("--max-yellow-fp", type=int, default=1)
    ap.add_argument(
        "--fail-on-unchecked",
        action="store_true",
        help="Enforce unchecked == 0 in --fp-only even for AV profiles",
    )
    return ap.parse_args(argv)


def _write_public_checked(path: Path, rendered: str) -> bool:
    leaks = find_opsec_leaks(rendered)
    if leaks:
        print(
            f"FEHLER: OpSec-Pruefung fuer --public-summary fehlgeschlagen: {leaks}",
            file=sys.stderr,
        )
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(rendered, encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.fp_only and args.blind_gate:
        print(
            "FEHLER: --fp-only und --blind-gate schliessen sich gegenseitig aus.",
            file=sys.stderr,
        )
        return 2
    if args.blind_gate and (args.md_out is not None or args.public_out is not None):
        print(
            "FEHLER: --blind-gate darf nicht mit --markdown oder --public-summary kombiniert werden.",
            file=sys.stderr,
        )
        return 2

    if args.fp_only:
        split = args.split if args.split is not None else "all"
        try:
            fp_doc = evaluate_fp_only(
                list(args.current),
                list(args.baseline) if args.baseline else None,
                split=split,
                max_red_fp=args.max_red_fp,
                max_yellow_fp=args.max_yellow_fp,
                allow_corpus_change=args.allow_corpus_change,
                allow_dryrun=args.allow_dryrun,
                fail_on_unchecked=args.fail_on_unchecked,
                public_summary_requested=(args.public_out is not None),
            )
        except CompareInputError as exc:
            print(f"FEHLER: {exc}", file=sys.stderr)
            return 2

        if args.public_out is not None:
            try:
                pub_md = render_fp_only_public_summary(fp_doc)
            except CompareInputError as exc:
                print(f"FEHLER: {exc}", file=sys.stderr)
                return 2
            if not _write_public_checked(args.public_out, pub_md):
                return 2

        rendered_json = json.dumps(fp_doc, ensure_ascii=False, indent=2) + "\n"
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(rendered_json, encoding="utf-8")
        if args.md_out is not None:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(render_fp_only_markdown(fp_doc), encoding="utf-8")
        if args.json_out is None and args.md_out is None and args.public_out is None:
            print(rendered_json, end="")
        if not fp_doc["passed"]:
            print(
                "FP-GATE FAIL: " + "; ".join(fp_doc["gate_reasons"]),
                file=sys.stderr,
            )
            return 1
        return 0

    if not args.baseline or len(args.baseline) != 1 or len(args.current) != 1:
        print(
            "FEHLER: Im Vergleichsmodus sind genau ein --baseline und genau ein --current erforderlich.",
            file=sys.stderr,
        )
        return 2

    split = args.split if args.split is not None else "test"
    try:
        comp = compare_runs(
            args.baseline[0],
            args.current[0],
            split=split,
            max_recall_drop=args.max_recall_drop,
            allow_corpus_change=args.allow_corpus_change,
            allow_dryrun=args.allow_dryrun,
            public_summary_requested=(args.public_out is not None),
        )
    except CompareInputError as exc:
        print(f"FEHLER: {exc}", file=sys.stderr)
        return 2

    if args.blind_gate:
        try:
            blind_payload = build_blind_gate_payload(comp)
        except CompareInputError as exc:
            print(f"FEHLER: {exc}", file=sys.stderr)
            return 2
        rendered_blind = json.dumps(blind_payload, ensure_ascii=True, indent=2) + "\n"
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(rendered_blind, encoding="utf-8")
        else:
            print(rendered_blind, end="")
        return 0 if blind_payload["passed"] else 1

    if args.public_out is not None:
        try:
            rendered = render_public_summary(comp)
        except CompareInputError as exc:
            print(f"FEHLER: {exc}", file=sys.stderr)
            return 2
        if not _write_public_checked(args.public_out, rendered):
            return 2

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(comp, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(render_markdown(comp), encoding="utf-8")

    if args.fail_on_regression and comp["regressed"]:
        print(
            "REGRESSION: " + "; ".join(comp["regression_reasons"]),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
