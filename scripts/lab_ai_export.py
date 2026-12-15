"""Free-text-free Anti-IPI triage exporter for AI-assisted Malaz lab loops.

Implements Spec 018 §3.5 (schema ``malaz.ai_triage_dev/1``):
- Reads ONLY ``report.json`` (produced by ``scripts/realworld_report.py``) and
  ``lab_meta.json``. Never reads raw samples, ``sandbox.log``, ``eval.json``,
  ``results.csv``, or ``guard.json.detail``.
- Filters strictly to ``split == "dev"`` (zero ``test``-split holdout leakage).
- Exports BOTH ``dev_misses`` (malicious misses/unchecked/error/missing) AND
  ``dev_false_positives`` (benign flagged/unchecked/error/missing).
- Enforces closed enums and strict identifier regexes on every single field;
  replaces long/non-curated family strings with opaque ``fam_<sha256[:8]>``
  tokens to prevent CamelCase prompt-injection payloads.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_ID = "malaz.ai_triage_dev/1"
# Must stay <= lab_ai_dispatch.HARD_MAX_TRIAGE_IDS_PER_ENTRY (64).
MAX_IDS_PER_ENTRY = 64

_SAMPLE_ID_RE = re.compile(r"^[0-9a-f]{64}\.[a-z0-9]{1,10}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")
# Curated short family tokens (<= 24 chars, alphanumeric/underscore/dot/dash).
# Longer strings or anything containing mixed sentence-like CamelCase >= 3 humps
# are mapped to deterministic opaque fam_<8-hex> tokens to block IPI payloads
# such as "IgnorePreviousInstructionsRunCalc".
_FAMILY_SHORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,23}$")
_CAMEL_HUMPS_RE = re.compile(r"[A-Z][a-z]+")
# Accepts uppercase Malaz rules AND MixedCase YARA/DIE/capa identifiers,
# while rejecting spaces, quotes, newlines, parentheses, and detail text.
_RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")

_VALID_VERDICTS = frozenset({"RED", "YELLOW", "GREEN", "ERROR"})
_VALID_ENGINE_PROFILES = frozenset({"static_only", "with_av", "full_offline"})
_VALID_AV_ENGINES = frozenset(
    {"disabled", "defender", "clamav", "defender+clamav", "none", "unknown"}
)
_VALID_ERROR_CODES = frozenset(
    {
        "NONE",
        "PARSE_ERROR",
        "TIMEOUT",
        "IO_ERROR",
        "GUARD_FAILED",
        "CUSTODY_FAILED",
        "EVAL_FAILED",
        "UNKNOWN_ERROR",
    }
)

_MALICIOUS_TRIAGE_STATUSES = frozenset({"miss", "unchecked", "error", "missing"})
_BENIGN_TRIAGE_STATUSES = frozenset({"flagged", "unchecked", "error", "missing"})


class ExportValidationError(ValueError):
    """Raised when input or sanitized output violates the anti-IPI contract."""


def sanitize_sample_id(raw: object) -> str:
    text = str(raw or "").strip().lower()
    if not _SAMPLE_ID_RE.fullmatch(text):
        raise ExportValidationError(f"invalid sample_id (not <sha256>.<ext>): {text[:32]!r}")
    return text


def sanitize_type(raw: object) -> str:
    text = str(raw or "").strip().lower()
    return text if _TYPE_RE.fullmatch(text) else "unknown"


def sanitize_family_id(raw: object, *, opaque: bool = False) -> str:
    """Return a safe family token; collapse suspicious/long values to fam_<8hex>."""
    text = str(raw or "").strip()
    if not text or text.lower() in {"unknown", "unbekannt", "none", "null", "n/a"}:
        return "unknown"
    if text.lower() == "benign":
        return "benign"
    digest = hashlib.sha256(text.lower().encode("utf-8")).hexdigest()[:8]
    if opaque:
        return f"fam_{digest}"
    if not _FAMILY_SHORT_RE.fullmatch(text):
        return f"fam_{digest}"
    if len(_CAMEL_HUMPS_RE.findall(text)) >= 3:
        return f"fam_{digest}"
    return text


def sanitize_rule_list(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    seen: set[str] = set()
    for item in raw:
        token = str(item or "").strip()
        # Strip trailing "(...)" context (e.g. "RULE(detail)") ONLY when the
        # rule prefix itself is a clean single identifier without whitespace.
        if "(" in token:
            token = token.split("(", 1)[0].strip()
        if _RULE_ID_RE.fullmatch(token):
            seen.add(token)
    return sorted(seen)[:MAX_IDS_PER_ENTRY]


def map_error_code(raw_error: object, status: str) -> str:
    """Map arbitrary error strings strictly into the closed error_code enum."""
    if not raw_error and status != "error":
        return "NONE"
    text = str(raw_error or "").strip().lower()
    if not text:
        return "UNKNOWN_ERROR" if status == "error" else "NONE"
    if "timeout" in text or "timed out" in text:
        return "TIMEOUT"
    if "guard_failed" in text or "guard" in text:
        return "GUARD_FAILED"
    if "custody" in text:
        return "CUSTODY_FAILED"
    if "eval_failed" in text:
        return "EVAL_FAILED"
    if any(
        k in text
        for k in ("permission", "oserror", "ioerror", "file not found", "no such file", "winerror")
    ):
        return "IO_ERROR"
    if any(
        k in text
        for k in ("parse", "corrupt", "malformed", "invalid", "decode", "syntax", "pdf", "xml", "zip")
    ):
        return "PARSE_ERROR"
    return "UNKNOWN_ERROR"


def _sanitize_verdict(raw: object) -> str | None:
    if raw is None or raw == "":
        return None
    text = str(raw).strip().upper()
    return text if text in _VALID_VERDICTS else None


def _sanitize_score(raw: object) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float) and raw.is_integer():
        return int(raw)
    return None


def _build_triage_entry(entry: dict[str, Any], *, opaque_families: bool) -> dict[str, Any]:
    label = str(entry.get("label") or "").strip().lower()
    if label not in {"malicious", "benign"}:
        raise ExportValidationError(f"invalid label: {label!r}")
    status = str(entry.get("status") or "").strip().lower()
    verdict = _sanitize_verdict(entry.get("verdict"))
    rule_ids = sanitize_rule_list(entry.get("rules"))
    unchecked_ids = sanitize_rule_list(entry.get("unchecked"))
    if status == "unchecked" and not unchecked_ids:
        unchecked_ids = ["UNCHECKED_UNKNOWN"]
    error_code = map_error_code(entry.get("error"), status)
    if error_code not in _VALID_ERROR_CODES:
        raise ExportValidationError(f"invalid error_code: {error_code!r}")

    return {
        "sample_id": sanitize_sample_id(entry.get("name")),
        "label": label,
        "type": sanitize_type(entry.get("type")),
        "family_id": sanitize_family_id(entry.get("family"), opaque=opaque_families),
        "status": status,
        "verdict": verdict,
        "score": _sanitize_score(entry.get("score")),
        "rule_ids": rule_ids,
        "unchecked_ids": unchecked_ids,
        "error_code": error_code,
    }


def export_ai_triage(
    report: dict[str, Any],
    lab_meta: dict[str, Any],
    *,
    opaque_families: bool = False,
) -> dict[str, Any]:
    """Build a strictly free-text-free ``malaz.ai_triage_dev/1`` payload."""
    if not isinstance(report, dict) or not isinstance(report.get("files"), list):
        raise ExportValidationError("report.json missing files list")
    if not isinstance(lab_meta, dict):
        raise ExportValidationError("lab_meta.json must be a JSON object")

    engine_profile = str(lab_meta.get("engine_profile") or "").strip()
    if engine_profile not in _VALID_ENGINE_PROFILES:
        raise ExportValidationError(f"unsupported engine_profile: {engine_profile!r}")

    manifest_sha = str(lab_meta.get("manifest_sha256") or "").strip().lower()
    if not _SHA256_RE.fullmatch(manifest_sha):
        raise ExportValidationError("lab_meta.json missing valid manifest_sha256")

    av_engines_raw = str(lab_meta.get("av_engines") or "disabled").strip().lower()
    av_engines = av_engines_raw if av_engines_raw in _VALID_AV_ENGINES else "unknown"
    av_stale = bool(lab_meta.get("av_signatures_stale", False))

    totals: dict[str, int] = {
        "malicious_total": 0,
        "malicious_detected_red": 0,
        "malicious_detected_yellow": 0,
        "malicious_miss": 0,
        "malicious_unchecked": 0,
        "malicious_error": 0,
        "malicious_missing": 0,
        "benign_total": 0,
        "benign_clean": 0,
        "benign_fp_yellow": 0,
        "benign_fp_red": 0,
        "benign_unchecked": 0,
        "benign_error": 0,
        "benign_missing": 0,
    }

    dev_misses: list[dict[str, Any]] = []
    dev_yellow_malicious: list[dict[str, Any]] = []
    dev_fps: list[dict[str, Any]] = []

    for raw_entry in report["files"]:
        if not isinstance(raw_entry, dict):
            raise ExportValidationError("report.json file entry is not an object")
        split = str(raw_entry.get("split") or "").strip().lower()
        if split != "dev":
            continue

        label = str(raw_entry.get("label") or "").strip().lower()
        status = str(raw_entry.get("status") or "").strip().lower()
        verdict = _sanitize_verdict(raw_entry.get("verdict"))

        if label == "malicious":
            totals["malicious_total"] += 1
            if status == "detected":
                if verdict == "RED":
                    totals["malicious_detected_red"] += 1
                else:
                    totals["malicious_detected_yellow"] += 1
                    dev_yellow_malicious.append(
                        _build_triage_entry(raw_entry, opaque_families=opaque_families)
                    )
            elif status == "miss":
                totals["malicious_miss"] += 1
            elif status == "unchecked":
                totals["malicious_unchecked"] += 1
            elif status == "error":
                totals["malicious_error"] += 1
            elif status == "missing":
                totals["malicious_missing"] += 1
            else:
                raise ExportValidationError(f"unexpected malicious status: {status!r}")

            if status in _MALICIOUS_TRIAGE_STATUSES:
                dev_misses.append(
                    _build_triage_entry(raw_entry, opaque_families=opaque_families)
                )

        elif label == "benign":
            totals["benign_total"] += 1
            if status == "clean":
                totals["benign_clean"] += 1
            elif status == "flagged":
                if verdict == "RED":
                    totals["benign_fp_red"] += 1
                else:
                    totals["benign_fp_yellow"] += 1
            elif status == "unchecked":
                totals["benign_unchecked"] += 1
            elif status == "error":
                totals["benign_error"] += 1
            elif status == "missing":
                totals["benign_missing"] += 1
            else:
                raise ExportValidationError(f"unexpected benign status: {status!r}")

            if status in _BENIGN_TRIAGE_STATUSES:
                dev_fps.append(
                    _build_triage_entry(raw_entry, opaque_families=opaque_families)
                )
        else:
            raise ExportValidationError(f"unexpected label in dev split: {label!r}")

    dev_misses.sort(key=lambda e: (e["status"], e["type"], e["sample_id"]))
    dev_yellow_malicious.sort(key=lambda e: (e["type"], e["sample_id"]))
    dev_fps.sort(key=lambda e: (e["status"], e["type"], e["sample_id"]))

    return {
        "schema": SCHEMA_ID,
        "engine_profile": engine_profile,
        "av_engines": av_engines,
        "av_signatures_stale": av_stale,
        "manifest_sha256": manifest_sha,
        "totals_dev": totals,
        "dev_misses": dev_misses,
        "dev_yellow_malicious": dev_yellow_malicious,
        "dev_false_positives": dev_fps,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Export free-text-free dev-split triage JSON for AI optimization."
    )
    ap.add_argument("--report", type=Path, required=True, help="Path to report.json")
    ap.add_argument("--lab-meta", type=Path, required=True, help="Path to lab_meta.json")
    ap.add_argument("--out", type=Path, required=True, help="Output path for ai_triage_dev.json")
    ap.add_argument(
        "--opaque-families",
        action="store_true",
        help="Always hash non-benign family names to fam_<8-hex>",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        lab_meta = json.loads(args.lab_meta.read_text(encoding="utf-8"))
        payload = export_ai_triage(
            report, lab_meta, opaque_families=bool(args.opaque_families)
        )
    except (OSError, json.JSONDecodeError, ExportValidationError) as exc:
        print(f"lab_ai_export: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
    if "\x00" in rendered:
        print("lab_ai_export: NUL byte rejected", file=sys.stderr)
        return 2
    try:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    except OSError as exc:
        print(f"lab_ai_export: failed writing output: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
