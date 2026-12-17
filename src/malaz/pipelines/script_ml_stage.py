"""Shared Layer-3 pipeline stage for Offline Script & HTML ML (Spec 024).

Single Source of Truth invoked disjointly by :class:`GenericPipeline`
(``route == "generic"``) and :class:`WebContentPipeline` (``route == "web"``,
top-level ``depth == 0`` only). Regex-free.
"""

from __future__ import annotations

import time

from .. import config
from ..core.script_ml import score_script_bytes
from ..core.script_ml_features import SCRIPT_ML_DEADLINE_SECONDS
from ..models import CAT_CONTENT, AnalysisContext, Indicator, Severity


def _make_indicator(
    *,
    source: str,
    rule_id: str,
    title: str,
    detail: str,
    severity: Severity,
    weight: int,
) -> Indicator:
    return Indicator(
        rule_id=rule_id,
        title=title,
        detail=detail,
        severity=severity,
        category=CAT_CONTENT,
        weight=weight,
        source=source,
    )


def run_script_ml_stage(
    ctx: AnalysisContext,
    *,
    script_type: str,
    source: str,
) -> list[Indicator]:
    """Run offline Script & HTML ML on ``ctx`` under Malaz's completeness contract."""
    if not config.SCRIPT_ML_ENABLED:
        return []

    data = ctx.data
    # Genuine 0-byte file: cleanly verified (no false _INCOMPLETE marker).
    if ctx.size == 0 and len(data) == 0:
        return []

    if len(data) < ctx.size or len(data) > config.SCRIPT_ML_INPUT_MAX_BYTES:
        return [
            _make_indicator(
                source=source,
                rule_id="SCRIPT_ML_SKIPPED",
                title="Offline-Skript-ML übersprungen",
                detail=(
                    "Offline-Skript-ML wurde uebersprungen (gekuerzte oder zu "
                    f"grosse Skript-Datei: {ctx.size} Bytes; Limit "
                    f"{config.SCRIPT_ML_INPUT_MAX_BYTES} Bytes)."
                ),
                severity=Severity.INFO,
                weight=0,
            )
        ]

    now = time.monotonic()
    stage_deadline = now + SCRIPT_ML_DEADLINE_SECONDS
    eff_deadline = (
        min(ctx.deadline, stage_deadline)
        if ctx.deadline is not None
        else stage_deadline
    )
    if now >= eff_deadline:
        return [
            _make_indicator(
                source=source,
                rule_id="SCRIPT_ML_SKIPPED",
                title="Offline-Skript-ML übersprungen",
                detail="Offline-Skript-ML uebersprungen (Scan-Zeitbudget erschoepft).",
                severity=Severity.INFO,
                weight=0,
            )
        ]

    try:
        outcome = score_script_bytes(
            data,
            file_type=script_type,
            deadline=eff_deadline,
        )
    except Exception as exc:
        return [
            _make_indicator(
                source=source,
                rule_id="SCRIPT_ML_UNAVAILABLE",
                title="Offline-Skript-ML nicht verfügbar",
                detail=(
                    "Offline-Skript-ML-Auswertung fehlgeschlagen "
                    f"({type(exc).__name__}: {exc})."
                ),
                severity=Severity.INFO,
                weight=0,
            )
        ]

    if outcome.status == "unavailable":
        return [
            _make_indicator(
                source=source,
                rule_id="SCRIPT_ML_UNAVAILABLE",
                title="Offline-Skript-ML nicht verfügbar",
                detail=(
                    "Offline-Skript-ML-Modell konnte nicht geladen oder verifiziert "
                    f"werden ({outcome.skip_reason or 'unbekannter Fehler'})."
                ),
                severity=Severity.INFO,
                weight=0,
            )
        ]

    if outcome.status == "skipped":
        return [
            _make_indicator(
                source=source,
                rule_id="SCRIPT_ML_SKIPPED",
                title="Offline-Skript-ML übersprungen",
                detail=(
                    "Offline-Skript-ML-Merkmalsextraktion uebersprungen "
                    f"({outcome.skip_reason or 'Limit erreicht'})."
                ),
                severity=Severity.INFO,
                weight=0,
            )
        ]

    prob = outcome.probability if outcome.probability is not None else 0.0
    thr = outcome.threshold if outcome.threshold is not None else 0.0

    if outcome.band == "high":
        return [
            _make_indicator(
                source=source,
                rule_id="SCRIPT_ML_HIGH",
                title="Offline-Skript-ML: Hohes Risiko",
                detail=(
                    f"Offline-Skript-ML-Modell ({script_type}) meldet hohes Risiko "
                    f"({prob * 100:.1f} %, Schwelle {thr * 100:.1f} %)."
                ),
                severity=Severity.MEDIUM,
                weight=25,
            )
        ]

    if outcome.band == "medium":
        return [
            _make_indicator(
                source=source,
                rule_id="SCRIPT_ML_SUSPICIOUS",
                title="Offline-Skript-ML: Auffällig",
                detail=(
                    f"Offline-Skript-ML-Modell ({script_type}) meldet auffaellige "
                    f"Skript-Merkmale ({prob * 100:.1f} %, Schwelle {thr * 100:.1f} %)."
                ),
                severity=Severity.LOW,
                weight=15,
            )
        ]

    return []
