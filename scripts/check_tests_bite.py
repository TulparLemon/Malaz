"""Beißt die Testsuite noch? — Mutationen aus dem Audit als ausführbare Prüfung.

Warum es dieses Skript gibt
===========================

In elf Audit-Runden sind dieselben drei Fehlerklassen immer wieder aufgetreten,
und keine davon wurde von der Suite bemerkt — sie war in allen drei Fällen grün:

1. **Ein Test, der nichts prüft.** Die Tiefen-Fixtures der Runden 6-10
   verschachtelten gar nicht (sie deklarierten den Token, den sie auch
   delimitierten). Der stdlib-Parser sah darin Tiefe 2 statt 400, der Schätzer
   meldete 257 — und der Test lief grün, weil er die Schätzung gegen sich
   selbst prüfte.
2. **Eine Mutation, die die falsche Stelle trifft.** Ein ``replace(..., 1)``
   traf den ersten statt des gemeinten Vorkommens; der Test blieb grün und
   sah aus wie ein schwacher Test.
3. **Eine Messung im falschen Zustand.** Die quadratische Parse-Kurve ist nur
   oberhalb der Rekursionsgrenze sichtbar; eine Messung mit dem Standardlimit
   ließ den Guard kurzzeitig wie unnötig aussehen.

Alle drei haben eines gemeinsam: **die Suite war grün und die Aussage falsch.**
Ein grüner Lauf beweist nur, dass die Tests laufen — nicht, dass sie etwas
festhalten. Dieses Skript prüft das Gegenteil: es stellt je einen Fehler wieder
her, den das Projekt nachweislich schon einmal hatte, und verlangt, dass ein
bestimmter Test dabei **rot** wird.

Aufruf
======

    .venv/Scripts/python.exe scripts/check_tests_bite.py            # alle
    .venv/Scripts/python.exe scripts/check_tests_bite.py --list     # nur zeigen
    .venv/Scripts/python.exe scripts/check_tests_bite.py -k kappung

Exit-Code 0 = jede Mutation macht ihren Test rot. Exit-Code 1 = mindestens eine
nicht, und dann ist der Test wertlos, nicht die Mutation.

Mutiert wird eine **Temp-Kopie** des Repos, nie der Arbeitsbaum. Die erste
Fassung schrieb die Produktivdatei um und stellte sie im ``finally`` zurueck —
das deckt Ausnahmen, nicht einen harten Abbruch, und die Commit-Gewohnheit hier
ist ``git add -A && git commit``: eine liegengebliebene Mutation waere von genau
der Pruefung eingecheckt worden, die sie verhindern soll.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The hosted CI has no ``.venv``: it installs into the runner's interpreter.
# The hard-coded venv path made every mutation fail with FileNotFoundError
# instead of running its test — a red that says nothing about the test.
PY = ROOT / ".venv" / "Scripts" / "python.exe"
if not PY.is_file():
    PY = Path(sys.executable)


@dataclass(frozen=True)
class Mutation:
    """Ein Fehler, den das Projekt schon hatte, und der Test, der ihn fängt."""

    name: str
    file: str
    old: str
    new: str
    test: str
    why: str


# Jede Mutation ist eine echte Regression aus einer Audit-Runde. Der Text muss
# WOERTLICH im Zielzustand vorkommen — das Skript prüft das und meldet sonst
# "Anker nicht gefunden", statt still nichts zu tun (genau der Fehler aus
# Klasse 2: eine Mutation, die nirgends ankommt, sieht wie ein grüner Test aus).
MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        name="kappung-doppelt-gezaehlt",
        file="src/malaz/core/archive.py",
        old="                if header_error:\n",
        new="                if False:\n",
        test="tests/test_archive.py::test_tar_truncation_is_counted_once",
        why=(
            "Runde 7: Container-Notiz (25) und Mitgliedsfehler (25) derselben "
            "Kappung ergaben 50 = ANCHOR_CRITICAL_SCORE — ein abgeschnittener "
            "Download galt als boesartig."
        ),
    ),
    Mutation(
        name="kappung-im-kopfblock-still",
        file="src/malaz/core/archive.py",
        old="            header_error = _tar_truncation_note(tf, data, kind)\n",
        new='            header_error = ""\n',
        test="tests/test_archive.py::test_tar_cut_inside_a_header_block_is_reported",
        why=(
            "Runde 7: tarfile schluckt TruncatedHeaderError bei offset != 0 und "
            "meldet ein sauberes Archivende — der Scan meldete GRUEN 0, "
            "waehrend ein Byte spaeter ROT 50 kam."
        ),
    ),
    Mutation(
        name="av-rabatt-hebt-auf-gruen",
        file="src/malaz/core/scoring.py",
        old="        score = max(score, config.SCORE_GREEN_MAX + 1)\n",
        new="        pass\n",
        test="tests/test_scoring.py::test_clean_av_votes_cannot_create_a_green_verdict",
        why=(
            "Runde 10: zwei saubere AV-Stimmen (Rabatt 8) drueckten eine "
            "'ungeprueft'-Notiz von 25 auf 17 = GRUEN — die Arbeit der Runden "
            "2-9 war damit entwertet, sobald die Engines liefen."
        ),
    ),
    Mutation(
        name="tiefenschaetzung-blind",
        file="src/malaz/core/email_extract.py",
        old="    declared = _mime_declared(data)\n",
        new="    declared = set()\n",
        test="tests/test_email_rtf.py::test_declaration_spellings_cannot_hide_the_nesting",
        why=(
            "Runde 7: die Deklarationssuche lief an den Schreibweisen des "
            "boundary vorbei (RFC2231, >70 Byte, quoted mit Semikolon, auf -- "
            "endend) — 2048 Schichten in 8,00 s statt 0,11 s."
        ),
    ),
    Mutation(
        name="cr-only-umgehung",
        file="src/malaz/core/email_extract.py",
        old='        for line in chunk.replace(b"\\r\\n", b"\\n").split(b"\\r"):\n',
        new='        for line in chunk.split(b"\\n"):\n',
        test="tests/test_email_rtf.py::test_cr_only_line_endings_reach_the_same_verdict",
        why=(
            "Runde 11: der Wechsel auf lazy Iteration trennt nur an \\n. Ohne "
            "die zusaetzliche CR-Aufteilung ist eine CR-only-Mail fuer die "
            "Suche EINE Zeile, declared bleibt leer, und der Parser laeuft mit "
            "der vollen quadratischen Kurve."
        ),
    ),
    Mutation(
        name="drain-materialisiert-unbegrenzt",
        file="src/malaz/core/container_dispatch.py",
        old=(
            "                tail_unread = True\n"
            "                break\n"
            "            budget -= len(payload) if payload else 0\n"
        ),
        new="                tail_unread = True\n                break\n            pass\n",
        test="tests/test_dispatcher.py::test_drain_bounds_the_materialized_payload",
        why=(
            "Runde 3: der Nachlauf zog bis ans Iterator-Ende und holte jedes "
            "Mitglied in den Speicher — bei 200-KB-Mitgliedern 2 GB statt "
            "8,6 MB."
        ),
    ),
    Mutation(
        name="skip-ohne-gewicht",
        file="src/malaz/core/container_dispatch.py",
        old=(
            '                    rule_id="ARCH_MEMBER_SKIP",\n'
            '                    title="Mitglieder nicht gescannt — Inhalt ungeprüft",\n'
            '                    detail=(\n'
            '                        f"Limit {config.MAX_RECURSIVE_MEMBERS} rekursiv "\n'
            '                        "gescannter Mitglieder erreicht; der Rest dieses "\n'
            '                        "Containers wurde NICHT analysiert. Der Inhalt ist "\n'
            '                        "unbekannt, nicht sauber — ein schädliches Mitglied "\n'
            '                        "hinter dieser Grenze bleibt unentdeckt."\n'
            '                    ),\n'
            '                    # Weight, not 0: skipping members removes the whole\n'
            '                    # content stage from the verdict. With weight 0 a\n'
            '                    # payload placed behind enough harmless entries scored\n'
            '                    # GREEN — measured: the same archive scored RED 90 with\n'
            '                    # the payload first and YELLOW 30 with it last.\n'
            '                    severity=Severity.MEDIUM,\n'
            '                    category=CAT_ARCHIVE,\n'
            '                    weight=25,'
        ),
        new=(
            '                    rule_id="ARCH_MEMBER_SKIP",\n'
            '                    title="Mitglieder nicht gescannt — Inhalt ungeprüft",\n'
            '                    detail=(\n'
            '                        f"Limit {config.MAX_RECURSIVE_MEMBERS} rekursiv "\n'
            '                        "gescannter Mitglieder erreicht; der Rest dieses "\n'
            '                        "Containers wurde NICHT analysiert. Der Inhalt ist "\n'
            '                        "unbekannt, nicht sauber — ein schädliches Mitglied "\n'
            '                        "hinter dieser Grenze bleibt unentdeckt."\n'
            '                    ),\n'
            '                    severity=Severity.MEDIUM,\n'
            '                    category=CAT_ARCHIVE,\n'
            '                    weight=0,'
        ),
        test="tests/test_dispatcher.py::test_skipped_members_are_not_green",
        why=(
            "Runde 2: ARCH_MEMBER_SKIP trug Gewicht 0 — eine Nutzlast hinter "
            "genug Attrappen blieb damit entlastend (GELB 30 gegen ROT 90)."
        ),
    ),
    Mutation(
        name="office-stomping-nicht-gemeldet",
        file="src/malaz/pipelines/office_pipeline.py",
        old="        if not stomped:\n            return []\n",
        new="        if True:\n            return []\n",
        test="tests/test_office_extra.py::test_vba_stomping_is_a_high_finding",
        why=(
            "Office fuehrt den P-Code aus, nicht den sichtbaren Quelltext: "
            "ohne die Meldung sieht ein gestompftes Dokument aus wie ein "
            "harmloses Makro — genau die Umgehung, die der Befund aufdeckt."
        ),
    ),
    Mutation(
        name="office-vba-dekodierung-aus",
        file="src/malaz/pipelines/office_pipeline.py",
        old="                if decoded:\n",
        new="                if False:\n",
        test="tests/test_office_extra.py::test_hidden_base64_string_becomes_visible",
        why=(
            "Ohne die Dekodierung bleibt die eingebettete Base64-Nutzlast "
            "unsichtbar: der Quelltext enthaelt nur den kodierten Block, "
            "jeder Suchbegriff laeuft daran vorbei."
        ),
    ),
    Mutation(
        name="office-remote-template-aus",
        file="src/malaz/pipelines/office_pipeline.py",
        old="        if templates:\n",
        new="        if False:\n",
        test="tests/test_office_extra.py::test_remote_template_is_a_high_finding",
        why=(
            "Remote Template Injection laeuft ohne Makro: faellt die "
            "attachedTemplate-Meldung weg, bleibt die Datei fuer den Nutzer "
            "unauffaellig, obwohl Office beim Oeffnen Code nachlaedt."
        ),
    ),
    Mutation(
        name="office-externe-beziehung-aus",
        file="src/malaz/pipelines/office_pipeline.py",
        old="        if others:\n",
        new="        if False:\n",
        test="tests/test_office_extra.py::test_external_relation_without_template_is_low",
        why=(
            "Ohne die allgemeine externe Beziehung verschwindet der Hinweis "
            "auf nachgeladene Inhalte (externalLink, oleObject, Bild)."
        ),
    ),
    Mutation(
        name="office-metadaten-aus",
        file="src/malaz/pipelines/office_pipeline.py",
        old="        if not parts:\n            return []\n",
        new="        if True:\n            return []\n",
        test="tests/test_office_extra.py::test_ooxml_metadata_is_listed_as_information",
        why=(
            "Die Verfasser-Angaben sind der einzige Hinweis, der einem Laien "
            "ohne Malaz verborgen bleibt (angebliche Bank, Autor Privatnutzer)."
        ),
    ),
    Mutation(
        name="rohbyte-namespace-filter-aus",
        file="src/malaz/core/binary_iocs.py",
        old=(
            "        if is_namespace_host(value):\n"
            "            continue\n"
            "        url_hosts.add(host_of_url(value))\n"
        ),
        new="        url_hosts.add(host_of_url(value))\n",
        test="tests/test_binary_iocs.py::test_namespace_urls_are_not_reported",
        why=(
            "Ohne den Namespace-Filter meldet jedes Office-Dokument und jede "
            "PDF mit XMP-Block seine Schema-URLs (w3.org, purl.org, "
            "ns.adobe.com) als Serveradresse — der eine echte C2-Treffer geht "
            "im Rauschen unter."
        ),
    ),
    Mutation(
        name="rohbyte-url-host-nicht-gegen-liste",
        file="src/malaz/core/binary_iocs.py",
        old="        return _host_is_blocked(host_of_url(value), domains, nets)\n",
        new="        return False\n",
        test="tests/test_binary_iocs.py::test_split_uses_domain_ip_and_url_lists",
        why=(
            "Eine C2-URL wird nur über ihren HOST erkannt (die Domain-Liste "
            "führt die Absender-/C2-Namen). Fällt der Host-Vergleich weg, ist "
            "die Adresse im Binärinhalt nur noch eine Information mit Gewicht "
            "0 statt eines Befunds."
        ),
    ),
    Mutation(
        name="rohbyte-stufe-nicht-verdrahtet",
        file="src/malaz/pipelines/generic_pipeline.py",
        # Der Anker muss EINDEUTIG sein. GEMESSEN: nachdem die Rohbyte-Stufe
        # einen zweiten Aufruf bekam (der Entropie-Zweig fuer Typ "unknown"),
        # passte "out.extend(self._binary_iocs(ctx))" zweimal — die Mutation
        # traf nichts mehr und meldete "Anker nicht eindeutig".
        #
        # Gezielt ist der Aufruf im elif-Zweig (lnk/url ausgeschlossen): DER
        # schliesst die dokumentierte Luecke. Der andere ist der Duplikat-
        # schutz im Textzweig — ihn zu mutieren wuerde eine andere Verdrahtung
        # pruefen und trotzdem gruen melden.
        #
        # GEMESSEN (AP8): der Anker endet jetzt auf der url-Begruendung, weil
        # der Zweig zusaetzlich .url ausnimmt; die alte lnk-Kommentarzeile
        # steht unveraendert, ist aber nicht mehr die letzte vor dem Aufruf.
        old=(
            "            # shows the target once, with its scheme/UNC/IP"
            " classification.\n"
            "            out.extend(self._binary_iocs(ctx))\n"
        ),
        new=(
            "            # shows the target once, with its scheme/UNC/IP"
            " classification.\n"
            "            pass\n"
        ),
        test="tests/test_binary_iocs.py::test_binary_formats_get_the_address_check",
        why=(
            "Genau die Luecke, die diese Stufe schliesst: PE/PDF/OLE/Bild/"
            "Archiv wurden gar nicht auf Adressen geprueft, obwohl die "
            "C2-Adresse dort steht."
        ),
    ),
    Mutation(
        name="capa-ohne-binary-gestartet",
        file="src/malaz/analysis/capa.py",
        old="            if path.is_file():\n",
        new="            if True:\n",
        test="tests/test_capa.py::test_missing_binary_is_unavailable_and_never_invoked",
        why=(
            "capa ist wie DIE/ClamAV/7-Zip ein Werkzeug, das der NUTZER "
            "installiert. Ohne die Existenzpruefung gilt der erste "
            "Standardpfad als vorhanden: Malaz startet bei jedem PE einen "
            "Prozess, der gar nicht existiert — statt sauber zu ueberspringen."
        ),
    ),
    Mutation(
        name="capa-kaputtes-json-ausnahme",
        file="src/malaz/analysis/capa.py",
        old="    except (ValueError, RecursionError):\n",
        new="    except RecursionError:\n",
        test="tests/test_capa.py::test_broken_json_becomes_a_skip_reason",
        why=(
            "capa schreibt bei gepackten/unbekannten Formaten Warnungen und "
            "leeres JSON. Faellt der Parse-Schutz weg, reisst eine solche "
            "Ausgabe die ganze PE-Pipeline mit — statt als Uebersprung "
            "gemeldet zu werden."
        ),
    ),
    Mutation(
        name="capa-regeldeckel-aus",
        file="src/malaz/analysis/capa.py",
        old="        if len(result.rules) >= config.CAPA_MAX_RULES:\n",
        new="        if False:\n",
        test="tests/test_capa.py::test_rule_cap_is_applied",
        why=(
            "Die JSON-Ausgabe beschreibt eine angreiferkontrollierte Datei. "
            "Ohne den Deckel bestimmt ein praepariertes Sample, wie viele "
            "Regeln die Anwendung in den Speicher holt und im Detail anzeigt."
        ),
    ),
    Mutation(
        name="capa-uebersetzung-aus",
        file="src/malaz/analysis/capa.py",
        old='        hit = _NAMESPACE_DE.get("/".join(parts[:depth]))\n',
        new="        hit = None\n",
        test="tests/test_capa.py::test_translation_table_is_applied",
        why=(
            "capa-Regelnamen sind englisch und technisch ('persist via Run "
            "key'). Ohne die Uebersetzung des Namensraums liest der Nutzer "
            "genau die Fachsprache, die Malaz uebersetzen soll."
        ),
    ),
    Mutation(
        name="capa-meldet-jeden-abbruch",
        file="src/malaz/pipelines/pe_pipeline.py",
        old="        if not result.scanned and not result.understood:\n",
        new="        if not result.scanned:\n",
        test="tests/test_capa.py::test_ran_but_found_nothing_is_not_reported_as_a_failure",
        why=(
            "scanned=False unterscheidet die Faelle NICHT: ein Lauf ohne "
            "Treffer landet im selben Zweig wie ein Ausfall. Ohne understood "
            "stuende auf JEDEM gepackten PE 'capa konnte nicht laufen'."
        ),
    ),
    Mutation(
        name="riskm_marken-wieder-als-literal",
        file="src/malaz/gui/mail_panel.py",
        old="        mark = RISK_MARKS[score.color]\n",
        new="        mark = {'green': '\\u2714', 'yellow': '\\u26a0', 'red': '\\u2716'}[score.color]\n",
        test="tests/test_gui.py::test_risk_mark_cannot_drift_between_panel_and_card",
        why=(
            "Die Zeichen-Abbildung stand wortgleich an vier Stellen. Beim "
            "naechsten Mal laeuft sie auseinander."
        ),
    ),
    Mutation(
        name="viewer-liest-unbegrenzt",
        file="src/malaz/gui/mail_viewer_dialog.py",
        old="                data = handle.read(config.MAX_READ_SIZE)\n",
        new="                data = self._path.read_bytes()[: config.MAX_READ_SIZE]\n",
        test="tests/test_mail_viewer.py::test_viewer_does_not_read_the_whole_file_into_memory",
        why=(
            "read_bytes() holt die Datei KOMPLETT in den Speicher und "
            "schneidet erst danach. Der Knopf erscheint schon bei der Endung."
        ),
    ),
    Mutation(
        name="faehigkeiten-titel-nur-einmal",
        file="src/malaz/gui/detail_view.py",
        old=(
            "            self._btn_tab_capa.setText(\n"
            "                pick(\n"
            '                    f"Fähigkeiten ({len(result.capa_capabilities)})",\n'
            '                    f"Capabilities ({len(result.capa_capabilities)})",\n'
            '                    f"Davranışlar ({len(result.capa_capabilities)})",\n'
            "                    lang=lang,\n"
            "                )\n"
            "            )\n"
        ),
        new="            pass\n",
        test="tests/test_mail_viewer.py::test_capability_tab_title_follows_the_selection",
        why=(
            "Der Titel wurde nur beim ersten Anlegen gesetzt. Danach stand "
            "'Faehigkeiten (8)' ueber einem Panel mit 3 Eintraegen."
        ),
    ),
    Mutation(
        name="clamav-dateilimit-aus",
        file="src/malaz/analysis/clamav.py",
        old="            if limit and target_size > limit:\n",
        new="            if False and limit and target_size > limit:\n",
        test="tests/test_clamav.py::test_clamd_size_limit_is_not_clean",
        why=(
            "clamd meldet eine uebersprungene Datei als OK; ohne die "
            "Vorpruefung wird daraus ein falsches CLAMAV_CLEAN."
        ),
    ),
    Mutation(
        name="clamd-uebergabe-aus",
        file="src/malaz/analysis/clamav.py",
        old=(
            "            if reachable:\n"
            "                self._clamd_conf_used = conf\n"
            "                self.binary = self._clamdscan\n"
        ),
        new=(
            "            if False and reachable:\n"
            "                self._clamd_conf_used = conf\n"
            "                self.binary = self._clamdscan\n"
        ),
        test="tests/test_clamav.py::test_refresh_state_upgrades_to_daemon",
        why=(
            "Die Instanz bleibt nach dem Daemon-Start auf clamscan; die GUI "
            "zahlt weiter 19 s statt 0,04 s pro Datei."
        ),
    ),
    Mutation(
        name="yara-fehler-als-sauber",
        file="src/malaz/core/engine_verdicts.py",
        old="    if generic_error is not None:\n",
        new="    if False and generic_error is not None:\n",
        test="tests/test_engine_verdicts.py::test_generic_pipeline_error_marks_yara_not_checked",
        why=(
            "Ein GENERIC_ERROR heisst, dass die YARA-Stufe nicht lief; "
            "'keine Treffer' waere ein Freispruch ohne Pruefung."
        ),
    ),
    Mutation(
        name="score-zerlegung-nur-eltern",
        file="src/malaz/gui/score_breakdown.py",
        old="        for indicator in result.all_indicators():\n",
        new="        for indicator in result.indicators:\n",
        test="tests/test_engine_ui.py::test_score_breakdown_includes_child_findings",
        why=(
            "Der Score kommt aus all_indicators(); die Zerlegung muss dieselbe "
            "Quelle lesen, sonst fehlt der Befund des Archivmitglieds."
        ),
    ),
    Mutation(
        name="batch-summary-nur-eltern",
        file="src/malaz/gui/batch_summary.py",
        old="            for ind in r.all_indicators():\n",
        new="            for ind in r.indicators:\n",
        test="tests/test_engine_ui.py::test_batch_summary_uses_child_rules",
        why=(
            "Die Top-Regel eines Archivs/Anhangs steht im Kind; ohne "
            "all_indicators() fehlt sie in der Batch-Zusammenfassung."
        ),
    ),
    Mutation(
        name="tooltip-html-nicht-escaped",
        file="src/malaz/gui/engine_strip.py",
        old='        self.setToolTip(escape_tooltip(tooltip or f"{name}: {value} — {subtitle}"))\n',
        new='        self.setToolTip(tooltip or f"{name}: {value} — {subtitle}")\n',
        test="tests/test_engine_ui.py::test_engine_chip_escapes_tooltip_html",
        why=(
            "Qt-Tooltips rendern AutoText; rohe Defender-/ClamAV-Ausgabe mit "
            "einem Dateinamen ist ein HTML-Sink."
        ),
    ),
    Mutation(
        name="zeitbudget-flag-aus",
        file="src/malaz/core/filesource.py",
        old=(
            "                and time.monotonic() >= deadline\n"
            "            ):\n"
            "                self.budget_exceeded = True\n"
        ),
        new=(
            "                and time.monotonic() >= deadline\n"
            "            ):\n"
            "                self.budget_exceeded = False\n"
        ),
        test="tests/test_large_files.py::test_time_budget_stops_streaming_and_is_visible",
        why=("Ohne das Flag sieht ein nach 120 s gestoppter Scan aus wie eine vollstaendige Analyse."),
    ),
    Mutation(
        name="pdf-link-gewicht-falsch",
        file="src/malaz/pipelines/pdf_links.py",
        old=(
            "                severity=Severity.INFO,\n"
            "                category=CAT_IOC,\n"
            "                weight=0,\n"
            "            )\n"
            "        )\n"
            "    return out"
        ),
        new=(
            "                severity=Severity.INFO,\n"
            "                category=CAT_IOC,\n"
            "                weight=20,\n"
            "            )\n"
            "        )\n"
            "    return out"
        ),
        test="tests/test_pdf_links.py::test_legitimate_link_stays_green",
        why=(
            "Spec 006 (PDF-001): PDF_LINK mit Gewicht 20 wuerde jede normale "
            "Rechnung mit Website-Link auf GELB heben."
        ),
    ),
    Mutation(
        name="pdf-link-blocklist-aus",
        file="src/malaz/pipelines/pdf_links.py",
        old="    blocked, plain, unavailable = split_blocked_iocs(hits)\n",
        new="    blocked, plain, unavailable = [], hits, []\n",
        test="tests/test_pdf_links.py::test_utf16_without_bom_is_decoded",
        why=(
            "Spec 006 (PDF-001): ohne split_blocked_iocs im PDF-Link-Pfad "
            "faellt ein UTF-16-Phishing-Link wieder still auf GRUEN 0."
        ),
    ),
    Mutation(
        name="pdf-walk-incomplete-aus",
        file="src/malaz/pipelines/pdf_links.py",
        old='    graph_incomplete = bool(collect_uris and not visited and not state["truncated"])\n',
        new="    graph_incomplete = False\n",
        test="tests/test_pdf_links.py::test_graph_incomplete_when_pages_and_root_unreadable",
        why=(
            "Spec 006 (PDF-001): ohne graph_incomplete bleiben unlesbare "
            "Seitenbaum-/Root-Objekte beim Link-Scan still unbemerkt."
        ),
    ),
    Mutation(
        name="i18n-en-key-fehlt",
        file="src/malaz/i18n_catalog.py",
        old='    "menu.file": "&File",\n',
        new="",
        test="tests/test_i18n.py::test_catalog_key_and_placeholder_parity",
        why=(
            "Spec 011 (UI-006): ein fehlender Schluessel im englischen Katalog "
            "muss vom Paritaetstest sofort gefangen werden."
        ),
    ),
    Mutation(
        name="i18n-tr-key-fehlt",
        file="src/malaz/i18n_catalog_tr.py",
        old='    "options.language.tr": "Türkçe",\n',
        new="",
        test="tests/test_i18n.py::test_catalog_key_and_placeholder_parity",
        why=(
            "Spec 011 (UI-006): ein fehlender Schluessel im tuerkischen Katalog "
            "muss vom Paritaetstest sofort gefangen werden."
        ),
    ),
    Mutation(
        name="i18n-en-unchecked-zu-clean",
        file="src/malaz/i18n_catalog.py",
        old='    "state.unk": "Unchecked",\n',
        new='    "state.unk": "Clean",\n',
        test="tests/test_i18n.py::test_en_and_tr_completeness_invariant_gui_and_html",
        why=(
            "Spec 011 (UI-006): die Vollstaendigkeits-Invariante gilt in allen "
            "Sprachen — Unchecked darf niemals als Clean erscheinen."
        ),
    ),
    Mutation(
        name="qr-suspicious-url-aus",
        file="src/malaz/core/qr_scan.py",
        old="    if suspicious_entries:\n",
        new="    if False and suspicious_entries:\n",
        test="tests/test_qr_scan.py::test_bite_qr_suspicious_url",
        why=(
            "Spec 015 (DET-002): ohne QR_SUSPICIOUS_URL bleiben Quishing-URLs "
            "in QR-Codes stumm bei GRÜN 0."
        ),
    ),
    Mutation(
        name="qr-engine-missing-still",
        file="src/malaz/core/qr_scan.py",
        old=(
            "            if zxing is None:\n"
            "                outcome.add_incomplete(_ENGINE_MISSING_REASON)\n"
            "                return outcome\n"
        ),
        new=(
            "            if zxing is None:\n"
            "                return outcome\n"
        ),
        test="tests/test_qr_scan.py::test_bite_qr_engine_missing",
        why=(
            "Spec 015 (DET-002): Vollstaendigkeits-Invariante — fehlendes "
            "zxing-cpp darf niemals still als sauber durchgehen."
        ),
    ),
    Mutation(
        name="qr-pdf-bomb-guard-aus",
        file="src/malaz/pipelines/pdf_qr.py",
        old="    filter_err = _check_filter_whitelist(names, raw, w, h)\n",
        new="    filter_err = None\n",
        test="tests/test_qr_scan.py::test_bite_qr_pdf_multifilter_bomb_guard",
        why=(
            "Spec 015 (DET-002): ohne PDF-Filter-Whitelist wuerden "
            "Mehrstufen-Filterketten und JBIG2/LZW-Bomben an as_pil_image() gelangen."
        ),
    ),
    Mutation(
        name="ps-deobf-backtick-aus",
        file="src/malaz/core/script_deobf.py",
        old='    if "`" not in text:\n        return text, False, False\n',
        new='    if True or "`" not in text:\n        return text, False, False\n',
        test="tests/test_script_deobf.py::test_ps_backtick_deobfuscation_uncovers_cradle",
        why=(
            "Spec 016 (DET-003): ohne PowerShell-Backtick-Automat bleiben "
            "I`Nv`Ok`E-E`Xp`Re`Ss`Io`N-Cradles unsichtbar."
        ),
    ),
    Mutation(
        name="deobf-gzip-bomb-limit-still",
        file="src/malaz/core/script_deobf.py",
        old="    if len(out) > max_bytes or dobj.unconsumed_tail:\n        return None, True\n",
        new="    if len(out) > max_bytes or dobj.unconsumed_tail:\n        return None, False\n",
        test="tests/test_script_deobf.py::test_ps_gzip_bomb_triggers_deobf_limit",
        why=(
            "Spec 016 (DET-003): Vollstaendigkeits-Invariante — eine GZip-Bombe "
            "im Skript muss GEN_DEOBF_LIMIT (is_incomplete=True) melden."
        ),
    ),
    Mutation(
        name="gen-deobf-limit-weight-null",
        file="src/malaz/pipelines/generic_pipeline.py",
        old=(
            '                                severity=Severity.MEDIUM,\n'
            '                                category=CAT_SCRIPT,\n'
            '                                weight=20,\n'
        ),
        new=(
            '                                severity=Severity.INFO,\n'
            '                                category=CAT_SCRIPT,\n'
            '                                weight=0,\n'
        ),
        test="tests/test_realworld_detection_hardening.py::test_gen_deobf_limit_carries_yellow_weight_and_survives_av_clean",
        why=(
            "Spec 019 (Paket A): GEN_DEOBF_LIMIT muss Gewicht 20 tragen, damit "
            "AV_CLEAN-Rabatt unvollstaendig deobfuskierte Skripte nicht GRUEN faerbt."
        ),
    ),
    Mutation(
        name="lnk-env-target-aus",
        file="src/malaz/core/lnk.py",
        old=(
            "            if sig == _EXTRA_ENV_BLOCK_SIG "
            "and block_size >= _EXTRA_ENV_MIN_SIZE and not env_target:"
        ),
        new=(
            "            if False and sig == _EXTRA_ENV_BLOCK_SIG "
            "and block_size >= _EXTRA_ENV_MIN_SIZE and not env_target:"
        ),
        test="tests/test_realworld_detection_hardening.py::test_lnk_env_target_triggers_high_risk_without_relative_path",
        why=(
            "Spec 019 (Paket B): ohne EnvironmentVariableDataBlock (0xA0000001) "
            "bleiben %comspec%-LNKs ohne relative_path auf GRUEN 15."
        ),
    ),
    Mutation(
        name="html-hta-rule-aus",
        file="src/malaz/pipelines/web_pipeline.py",
        old="            if hta_ind is not None:\n                _add(hta_ind)",
        new="            if False and hta_ind is not None:\n                _add(hta_ind)",
        test=(
            "tests/test_realworld_detection_hardening.py"
            "::test_hta_executable_rule_fires_on_active_hta_and_skips_plain_text"
        ),
        why=(
            "Spec 019 (Paket C): ohne HTML_HTA_EXECUTABLE werden aktive .hta-Dropper "
            "als harmlose HTML-Seiten durchgewunken."
        ),
    ),
    Mutation(
        name="pe-strings-selfsigned-bypass",
        file="src/malaz/pipelines/pe_pipeline.py",
        old='            if auth_status == "Valid":',
        new='            if signature_matches_file(auth_status):',
        test="tests/test_realworld_detection_hardening.py::test_pe_strings_suspicious_three_state_calibration",
        why=(
            "Spec 019 (Paket E): selbstsignierte NotTrusted-Malware darf "
            "PE_STRINGS_SUSPICIOUS nicht auf Gewicht 0 umgehen."
        ),
    ),
    Mutation(
        name="rtf-obfuscated-header-aus",
        file="src/malaz/core/magic.py",
        old=(
            "    if _looks_like_obfuscated_rtf(data):\n"
            '        return FileType("rtf", "application/rtf")'
        ),
        new=(
            "    if False and _looks_like_obfuscated_rtf(data):\n"
            '        return FileType("rtf", "application/rtf")'
        ),
        test="tests/test_detection_hardening_v2.py::test_rtf_obfuscated_header_detected_and_flagged",
        why=(
            "Spec 020 (Paket A): ohne {\\rt-Erkennung fallen obfuskierte RTF-Exploits "
            "auf generic text zurueck und umgehen scan_rtf_objects()."
        ),
    ),
    Mutation(
        name="rtf-ole1-unwrap-aus",
        file="src/malaz/core/rtf_extract.py",
        old="    class_name, native = _unwrap_ole1_object(payload)",
        new="    class_name, native = \"\", None",
        test="tests/test_detection_hardening_v2.py::test_rtf_ole1_unwrapping_and_equation_exploit",
        why=(
            "Spec 020 (Paket A): ohne OLE1-ObjectHeader-Unwrapping werden reale "
            "RTF-Equation-Editor-/OLE-Objekte nie extrahiert."
        ),
    ),
    Mutation(
        name="disk-image-exec-aus",
        file="src/malaz/core/dispatcher.py",
        old="                if ftype.type in _DISK_IMAGE_TYPES and result.children:",
        new="                if False and ftype.type in _DISK_IMAGE_TYPES and result.children:",
        test="tests/test_detection_hardening_v2.py::test_disk_image_executable_rule_fires_and_benign_stays_clean",
        why=(
            "Spec 020 (Paket B): ohne ARCH_DISK_IMAGE_EXECUTABLE bleiben "
            "MOTW-Bypass-ISO/VHDX-Malwarecontainer mit PE-Payload GRUEN."
        ),
    ),
    Mutation(
        name="pe-dotnet-suspicious-aus",
        file="src/malaz/pipelines/pe_pipeline.py",
        old='        if _is_dotnet_pe(pe) and authenticode_status(ctx) != "Valid":',
        new='        if False and _is_dotnet_pe(pe) and authenticode_status(ctx) != "Valid":',
        test="tests/test_detection_hardening_v2.py::test_pe_in_memory_unsigned_and_dotnet_heuristics",
        why=(
            "Spec 020 (Paket C): ohne PE_DOTNET_SUSPICIOUS bleiben unsignierte "
            ".NET-RATs/Stealer mit leerer nativer Importtabelle unerkannt."
        ),
    ),
    Mutation(
        name="ooxml-active-rel-demoted",
        file="src/malaz/pipelines/office_pipeline.py",
        old=(
            "        _active_rel_types = frozenset(\n"
            '            {"attachedTemplate", "oleObject", "frame", "subDocument", "aFChunk"}\n'
            "        )"
        ),
        new='        _active_rel_types = frozenset({"attachedTemplate"})',
        test="tests/test_detection_hardening_v2.py::test_ooxml_active_external_rel_and_benign_hyperlink",
        why=(
            "Spec 020 (Paket F): aktive externe oleObject-/Follina-Beziehungen "
            "duerfen nicht auf Gewicht 5 abgestuft werden."
        ),
    ),
    Mutation(
        name="js-obfuscator-structure-aus",
        file="src/malaz/core/js_deobf.py",
        old=(
            '    findings.has_rotation_iife = _has_obf_rotation_iife(scan_text)\n'
            '    findings.has_offset_resolver = _has_obf_offset_resolver(scan_text)'
        ),
        new='    findings.has_rotation_iife = False\n    findings.has_offset_resolver = False',
        test="tests/test_detection_hardening_v3.py::test_js_obfuscator_structure_rotation_and_mangled_resolver",
        why=(
            "Spec 021a (Paket A): ohne S1/S2-Obfuskator-Strukturerkennung bleiben "
            "obfuscator.io-Dropper und mangled String-Array-Resolver unerkannt."
        ),
    ),
    Mutation(
        name="html-iframe-srcdoc-aus",
        file="src/malaz/pipelines/web_pipeline.py",
        old='            if "srcdoc" in attr_map:',
        new='            if False and "srcdoc" in attr_map:',
        test="tests/test_detection_hardening_v3.py::test_iframe_srcdoc_unpacked_and_nested_limit_reported",
        why=(
            "Spec 021a (Paket B): ohne <iframe srcdoc>-Entpackung entkommen "
            "in srcdoc gekapselte Phishing-Formulare und Redirects still."
        ),
    ),
    Mutation(
        name="js-xor-decoder-aus",
        file="src/malaz/core/js_deobf.py",
        old=(
            '    if "fromcharcode" not in low_scan and "textdecoder" not in low_scan:\n'
            '        return findings'
        ),
        new='    return findings',
        test="tests/test_detection_hardening_v3.py::test_js_xor_decoder_detected_and_crc32_benign_clean",
        why=(
            "Spec 021a (Paket C): ohne statische XOR-/CharCode-Schleifen-Erkennung "
            "bleiben XOR-verschleierte HTML-/JS-Phishing-Payloads unsichtbar."
        ),
    ),
    Mutation(
        name="ps-replace-deobf-aus",
        file="src/malaz/core/script_deobf.py",
        old='    low = text.lower()\n    if "replace" not in low:\n        return text, False, False, False',
        new='    return text, False, False, False',
        test="tests/test_detection_hardening_v3.py::test_ps_replace_and_static_var_deobf_uncovers_cradle",
        why=(
            "Spec 021a (Paket D): ohne -replace/.Replace()-Faltung bleiben "
            "literal-zerrissene PowerShell-Loader-Tokens unsichtbar."
        ),
    ),
    Mutation(
        name="pdf-acroform-kids-fullpage-aus",
        file="src/malaz/pipelines/pdf_links.py",
        old=(
            '    # 1. Dedicated /AcroForm /Fields -> /Kids traversal BEFORE pages/Root\n'
            '    walk_acroform_fields('
        ),
        new=(
            '    # 1. Dedicated /AcroForm /Fields -> /Kids traversal BEFORE pages/Root\n'
            '    if False: walk_acroform_fields('
        ),
        test="tests/test_detection_hardening_v3.py::test_pdf_acroform_kids_cycle_safe_and_fullpage_phishing",
        why=(
            "Spec 021a (Paket E): ohne /AcroForm-/Fields->/Kids-Traversierung "
            "entgehen Vollbild-Phishing-Widgets, die nicht in page /Annots stehen."
        ),
    ),
    Mutation(
        name="pe-ml-high-aus",
        file="src/malaz/pipelines/pe_pipeline.py",
        old="        if prob >= t_high:",
        new="        if False and prob >= t_high:",
        test="tests/test_pe_ml.py::test_pe_ml_pipeline_high_and_scoring",
        why=(
            "Spec 021b (#56): ohne PE_ML_HIGH-Emission verliert das Offline-PE-ML-"
            "Modell seinen Triage-Beitrag auf unbekannten/gepackten unsignierten PEs."
        ),
    ),
    Mutation(
        name="pe-ml-signed-guard-aus",
        file="src/malaz/pipelines/pe_pipeline.py",
        old='        if config.PE_ML_SKIP_SIGNED and auth_state == "Valid":',
        new='        if False and config.PE_ML_SKIP_SIGNED and auth_state == "Valid":',
        test="tests/test_pe_ml.py::test_pe_ml_signed_valid_is_skipped",
        why=(
            "Spec 021b (#57): ohne Valid-Authenticode-Guard wuerde PE-ML auch auf "
            "gueltig signierten Windows-/Hersteller-PEs laufen und FP/Latenz verursachen."
        ),
    ),
    Mutation(
        name="pe-ml-sha256-pin-aus",
        file="src/malaz/core/gbdt_ml.py",
        old="    if not hmac.compare_digest(actual_sha, pin):",
        new="    if False and not hmac.compare_digest(actual_sha, pin):",
        test="tests/test_pe_ml.py::test_pe_ml_tampered_sha256_returns_unavailable",
        why=(
            "Spec 021b (#58): ohne SHA-256-Pinning koennte ein manipuliertes "
            "pe_ember2024_v1.npz-Modell still geladen werden statt PE_ML_UNAVAILABLE."
        ),
    ),
    Mutation(
        name="pe-ml-truncated-skip-aus",
        file="src/malaz/pipelines/pe_pipeline.py",
        old="        if len(ctx.data) < ctx.size or len(ctx.data) > config.PE_ML_MAX_BYTES:",
        new="        if False and (len(ctx.data) < ctx.size or len(ctx.data) > config.PE_ML_MAX_BYTES):",
        test="tests/test_pe_ml.py::test_pe_ml_truncated_and_oversize_emit_skipped",
        why=(
            "Spec 021b (#59): ohne Groessen-/Kuerzungs-Guard wuerden >64-MiB-PEs "
            "still unvollstaendig statt mit PE_ML_SKIPPED (§3.1) bewertet."
        ),
    ),
    Mutation(
        name="pe-ml-security-dir-excluded-aus",
        file="src/malaz/core/pe_ml_features.py",
        old='    "EXCEPTION",\n    "BASERELOC",',
        new='    "EXCEPTION",\n    "SECURITY",\n    "BASERELOC",',
        test="tests/test_pe_ml.py::test_pe_ml_feature_dim_and_security_dir_excluded",
        why=(
            "Spec 021b (#60): DataDirectories[SECURITY] darf niemals in den "
            "2.558-Feature-Vektor gelangen (Anti-Signatur-Leakage-Invariante)."
        ),
    ),
    Mutation(
        name="die-update-sha256-pin-aus",
        file="src/malaz/core/die_update.py",
        old="    if not hmac.compare_digest(actual_sha, expected_zip_sha):",
        new="    if False and not hmac.compare_digest(actual_sha, expected_zip_sha):",
        test="tests/test_die_update.py::test_install_die_rejects_one_bit_sha256_mismatch_before_zip_open",
        why=(
            "Spec 022 (#61): ohne SHA-256-Archiv-Pin koennte ein manipuliertes "
            "DIE-ZIP vor dem Entpacken nicht abgelehnt werden."
        ),
    ),
    Mutation(
        name="die-update-redirect-allowlist-aus",
        file="src/malaz/core/die_update.py",
        old="        validate_die_url(resolved)",
        new="        if False: validate_die_url(resolved)",
        test="tests/test_die_update.py::test_redirect_handler_enforces_allowlist_and_hop_limit",
        why=(
            "Spec 022 (#62): ohne Redirect-Allowlist-Pruefung koennte ein HTTP-302 "
            "auf einen beliebigen fremden Host/Port/Userinfo umleiten."
        ),
    ),
    Mutation(
        name="explorer-menu-quoting-aus",
        file="src/malaz/core/explorer_menu.py",
        old='    file_cmd = f\'"{exe_str}" --quick-scan -- "%1"\'',
        new='    file_cmd = f\'{exe_str} --quick-scan "%1"\'',
        test="tests/test_explorer_menu.py::test_register_status_and_unregister_contract",
        why=(
            "Spec 022 (#63): ohne Quoting und hartes -- Separator-Token koennten "
            "Dateinamen wie --cli Optionen einschleusen oder Leerzeichen im Pfad brechen."
        ),
    ),
    Mutation(
        name="quick-scan-incomplete-banner-aus",
        file="src/malaz/gui/quick_scan_popup.py",
        old="            state = visual_state(res.risk_level, incomplete)",
        new="            state = visual_state(res.risk_level, False)",
        test="tests/test_quick_scan_popup.py::test_single_file_incomplete_green_shows_banner_and_never_green",
        why=(
            "Spec 022 (#64): ein unvollstaendig geprueftes GREEN-Ergebnis darf im "
            "QuickScanPopup niemals als GRUEN erscheinen (§3.1-Vollstaendigkeitsinvariante)."
        ),
    ),
    Mutation(
        name="pdf-ml-sha256-pin-aus",
        file="src/malaz/core/pdf_ml.py",
        old=(
            "    pin = (\n"
            "        expected_sha256 if expected_sha256 is not None else PDF_ML_MODEL_SHA256\n"
            "    ).strip().lower()"
        ),
        new=(
            '    pin = __import__("hashlib").sha256(target.read_bytes()).hexdigest().lower()'
        ),
        test="tests/test_pdf_ml.py::test_pdf_ml_tampered_sha256_returns_unavailable",
        why=(
            "Spec 023 (#65): ohne SHA-256-Pinning in pdf_ml.py koennte ein "
            "manipuliertes pdf_ember2024_v1.npz-Modell still geladen werden statt PDF_ML_UNAVAILABLE."
        ),
    ),
    Mutation(
        name="pdf-ml-high-threshold-aus",
        file="src/malaz/pipelines/pdf_pipeline.py",
        old=(
            '        if outcome.band == "high":\n'
            "            return [\n"
            "                self._indicator(\n"
            '                    "PDF_ML_HIGH",'
        ),
        new=(
            '        if False and outcome.band == "high":\n'
            "            return [\n"
            "                self._indicator(\n"
            '                    "PDF_ML_HIGH",'
        ),
        test="tests/test_pdf_ml.py::test_pdf_ml_pipeline_high_and_scoring",
        why=(
            "Spec 023 (#66): ohne PDF_ML_HIGH-Emission verliert das Offline-PDF-ML-"
            "Modell seinen Triage-Beitrag auf boesartigen PDFs."
        ),
    ),
    Mutation(
        name="pdf-ml-skipped-incomplete-aus",
        file="src/malaz/models.py",
        old='        "PDF_ML_SKIPPED",\n        "PDF_ML_UNAVAILABLE",',
        new='        "PDF_ML_UNAVAILABLE",',
        test="tests/test_pdf_ml.py::test_pdf_ml_incomplete_rules_registered",
        why=(
            "Spec 023 (#67): ohne PDF_ML_SKIPPED in _INCOMPLETE_RULES wuerde ein "
            "uebersprungener PDF-ML-Scan still als vollstaendig geprueft erscheinen."
        ),
    ),
    Mutation(
        name="pdf-lure-image-link-aus",
        file="src/malaz/pipelines/pdf_pipeline.py",
        old="                lure_ind = detect_lure_image_link(pdf, walk, source=self.name)",
        new="                lure_ind = None",
        test="tests/test_pdf_ml.py::test_pdf_lure_image_link_positive_and_evasion",
        why=(
            "Spec 023 (#68): ohne PDF_LURE_IMAGE_LINK entkommen textlose 1-2-seitige "
            "Bild-Koeder-Phishing-PDFs mit externem Link."
        ),
    ),
    Mutation(
        name="script-ml-sha256-pin-aus",
        file="src/malaz/core/script_ml.py",
        old=(
            '    """TOCTOU-hardened, integrity-pinned loader for ``script_ml_*.npz``."""\n'
            "    target = model_path if model_path is not None else config.SCRIPT_ML_MODEL_PATH\n"
            "    pin = (\n"
            "        expected_sha256 if expected_sha256 is not None else SCRIPT_ML_MODEL_SHA256\n"
            "    ).strip().lower()"
        ),
        new=(
            '    """TOCTOU-hardened, integrity-pinned loader for ``script_ml_*.npz``."""\n'
            "    target = model_path if model_path is not None else config.SCRIPT_ML_MODEL_PATH\n"
            '    pin = __import__("hashlib").sha256(target.read_bytes()).hexdigest().lower()'
        ),
        test="tests/test_script_ml.py::test_script_ml_tampered_sha256_returns_unavailable",
        why=(
            "Spec 024 (#69): ohne SHA-256-Integritaetspin wuerde eine manipulierte "
            "script_ml_v2.npz-Datei still akzeptiert statt SCRIPT_ML_UNAVAILABLE zu melden."
        ),
    ),
    Mutation(
        name="script-ml-high-threshold-aus",
        file="src/malaz/pipelines/script_ml_stage.py",
        old='    if outcome.band == "high":',
        new='    if False and outcome.band == "high":',
        test="tests/test_script_ml.py::test_script_ml_scoring_truth_table",
        why=(
            "Spec 024 (#70): ohne SCRIPT_ML_HIGH-Emission verliert das Offline-Script-ML-"
            "Modell seinen Triage-Beitrag auf boesartigen Skripten und HTML/SVG-Dateien."
        ),
    ),
    Mutation(
        name="script-ml-skipped-incomplete-aus",
        file="src/malaz/models.py",
        old='        "SCRIPT_ML_SKIPPED",\n        "SCRIPT_ML_UNAVAILABLE",',
        new='        "SCRIPT_ML_UNAVAILABLE",',
        test="tests/test_script_ml.py::test_script_ml_incomplete_rules_registered",
        why=(
            "Spec 024 (#71): ohne SCRIPT_ML_SKIPPED in _INCOMPLETE_RULES wuerde ein "
            "uebersprungener Script-ML-Scan still als vollstaendig geprueft erscheinen."
        ),
    ),
    Mutation(
        name="script-ml-url-masking-aus",
        file="src/malaz/core/script_ml_features.py",
        old='    masked = _SCRIPT_URL_RX.sub(" __url__ ", text)',
        new="    masked = text",
        test="tests/test_script_ml.py::test_script_ml_url_masking_invariant",
        why=(
            "Spec 024 (#72): ohne URL-Maskierung vor MurmurHash3 koennte das Modell "
            "auf konkrete URL-Hostnamen overfitten statt Strukturmerkmale zu lernen."
        ),
    ),
    Mutation(
        name="rtf-objocx-aus",
        file="src/malaz/core/rtf_extract.py",
        old='    rb"\\\\(?:objocx|objhtml)(?![A-Za-z])",',
        new='    rb"\\\\(?:__disabled_objocx__)(?![A-Za-z])",',
        test="tests/test_rtf_hardening.py::test_rtf_objocx_activex_flagged",
        why=(
            "Spec 025 (#73): ohne \\objocx/\\objhtml-Erkennung bleiben reale ActiveX-RTF-"
            "Exploits statisch komplett GRUEN."
        ),
    ),
    Mutation(
        name="rtf-trailing-payload-aus",
        file="src/malaz/core/rtf_extract.py",
        old="            trailing_payload = True",
        new="            trailing_payload = False",
        test="tests/test_rtf_hardening.py::test_rtf_trailing_payload_and_polyglot",
        why=(
            "Spec 025 (#74): ohne RTF_TRAILING_PAYLOAD bleiben Post-}-Polyglots und "
            "Extra-Top-Level-Gruppen unerkannt."
        ),
    ),
    Mutation(
        name="rtf-bin-skip-aus",
        file="src/malaz/core/rtf_extract.py",
        old="            if skip_n > 0:\n                i += skip_n",
        new="            if False and skip_n > 0:\n                i += skip_n",
        test="tests/test_rtf_hardening.py::test_rtf_bin_skip_and_escaped_backslash_in_trailing_walk",
        why=(
            "Spec 025 (#75): ohne \\binN-Raw-Byte-Skip zerstoeren Binaerdaten mit '}' "
            "die Klammertiefe im Root-Walk (FP auf sauberen \\pict\\binN-RTFs)."
        ),
    ),
    Mutation(
        name="rtf-objdata-numparam-aus",
        file="src/malaz/core/rtf_extract.py",
        old=(
            '    rb"\\\\objdata(?![A-Za-z])"\n'
            '    rb"(?:-[0-9]+[ \\t\\r\\n]?|(?!01050000)[0-9]+'
            '(?:[ \\t\\r\\n]|(?=[{\\\\]))|[ \\t\\r\\n])?",'
        ),
        new='    rb"\\\\objdata(?![A-Za-z])",',
        test="tests/test_rtf_hardening.py::test_rtf_objdata_numeric_param_obfuscation",
        why=(
            "Spec 025 (#76): ohne NumParam-Konsum verschiebt \\objdata123 alle Hex-Nibbles "
            "um 4 Bit und bricht OLE1-Unwrapping."
        ),
    ),
    Mutation(
        name="rtf-remote-template-aus",
        file="src/malaz/core/rtf_extract.py",
        old="            remote_template = True",
        new="            remote_template = False",
        test="tests/test_rtf_hardening.py::test_rtf_remote_template_flagged",
        why=(
            "Spec 025 (#77): ohne {\\*\\template ...}-Pruefung bleiben RTF-Remote-Template-"
            "Injection-Dokumente unerkannt."
        ),
    ),
    Mutation(
        name="rtf-package-extract-aus",
        file="src/malaz/core/rtf_extract.py",
        old="        pkg_ext, pkg_bytes, pkg_err, _ = _extract_package_stream(native)",
        new="        pkg_ext, pkg_bytes, pkg_err, _ = None, None, None, False",
        test="tests/test_rtf_hardening.py::test_rtf_package_script_extracted",
        why=(
            "Spec 025 (#78): ohne MS-OLEDS-Package-Parser werden eingebettete Skripte "
            "(.vbs/.hta/.ps1/.bat/.lnk) in RTF-Packages still verworfen."
        ),
    ),
    Mutation(
        name="rtf-inspect-limit-aus",
        file="src/malaz/pipelines/generic_pipeline.py",
        old="        if findings.inspect_truncated:\n            out.append(",
        new="        if False and findings.inspect_truncated:\n            out.append(",
        test="tests/test_rtf_hardening.py::test_rtf_inspect_limit_completeness",
        why=(
            "Spec 025 (#79): Vollstaendigkeits-Invariante - ohne RTF_INSPECT_LIMIT "
            "koennten >16 MiB oder \\bin-Overflow-RTFs still GRUEN erscheinen."
        ),
    ),
    Mutation(
        name="pe_section_entropy_head_mid_tail",
        file="src/malaz/pipelines/pe_pipeline.py",
        old="""    best = max(
        shannon_entropy(data[start : start + head_len]),
        shannon_entropy(data[mid_off : mid_off + mid_len]),
        shannon_entropy(data[tail_off : tail_off + tail_len]),
    )""",
        new="    best = shannon_entropy(data[start : start + head_len])",
        test="tests/test_pe_pipeline.py::test_section_entropy_samples_head_mid_tail_defeats_padding",
        why=(
            "DET-008c (#80): Ohne Head+Mid+Tail-Sampling versteckt 1 MiB "
            "Null-Padding gepackte Payloads am Ende grosser PE-Sektionen."
        ),
    ),
    Mutation(
        name="pe-ml-per-arch-thresholds-aus",
        file="src/malaz/core/pe_ml.py",
        old="    pair = PE_ML_PER_ARCH_THRESHOLDS.get(arch)",
        new="    pair = None",
        test="tests/test_pe_ml.py::test_resolve_pe_ml_thresholds_per_arch_and_pinning",
        why=(
            "DET-008c (#81): Ohne Per-Arch-Schwellen (Win32/Win64/Dot_Net) "
            "bremst Dot_Net die Win32-/Win64-Erkennung um ~3.8 pp TPR aus."
        ),
    ),
    Mutation(
        name="pdf-struct-ml-sha-pin-aus",
        file="src/malaz/core/pdf_struct_ml.py",
        old=(
            'PDF_STRUCT_ML_MODEL_SHA256: str = '
            '"8424e97e49f78478f345f9a6e29fbc7c0fce6118ac0e68b0fce86b0057560649"'
        ),
        new='PDF_STRUCT_ML_MODEL_SHA256: str = "0" * 64',
        test="tests/test_pdf_struct_ml.py::test_bundled_model_loads_matches_pin_and_scores_clean_benign_pdf",
        why=(
            "DET-008b (#82): Der feste SHA-256-Pin schuetzt pdf_struct_ml_v1.npz "
            "gegen Manipulation und fehlende Verifikation."
        ),
    ),
    Mutation(
        name="pdf-struct-ml-high-band-aus",
        file="src/malaz/pipelines/pdf_pipeline.py",
        old='        remaining_cap = max(0, 35 - max(0, byte_ml_weight))\n        if outcome.band == "high":',
        new='        remaining_cap = max(0, 35 - max(0, byte_ml_weight))\n        if False:',
        test="tests/test_pdf_struct_ml.py::test_double_ml_anti_fp_cap_high_and_solo",
        why=(
            "DET-008b (#83): Ohne PDF_STRUCT_ML_HIGH bleibt die strukturelle "
            "RIT-PDFMal-2026-Erkennung still."
        ),
    ),
    Mutation(
        name="pdf-struct-ml-double-cap-aus",
        file="src/malaz/pipelines/pdf_pipeline.py",
        old=(
            "        remaining_cap = max(0, 35 - max(0, byte_ml_weight))\n"
            '        if outcome.band == "high":\n'
            "            weight = min(25, remaining_cap)"
        ),
        new=(
            "        remaining_cap = max(0, 35 - max(0, byte_ml_weight))\n"
            '        if outcome.band == "high":\n'
            "            weight = 25"
        ),
        test="tests/test_pdf_struct_ml.py::test_double_ml_anti_fp_cap_high_and_solo",
        why=(
            "DET-008b (#84): Ohne Doppel-ML-Deckel <= 35 eskalieren zwei ML-Modelle "
            "ohne deterministischen Befund gemeinsam auf ROT."
        ),
    ),
    Mutation(
        name="yara-x-includes-an",
        file="src/malaz/core/yara_engine.py",
        old="                compiled = compile_yara_file(path, allow_includes=False, ignore_console=True)",
        new="                compiled = compile_yara_file(path, allow_includes=True, ignore_console=True)",
        test="tests/test_yara.py::test_feed_disables_includes",
        why=(
            "SEC-010 (#85): Ohne enable_includes(False) koennen Dritt-YARA-Feeds "
            "lokale/UNC-Dateien per include einlesen."
        ),
    ),
    Mutation(
        name="pdf-decomp-ml-sha-pin-aus",
        file="src/malaz/core/pdf_decomp_ml.py",
        old=(
            'PDF_DECOMP_ML_MODEL_SHA256: str = '
            '"91b90673f6b0dc909ec00a57f26320612c5bca7c40b5f0d522fc9f476a1a49ba"'
        ),
        new='PDF_DECOMP_ML_MODEL_SHA256: str = "0" * 64',
        test="tests/test_pdf_decomp_ml.py::test_bundled_model_loads_matches_pin",
        why="DET-009a (#87): Der feste SHA-256-Pin schuetzt pdf_decomp_ml_v1.npz vor Manipulation.",
    ),
    Mutation(
        name="pdf-decomp-ml-multi-cap-aus",
        file="src/malaz/core/scoring.py",
        old='        "PDF_DECOMP_ML_HIGH",\n        "PDF_DECOMP_ML_SUSPICIOUS",',
        new='',
        test="tests/test_pdf_decomp_ml.py::test_single_source_multi_ml_cap_spec_029",
        why="DET-009a (#88): Der Single-Source-Multi-ML-Deckel (<= 35 YELLOW) muss PDF_DECOMP_ML_* umfassen.",
    ),
    Mutation(
        name="pdf-decomp-ml-inf-guard-aus",
        file="src/malaz/core/pdf_decomp_ml.py",
        old=(
            '    if bool(np.any(np.isinf(vec))):\n'
            '        return PdfDecompMlOutcome("skipped", None, None, "invalid_inf", None)'
        ),
        new='    if False:\n        return PdfDecompMlOutcome("skipped", None, None, "invalid_inf", None)',
        test="tests/test_pdf_decomp_ml.py::test_score_accepts_nan_and_rejects_inf",
        why="DET-009a (#89): +/-inf im PDF-Decomp-Feature-Vektor muss strikt abgelehnt werden.",
    ),
    Mutation(
        name="pdf-decomp-ml-skipped-aus",
        file="src/malaz/pipelines/pdf_pipeline.py",
        old=(
            "        out: list[Indicator] = []\n"
            "        if extract_skip is not None:\n"
            "            out.append(\n"
            "                self._indicator(\n"
            '                    "PDF_DECOMP_ML_SKIPPED",'
        ),
        new=(
            "        out: list[Indicator] = []\n"
            "        if False:\n"
            "            out.append(\n"
            "                self._indicator(\n"
            '                    "PDF_DECOMP_ML_SKIPPED",'
        ),
        test="tests/test_pdf_decomp_ml.py::test_pdf_pipeline_emits_skipped_and_caps_multi_ml",
        why=(
            "DET-009a (#90): Bei unvollstaendiger Merkmalsextraktion muss "
            "PDF_DECOMP_ML_SKIPPED emittiert werden (kein stilles GRUEN)."
        ),
    ),
    Mutation(
        name="yara-x-yarc-only-silent",
        file="src/malaz/core/yara_engine.py",
        old=(
            "                errors.append(\n"
            '                    f"{feed.name}: veraltetes .yarc-Bundle (yara-python) '
            '— bitte Feed neu aktualisieren"\n'
            "                )"
        ),
        new="                pass",
        test="tests/test_yara.py::test_legacy_yarc_only_feed_reports_load_error",
        why=(
            "SEC-010 (#86): Ein veraltetes .yarc-only-Feed-Verzeichnis darf nicht "
            "still als sauber/geladen erscheinen."
        ),
    ),
)

def _apply(text: str, mutation: Mutation) -> str | None:
    """Ersetzt genau ein Vorkommen — oder meldet, dass der Anker fehlt."""
    if text.count(mutation.old) != 1:
        return None
    return text.replace(mutation.old, mutation.new, 1)


# Eine FAILED-Zeile der Kurzzusammenfassung nennt die Node-ID.
_FAILED_LINE = re.compile(r"^FAILED\s+(\S+)", re.MULTILINE)
_ONE_FAILED = re.compile(r"(?<!\d)1 failed\b")


def _caught(returncode: int, output: str, nodeid: str) -> tuple[bool, str]:
    """Hat pytest den ANGEFORDERTEN Test ausgefuehrt und ist er rot geworden?

    Ein Exit ungleich 0 ist kein Fang. pytest endet mit 2/3 bei Collection-,
    Import- und Syntaxfehlern, mit 4 bei einer unbekannten Node-ID und mit 5,
    wenn nichts lief. In allen vier Faellen hat kein Test etwas geprueft —
    die alte Pruefung (``returncode != 0``) meldete sie trotzdem als "rot wie
    erwartet": ein geloeschter/umbenannter Test oder ein Syntaxfehler in der
    mutierten Datei machte das Gate gruen (SEC-042).
    """
    if returncode == 0:
        return False, "Test blieb GRUEN — er haelt den Fehler nicht fest"
    if returncode != 1:
        return False, (
            f"pytest endete mit Exit {returncode} "
            "(Collection-/Import-/Auswahlfehler oder keine Tests) — "
            "der Test hat nichts geprueft"
        )
    failed_ids = {
        match.group(1).rstrip(":") for match in _FAILED_LINE.finditer(output)
    }
    if any(fid == nodeid or fid.startswith(nodeid + "[") for fid in failed_ids):
        return True, "rot wie erwartet"
    if _ONE_FAILED.search(output):
        return True, "rot wie erwartet"
    return False, "Exit 1, aber keine FAILED-Zeile fuer den angeforderten Test"


# Everything a test run needs. Copied once per run into a temp tree; the
# mutations are applied THERE, never in the working tree.
# ``.github`` is included here because tests/test_ci_config.py reads
# the workflow: without them every mutation run would fail on a missing file
# and look like "the test catches the bug".
_COPY = ("src", "tests", "scripts", "conftest.py", "pyproject.toml", ".github")


def make_copy() -> Path:
    """A throwaway copy of the repo to mutate.

    The first version mutated the working tree and restored in a ``finally``.
    That covers exceptions, not a hard kill — and the commit habit here is
    ``git add -A && git commit``, so a leftover mutation would have been
    committed by the very check built to prevent it. Mutating a copy removes
    the whole class: whatever happens to this process, the working tree is
    never the thing that changed.
    """
    tmp = Path(tempfile.mkdtemp(prefix="malaz_bite_"))
    for name in _COPY:
        source = ROOT / name
        target = tmp / name
        if source.is_dir():
            shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(source, target)
    models_src = ROOT / "rules" / "models"
    if models_src.is_dir():
        shutil.copytree(
            models_src,
            tmp / "rules" / "models",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    return tmp


def run(mutation: Mutation, tree: Path) -> tuple[bool, str]:
    """True, wenn der Test bei dieser Mutation ROT wird.

    „Rot" heisst: pytest hat den angeforderten Test ausgefuehrt und mit
    ``FAILED`` beendet (Exit 1). Collection-/Import-Fehler und eine
    unbekannte Node-ID (Exit 2/3/4/5) sind kein Fang — siehe :func:`_caught`.
    """
    path = tree / mutation.file
    original = path.read_text(encoding="utf-8")
    mutated = _apply(original, mutation)
    if mutated is None:
        return False, f"Anker nicht eindeutig gefunden ({mutation.file})"
    def _evict_pyc(py_file: Path) -> None:
        with suppress(Exception):
            Path(importlib.util.cache_from_source(str(py_file))).unlink(missing_ok=True)
        shutil.rmtree(py_file.parent / "__pycache__", ignore_errors=True)

    try:
        path.write_text(mutated, encoding="utf-8")
        _evict_pyc(path)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        src_dir = str(tree / "src")
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
        with tempfile.TemporaryDirectory(prefix="malaz_bite_run_") as basetemp:
            proc = subprocess.run(
                [
                    str(PY),
                    "-B",
                    "-m",
                    "pytest",
                    mutation.test,
                    "-q",
                    "-p",
                    "no:randomly",
                    "--basetemp",
                    basetemp,
                ],
                cwd=tree,
                env=env,
                capture_output=True,
                text=True,
                timeout=900,
            )
        if proc.returncode == 0:
            return False, "Test blieb GRUEN — er haelt den Fehler nicht fest"
        return _caught(proc.returncode, proc.stdout + proc.stderr, mutation.test)
    except subprocess.TimeoutExpired:
        return False, "Test lief in die Zeitgrenze"
    finally:
        path.write_text(original, encoding="utf-8")
        _evict_pyc(path)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", action="store_true", help="nur auflisten")
    ap.add_argument("-k", default="", help="nur Mutationen mit diesem Teilstring")
    args = ap.parse_args()

    selected = [m for m in MUTATIONS if args.k in m.name]
    if args.list:
        for m in selected:
            print(f"  {m.name:34s} {m.test}")
            print(f"      {m.why}")
        return 0

    if not selected:
        print(f"  keine Mutation passt auf -k {args.k!r}")
        return 1

    failures = 0
    print(f"  Bisspruefung: {len(selected)} Mutationen (auf einer Temp-Kopie)\n")
    tree = make_copy()
    for m in selected:
        ok, note = run(m, tree)
        mark = "OK " if ok else "!! "
        print(f"  {mark}{m.name:34s} {note}")
        if not ok:
            failures += 1
            print(f"      {m.why}")

    shutil.rmtree(tree, ignore_errors=True)
    print()
    if failures:
        print(
            f"  {failures} von {len(selected)} Mutationen werden NICHT gefangen. "
            "Der jeweilige Test haelt seinen Fehler nicht fest — die Mutation "
            "ist in Ordnung, der Test ist es nicht."
        )
        return 1
    print(f"  Alle {len(selected)} Mutationen machen ihren Test rot.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
