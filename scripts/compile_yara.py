"""Precompile the YARA rule sets to ``.yarx`` (yara-x) for a faster start.

Usage (from the project root, venv active):

    python scripts/compile_yara.py            # compile *.yar -> *.yarx
    python scripts/compile_yara.py --force    # overwrite existing .yarx
    python scripts/compile_yara.py --clean    # remove all generated .yarx/.yarc

The engine (core.yara_engine) prefers a ``.yarx`` over the ``.yar`` with the
same stem, falling back to ``.yar`` if deserialization ever fails.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from malaz import config  # noqa: E402
from malaz.core.yara_engine import compile_yara_file, save_yarx  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="compile_yara",
        description="YARA-Regeln nach rules/yara/*.yarx vorkompilieren (yara-x).",
    )
    parser.add_argument("--force", action="store_true", help="vorhandene .yarx überschreiben")
    parser.add_argument("--clean", action="store_true", help="generierte .yarx/.yarc-Dateien löschen")
    args = parser.parse_args(argv)

    rules_dir = config.YARA_RULES_DIR
    if args.clean:
        removed = 0
        failed = 0
        for ext in ("*.yarx", "*.yarc"):
            for compiled in rules_dir.glob(ext):
                try:
                    compiled.unlink()
                except OSError as exc:
                    failed += 1
                    print(f"!! {compiled.name} nicht löschbar: {exc}", file=sys.stderr)
                    continue
                removed += 1
                print(f"[entfernt] {compiled.name}")
        if failed:
            print(
                f"!! {failed} kompilierte Regel-Datei(en) blieben liegen, {removed} entfernt.",
                file=sys.stderr,
            )
            return 1
        print(f"[OK] {removed} .yarx/.yarc-Dateien gelöscht.")
        return 0

    if not rules_dir.is_dir():
        print(f"!! Regelverzeichnis fehlt: {rules_dir}", file=sys.stderr)
        return 1

    def _stem_key(path: Path) -> str:
        return os.path.normcase(path.stem)

    existing = {_stem_key(p) for p in rules_dir.glob("*.yarx")}
    compiled, skipped, failed = 0, 0, 0
    for pattern in ("*.yar", "*.yara"):
        for source in sorted(rules_dir.glob(pattern)):
            target = source.with_suffix(".yarx")
            if _stem_key(source) in existing and not args.force:
                skipped += 1
                continue
            try:
                rules = compile_yara_file(source, allow_includes=False, ignore_console=True)
                save_yarx(rules, target)
            except Exception as exc:
                failed += 1
                print(f"!! {source.name}: {exc}", file=sys.stderr)
                continue
            compiled += 1
            existing.add(_stem_key(source))
            print(f"[ok] {source.name} -> {target.name}")

    print(
        f"Ergebnis: {compiled} kompiliert, {skipped} übersprungen (bereits vorhanden)"
        if not failed
        else f"Ergebnis: {compiled} kompiliert, {failed} FEHLER",
        file=sys.stderr if failed else sys.stdout,
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
