"""Build a safe Phase-1 seed corpus for end-to-end Proxmox malware-lab testing.

Implements Spec 018 PR 1 Phase-1 seed corpus:
- Builds ``<out-dir>/benign_v1/`` via existing ``scripts/make_benign_corpus.py``
  plus optional curated signed binaries (``--signed-bin-dir``).
- Builds ``<out-dir>/bad_zips/`` as AES-256-encrypted ZIPs (password ``infected``
  by default) containing:
  1. An in-memory constructed EICAR test file (assembled from ASCII codes via
     ``pyzipper.AESZipFile.writestr`` — NEVER written unencrypted to disk and
     NEVER stored as a raw literal in source, avoiding host-AV quarantine).
  2. Deterministic malicious fixtures from ``scripts/make_corpus_v2.py``
     (``kind == "malicious"``), packaged cleanly into AES-256 ZIPs + matching
     ``family_map.json`` directly consumable by ``scripts/lab_ingest.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import pyzipper

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT / "src", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

# EICAR test string represented strictly as ASCII code points (never raw literal).
_EICAR_CODES: tuple[int, ...] = (
    88, 53, 79, 33, 80, 37, 64, 65, 80, 91, 52, 92, 80, 90, 88, 53,
    52, 40, 80, 94, 41, 55, 67, 67, 41, 55, 125, 36, 69, 73, 67, 65,
    82, 45, 83, 84, 65, 78, 68, 65, 82, 68, 45, 65, 78, 84, 73, 86,
    73, 82, 85, 83, 45, 84, 69, 83, 84, 45, 70, 73, 76, 69, 33, 36,
    72, 43, 72, 42,
)


def _eicar_bytes() -> bytes:
    return bytes(_EICAR_CODES)


def _is_within_repo(path: Path) -> bool:
    real_target = Path(os.path.realpath(path))
    real_root = Path(os.path.realpath(ROOT))
    try:
        real_target.relative_to(real_root)
        return True
    except ValueError:
        return False


def _write_aes_zip(zip_path: Path, member_name: str, data: bytes, password: bytes) -> None:
    with pyzipper.AESZipFile(
        zip_path,
        "w",
        compression=pyzipper.ZIP_DEFLATED,
        encryption=pyzipper.WZ_AES,
    ) as zf:
        zf.setpassword(password)
        zf.writestr(member_name, data)


# Standard MalwareBazaar/lab archive password (public convention, never a secret).
DEFAULT_ARCHIVE_PASSWORD = "infected"


def build_seed_corpus(
    out_dir: Path,
    *,
    password: str = DEFAULT_ARCHIVE_PASSWORD,
    max_malicious: int = 40,
    signed_bin_dir: Path | None = None,
    max_signed_bins: int = 20,
    include_eicar: bool = True,
) -> dict[str, object]:
    """Create ``benign_v1/``, ``bad_zips/``, and ``family_map.json`` in ``out_dir``."""
    if not password:
        raise ValueError("password must not be empty")
    if out_dir.is_symlink() or _is_within_repo(out_dir):
        raise ValueError(f"out_dir must be a real path outside repo ROOT: {out_dir}")

    import make_benign_corpus
    import make_corpus_v2

    benign_dir = out_dir / "benign_v1"
    bad_zips_dir = out_dir / "bad_zips"
    benign_dir.mkdir(parents=True, exist_ok=True)
    bad_zips_dir.mkdir(parents=True, exist_ok=True)

    # 1. Benign fixtures from make_benign_corpus + corpus_v2 benign fixtures
    benign_paths = make_benign_corpus.build_corpus(benign_dir)
    benign_hashes = {
        hashlib.sha256(p.read_bytes()).hexdigest() for p in benign_paths
    }

    fixtures = make_corpus_v2.build_fixtures()
    extra_benign = 0
    for fx in fixtures:
        if fx.kind != "benign":
            continue
        h = hashlib.sha256(fx.data).hexdigest()
        if h in benign_hashes:
            continue
        dst = benign_dir / f"v2_{fx.name}"
        dst.write_bytes(fx.data)
        benign_hashes.add(h)
        extra_benign += 1

    signed_copied = 0
    if signed_bin_dir is not None:
        if not signed_bin_dir.is_dir():
            raise ValueError(f"signed_bin_dir does not exist: {signed_bin_dir}")
        for cand in sorted(signed_bin_dir.iterdir()):
            if signed_copied >= max_signed_bins:
                break
            if cand.is_symlink() or not cand.is_file():
                continue
            if cand.suffix.lower() not in {".exe", ".dll"}:
                continue
            try:
                size = cand.stat().st_size
                if size == 0 or size > 16 * 1024 * 1024:
                    continue
                h = hashlib.sha256(cand.read_bytes()).hexdigest()
                if h in benign_hashes:
                    continue
                shutil.copyfile(cand, benign_dir / f"signed_{cand.name}")
                benign_hashes.add(h)
                signed_copied += 1
            except OSError:
                continue

    # 2. Malicious AES-256 ZIPs (EICAR in memory + corpus_v2 malicious fixtures)
    pw_bytes = password.encode("utf-8")
    family_map: dict[str, str] = {}
    mal_count = 0
    seen_mal_hashes: set[str] = set()

    if include_eicar:
        eicar = _eicar_bytes()
        eicar_sha = hashlib.sha256(eicar).hexdigest()
        if eicar_sha not in benign_hashes:
            _write_aes_zip(bad_zips_dir / "0000_eicar_test.zip", "eicar_test.txt", eicar, pw_bytes)
            family_map[eicar_sha] = "EICAR_TEST"
            seen_mal_hashes.add(eicar_sha)
            mal_count += 1

    # Select diverse malicious fixtures across families so total (including EICAR) <= max_malicious.
    remaining_budget = max(0, max_malicious - mal_count)
    mal_fixtures = [fx for fx in fixtures if fx.kind == "malicious"]
    # Round-robin by family so every malware category is represented even for small caps.
    by_family: dict[str, list[make_corpus_v2.Fixture]] = {}
    for fx in mal_fixtures:
        by_family.setdefault(fx.family, []).append(fx)
    ordered: list[make_corpus_v2.Fixture] = []
    while len(ordered) < remaining_budget and any(by_family.values()):
        for fam in sorted(by_family):
            bucket = by_family[fam]
            if bucket and len(ordered) < remaining_budget:
                ordered.append(bucket.pop(0))

    for idx, fx in enumerate(ordered, start=1):
        data = fx.data
        h = hashlib.sha256(data).hexdigest()
        if h in benign_hashes or h in seen_mal_hashes:
            continue
        zip_name = f"{idx:04d}_{h[:12]}.zip"
        _write_aes_zip(bad_zips_dir / zip_name, fx.name, data, pw_bytes)
        family_map[h] = fx.family
        seen_mal_hashes.add(h)
        mal_count += 1

    family_map_path = out_dir / "family_map.json"
    family_map_path.write_text(
        json.dumps(family_map, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    summary = {
        "schema_version": 1,
        "benign_dir": str(benign_dir),
        "bad_zips_dir": str(bad_zips_dir),
        "family_map": str(family_map_path),
        "benign_total": len(benign_hashes),
        "benign_extra_v2": extra_benign,
        "benign_signed_copied": signed_copied,
        "malicious_zips": mal_count,
        "eicar_included": include_eicar,
    }
    (out_dir / "seed_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Generate a safe Phase-1 seed corpus for Proxmox malware-lab testing."
    )
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory outside repo")
    ap.add_argument("--max-malicious", type=int, default=40, help="Max malicious AES-256 ZIPs")
    ap.add_argument(
        "--signed-bin-dir",
        type=Path,
        default=None,
        help="Optional dir with clean signed EXEs/DLLs",
    )
    ap.add_argument("--max-signed-bins", type=int, default=20)
    ap.add_argument("--password", default="infected", help="ZIP encryption password (default: infected)")
    ap.add_argument("--no-eicar", action="store_true", help="Skip EICAR test ZIP")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        summary = build_seed_corpus(
            args.out_dir,
            password=args.password,
            max_malicious=max(1, args.max_malicious),
            signed_bin_dir=args.signed_bin_dir,
            max_signed_bins=max(0, args.max_signed_bins),
            include_eicar=not args.no_eicar,
        )
    except ValueError as exc:
        print(f"make_lab_seed_corpus: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
