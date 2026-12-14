"""T3 tests for scripts/lab_compare.py, malaz.lab.opsec, and triage_misses --split (Spec 017 §4)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import lab_compare  # noqa: E402
import triage_misses  # noqa: E402

from malaz.lab.opsec import find_opsec_leaks  # noqa: E402

_SHA_A = "a" * 64
_SHA_B = "b" * 64


def _write_run(
    run_dir: Path,
    files: list[dict],
    *,
    engine_profile: str = "static_only",
    av_engines: str = "disabled",
    dryrun: bool = False,
    manifest_sha256: str = _SHA_A,
    ingest_rejected: int = 0,
    sandbox_status: str = "ok",
    run_date_utc: str = "2026-11-26",
    write_meta: bool = True,
) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "report.json").write_text(
        json.dumps({"schema_version": 1, "files": files}, indent=2),
        encoding="utf-8",
    )
    if write_meta:
        (run_dir / "lab_meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "run_date_utc": run_date_utc,
                    "engine_profile": engine_profile,
                    "av_engines": av_engines,
                    "dryrun": dryrun,
                    "manifest_sha256": manifest_sha256,
                    "ingest_rejected": ingest_rejected,
                    "ingest_rejected_detail": {},
                    "sandbox_status": sandbox_status,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    return run_dir


def _row(
    name: str,
    label: str,
    status: str,
    verdict: str | None,
    *,
    split: str = "test",
    ftype: str = "pdf",
    family: str = "Emotet",
) -> dict:
    return {
        "name": name,
        "label": label,
        "type": ftype,
        "family": family,
        "split": split,
        "status": status,
        "verdict": verdict,
        "score": 80 if verdict == "RED" else 0,
        "duration_ms": 10.0,
        "rules": [],
        "error": "",
        "unchecked": [],
    }


def test_compare_split_deltas_completeness_denominator_and_buckets(tmp_path):
    base = _write_run(
        tmp_path / "base",
        [
            # test split: 4 malicious (2 RED detected, 1 miss, 1 missing -> 2/4 = 50%!)
            _row("m1.pdf", "malicious", "detected", "RED", ftype="pdf", family="Emotet"),
            _row("m2.pdf", "malicious", "detected", "RED", ftype="pdf", family="Emotet"),
            _row("m3.exe", "malicious", "miss", "GREEN", ftype="pe", family="QakBot"),
            _row("m4.exe", "malicious", "missing", None, ftype="pe", family="OldFam"),
            # test split: 2 benign (0 RED, 1 unchecked -> 0/2 = 0%)
            _row("b1.pdf", "benign", "clean", "GREEN", ftype="pdf", family="benign"),
            _row("b2.pdf", "benign", "unchecked", "GREEN", ftype="pdf", family="benign"),
            # dev split (must be ignored for --split test)
            _row("d1.pdf", "malicious", "miss", "GREEN", split="dev"),
        ],
    )
    curr = _write_run(
        tmp_path / "curr",
        [
            # test split: 4 malicious (3 RED detected, 1 miss -> 3/4 = 75%, +25 pp!)
            _row("m1.pdf", "malicious", "detected", "RED", ftype="pdf", family="Emotet"),
            _row("m2.pdf", "malicious", "detected", "RED", ftype="pdf", family="Emotet"),
            _row("m3.exe", "malicious", "detected", "RED", ftype="pe", family="QakBot"),
            _row("m5.js", "malicious", "miss", "GREEN", ftype="js", family="NewFam"),
            # test split: 2 benign (0 RED, 0 unchecked)
            _row("b1.pdf", "benign", "clean", "GREEN", ftype="pdf", family="benign"),
            _row("b2.pdf", "benign", "clean", "GREEN", ftype="pdf", family="benign"),
            # dev split
            _row("d1.pdf", "malicious", "detected", "RED", split="dev"),
        ],
    )

    json_out = tmp_path / "delta.json"
    md_out = tmp_path / "delta.md"
    pub_out = tmp_path / "public.md"

    rc = lab_compare.main(
        [
            "--baseline",
            str(base),
            "--current",
            str(curr),
            "--split",
            "test",
            "--json",
            str(json_out),
            "--markdown",
            str(md_out),
            "--public-summary",
            str(pub_out),
            "--fail-on-regression",
        ]
    )
    assert rc == 0

    comp = json.loads(json_out.read_text(encoding="utf-8"))
    assert comp["baseline"]["recall_red"] == pytest.approx(0.5)  # 2/4 including missing!
    assert comp["current"]["recall_red"] == pytest.approx(0.75)  # 3/4
    assert comp["delta"]["recall_red_pp"] == pytest.approx(25.0)
    assert comp["delta"]["fp_red_pp"] == pytest.approx(0.0)
    assert comp["by_family"]["NewFam"]["status"] == "added"
    assert comp["by_family"]["NewFam"]["recall_red_pp"] is None
    assert comp["by_family"]["OldFam"]["status"] == "removed"
    assert comp["by_family"]["OldFam"]["recall_red_pp"] is None
    assert pub_out.is_file()
    pub_text = pub_out.read_text(encoding="utf-8")
    assert "75.00%" in pub_text
    assert "Emotet" not in pub_text  # allowlisted summary contains no free-text family names


def test_compare_empty_split_n_zero_yields_null_and_na(tmp_path):
    base = _write_run(tmp_path / "b0", [_row("d1.pdf", "malicious", "detected", "RED", split="dev")])
    curr = _write_run(tmp_path / "c0", [_row("d1.pdf", "malicious", "detected", "RED", split="dev")])

    json_out = tmp_path / "d0.json"
    pub_out = tmp_path / "p0.md"
    rc = lab_compare.main(
        [
            "--baseline",
            str(base),
            "--current",
            str(curr),
            "--split",
            "test",
            "--json",
            str(json_out),
            "--public-summary",
            str(pub_out),
            "--fail-on-regression",
        ]
    )
    assert rc == 0
    comp = json.loads(json_out.read_text(encoding="utf-8"))
    assert comp["current"]["recall_red"] is None
    assert comp["delta"]["recall_red_pp"] is None
    assert "N/A" in pub_out.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("case_name", "curr_files", "curr_rej"),
    [
        (
            "fp_increase",
            [
                _row("m1.pdf", "malicious", "detected", "RED"),
                _row("b1.pdf", "benign", "flagged", "RED"),
            ],
            0,
        ),
        (
            "recall_drop",
            [
                _row("m1.pdf", "malicious", "miss", "GREEN"),
                _row("b1.pdf", "benign", "clean", "GREEN"),
            ],
            0,
        ),
        (
            "delta_unchecked",
            [
                _row("m1.pdf", "malicious", "detected", "RED"),
                _row("b1.pdf", "benign", "unchecked", "GREEN"),
            ],
            0,
        ),
        (
            "delta_missing",
            [
                _row("m1.pdf", "malicious", "detected", "RED"),
                _row("b1.pdf", "benign", "missing", None),
            ],
            0,
        ),
        (
            "delta_ingest_rejected",
            [
                _row("m1.pdf", "malicious", "detected", "RED"),
                _row("b1.pdf", "benign", "clean", "GREEN"),
            ],
            1,
        ),
    ],
)
def test_compare_fail_on_regression_triggers_exit_1(tmp_path, case_name, curr_files, curr_rej):
    base = _write_run(
        tmp_path / f"b_{case_name}",
        [
            _row("m1.pdf", "malicious", "detected", "RED"),
            _row("b1.pdf", "benign", "clean", "GREEN"),
        ],
        ingest_rejected=0,
    )
    curr = _write_run(tmp_path / f"c_{case_name}", curr_files, ingest_rejected=curr_rej)
    rc = lab_compare.main(["--baseline", str(base), "--current", str(curr), "--fail-on-regression"])
    assert rc == 1, case_name


def test_compare_fail_closed_exit_2_gates(tmp_path):
    ok_files = [_row("m1.pdf", "malicious", "detected", "RED")]
    base = _write_run(tmp_path / "base", ok_files)

    # 1. Missing lab_meta.json
    no_meta = _write_run(tmp_path / "no_meta", ok_files, write_meta=False)
    assert lab_compare.main(["--baseline", str(base), "--current", str(no_meta)]) == 2

    # 2. sandbox_status != "ok"
    bad_status = _write_run(tmp_path / "bad_status", ok_files, sandbox_status="custody_failed")
    assert lab_compare.main(["--baseline", str(base), "--current", str(bad_status)]) == 2

    # 3. dryrun == true without --allow-dryrun
    dry = _write_run(tmp_path / "dry", ok_files, dryrun=True)
    assert lab_compare.main(["--baseline", str(base), "--current", str(dry)]) == 2
    assert lab_compare.main(["--baseline", str(base), "--current", str(dry), "--allow-dryrun"]) == 0

    # 4. --public-summary with dryrun == true ALWAYS Exit 2 even WITH --allow-dryrun!
    pub_blocked = tmp_path / "pub_blocked.md"
    assert (
        lab_compare.main(
            [
                "--baseline",
                str(base),
                "--current",
                str(dry),
                "--allow-dryrun",
                "--public-summary",
                str(pub_blocked),
            ]
        )
        == 2
    )
    assert not pub_blocked.exists()

    # 5. engine_profile mismatch
    with_av = _write_run(tmp_path / "with_av", ok_files, engine_profile="with_av")
    assert lab_compare.main(["--baseline", str(base), "--current", str(with_av)]) == 2

    # 6. manifest_sha256 mismatch without --allow-corpus-change
    other_corpus = _write_run(tmp_path / "other_c", ok_files, manifest_sha256=_SHA_B)
    assert lab_compare.main(["--baseline", str(base), "--current", str(other_corpus)]) == 2
    assert (
        lab_compare.main(
            ["--baseline", str(base), "--current", str(other_corpus), "--allow-corpus-change"]
        )
        == 0
    )


def test_find_opsec_leaks_and_env_edge_cases(monkeypatch):
    # Clean summary with COMPUTERNAME=MALAZ must allow "Malaz"
    monkeypatch.setenv("COMPUTERNAME", "MALAZ")
    monkeypatch.setenv("USERNAME", "a")  # len < 2 ignored
    assert find_opsec_leaks("Malaz Real-World Benchmark Summary: 92.5%") == []

    # Regex special chars in USERNAME escaped safely & caught
    monkeypatch.setenv("USERNAME", "kim.dev+1")
    assert find_opsec_leaks("Operator: kim.dev+1 ran this") != []
    assert find_opsec_leaks("Operator: kimXdev+1 ran this") == []

    # Empty env vars ignored
    monkeypatch.setenv("COMPUTERNAME", "")
    monkeypatch.setenv("USERNAME", "")
    assert find_opsec_leaks("Malaz clean text 100%") == []

    # Blocks hashes (>=32 hex), paths, UNC, email, IPv4, URLs
    assert find_opsec_leaks("md5: " + "a" * 32)
    assert find_opsec_leaks("sha1: " + "b" * 40)
    assert find_opsec_leaks("sha256: " + "c" * 64)
    # Assemble synthetic home-dir tokens dynamically so the source-ZIP OpSec gate
    # (check_release.py --source) never flags test fixtures as developer paths.
    win_home = "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.pdf"
    unix_home = "/" + "home" + "/" + "bob" + "/" + "sample.bin"
    assert find_opsec_leaks(f"file {win_home}")
    assert find_opsec_leaks(r"share \\corp-srv\drop\a.zip")
    assert find_opsec_leaks(f"unix {unix_home}")
    assert find_opsec_leaks("contact alice@example.org")
    assert find_opsec_leaks("host 198.51.100.7")
    assert find_opsec_leaks("link https://evil.example/a")


def test_triage_misses_split_filtering_and_fail_closed(tmp_path):
    csv_path = tmp_path / "results.csv"
    csv_path.write_text(
        "Gruppe,Datei,Typ,Urteil,Score,Top-Findings,Ungeprueft,Datei_ID\n"
        "bad,dev_miss.pdf,pdf,GRÜN,0,,,dev_miss.pdf\n"
        "bad,test_miss.pdf,pdf,GRÜN,0,,,test_miss.pdf\n",
        encoding="utf-8",
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "corpus": {
                    "id": "t3",
                    "created": "2026-11-26",
                    "source": "unit",
                    "notes": "",
                },
                "files": [
                    {
                        "sha256": "1" * 64,
                        "name": "dev_miss.pdf",
                        "type": "pdf",
                        "family": "DevFam",
                        "label": "malicious",
                        "source": "unit",
                        "first_seen": "2026-11-26",
                        "split": "dev",
                        "notes": "",
                    },
                    {
                        "sha256": "2" * 64,
                        "name": "test_miss.pdf",
                        "type": "pdf",
                        "family": "TestFam",
                        "label": "malicious",
                        "source": "unit",
                        "first_seen": "2026-11-26",
                        "split": "test",
                        "notes": "",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    # --split dev without --manifest -> Fail-Closed Exit 2
    assert triage_misses.main([str(csv_path), "--split", "dev"]) == 2

    # --split dev with --manifest excludes test_miss.pdf
    out_json = tmp_path / "misses_dev.json"
    rc = triage_misses.main(
        [str(csv_path), "--manifest", str(manifest_path), "--split", "dev", "--json", str(out_json)]
    )
    assert rc == 0
    rep = json.loads(out_json.read_text(encoding="utf-8"))
    assert rep["total_malicious"] == 1
    assert rep["misses"] == 1
    assert [r["name"] for r in rep["miss_rows"]] == ["dev_miss.pdf"]


def test_compare_public_summary_allows_comma_av_engines_and_blocks_opsec_leak(tmp_path, monkeypatch):
    """M4 + N3 regression: av_engines='defender,clamav' passes; CLI OPSEC leak exits 2."""
    msha = "e" * 64
    files = [
        {"sha256": "1" * 64, "label": "malicious", "status": "detected", "verdict": "RED", "split": "test"}
    ]
    base_dir = tmp_path / "base_av"
    curr_dir = tmp_path / "curr_av"
    _write_run(
        base_dir,
        files,
        manifest_sha256=msha,
        engine_profile="with_av",
        av_engines="defender,clamav",
    )
    _write_run(
        curr_dir,
        files,
        manifest_sha256=msha,
        engine_profile="with_av",
        av_engines="defender,clamav",
    )

    pub_ok = tmp_path / "pub_av.md"
    rc_ok = lab_compare.main(
        [
            "--baseline",
            str(base_dir),
            "--current",
            str(curr_dir),
            "--public-summary",
            str(pub_ok),
        ]
    )
    assert rc_ok == 0
    assert "- **AV Engines:** `defender,clamav`" in pub_ok.read_text(encoding="utf-8")

    # Simulate env leak where COMPUTERNAME appears verbatim in the rendered summary
    monkeypatch.setenv("COMPUTERNAME", "with_av")
    pub_blocked = tmp_path / "pub_blocked.md"
    rc_leak = lab_compare.main(
        [
            "--baseline",
            str(base_dir),
            "--current",
            str(curr_dir),
            "--public-summary",
            str(pub_blocked),
        ]
    )
    assert rc_leak == 2
    assert not pub_blocked.exists()


def test_compare_unrounded_regression_catches_sub_001_pp_drift(tmp_path):
    """N3 regression: 1-sample FP drift on >20000 benign samples must not round away to 0.00."""
    msha = "f" * 64
    n = 20001
    base_files = [
        {"sha256": f"{i:064x}", "label": "benign", "status": "clean", "verdict": "GREEN", "split": "test"}
        for i in range(n)
    ]
    curr_files = list(base_files)
    curr_files[0] = {
        "sha256": f"{0:064x}",
        "label": "benign",
        "status": "flagged",
        "verdict": "RED",
        "split": "test",
    }
    base_dir = tmp_path / "b_big"
    curr_dir = tmp_path / "c_big"
    _write_run(base_dir, base_files, manifest_sha256=msha)
    _write_run(curr_dir, curr_files, manifest_sha256=msha)

    comp = lab_compare.compare_runs(base_dir, curr_dir, split="test")
    assert comp["regressed"] is True
    assert any("fp_red_pp=" in r for r in comp["regression_reasons"])


def test_compare_blind_gate_pass_and_regression_codes(tmp_path, capsys):
    """T7: --blind-gate strips buckets/sample lists and emits closed regression_codes."""
    msha = "1" * 64
    base_files = [
        _row("m1.pdf", "malicious", "detected", "RED", split="test", ftype="pdf", family="Emotet"),
        _row("m2.exe", "malicious", "detected", "RED", split="test", ftype="pe", family="QakBot"),
        _row("b1.pdf", "benign", "clean", "GREEN", split="test", ftype="pdf", family="benign"),
        _row("b2.pdf", "benign", "clean", "GREEN", split="test", ftype="pdf", family="benign"),
    ]
    curr_ok_files = list(base_files)
    curr_reg_files = [
        _row("m1.pdf", "malicious", "miss", "GREEN", split="test", ftype="pdf", family="Emotet"),
        _row("m2.exe", "malicious", "missing", None, split="test", ftype="pe", family="QakBot"),
        _row("b1.pdf", "benign", "flagged", "RED", split="test", ftype="pdf", family="benign"),
        _row("b2.pdf", "benign", "unchecked", "GREEN", split="test", ftype="pdf", family="benign"),
    ]
    base_dir = _write_run(tmp_path / "bg_base", base_files, manifest_sha256=msha, ingest_rejected=0)
    curr_ok = _write_run(tmp_path / "bg_ok", curr_ok_files, manifest_sha256=msha, ingest_rejected=0)
    curr_reg = _write_run(tmp_path / "bg_reg", curr_reg_files, manifest_sha256=msha, ingest_rejected=2)

    expected_keys = {
        "passed",
        "split",
        "engine_profile",
        "recall_red_pp",
        "fp_red_pp",
        "delta_unchecked",
        "delta_missing",
        "delta_ingest_rejected",
        "regression_codes",
    }

    # Passing blind gate -> Exit 0, strictly minimal JSON on stdout
    rc_ok = lab_compare.main(
        ["--baseline", str(base_dir), "--current", str(curr_ok), "--split", "test", "--blind-gate"]
    )
    assert rc_ok == 0
    raw_ok = capsys.readouterr().out
    for leaked in ("Emotet", "QakBot", "m1.pdf", "by_family", "by_type", "regression_reasons"):
        assert leaked not in raw_ok
    doc_ok = json.loads(raw_ok)
    assert set(doc_ok.keys()) == expected_keys
    assert doc_ok["passed"] is True
    assert doc_ok["regression_codes"] == []

    # Regressed blind gate -> Exit 1 even without --fail-on-regression, all 5 closed codes present
    out_json = tmp_path / "blind_reg.json"
    rc_reg = lab_compare.main(
        [
            "--baseline",
            str(base_dir),
            "--current",
            str(curr_reg),
            "--split",
            "test",
            "--blind-gate",
            "--json",
            str(out_json),
        ]
    )
    assert rc_reg == 1
    raw_reg = out_json.read_text(encoding="utf-8")
    for leaked in ("Emotet", "QakBot", "m1.pdf", "by_family", "by_type", "regression_reasons"):
        assert leaked not in raw_reg
    doc_reg = json.loads(raw_reg)
    assert set(doc_reg.keys()) == expected_keys
    assert doc_reg["passed"] is False
    assert set(doc_reg["regression_codes"]) == lab_compare.REGRESSION_CODES

    # Combining --blind-gate with --markdown or --public-summary -> Fail-Closed Exit 2
    assert (
        lab_compare.main(
            [
                "--baseline",
                str(base_dir),
                "--current",
                str(curr_ok),
                "--blind-gate",
                "--markdown",
                str(tmp_path / "x.md"),
            ]
        )
        == 2
    )
    assert (
        lab_compare.main(
            [
                "--baseline",
                str(base_dir),
                "--current",
                str(curr_ok),
                "--blind-gate",
                "--public-summary",
                str(tmp_path / "p.md"),
            ]
        )
        == 2
    )

    # Dryrun input without --allow-dryrun -> Exit 2
    dry_dir = _write_run(tmp_path / "bg_dry", base_files, manifest_sha256=msha, dryrun=True)
    assert (
        lab_compare.main(
            ["--baseline", str(base_dir), "--current", str(dry_dir), "--blind-gate"]
        )
        == 2
    )


def test_compare_blind_gate_fails_closed_on_empty_or_incomplete_split(tmp_path, capsys):
    """Completeness Invariant: --blind-gate must NEVER emit passed=true / Exit 0 when
    malicious_total == 0 or benign_total == 0 in the selected split.
    """
    msha = "2" * 64
    dev_only = [
        _row("m1.pdf", "malicious", "detected", "RED", split="dev", ftype="pdf", family="Emotet"),
        _row("b1.pdf", "benign", "clean", "GREEN", split="dev", ftype="pdf", family="benign"),
    ]
    benign_only_test = [
        _row("b1.pdf", "benign", "clean", "GREEN", split="test", ftype="pdf", family="benign"),
    ]
    malicious_only_test = [
        _row("m1.pdf", "malicious", "detected", "RED", split="test", ftype="pdf", family="Emotet"),
    ]
    for idx, rows in enumerate((dev_only, benign_only_test, malicious_only_test), 1):
        b_dir = _write_run(tmp_path / f"empty_b_{idx}", rows, manifest_sha256=msha)
        c_dir = _write_run(tmp_path / f"empty_c_{idx}", rows, manifest_sha256=msha)
        out_json = tmp_path / f"should_not_exist_{idx}.json"
        rc = lab_compare.main(
            [
                "--baseline",
                str(b_dir),
                "--current",
                str(c_dir),
                "--split",
                "test",
                "--blind-gate",
                "--json",
                str(out_json),
            ]
        )
        assert rc == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert not out_json.exists()
