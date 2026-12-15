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
        lab_compare.main(["--baseline", str(base), "--current", str(other_corpus), "--allow-corpus-change"])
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
    assert lab_compare.main(["--baseline", str(base_dir), "--current", str(dry_dir), "--blind-gate"]) == 2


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


def test_clopper_pearson_interval_exact_reference_values():
    """Exact 95% Clopper-Pearson CI matches known beta-quantile values & symmetry."""
    from malaz.lab.report import clopper_pearson_interval

    assert clopper_pearson_interval(0, 0) == (None, None)

    lo0, hi0 = clopper_pearson_interval(0, 1000)
    assert lo0 == 0.0
    assert hi0 is not None and abs(hi0 - 0.00368208) < 1e-6

    lo1, hi1 = clopper_pearson_interval(1, 1000)
    assert lo1 is not None and abs(lo1 - 0.00002532) < 1e-6
    assert hi1 is not None and abs(hi1 - 0.00555892) < 1e-6

    lo5, hi5 = clopper_pearson_interval(5, 10)
    assert lo5 is not None and hi5 is not None
    assert abs(lo5 - 0.18708603) < 1e-6
    assert abs(hi5 - 0.81291397) < 1e-6
    assert abs((lo5 + hi5) - 1.0) < 1e-9

    lo_full, hi_full = clopper_pearson_interval(10, 10)
    assert hi_full == 1.0
    assert lo_full is not None and abs(lo_full - 0.69150289) < 1e-6

    # Exact symmetry: cp(k, n) == (1 - hi(n-k, n), 1 - lo(n-k, n))
    lo_a, hi_a = clopper_pearson_interval(3, 40)
    lo_b, hi_b = clopper_pearson_interval(37, 40)
    assert lo_a is not None and hi_a is not None and lo_b is not None and hi_b is not None
    assert abs(lo_a - (1.0 - hi_b)) < 1e-9
    assert abs(hi_a - (1.0 - lo_b)) < 1e-9

    with pytest.raises(ValueError):
        clopper_pearson_interval(-1, 10)
    with pytest.raises(ValueError):
        clopper_pearson_interval(11, 10)
    with pytest.raises(ValueError):
        clopper_pearson_interval(0, 10, alpha=0.0)
    with pytest.raises(ValueError):
        clopper_pearson_interval(0, False)
    with pytest.raises(ValueError):
        clopper_pearson_interval(True, 10)
    with pytest.raises(ValueError):
        clopper_pearson_interval(0.5, 10)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        clopper_pearson_interval(0, 10, alpha=True)

    # Boundary n=1 and large-n (1M) convergence
    assert clopper_pearson_interval(0, 1) == (0.0, pytest.approx(0.975, abs=1e-9))
    assert clopper_pearson_interval(1, 1) == (pytest.approx(0.025, abs=1e-9), 1.0)
    lo_big, hi_big = clopper_pearson_interval(500_000, 1_000_000)
    assert lo_big is not None and hi_big is not None
    assert abs(lo_big - 0.49901952) < 1e-5
    assert abs(hi_big - 0.50098048) < 1e-5


def test_fp_only_multi_run_aggregation_and_gate(tmp_path: Path):
    """--fp-only aggregates disjoint clean sub-runs, computes Clopper-Pearson CI & enforces gate."""
    sha_std = "a" * 64
    sha_hard = "b" * 64

    std_rows = [
        _row(f"std_{i:03d}.pdf", "benign", "clean", "GREEN", split="test", ftype="pdf", family="benign")
        for i in range(90)
    ]
    hard_rows_ok = [
        _row(f"hard_{i:02d}.exe", "benign", "clean", "GREEN", split="test", ftype="pe", family="benign")
        for i in range(9)
    ] + [_row("hard_yel.exe", "benign", "flagged", "YELLOW", split="test", ftype="pe", family="benign")]

    r_std = _write_run(tmp_path / "std", std_rows, manifest_sha256=sha_std, engine_profile="static_only")
    r_hard = _write_run(
        tmp_path / "hard", hard_rows_ok, manifest_sha256=sha_hard, engine_profile="static_only"
    )

    out_json = tmp_path / "fp_ok.json"
    out_md = tmp_path / "fp_ok.md"
    out_pub = tmp_path / "fp_pub.md"
    rc = lab_compare.main(
        [
            "--fp-only",
            "--current",
            str(r_std),
            "--current",
            str(r_hard),
            "--json",
            str(out_json),
            "--markdown",
            str(out_md),
            "--public-summary",
            str(out_pub),
        ]
    )
    assert rc == 0
    doc = json.loads(out_json.read_text(encoding="utf-8"))
    assert doc["mode"] == "fp_only"
    assert doc["passed"] is True
    assert doc["current"]["run_count"] == 2
    assert doc["current"]["malicious_total"] == 0
    assert doc["current"]["benign_total"] == 100
    assert doc["current"]["benign_clean"] == 99
    assert doc["current"]["benign_fp_red"] == 0
    assert doc["current"]["benign_fp_yellow"] == 1
    assert doc["delta"]["delta_unchecked"] == 0
    lo_r, hi_r = doc["current"]["fp_red_ci_clopper_pearson"]
    assert lo_r == 0.0 and abs(hi_r - 0.03621669) < 1e-5
    # Public summary must not leak sample names
    pub_text = out_pub.read_text(encoding="utf-8")
    assert "hard_yel.exe" not in pub_text
    assert "95% Clopper-Pearson CI" in pub_text

    # 2 YELLOW FPs -> FAIL (Exit 1, FP_YELLOW_EXCEEDED)
    hard_rows_2y = list(hard_rows_ok)
    hard_rows_2y[0] = _row(
        "hard_00.exe", "benign", "flagged", "YELLOW", split="test", ftype="pe", family="benign"
    )
    r_hard_2y = _write_run(
        tmp_path / "hard_2y", hard_rows_2y, manifest_sha256=sha_hard, engine_profile="static_only"
    )
    out_2y = tmp_path / "fp_2y.json"
    assert (
        lab_compare.main(
            ["--fp-only", "--current", str(r_std), "--current", str(r_hard_2y), "--json", str(out_2y)]
        )
        == 1
    )
    doc_2y = json.loads(out_2y.read_text(encoding="utf-8"))
    assert doc_2y["passed"] is False
    assert "FP_YELLOW_EXCEEDED" in doc_2y["gate_codes"]

    # 1 RED FP -> FAIL (Exit 1, FP_RED_EXCEEDED)
    hard_rows_red = list(hard_rows_ok)
    hard_rows_red[0] = _row(
        "hard_00.exe", "benign", "flagged", "RED", split="test", ftype="pe", family="benign"
    )
    r_hard_red = _write_run(
        tmp_path / "hard_red", hard_rows_red, manifest_sha256=sha_hard, engine_profile="static_only"
    )
    out_red = tmp_path / "fp_red.json"
    assert (
        lab_compare.main(
            ["--fp-only", "--current", str(r_std), "--current", str(r_hard_red), "--json", str(out_red)]
        )
        == 1
    )
    assert "FP_RED_EXCEEDED" in json.loads(out_red.read_text(encoding="utf-8"))["gate_codes"]


def test_fp_only_unchecked_and_fail_closed_guards(tmp_path: Path):
    """--fp-only enforces delta_unchecked==0 in static_only & rejects duplicate/overlapping sub-runs."""
    sha1 = "c" * 64
    sha2 = "d" * 64

    clean_row = _row("ok.pdf", "benign", "clean", "GREEN", split="test", ftype="pdf", family="benign")
    unch_row = {
        **_row("skip.exe", "benign", "unchecked", "GREEN", split="test", ftype="pe", family="benign"),
        "rules": ["AV_SKIPPED", "CLAMAV_CLEAN"],
        "unchecked": True,
    }

    # static_only with unchecked > 0 -> FAIL (Exit 1, UNCHECKED_INCREASE)
    r_stat_unch = _write_run(
        tmp_path / "stat_unch", [clean_row, unch_row], manifest_sha256=sha1, engine_profile="static_only"
    )
    out_su = tmp_path / "su.json"
    assert lab_compare.main(["--fp-only", "--current", str(r_stat_unch), "--json", str(out_su)]) == 1
    doc_su = json.loads(out_su.read_text(encoding="utf-8"))
    assert "UNCHECKED_INCREASE" in doc_su["gate_codes"]
    assert doc_su["current"]["unchecked_by_rule"] == {"AV_SKIPPED": 1}

    assert doc_su["thresholds"]["enforce_zero_unchecked"] is True
    assert doc_su["thresholds"]["enforce_unchecked_delta"] is False

    # with_av standalone with AV_SKIPPED -> PASS (reported), unless --fail-on-unchecked or baseline delta > 0
    r_av_1 = _write_run(
        tmp_path / "av1", [clean_row, unch_row], manifest_sha256=sha1, engine_profile="with_av"
    )
    av1_json = tmp_path / "av1.json"
    assert lab_compare.main(["--fp-only", "--current", str(r_av_1), "--json", str(av1_json)]) == 0
    doc_av1 = json.loads(av1_json.read_text(encoding="utf-8"))
    assert doc_av1["thresholds"]["enforce_zero_unchecked"] is False
    assert doc_av1["thresholds"]["enforce_unchecked_delta"] is False

    av1_strict_json = tmp_path / "av1_strict.json"
    assert (
        lab_compare.main(
            [
                "--fp-only",
                "--current",
                str(r_av_1),
                "--fail-on-unchecked",
                "--json",
                str(av1_strict_json),
            ]
        )
        == 1
    )
    doc_av1_strict = json.loads(av1_strict_json.read_text(encoding="utf-8"))
    assert doc_av1_strict["thresholds"]["enforce_zero_unchecked"] is True
    assert doc_av1_strict["thresholds"]["enforce_unchecked_delta"] is False

    # Baseline comparison in with_av: unchecked grows 0 -> 1 -> FAIL (Exit 1),
    # and thresholds accurately distinguish enforce_unchecked_delta=True vs enforce_zero_unchecked=False
    r_av_base = _write_run(
        tmp_path / "av_base",
        [clean_row, _row("skip.exe", "benign", "clean", "GREEN", split="test", ftype="pe", family="benign")],
        manifest_sha256=sha1,
        engine_profile="with_av",
    )
    av_cmp_json = tmp_path / "av_cmp.json"
    assert (
        lab_compare.main(
            [
                "--fp-only",
                "--baseline",
                str(r_av_base),
                "--current",
                str(r_av_1),
                "--json",
                str(av_cmp_json),
            ]
        )
        == 1
    )
    doc_av_cmp = json.loads(av_cmp_json.read_text(encoding="utf-8"))
    assert doc_av_cmp["thresholds"]["enforce_zero_unchecked"] is False
    assert doc_av_cmp["thresholds"]["enforce_unchecked_delta"] is True

    # Fail-closed Exit 2: duplicate manifest_sha256 across sub-runs (prevents CI inflation)
    r_dup = _write_run(tmp_path / "dup", [clean_row], manifest_sha256=sha1, engine_profile="static_only")
    assert lab_compare.main(["--fp-only", "--current", str(r_dup), "--current", str(r_dup)]) == 2

    # Fail-closed Exit 2: overlapping sample name across distinct manifests
    r_ov = _write_run(tmp_path / "ov", [clean_row], manifest_sha256=sha2, engine_profile="static_only")
    assert lab_compare.main(["--fp-only", "--current", str(r_dup), "--current", str(r_ov)]) == 2

    # Fail-closed Exit 2: conflicting --fp-only + --blind-gate
    assert lab_compare.main(["--fp-only", "--blind-gate", "--current", str(r_dup)]) == 2

    # Fail-closed Exit 2: 0 benign samples
    r_mal_only = _write_run(
        tmp_path / "mal_only",
        [_row("m1.pdf", "malicious", "detected", "RED", split="test", ftype="pdf", family="Emotet")],
        manifest_sha256=sha1,
        engine_profile="static_only",
    )
    assert lab_compare.main(["--fp-only", "--current", str(r_mal_only)]) == 2


def test_fp_only_counts_flagged_plus_unchecked_and_fails_static_only(tmp_path: Path):
    """Completeness invariant: status=='flagged' with unchecked==True (e.g. AV_SKIPPED or
    GEN_DEOBF_LIMIT) must ALWAYS be counted in unchecked/unchecked_by_rule and fail static_only."""
    sha1 = "e" * 64
    clean_row = _row("ok.pdf", "benign", "clean", "GREEN", split="dev", ftype="pdf", family="benign")
    flagged_unch_static = {
        **_row("big.exe", "benign", "flagged", "YELLOW", split="dev", ftype="pe", family="benign"),
        "rules": ["PE_UNSIGNED", "CORE_READ_TRUNCATED"],
        "unchecked": True,
    }
    # Even with only 1 YELLOW (<= max_yellow_fp=1), static_only MUST fail UNCHECKED_INCREASE!
    r_stat = _write_run(
        tmp_path / "stat_flag_unch",
        [clean_row, flagged_unch_static],
        manifest_sha256=sha1,
        engine_profile="static_only",
    )
    out_stat = tmp_path / "stat_flag_unch.json"
    assert lab_compare.main(["--fp-only", "--current", str(r_stat), "--json", str(out_stat)]) == 1
    doc_stat = json.loads(out_stat.read_text(encoding="utf-8"))
    assert doc_stat["current"]["benign_fp_yellow"] == 1
    assert doc_stat["current"]["unchecked"] == 1
    assert doc_stat["current"]["unchecked_by_rule"] == {"CORE_READ_TRUNCATED": 1}
    assert doc_stat["current"]["by_type"]["pe"]["fp_yellow"] == 1
    assert doc_stat["current"]["by_type"]["pe"]["unchecked"] == 1
    assert "UNCHECKED_INCREASE" in doc_stat["gate_codes"]

    # with_av: both status=='unchecked' AND status=='flagged'+unchecked==True are counted
    flagged_av_skip = {
        **_row("warn.zip", "benign", "flagged", "YELLOW", split="dev", ftype="zip", family="benign"),
        "rules": ["ARCH_MEMBER_ERROR", "AV_SKIPPED", "CLAMAV_CLEAN"],
        "unchecked": True,
    }
    only_av_skip = {
        **_row("ok2.exe", "benign", "unchecked", "GREEN", split="dev", ftype="pe", family="benign"),
        "rules": ["AV_SKIPPED", "CLAMAV_CLEAN"],
        "unchecked": True,
    }
    r_av = _write_run(
        tmp_path / "av_flag_unch",
        [clean_row, flagged_av_skip, only_av_skip],
        manifest_sha256=sha1,
        engine_profile="with_av",
        av_engines="defender+clamav",
    )
    out_av = tmp_path / "av_flag_unch.json"
    assert lab_compare.main(["--fp-only", "--current", str(r_av), "--json", str(out_av)]) == 0
    doc_av = json.loads(out_av.read_text(encoding="utf-8"))
    assert doc_av["current"]["unchecked"] == 2
    assert doc_av["current"]["unchecked_by_rule"] == {"AV_SKIPPED": 2}


def test_fp_only_fail_closed_mixed_av_mismatch_empty_name_and_baseline_order(tmp_path: Path):
    """--fp-only fails closed on mixed malicious corpora, av_engines mismatch, empty names,
    non-dict entries, dryrun public summary, and supports order-invariant multi-run baselines."""
    sha1 = "1" * 64
    sha2 = "2" * 64
    b1 = _row("a.pdf", "benign", "clean", "GREEN", split="test", ftype="pdf", family="benign")
    b2 = _row("b.exe", "benign", "clean", "GREEN", split="test", ftype="pe", family="benign")
    m1 = _row("m.exe", "malicious", "detected", "RED", split="test", ftype="pe", family="Emotet")

    # 1. Mixed malicious + benign -> Exit 2
    r_mixed = _write_run(tmp_path / "mixed", [b1, m1], manifest_sha256=sha1, engine_profile="static_only")
    assert lab_compare.main(["--fp-only", "--current", str(r_mixed)]) == 2

    # 2. Unknown label -> Exit 2
    bad_label = dict(b1, label="unknown")
    r_bad_lbl = _write_run(
        tmp_path / "bad_lbl", [bad_label], manifest_sha256=sha1, engine_profile="static_only"
    )
    assert lab_compare.main(["--fp-only", "--current", str(r_bad_lbl)]) == 2

    # 3. av_engines mismatch across sub-runs -> Exit 2
    r_av_both = _write_run(
        tmp_path / "av_both",
        [b1],
        manifest_sha256=sha1,
        engine_profile="with_av",
        av_engines="defender+clamav",
    )
    r_av_one = _write_run(
        tmp_path / "av_one", [b2], manifest_sha256=sha2, engine_profile="with_av", av_engines="clamav"
    )
    assert lab_compare.main(["--fp-only", "--current", str(r_av_both), "--current", str(r_av_one)]) == 2

    # 4. av_engines mismatch between --baseline and --current -> Exit 2
    r_av_one_same = _write_run(
        tmp_path / "av_one_same", [b1], manifest_sha256=sha1, engine_profile="with_av", av_engines="clamav"
    )
    assert (
        lab_compare.main(["--fp-only", "--baseline", str(r_av_both), "--current", str(r_av_one_same)])
        == 2
    )

    # 5. Empty sample name -> Exit 2 (cannot bypass duplicate check)
    empty_name = dict(b1, name="   ")
    r_empty = _write_run(
        tmp_path / "empty_name", [empty_name], manifest_sha256=sha1, engine_profile="static_only"
    )
    assert lab_compare.main(["--fp-only", "--current", str(r_empty)]) == 2

    # 6. Non-dict entry in files -> Exit 2
    r_nondict = _write_run(tmp_path / "nondict", [b1], manifest_sha256=sha1, engine_profile="static_only")
    rep_p = r_nondict / "report.json"
    rep_doc = json.loads(rep_p.read_text(encoding="utf-8"))
    rep_doc["files"].append("not-a-dict")
    rep_p.write_text(json.dumps(rep_doc), encoding="utf-8")
    assert lab_compare.main(["--fp-only", "--current", str(r_nondict)]) == 2

    # 7. Order-invariant multi-run baseline comparison -> Exit 0
    r_c1 = _write_run(tmp_path / "c1", [b1], manifest_sha256=sha1, engine_profile="static_only")
    r_c2 = _write_run(tmp_path / "c2", [b2], manifest_sha256=sha2, engine_profile="static_only")
    assert (
        lab_compare.main(
            [
                "--fp-only",
                "--baseline",
                str(r_c2),
                "--baseline",
                str(r_c1),
                "--current",
                str(r_c1),
                "--current",
                str(r_c2),
            ]
        )
        == 0
    )

    # 8. --fail-on-unchecked enforced even when baseline has same unchecked count
    unch = {
        **_row("u.exe", "benign", "unchecked", "GREEN", split="test", ftype="pe", family="benign"),
        "rules": ["AV_SKIPPED"],
        "unchecked": True,
    }
    r_u_base = _write_run(
        tmp_path / "u_base",
        [b1, unch],
        manifest_sha256=sha1,
        engine_profile="with_av",
        av_engines="defender+clamav",
    )
    r_u_curr = _write_run(
        tmp_path / "u_curr",
        [b1, unch],
        manifest_sha256=sha1,
        engine_profile="with_av",
        av_engines="defender+clamav",
    )
    u_delta_json = tmp_path / "u_delta.json"
    assert (
        lab_compare.main(
            [
                "--fp-only",
                "--baseline",
                str(r_u_base),
                "--current",
                str(r_u_curr),
                "--json",
                str(u_delta_json),
            ]
        )
        == 0
    )
    u_delta_doc = json.loads(u_delta_json.read_text(encoding="utf-8"))
    assert u_delta_doc["thresholds"]["enforce_zero_unchecked"] is False
    assert u_delta_doc["thresholds"]["enforce_unchecked_delta"] is True

    u_strict_json = tmp_path / "u_strict.json"
    assert (
        lab_compare.main(
            [
                "--fp-only",
                "--baseline",
                str(r_u_base),
                "--current",
                str(r_u_curr),
                "--fail-on-unchecked",
                "--json",
                str(u_strict_json),
            ]
        )
        == 1
    )
    u_strict_doc = json.loads(u_strict_json.read_text(encoding="utf-8"))
    assert u_strict_doc["thresholds"]["enforce_zero_unchecked"] is True
    assert u_strict_doc["thresholds"]["enforce_unchecked_delta"] is True
    assert u_strict_doc["gate_reasons"] == ["unchecked=1 (> 0)"]

    # Decreasing unchecked (2 -> 1, delta=-1) with --fail-on-unchecked
    # must not report bogus "delta_unchecked=-1 (> 0)"
    u2_base = _write_run(
        tmp_path / "u2_base",
        [
            _row("u1.exe", "benign", "unchecked", "YELLOW", split="test", ftype="pe", family="benign"),
            _row("u2.exe", "benign", "unchecked", "YELLOW", split="test", ftype="pe", family="benign"),
        ],
        manifest_sha256=sha1,
        engine_profile="with_av",
        av_engines="defender+clamav",
    )
    u2_curr = _write_run(
        tmp_path / "u2_curr",
        [
            _row("u1.exe", "benign", "unchecked", "YELLOW", split="test", ftype="pe", family="benign"),
            _row("u2.exe", "benign", "clean", "GREEN", split="test", ftype="pe", family="benign"),
        ],
        manifest_sha256=sha1,
        engine_profile="with_av",
        av_engines="defender+clamav",
    )
    u2_strict_json = tmp_path / "u2_strict.json"
    assert (
        lab_compare.main(
            [
                "--fp-only",
                "--baseline",
                str(u2_base),
                "--current",
                str(u2_curr),
                "--fail-on-unchecked",
                "--json",
                str(u2_strict_json),
            ]
        )
        == 1
    )
    u2_strict_doc = json.loads(u2_strict_json.read_text(encoding="utf-8"))
    assert u2_strict_doc["delta"]["delta_unchecked"] == -1
    assert u2_strict_doc["gate_reasons"] == ["unchecked=1 (> 0)"]

    # 9. Defense-in-depth: render_fp_only_public_summary rejects dryrun=True
    r_dry = _write_run(
        tmp_path / "dry_pub", [b1], manifest_sha256=sha1, engine_profile="static_only", dryrun=True
    )
    dry_doc = lab_compare.evaluate_fp_only([r_dry], allow_dryrun=True)
    with pytest.raises(lab_compare.CompareInputError):
        lab_compare.render_fp_only_public_summary(dry_doc)

    # 10. Malformed non-list 'rules' on flagged entries -> fail-closed Exit 2 (no TypeError / str split);
    #     rules=None is normalized cleanly to []
    flagged_str_rules = {
        **_row("f_str.exe", "benign", "flagged", "YELLOW", split="test", ftype="pe", family="benign"),
        "rules": "PE_UNSIGNED",
    }
    r_str_rules = _write_run(
        tmp_path / "str_rules", [b1, flagged_str_rules], manifest_sha256=sha1, engine_profile="static_only"
    )
    assert lab_compare.main(["--fp-only", "--current", str(r_str_rules)]) == 2

    flagged_int_rules = {
        **_row("f_int.exe", "benign", "flagged", "YELLOW", split="test", ftype="pe", family="benign"),
        "rules": 42,
    }
    r_int_rules = _write_run(
        tmp_path / "int_rules", [b1, flagged_int_rules], manifest_sha256=sha1, engine_profile="static_only"
    )
    assert lab_compare.main(["--fp-only", "--current", str(r_int_rules)]) == 2

    flagged_dict_rules = {
        **_row("f_dict.exe", "benign", "flagged", "YELLOW", split="test", ftype="pe", family="benign"),
        "rules": {"PE_UNSIGNED": True},
    }
    r_dict_rules = _write_run(
        tmp_path / "dict_rules", [b1, flagged_dict_rules], manifest_sha256=sha1, engine_profile="static_only"
    )
    assert lab_compare.main(["--fp-only", "--current", str(r_dict_rules)]) == 2

    flagged_none_rules = {
        **_row("f_none.exe", "benign", "flagged", "YELLOW", split="test", ftype="pe", family="benign"),
        "rules": None,
    }
    r_none_rules = _write_run(
        tmp_path / "none_rules", [b1, flagged_none_rules], manifest_sha256=sha1, engine_profile="static_only"
    )
    none_json = tmp_path / "none_rules.json"
    assert lab_compare.main(["--fp-only", "--current", str(r_none_rules), "--json", str(none_json)]) == 0
    none_doc = json.loads(none_json.read_text(encoding="utf-8"))
    assert none_doc["current"]["flagged_samples"][0]["rules"] == []

    # 11. Malformed non-string or blank elements inside a 'rules' list -> fail-closed Exit 2
    for label, bad_rules, status, verdict in (
        ("dict_elem_clean", [{"rule": "AV_SKIPPED"}], "clean", "GREEN"),
        ("int_elem_flagged", [123], "flagged", "YELLOW"),
        ("none_elem_flagged", [None], "flagged", "YELLOW"),
        ("blank_elem_flagged", ["   "], "flagged", "YELLOW"),
    ):
        bad_row = {
            **_row(f"{label}.exe", "benign", status, verdict, split="test", ftype="pe", family="benign"),
            "rules": bad_rules,
        }
        r_bad_elem = _write_run(
            tmp_path / label, [b1, bad_row], manifest_sha256=sha1, engine_profile="static_only"
        )
        assert lab_compare.main(["--fp-only", "--current", str(r_bad_elem)]) == 2


def test_cli_help_renders_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    """lab_compare --help must not crash on argparse percent-formatting."""
    with pytest.raises(SystemExit) as excinfo:
        lab_compare.main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--fp-only" in out
    assert "95% CI" in out
