"""T1 tests for --no-remediate lab gate and Linux HOSTNAME/USER OpSec (Spec 018)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from malaz import __main__ as malaz_main
from malaz import evaluation
from malaz.lab.opsec import find_opsec_leaks


def test_build_dispatcher_disable_remediation_flag():
    d_default = evaluation.build_dispatcher(with_av=True, disable_remediation=False)
    assert d_default.av_scanner.disable_remediation is False
    assert d_default.clam_scanner.enabled is True

    d_lab = evaluation.build_dispatcher(with_av=True, disable_remediation=True)
    assert d_lab.av_scanner.disable_remediation is True
    assert d_lab.clam_scanner.enabled is True

    d_static = evaluation.build_dispatcher(with_av=False, disable_remediation=False)
    assert d_static.av_scanner.enabled is False
    assert d_static.clam_scanner.enabled is False
    assert evaluation._av_engines_label(d_static, with_av=False) == "disabled"


def test_cli_no_remediate_requires_lab_mode_env(tmp_path: Path, monkeypatch, capsys):
    bad = tmp_path / "bad"
    good = tmp_path / "good"
    bad.mkdir()
    good.mkdir()
    monkeypatch.delenv("MALAZ_LAB_MODE", raising=False)

    rc = malaz_main.main(["--evaluate", str(bad), str(good), "--with-av", "--no-remediate"])
    assert rc == 2
    assert "MALAZ_LAB_MODE=1" in capsys.readouterr().err


def test_cli_no_remediate_rejects_static_only(tmp_path: Path, monkeypatch, capsys):
    bad = tmp_path / "bad"
    good = tmp_path / "good"
    bad.mkdir()
    good.mkdir()
    monkeypatch.setenv("MALAZ_LAB_MODE", "1")

    rc = malaz_main.main(
        ["--evaluate", str(bad), str(good), "--static-only", "--no-remediate"]
    )
    assert rc == 2
    assert "--static-only" in capsys.readouterr().err


def test_cli_no_remediate_wired_into_eval_json(tmp_path: Path, monkeypatch):
    bad = tmp_path / "bad"
    good = tmp_path / "good"
    bad.mkdir()
    good.mkdir()
    (bad / "sample.txt").write_text("hello", encoding="utf-8")
    (good / "clean.txt").write_text("clean", encoding="utf-8")
    out_json = tmp_path / "eval.json"

    captured: dict[str, object] = {}

    orig_build = evaluation.build_dispatcher

    def fake_build_dispatcher(*, with_av: bool = True, disable_remediation: bool = False):
        captured["with_av"] = with_av
        captured["disable_remediation"] = disable_remediation
        # Return static dispatcher for fast deterministic test, preserving flag attribute
        d = orig_build(with_av=False)
        d.av_scanner.disable_remediation = disable_remediation
        return d

    monkeypatch.setenv("MALAZ_LAB_MODE", "1")
    monkeypatch.setattr(evaluation, "build_dispatcher", fake_build_dispatcher)

    rc = malaz_main.main(
        [
            "--evaluate",
            str(bad),
            str(good),
            "--with-av",
            "--no-remediate",
            "--json",
            str(out_json),
        ]
    )
    assert rc == 0
    assert captured == {"with_av": True, "disable_remediation": True}
    doc = json.loads(out_json.read_text(encoding="utf-8"))
    assert doc["mode"]["with_av"] is True
    assert doc["mode"]["disable_remediation"] is True
    assert doc["mode"]["av_engines"] == "none"


def test_warn_ignored_no_remediate_outside_evaluate(capsys):
    args = type(
        "Args",
        (),
        {
            "report": None,
            "csv": None,
            "json": None,
            "static_only": False,
            "with_av": False,
            "no_remediate": True,
            "files": [],
        },
    )()
    malaz_main._warn_ignored_options(args, "cli")
    assert "--no-remediate" in capsys.readouterr().err


def test_opsec_detects_linux_hostname_and_user(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("HOSTNAME", "labctrl-secret-node")
    monkeypatch.setenv("USER", "labops_alice")
    monkeypatch.delenv("COMPUTERNAME", raising=False)
    monkeypatch.delenv("USERNAME", raising=False)

    leaks = find_opsec_leaks("Run on labctrl-secret-node by labops_alice")
    assert any("env_hostname" in item for item in leaks)
    assert any("env_user" in item for item in leaks)
