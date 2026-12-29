"""Round 17 (AC-1530): the supply-chain policy profile evaluation - user-defined JSON
policy file evaluated against a record, fail-closed on unknown rules, exit code for CI.
AC: BSA-AC-1530.
"""
from __future__ import annotations

import json
import os
import pytest

from bts_sbom_app.policy_profile import evaluate, load_profile, render_md, write_report


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "engine": {"data_status": "complete"},
            "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
                            "license": "Apache-2.0"},
                           {"name": "evil-pkg", "version": "1.0", "ecosystem": "pypi",
                            "license": "GPL-3.0-only"}],
            "vulns": [{"id": "CVE-C", "package": "requests", "severity": "CRITICAL"},
                      {"id": "CVE-H", "package": "requests", "severity": "HIGH"}],
            "supply_chain": []}


def _profile(**kw):
    base = {"max_critical": 0, "max_high": 0}
    base.update(kw)
    return base


def test_pass_when_within_limits():
    res = evaluate(_rec(), {"max_critical": 1, "max_high": 1})
    assert res["verdict"] == "pass" and res["exit_code"] == 0


def test_fail_over_critical_limit():
    res = evaluate(_rec(), {"max_critical": 0, "max_high": 99})
    assert res["verdict"] == "fail" and res["exit_code"] == 1
    crit = next(c for c in res["checks"] if c["rule"] == "max_critical")
    assert crit["measured"] == 1 and crit["pass"] is False


def test_licence_deny_list():
    res = evaluate(_rec(), {"licence_deny": ["GPL-3.0-only"]})
    lic = next(c for c in res["checks"] if c["rule"] == "licence_deny")
    assert lic["pass"] is False and lic["measured"] >= 1


def test_component_deny_list():
    res = evaluate(_rec(), {"component_deny": ["evil-pkg"]})
    deny = next(c for c in res["checks"] if c["rule"] == "component_deny")
    assert deny["measured"] >= 1 and deny["pass"] is False


def test_unknown_rule_refused(tmp_path):
    bad = tmp_path / "bad_policy.json"
    bad.write_text(json.dumps({"unknown_severity_rule": 5}), encoding="utf-8")
    from bts_sbom_app.policy_profile import load_profile as lp
    with pytest.raises(ValueError, match="unknown policy rule"):
        lp(str(bad))
    from bts_sbom_app.policy_profile import _KNOWN_RULES
    bad = {"max_severity_allowed": 5}                                   # not a known rule
    assert "max_severity_allowed" not in _KNOWN_RULES


def test_report_md_and_exit(tmp_path):
    res = evaluate(_rec(), {"max_critical": 0, "max_high": 99})
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "FAIL" in md and "CI" in md and "측정값" in md


def test_cli_policy_eval_pass(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    prof = tmp_path / "policy.json"
    prof.write_text(json.dumps({"max_critical": 99, "max_high": 99}), encoding="utf-8")
    rc = main(["policy-eval", "--project", "Demo", "--evidence", str(runs),
               "--profile", str(prof), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "policy_eval.json")


def test_cli_policy_eval_fail(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    prof = tmp_path / "policy.json"
    prof.write_text(json.dumps({"max_critical": 0}), encoding="utf-8")
    rc = main(["policy-eval", "--project", "Demo", "--evidence", str(runs),
               "--profile", str(prof), "--json"])
    assert rc == 1
