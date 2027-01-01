"""Round 72: the SARIF structural lint (GitHub Code Scanning ingest pre-validation
convergence, clean-room, report-only, distinct from AC-1561's ingest-classify) -
undefined ruleIds (GitHub's most common rejection), bad levels, duplicate rule ids,
no runs, missing driver name, missing ruleId, missing artifactLocation uri, duplicate
partialFingerprints, version reported as a finding where AC-1561 refuses.
AC: BSA-AC-1591.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.sarif_lint import lint, render_md, write_report


def _log(tmp_path, data):
    p = tmp_path / "log.sarif"
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


GOOD = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "scanner", "rules": [{"id": "R1"}]}},
              "results": [{"ruleId": "R1", "level": "warning",
                           "physicalLocation": {"artifactLocation": {"uri": "src/a.py"}}}]}],
}


def test_clean_log_zero_findings(tmp_path):
    res = lint(_log(tmp_path, GOOD))
    assert res["status"] == "measured" and res["finding_count"] == 0


def test_undefined_ruleid(tmp_path):
    bad = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s", "rules": [{"id": "A"}]}},
                                         "results": [{"ruleId": "GHOST", "level": "note",
                                                      "physicalLocation": {"artifactLocation": {"uri": "a"}}}]}]}
    res = lint(_log(tmp_path, bad))
    assert res["findings"][0]["rule"] == "SL-UNDEFINED-RULE"
    assert "GHOST" in res["findings"][0]["detail"]


def test_bad_level_and_missing_location(tmp_path):
    bad = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s", "rules": [{"id": "A"}]}},
                                         "results": [{"ruleId": "A", "level": "critical",
                                                      "physicalLocation": {"artifactLocation": {"uri": "x"}}},
                                                     {"ruleId": "A", "level": "error",
                                                      "physicalLocation": {}}]}]}
    res = lint(_log(tmp_path, bad))
    rules = [f["rule"] for f in res["findings"]]
    assert rules.count("SL-BAD-LEVEL") == 1
    assert rules.count("SL-NO-LOCATION") == 1


def test_duplicate_rules_and_fingerprints(tmp_path):
    bad = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s", "rules": [
        {"id": "A"}, {"id": "A"}, {"id": "B"}]}},
        "results": [{"ruleId": "A", "level": "error", "partialFingerprints": {"k": "v"},
                     "physicalLocation": {"artifactLocation": {"uri": "a"}}},
                    {"ruleId": "A", "level": "error", "partialFingerprints": {"k": "v"},
                     "physicalLocation": {"artifactLocation": {"uri": "b"}}}]}]}
    res = lint(_log(tmp_path, bad))
    rules = [f["rule"] for f in res["findings"]]
    assert "SL-DUP-RULE" in rules
    assert rules.count("SL-DUP-FINGERPRINT") == 1
    assert "SL-UNDEFINED-RULE" not in rules                      # A and B are defined


def test_no_runs_and_version(tmp_path):
    res = lint(_log(tmp_path, {"version": "2.0.0", "runs": []}))
    rules = {f["rule"] for f in res["findings"]}
    assert "SL-NO-RUNS" in rules and "SL-VERSION" in rules
    res2 = lint(_log(tmp_path, {"version": "2.1.0"}))
    assert any(f["rule"] == "SL-NO-RUNS" for f in res2["findings"])


def test_no_driver_and_no_ruleid(tmp_path):
    bad = {"version": "2.1.0", "runs": [{"tool": {}, "results": [{"level": "error"}]}]}
    res = lint(_log(tmp_path, bad))
    rules = {f["rule"] for f in res["findings"]}
    assert "SL-NO-DRIVER" in rules and "SL-NO-RULEID" in rules


def test_absent_unmeasured(tmp_path):
    res = lint(str(tmp_path / "nope.sarif"))
    assert res["status"] == "not_present"
    p = tmp_path / "bad.sarif"
    p.write_text("{not json", encoding="utf-8")
    assert lint(str(p))["status"] == "unmeasured"


def test_report_written(tmp_path):
    bad = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s", "rules": []}},
                                         "results": [{"ruleId": "X", "level": "error",
                                                      "physicalLocation": {"artifactLocation": {"uri": "a"}}}]}]}
    res = lint(_log(tmp_path, bad))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "AC-1561" in md and "운영자" in md
    assert json.load(open(arts[1], encoding="utf-8"))["finding_count"] >= 1


def test_cli_sarif_lint(tmp_path):
    from bts_sbom_app.cli import main
    p = _log(tmp_path, GOOD)
    rc = main(["sarif-lint", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "sarif_lint.json")
