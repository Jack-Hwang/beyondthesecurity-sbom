"""Round 22: the triage coverage report (Dependency-Track convergence, clean-room) -
4 measured classes from triage states, coverage = closed/total, unmeasured without a
findings list, genuine 0 with an empty list.
AC: BSA-AC-1537.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.triage_coverage import classify, report, write_report


def _rec(*vulns):
    return {"name": "demo", "vulns": list(vulns)}


def test_classify_maps_both_vocabularies():
    for s in ("not_affected", "FALSE_POSITIVE", "resolved", "resolved_with_pedigree", "fixed"):
        assert classify(s) == "closed", s
    assert classify("in_triage") == "in_triage"
    assert classify("under_investigation") == "in_triage"
    assert classify("exploitable") == "open"
    assert classify("affected") == "open"
    assert classify("expired") == "open"                 # expired reopens per VEX semantics
    assert classify("") == "untriaged"
    assert classify(None) == "untriaged"
    assert classify("weird-state") == "untriaged"        # unknown state is not a decision


def test_coverage_and_counts():
    rec = _rec({"id": "CVE-1", "severity": "HIGH", "state": "not_affected"},
               {"id": "CVE-2", "severity": "LOW", "state": "in_triage"},
               {"id": "CVE-3", "severity": "CRITICAL"},
               {"id": "CVE-4", "severity": "MEDIUM", "state": "expired"})
    res = report(rec)
    assert res["total"] == 4 and res["coverage_pct"] == 25.0
    assert res["counts"] == {"closed": 1, "in_triage": 1, "open": 1, "untriaged": 1}


def test_untriaged_high_critical_named_first():
    rec = _rec({"id": "CVE-low", "severity": "LOW"},
               {"id": "CVE-crit", "severity": "CRITICAL", "state": "not_affected"},
               {"id": "CVE-high", "severity": "HIGH", "state": "in_triage"})
    res = report(rec)
    ids = [r["id"] for r in res["untriaged_high"]]
    assert ids == ["CVE-high"]                           # crit is closed; high in_triage named
    assert res["untriaged_high"][0]["severity"] == "HIGH"


def test_expired_critical_is_open_work():
    res = report(_rec({"id": "CVE-x", "severity": "CRITICAL", "state": "expired"}))
    assert res["counts"]["open"] == 1 and res["open_work_count"] == 1
    assert res["untriaged_high"][0]["id"] == "CVE-x"


def test_no_vulns_key_is_unmeasured_never_100(tmp_path):
    res = report({"name": "empty-record"})
    assert res["status"] == "unmeasured"
    md = write_report(res, str(tmp_path / "out"))
    assert "측정 불가" in open(md[0], encoding="utf-8").read()


def _out():
    import tempfile
    return tempfile.mkdtemp(prefix="tc_out")


def test_empty_vulns_is_genuine_zero():
    res = report(_rec())
    assert res["status"] == "measured" and res["total"] == 0 and res["coverage_pct"] == 0.0
    assert res["untriaged_high"] == []
    md = write_report(res, _out())
    assert "미해결 HIGH/CRITICAL 없음" in open(md[0], encoding="utf-8").read()


def test_non_dict_rows_ignored():
    res = report(_rec("junk", {"id": "CVE-1", "severity": "HIGH"}))
    assert res["total"] == 1


def test_report_json_written():
    res = report(_rec({"id": "CVE-1", "severity": "HIGH", "state": "fixed"}))
    arts = write_report(res, _out())
    data = json.load(open(arts[1], encoding="utf-8"))
    assert data["coverage_pct"] == 100.0 and data["counts"]["closed"] == 1
    assert "사람의 결정" in open(arts[0], encoding="utf-8").read()


def test_cli_triage_coverage(tmp_path):
    from bts_sbom_app.cli import main
    recfile = tmp_path / "rec.json"
    recfile.write_text(json.dumps(_rec({"id": "CVE-1", "severity": "HIGH"})), encoding="utf-8")
    rc = main(["triage-coverage", "--file", str(recfile), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "triage_coverage.json")
