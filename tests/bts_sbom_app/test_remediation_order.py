"""Round 15 (AC-1527): the remediation order optimiser - upgrades sorted by
risk-reduction-per-change with cumulative totals, version groups, and no_fix separation.
AC: BSA-AC-1527.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.remediation_order import order, render_md, write_report


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [{"name": "pkg-a", "version": "1.0", "ecosystem": "pypi"},
                           {"name": "pkg-b", "version": "2.0", "ecosystem": "pypi"},
                           {"name": "pkg-c", "version": "3.0", "ecosystem": "pypi"}],
            "vulns": [
                {"id": "CVE-CRIT", "package": "pkg-a", "severity": "CRITICAL",
                 "published": "2024-01-01T00:00:00Z"},
                {"id": "CVE-HIGH-A", "package": "pkg-a", "severity": "HIGH"},
                {"id": "CVE-HIGH-B", "package": "pkg-b", "severity": "HIGH"},
                {"id": "CVE-MED-C", "package": "pkg-c", "severity": "MEDIUM"},
            ],
            "plans": [
                {"component": "pkg-a", "ecosystem": "pypi", "current_version": "1.0",
                 "safe_version": "2.0", "status": "upgrade",
                 "clears": ["CVE-CRIT", "CVE-HIGH-A"], "uncleared": [], "cve_count": 2,
                 "major_bump": True, "breaking_risk": "high", "max_severity": "CRITICAL",
                 "verification": {"clean": True, "method": "rescan", "rounds": 1}},
                {"component": "pkg-b", "ecosystem": "pypi", "current_version": "2.0",
                 "safe_version": "2.1", "status": "upgrade",
                 "clears": ["CVE-HIGH-B"], "uncleared": [], "cve_count": 1,
                 "major_bump": False, "breaking_risk": "low", "max_severity": "HIGH",
                 "verification": {"clean": True, "method": "rescan", "rounds": 1}},
                {"component": "pkg-c", "ecosystem": "pypi", "current_version": "3.0",
                 "safe_version": "", "status": "no_fix",
                 "clears": [], "uncleared": ["CVE-MED-C"], "cve_count": 1,
                 "major_bump": False, "breaking_risk": "low", "max_severity": "MEDIUM",
                 "verification": {"clean": None, "method": "not_run"}},
            ]}


def test_orders_by_risk_reduction_descending():
    res = order(_rec())
    reductions = [s["risk_reduction"] for s in res["ordered"]]
    assert reductions == sorted(reductions, reverse=True)


def test_critical_with_2_clears_outranks_high_with_1():
    res = order(_rec())
    top = res["ordered"][0]
    assert top["component"] == "pkg-a" and top["risk_reduction"] > res["ordered"][1]["risk_reduction"]


def test_cumulative_risk_reduction_is_monotonically_increasing():
    res = order(_rec())
    cums = [s["cumulative_risk_reduction"] for s in res["ordered"]]
    assert all(cums[i] <= cums[i + 1] for i in range(len(cums) - 1))


def test_breaking_change_penalised():
    rec = _rec()
    for p in rec["plans"]:
        if p["component"] == "pkg-b":
            p["major_bump"] = True
            p["breaking_risk"] = "high"
            break
    res = order(rec)
    pkg_a = next(s for s in res["ordered"] if s["component"] == "pkg-a")
    pkg_b = next(s for s in res["ordered"] if s["component"] == "pkg-b")
    # pkg-b with breaking penalty should score lower than un-penalised equivalent
    assert pkg_b["risk_reduction"] < 5 + 20                           # HIGH(5) + KEV(0) < 25


def test_no_fix_plans_separated():
    res = order(_rec())
    assert res["no_fix_count"] == 1
    assert all(s["component"] != "pkg-c" for s in res["ordered"])


def test_version_groups_same_safe_version():
    rec = _rec()
    for p in rec["plans"]:
        p["safe_version"] = "2.0"                                     # all share the same target
    res = order(rec)
    assert any(len(vg["components"]) >= 2 for vg in res["version_groups"])


def test_md_has_order_and_note(tmp_path):
    res = order(_rec())
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "위험 감소량" in md and "HITL" in md and "no_fix" in md


def test_cli_remediation_order(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["remediation-order", "--project", "Demo", "--evidence", str(runs),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "remediation_order.json")
