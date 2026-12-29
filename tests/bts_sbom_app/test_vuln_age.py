"""Round 13 (AC-1524): the vulnerability age and remediation-debt report - OSV published
dates bucketed into fresh/aging/stale/ancient, crossed with KEV and fix availability,
undated findings never guessed, detection age not fabricated.
AC: BSA-AC-1524.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.vuln_age import report, render_md, write_report


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
                            "license": "Apache-2.0"}],
            "vulns": [
                {"id": "CVE-OLD", "package": "requests", "ecosystem": "pypi", "severity": "HIGH",
                 "published": "2018-01-15T00:00:00Z", "fixed_version": ""},
                {"id": "CVE-NEW", "package": "requests", "ecosystem": "pypi", "severity": "MEDIUM",
                 "published": "2026-12-01T00:00:00Z", "fixed_version": "2.32.0"},
                {"id": "CVE-NODATE", "package": "requests", "ecosystem": "pypi", "severity": "LOW"},
            ]}


def test_buckets_fresh_aging_stale_ancient():
    res = report(_rec())
    b = res["buckets"]
    assert b.get("ancient(>3y)", 0) >= 1                              # 2018 → ancient
    assert b.get("fresh(<90d)", 0) >= 1                               # 2026-12 → fresh
    assert b.get("undated", 0) == 1                                   # CVE-NODATE has no published


def test_debt_score_is_severity_weighted_sum():
    res = report(_rec())
    assert res["debt_score"] > 0
    assert res["kev_open"] == 0                                       # no kev field in fixture


def test_kev_boost_reflected():
    rec = _rec()
    rec["vulns"][0]["kev"] = True
    res_with = report(rec)
    res_without = report(_rec())
    assert res_with["debt_score"] > res_without["debt_score"]
    assert res_with["kev_open"] == 1


def test_undated_never_guessed():
    res = report(_rec())
    nodate = next(r for r in res["rows"] if r["id"] == "CVE-NODATE")
    assert nodate["bucket"] == "undated" and nodate["age_days"] == -1


def test_report_md_has_honesty_note(tmp_path):
    res = report(_rec())
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "최초 공개일" in md and "탐지일이 아니다" in md
    assert "undated" in md or "미측정" in md


def test_unfixed_critical_high_counted(tmp_path):
    rec = _rec()
    rec["vulns"][0]["fixed_version"] = ""                             # make it unfixed
    res = report(rec)
    assert res["unfixed_critical_high"] >= 1


def test_cli_vuln_age(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["vuln-age", "--project", "Demo", "--evidence", str(runs),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "vuln_age.json")
