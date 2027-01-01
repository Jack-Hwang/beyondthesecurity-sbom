"""Round 75: the claim-driven remediation retest (Snyk Remediation Agent verification +
PR-Test convergence, clean-room, per the owner's fix-loop directive) - BEFORE/AFTER
records and fix CLAIMS classified fixed / still_vulnerable / no_evidence with regression
(new exposure the upgrade introduced) detection and an all_fixed-only-when-every-claim-
is-fixed-and-no-regression verdict; distinct from diff's threshold alerts and fixpr's
PR manuscript.
AC: BSA-AC-1594.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.fix_verify import load_claims, load_record, render_md, run, verify, write_report


def _rec(p, vulns):
    p.write_text(json.dumps({"name": "proj", "vulns": vulns}), encoding="utf-8")
    return str(p)


BEFORE_VULNS = [
    {"id": "GHSA-1", "aliases": ["CVE-2026-1111"], "package": "lodash", "version": "4.17.20"},
    {"id": "GHSA-2", "package": "requests", "version": "2.25.0"},
    {"id": "GHSA-3", "package": "old-lib", "version": "1.0.0"},
]
AFTER_FIXED = [
    {"id": "GHSA-2", "package": "requests", "version": "2.25.0"},          # untouched
]
AFTER_STILL = [
    {"id": "GHSA-1", "aliases": ["CVE-2026-1111"], "package": "lodash", "version": "4.17.20"},
]
AFTER_REGRESSION = [
    {"id": "GHSA-2", "package": "requests", "version": "2.25.0"},
    {"id": "GHSA-9", "aliases": ["CVE-2026-9999"], "package": "new-dep", "version": "2.0.0"},
]


def test_fixed_claim(tmp_path):
    res = verify({"vulns": BEFORE_VULNS}, {"vulns": AFTER_FIXED},
                 [{"id": "GHSA-1", "package": "lodash", "to_version": "4.17.21"}])
    assert res["counts"]["fixed"] == 1 and res["per_claim"][0]["class"] == "fixed"
    assert res["verdict"] == "all_fixed" and res["regression_count"] == 0


def test_still_vulnerable_names_version(tmp_path):
    res = verify({"vulns": BEFORE_VULNS}, {"vulns": AFTER_STILL}, [{"id": "GHSA-1"}])
    row = res["per_claim"][0]
    assert row["class"] == "still_vulnerable"
    assert "lodash" in row["detail"] and "4.17.20" in row["detail"]
    assert res["verdict"] == "failed"


def test_no_evidence_honest(tmp_path):
    res = verify({"vulns": BEFORE_VULNS}, {"vulns": []}, [{"id": "GHSA-42"}])
    assert res["per_claim"][0]["class"] == "no_evidence"
    assert res["counts"]["no_evidence"] == 1
    # a claim with no evidence must NOT count as all_fixed even though nothing regressed
    assert res["verdict"] == "partial"


def test_regression_detected_and_aliases_deduped(tmp_path):
    res = verify({"vulns": BEFORE_VULNS}, {"vulns": AFTER_REGRESSION},
                 [{"id": "GHSA-1"}])
    assert res["regression_count"] == 1
    assert res["regressions"][0]["id"] == "GHSA-9"
    assert res["verdict"] == "failed"


def test_claim_via_alias(tmp_path):
    res = verify({"vulns": BEFORE_VULNS}, {"vulns": []}, [{"id": "CVE-2026-1111"}])
    assert res["counts"]["fixed"] == 1 and res["verdict"] == "all_fixed"


def test_claims_shorthand(tmp_path):
    p = tmp_path / "claims.json"
    p.write_text(json.dumps({"fixes": ["GHSA-1", "GHSA-2"]}), encoding="utf-8")
    claims = load_claims(str(p))
    assert claims == [{"id": "GHSA-1"}, {"id": "GHSA-2"}]


def test_run_and_files(tmp_path):
    b = _rec(tmp_path / "before.json", BEFORE_VULNS)
    a = _rec(tmp_path / "after.json", AFTER_FIXED)
    c = tmp_path / "claims.json"
    c.write_text(json.dumps([{"id": "GHSA-1"}]), encoding="utf-8")
    res = run(b, a, str(c))
    assert res["verdict"] == "all_fixed"
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "운영자" in md and "fixpr" in md
    assert json.load(open(arts[1], encoding="utf-8"))["verdict"] == "all_fixed"
    assert "# 수정 검증" in render_md(res)


def test_absent_unmeasured(tmp_path):
    res = run(str(tmp_path / "no1.json"), str(tmp_path / "no2.json"), str(tmp_path / "no3.json"))
    assert res["status"] == "unmeasured" and "BEFORE" in res["reason"]
    b = _rec(tmp_path / "b.json", BEFORE_VULNS)
    res2 = run(b, str(tmp_path / "no2.json"), str(tmp_path / "no3.json"))
    assert "AFTER" in res2["reason"]
    a = _rec(tmp_path / "a.json", [])
    res3 = run(b, a, str(tmp_path / "no3.json"))
    assert "claims" in res3["reason"]
    # an empty list of claims is a valid no_claims verdict, not an error
    c = tmp_path / "c.json"
    c.write_text("[]", encoding="utf-8")
    res4 = run(b, a, str(c))
    assert res4["verdict"] == "no_claims"


def test_cli_fix_verify(tmp_path):
    from bts_sbom_app.cli import main
    b = _rec(tmp_path / "before.json", BEFORE_VULNS)
    a = _rec(tmp_path / "after.json", AFTER_FIXED)
    c = tmp_path / "claims.json"
    c.write_text(json.dumps({"fixes": ["GHSA-1"]}), encoding="utf-8")
    rc = main(["fix-verify", "--before", b, "--after", a, "--claims", str(c),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "fix_verify.json")
