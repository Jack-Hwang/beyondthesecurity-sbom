"""The VEX consumer (AC-1442): an external OpenVEX claim changes a finding's state only when
BOTH the advisory id and a listed product identifier match; every other claim is counted and
named as unapplied.
AC: BSA-AC-1442.
"""
from __future__ import annotations

import json
import os

import pytest

from bts_sbom_app.vex_consumer import apply, load, render_md, write_report

PURL = "pkg:pypi/requests@2.31.0"


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
                            "license": "Apache-2.0", "purl": PURL},
                           {"name": "flask", "version": "3.0.0", "ecosystem": "pypi", "license": "BSD-3-Clause"}],
            "vulns": [{"id": "CVE-2024-35195", "package": "requests", "ecosystem": "pypi", "severity": "MEDIUM",
                       "fixed_version": "2.32.0", "purl": PURL},
                      {"id": "CVE-2023-32681", "package": "requests", "ecosystem": "pypi", "severity": "HIGH",
                       "purl": PURL}]}


def _doc(*statements):
    return {"@context": "https://openvex.dev/ns/v0.2.0", "author": "vendor",
            "statements": list(statements)}


def _st(vid, status, products, justification="", reason=""):
    st = {"vulnerability": {"name": vid}, "products": [{"@id": p} for p in products], "status": status}
    if justification:
        st["justification"] = justification
    if reason:
        st["impact_statement"] = reason
    return st


def test_matching_claim_is_applied():
    doc = _doc(_st("CVE-2024-35195", "fixed", [PURL]))
    res = apply(_rec(), doc)
    assert res["counts"]["applied"] == 1
    row = next(r for r in res["rows"] if r["id"] == "CVE-2024-35195")
    assert row["applied"] is True and row["vex_status"] == "fixed"


def test_claim_about_an_absent_advisory_is_counted_not_applied():
    doc = _doc(_st("CVE-2099-99999", "affected", [PURL]))
    res = apply(_rec(), doc)
    assert res["counts"]["not_in_record"] == 1
    assert all(r["reason"] == "no_vex_statement" for r in res["rows"])


def test_product_mismatch_stays_unapplied():
    doc = _doc(_st("CVE-2024-35195", "not_affected", ["pkg:npm/other@1.0.0"],
                   "vulnerable_code_not_in_execute_path"))
    res = apply(_rec(), doc)
    assert res["counts"]["product_mismatch"] == 1
    assert all(r["applied"] is False for r in res["rows"])


def test_not_affected_without_justification_is_refused():
    doc = _doc(_st("CVE-2024-35195", "not_affected", [PURL]))          # no justification, no reason
    res = apply(_rec(), doc)
    assert res["counts"]["missing_justification"] == 1
    doc2 = _doc(_st("CVE-2024-35195", "not_affected", [PURL], "vulnerable_code_not_in_execute_path",
                    "confirmed unreachable by static review of the call graph"))
    res2 = apply(_rec(), doc2)
    assert res2["counts"]["applied"] == 1 and res2["rows"][0]["justification"].startswith("vulnerable_code")


def test_findings_without_statements_keep_their_measured_state():
    doc = _doc(_st("CVE-2024-35195", "fixed", [PURL]))
    res = apply(_rec(), doc)
    row = next(r for r in res["rows"] if r["id"] == "CVE-2023-32681")
    assert row["applied"] is False and row["reason"] == "no_vex_statement"
    assert res["counts"]["no_vex_statement"] == 1


def test_foreign_document_is_refused():
    with pytest.raises(ValueError):
        load({"@context": "https://cyclonedx.org/schema/bom-1.5", "statements": []})


def test_report_written(tmp_path):
    doc = _doc(_st("CVE-2024-35195", "not_affected", [PURL], "vulnerable_code_not_in_execute_path",
                   "confirmed unreachable by static review of the call graph"))
    res = apply(_rec(), doc)
    arts = write_report(res, str(tmp_path / "out"))
    assert os.path.isfile(arts[0]) and os.path.isfile(arts[1])
    md = open(arts[0], encoding="utf-8").read()
    assert "둘 다" in md and "적용되지 않은 주장" in md
    data = json.load(open(arts[1], encoding="utf-8"))
    assert data["counts"]["applied"] == 1


def test_cli_vex_apply(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    vex = tmp_path / "vex.json"
    vex.write_text(json.dumps(_doc(_st("CVE-2024-35195", "fixed", [PURL]))), encoding="utf-8")
    rc = main(["vex-apply", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--vex", str(vex), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "vex_applied.md")
