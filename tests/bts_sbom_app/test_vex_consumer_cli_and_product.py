"""vex_consumer.py (AC-1442, AC-1467): the not_affected justification+reason gate must hold on every path
that can flip a finding - not just a direct unit call to apply(). Covers the CLI entry point
(bts_sbom_app.cli.main -> cli_ext.run -> vex_consumer.apply) and the interaction between product matching
and the justification gate (a statement for the right id but the WRONG product must never let a later,
justification-invalid statement for the id slip through some other way; the right-product statement with an
invalid justification must itself stay unapplied).
AC: BSA-AC-1442, BSA-AC-1467.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.vex_consumer import apply

PURL = "pkg:pypi/requests@2.31.0"
KEV_CVE = "CVE-2021-44228"


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "purl": PURL}],
            "vulns": [{"id": KEV_CVE, "package": "requests", "ecosystem": "pypi", "severity": "CRITICAL", "purl": PURL}]}


def _doc(*statements):
    return {"@context": "https://openvex.dev/ns/v0.2.0", "author": "vendor", "statements": list(statements)}


def _st(vid, status, products, justification=None, impact_statement=None):
    st = {"vulnerability": {"name": vid}, "products": [{"@id": p} for p in products], "status": status}
    if justification is not None:
        st["justification"] = justification
    if impact_statement is not None:
        st["impact_statement"] = impact_statement
    return st


# ------------------------------------------------------------------------------------------------ CLI path (the "any CLI/API path" half of the ask)
def test_cli_vex_apply_refuses_a_forged_justification_end_to_end(tmp_path):
    """The CLI entry point (bts_sbom_app.cli.main -> cli_ext.run -> vex_consumer.apply) must enforce the
    same justification+reason gate as a direct unit call - nothing special-cased along that path."""
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    vex = tmp_path / "vex.json"
    vex.write_text(json.dumps(_doc(_st(KEV_CVE, "not_affected", [PURL], justification="x"))), encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = main(["vex-apply", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
              "--vex", str(vex), "--out", str(out_dir), "--json"])
    assert rc == 0
    data = json.loads((out_dir / "vex_applied.json").read_text(encoding="utf-8"))
    assert data["counts"]["applied"] == 0
    assert data["counts"]["missing_justification"] == 1
    row = data["rows"][0]
    assert row["applied"] is False and row["vex_status"] != ""      # the forged claim never flips the finding


def test_cli_vex_apply_applies_a_genuinely_valid_not_affected_claim(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    vex = tmp_path / "vex.json"
    vex.write_text(json.dumps(_doc(_st(KEV_CVE, "not_affected", [PURL],
                                       justification="vulnerable_code_not_in_execute_path",
                                       impact_statement="confirmed unreachable by manual code review"))),
                   encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = main(["vex-apply", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
              "--vex", str(vex), "--out", str(out_dir), "--json"])
    assert rc == 0
    data = json.loads((out_dir / "vex_applied.json").read_text(encoding="utf-8"))
    assert data["counts"]["applied"] == 1


# ------------------------------------------------------------------------------------------------ product matching + justification interaction
def test_wrong_product_statement_cannot_smuggle_a_forged_justification_past_a_right_product_one():
    """Two statements name the same advisory id: the first lists an unrelated product (must be skipped as
    product_mismatch), the second lists the RIGHT product but a forged one-character justification - the
    final result must still be unapplied (missing_justification), never accepted just because a product
    matched on some other, earlier statement."""
    doc = _doc(
        _st(KEV_CVE, "not_affected", ["pkg:npm/unrelated@1.0.0"], justification="vulnerable_code_not_present",
           impact_statement="this would be valid if the product matched, but it does not"),
        _st(KEV_CVE, "not_affected", [PURL], justification="x"),
    )
    res = apply(_rec(), doc)
    assert res["counts"]["applied"] == 0
    row = res["rows"][0]
    assert row["applied"] is False
    assert row["reason"] in ("missing_justification", "product_mismatch")


def test_right_product_but_invalid_justification_then_a_later_valid_statement_is_applied():
    """The gate must keep scanning past a right-product/invalid-justification statement to a LATER valid
    one for the same id - it must not give up or wrongly cache the first (failing) outcome."""
    doc = _doc(
        _st(KEV_CVE, "not_affected", [PURL], justification="x"),
        _st(KEV_CVE, "not_affected", [PURL], justification="component_not_present",
           impact_statement="the component is excluded from this build's dependency set entirely"),
    )
    res = apply(_rec(), doc)
    assert res["counts"]["applied"] == 1
    row = res["rows"][0]
    assert row["applied"] is True and row["justification"] == "component_not_present"
