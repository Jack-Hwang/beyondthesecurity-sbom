"""The VEX consumer's not_affected gate (bts_sbom_app/vex_consumer.py): a claim must carry 1 of the 5
OpenVEX justifications AND a reason of at least 10 characters - an arbitrary non-empty string is refused
even on a KEV finding, and an unapplied statement is counted and named with why.
AC: BSA-AC-1467.
"""
from __future__ import annotations

from bts_sbom_app.vex_consumer import apply, not_affected_ok

PURL = "pkg:pypi/requests@2.31.0"
KEV_CVE = "CVE-2021-44228"                 # standing in for "a KEV finding" - no special-casing allowed


def _rec(vid=KEV_CVE):
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "purl": PURL}],
            "vulns": [{"id": vid, "package": "requests", "ecosystem": "pypi", "severity": "CRITICAL", "purl": PURL}]}


def _doc(*statements):
    return {"@context": "https://openvex.dev/ns/v0.2.0", "author": "vendor", "statements": list(statements)}


def _st(vid, justification=None, impact_statement=None, status_notes=None, products=(PURL,)):
    st = {"vulnerability": {"name": vid}, "products": [{"@id": p} for p in products], "status": "not_affected"}
    if justification is not None:
        st["justification"] = justification
    if impact_statement is not None:
        st["impact_statement"] = impact_statement
    if status_notes is not None:
        st["status_notes"] = status_notes
    return st


# ------------------------------------------------------------------------------------------------ not_affected_ok() directly
def test_an_arbitrary_non_empty_justification_is_rejected():
    """The measured defect: the old code accepted ANY non-empty string (e.g. "x") as a justification."""
    assert not_affected_ok({"justification": "x", "impact_statement": "this is a long enough reason"}) is False


def test_a_valid_justification_with_no_reason_is_rejected():
    assert not_affected_ok({"justification": "vulnerable_code_not_present", "impact_statement": ""}) is False
    assert not_affected_ok({"justification": "vulnerable_code_not_present"}) is False


def test_a_too_short_reason_is_rejected():
    assert not_affected_ok({"justification": "vulnerable_code_not_present", "impact_statement": "too short"}) is False  # 9 chars


def test_all_5_openvex_justifications_are_accepted_with_a_long_enough_reason():
    reason = "confirmed unreachable by manual code review"
    for j in ("component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
             "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"):
        assert not_affected_ok({"justification": j, "impact_statement": reason}) is True, j


def test_status_notes_works_as_the_fallback_reason_field():
    assert not_affected_ok({"justification": "component_not_present",
                            "status_notes": "the component is never bundled in this build"}) is True


# ------------------------------------------------------------------------------------------------ apply(): end to end, including the KEV case
def test_kev_finding_with_a_forged_justification_stays_unapplied():
    """AC-1467: 'a KEV finding gets no free pass' - a one-character justification must not close it."""
    doc = _doc(_st(KEV_CVE, justification="x", impact_statement="irrelevant but long enough text"))
    res = apply(_rec(), doc)
    assert res["counts"]["missing_justification"] == 1
    assert res["counts"]["applied"] == 0
    row = res["rows"][0]
    assert row["applied"] is False and row["reason"] == "missing_justification"


def test_kev_finding_with_a_valid_justification_but_no_reason_stays_unapplied():
    doc = _doc(_st(KEV_CVE, justification="vulnerable_code_not_in_execute_path"))       # no impact_statement/status_notes
    res = apply(_rec(), doc)
    assert res["counts"]["missing_justification"] == 1
    assert res["counts"]["applied"] == 0


def test_kev_finding_with_a_valid_justification_and_a_real_reason_is_applied():
    doc = _doc(_st(KEV_CVE, justification="vulnerable_code_not_in_execute_path",
                   impact_statement="the vulnerable JNDI lookup path is compiled out of this build"))
    res = apply(_rec(), doc)
    assert res["counts"]["applied"] == 1
    assert res["counts"]["missing_justification"] == 0
    row = next(r for r in res["rows"] if r["id"] == KEV_CVE)
    assert row["applied"] is True
    assert row["not_affected_reason"] == "the vulnerable JNDI lookup path is compiled out of this build"


def test_unapplied_statements_are_counted_and_the_reason_is_named_in_the_report():
    from bts_sbom_app.vex_consumer import render_md
    doc = _doc(_st(KEV_CVE, justification="x"))
    res = apply(_rec(), doc)
    md = render_md(res)
    assert str(res["counts"]["missing_justification"]) in md
    assert "근거 요건 미충족" in md
