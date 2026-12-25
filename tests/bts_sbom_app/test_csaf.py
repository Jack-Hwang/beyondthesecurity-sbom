"""CSAF 2.0 VEX export (csaf.py) - fail-closed triage decisions rendered as CSAF instead of OpenVEX."""
from __future__ import annotations

import datetime

import pytest

from bts_sbom_app import csaf, triage


def vuln(vid="CVE-2020-1111", package="requests", version="2.19.0", severity="CRITICAL", purl=None, aliases=None):
    return {"id": vid, "package": package, "version": version, "severity": severity,
            "purl": purl or ("pkg:pypi/%s@%s" % (package, version)), "aliases": aliases or [], "fixed_version": "2.20.0"}


def test_build_document_default_affected_has_required_csaf_fields():
    """AC: BSA-AC-1383 - an undecided finding renders as CSAF known_affected; document/publisher/tracking
    carry every field validate() requires, and the product_tree names the affected product."""
    doc = csaf.build_document("demo", [vuln()])
    assert doc["document"]["csaf_version"] == "2.0" and doc["document"]["category"] == "csaf_vex"
    tr = doc["document"]["tracking"]
    for k in ("id", "status", "version", "initial_release_date", "current_release_date", "revision_history"):
        assert tr.get(k)
    v = doc["vulnerabilities"][0]
    assert v["cve"] == "CVE-2020-1111"
    assert v["product_status"]["known_affected"] == ["pkg:pypi/requests@2.19.0"]
    assert {p["product_id"] for p in doc["product_tree"]["full_product_names"]} == {"pkg:pypi/requests@2.19.0"}
    csaf.validate(doc)      # must not raise - build_document() already validated it, this re-checks the contract


def test_not_affected_needs_justification_and_reason_fail_closed():
    """AC: BSA-AC-1383 - a false-positive decision becomes known_not_affected WITH a matching flags[]
    justification only when it has a valid justification token and a reason >= triage.MIN_REASON chars;
    an under-qualified decision leaves the finding known_affected with the rejection recorded in notes."""
    good_store = {"CVE-2020-1111": {"status": "false-positive", "justification": "vulnerable_code_not_present",
                                     "note": "confirmed via binary analysis: the function is never linked in"}}
    doc = csaf.build_document("demo", [vuln()], triage=good_store)
    v = doc["vulnerabilities"][0]
    assert v["product_status"] == {"known_not_affected": ["pkg:pypi/requests@2.19.0"]}
    assert v["flags"] == [{"label": "vulnerable_code_not_present", "product_ids": ["pkg:pypi/requests@2.19.0"]}]

    weak_store = {"CVE-2020-1111": {"status": "false-positive", "justification": "vulnerable_code_not_present", "note": "nah"}}
    doc2 = csaf.build_document("demo", [vuln()], triage=weak_store)
    v2 = doc2["vulnerabilities"][0]
    assert v2["product_status"] == {"known_affected": ["pkg:pypi/requests@2.19.0"]}
    assert "flags" not in v2
    assert any("false-positive needs a VEX justification" in n["text"] for n in v2.get("notes") or [])


def test_risk_acceptance_stays_known_affected_with_a_note():
    """AC: BSA-AC-1383 - an 'accepted' decision never becomes known_not_affected (CSAF/VEX has no accepted-
    risk status); it stays known_affected and the acceptance (who, until when) is recorded in notes."""
    store = {"CVE-2020-1111": {"status": "accepted", "by": "security-team", "expires": "2027-01-01",
                                "note": "mitigated by the network ACL in front of this service"}}
    doc = csaf.build_document("demo", [vuln()], triage=store, today=datetime.date(2026, 1, 1))
    v = doc["vulnerabilities"][0]
    assert v["product_status"] == {"known_affected": ["pkg:pypi/requests@2.19.0"]}
    note_text = " ".join(n["text"] for n in v["notes"])
    assert "security-team" in note_text and "2027-01-01" in note_text


def test_fixed_ids_and_aliases_render_correctly():
    """AC: BSA-AC-1383 - an id in fixed_ids renders as CSAF 'fixed' (never known_affected), and OSV/GHSA
    aliases of the primary id appear as extra ids[] entries alongside the cve field."""
    doc = csaf.build_document("demo", [vuln(aliases=["GHSA-aaaa-bbbb-cccc"])], fixed_ids=["CVE-2020-1111"])
    v = doc["vulnerabilities"][0]
    assert v["product_status"] == {"fixed": ["pkg:pypi/requests@2.19.0"]}
    assert v.get("ids") == [{"system_name": "Other", "text": "GHSA-aaaa-bbbb-cccc"}]


def test_validate_rejects_unflagged_not_affected_and_dangling_refs():
    """AC: BSA-AC-1384 - validate() fail-closed: a known_not_affected product without a matching flags[]
    entry is rejected, an invalid flag label is rejected, and a product_status id absent from product_tree
    is rejected - a hand-built malformed document is never accepted silently."""
    base = {"document": {"category": "csaf_vex", "csaf_version": "2.0", "title": "t",
                        "publisher": {"category": "vendor", "name": "n", "namespace": "https://n.invalid"},
                        "tracking": {"id": "x", "status": "final", "version": "1", "initial_release_date": "t",
                                    "current_release_date": "t", "revision_history": [{"number": "1", "date": "t", "summary": "s"}]}},
            "product_tree": {"full_product_names": [{"product_id": "pkg:pypi/a@1", "name": "a"}]}}

    missing_flag = dict(base, vulnerabilities=[{"cve": "CVE-2021-0001", "product_status": {"known_not_affected": ["pkg:pypi/a@1"]}}])
    with pytest.raises(csaf.CsafError, match="no matching flags"):
        csaf.validate(missing_flag)

    bad_label = dict(base, vulnerabilities=[{"cve": "CVE-2021-0001", "product_status": {"known_not_affected": ["pkg:pypi/a@1"]},
                                             "flags": [{"label": "not_a_real_label", "product_ids": ["pkg:pypi/a@1"]}]}])
    with pytest.raises(csaf.CsafError, match="is not one of"):
        csaf.validate(bad_label)

    dangling = dict(base, vulnerabilities=[{"cve": "CVE-2021-0001", "product_status": {"known_affected": ["pkg:pypi/unknown@9"]}}])
    with pytest.raises(csaf.CsafError, match="unknown product_id"):
        csaf.validate(dangling)

    no_id = dict(base, vulnerabilities=[{"product_status": {"known_affected": ["pkg:pypi/a@1"]}}])
    with pytest.raises(csaf.CsafError, match="cve or ids"):
        csaf.validate(no_id)
