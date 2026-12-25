"""The EA R6 re-observation gate - staged tests (2026-12-20).

Stage A: the model store's tables against the R6-measured 94 base names (282 = 94 x 3 with
the replication pairs) - our core 10 complete, the operational rest honestly reported missing.
Stage B: the UMLProfile grammar validator - our authored profiles PASS, EA's own 33 shipped
profiles all PASS (the validator learned TaggedValues-optional from real EA output), and a
broken fixture fails with the named checks. Stage C: the 3-language contract catalog - the
numbers the automation contract document cites must match the catalog (doc/data drift is a
defect), and the R6 caller-verification finding is recorded. Stage D: the E2E flow - build a
model, snapshot, modify, diff, then verify the store against the ground truth.
AC: BSA-AC-1341.
"""
from __future__ import annotations

import json
import os
import re

import pytest

from bts_sbom_app.sblo import ea_rea6
from bts_sbom_app.sblo.model_db import ModelDb

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _build_model(path):
    db = ModelDb(path)
    pkg = db.add_package("Demo")
    a = db.add_object("Scanner", "Component", package_id=pkg)
    b = db.add_object("Reporter", "Component", package_id=pkg)
    db.add_attribute(a, "count")
    db.add_operation(a, "scan")
    db.add_connector(a, b)
    d = db.add_diagram("Overview", "Class", package_id=pkg)
    db.place_in_diagram(d, a)
    db.place_in_diagram(d, b)
    return db, a, b


# ── Stage A: the model-table ground-truth gate ────────────────────────────────
def test_stage_a_model_tables_ground_truth(tmp_path):
    db, _a, _b = _build_model(str(tmp_path / "m.db"))
    db.close()
    r = ea_rea6.verify_model_tables(str(tmp_path / "m.db"))
    assert r["measured_total"] == 282 and r["base_total"] == 94   # the R6 formalization
    assert r["core_complete"] is True and len(r["core_covered"]) == 10
    assert 15 <= r["covered_pct"] <= 25                           # the honest partial: the core, not all 94
    assert r["missing"] and "t_authors" in r["missing"]           # the operational rest, never hidden
    assert any(name.startswith("sec_") for name in r["extra_ours"])   # our security family is ours, stated


def test_stage_a_replication_triplets_present(tmp_path):
    db, _a, _b = _build_model(str(tmp_path / "m.db"))
    db.add_connector(_a, _b, ctype="Realisation")
    db.close()
    r = ea_rea6.verify_model_tables(str(tmp_path / "m.db"))
    extra = set(r["extra_ours"])
    assert "t_object_original" in extra and "t_object_replica" in extra
    assert "t_connector_original" in extra and "t_connector_replica" in extra
    assert ea_rea6.EA_REPLICATION_SUFFIXES == ("", "_original", "_replica")


# ── Stage B: the UMLProfile grammar validator ─────────────────────────────────
def test_stage_b_our_profiles_pass(tmp_path):
    for prof in ("sbom_supplychain.xml", "sbom_security.xml", "sbom_incident.xml"):
        text = open(os.path.join(REPO, "profiles", prof), encoding="utf-8").read()
        v = ea_rea6.validate_umlprofile(text)
        assert v["ok"], "%s failed: %s" % (prof, v["failed"])
        assert v["tag_count"] > 0 and v["stereotypes"]


def test_stage_b_broken_profile_fails_named(tmp_path):
    bad = ('<UMLProfile profiletype="uml2"><Documentation id="X" name="Bad"/>'
           "<Content><Stereotypes></Stereotypes></Content></UMLProfile>")
    v = ea_rea6.validate_umlprofile(bad)
    assert v["ok"] is False
    assert "stereotypes" in v["failed"] and "applies_to" in v["failed"]


def test_stage_b_ea_33_catalog_loads_and_validates_all():
    cat = ea_rea6.catalog_profiles()
    assert cat["count"] == 33
    names = {p["name"] for p in cat["profiles"]}
    assert "UML::UseCase" in names and "Common" in names and "DatabaseEngineering::DataModeling" in names
    # every carved EA document passes the SAME grammar validator (33/33 measured)
    import glob
    carved = sorted(glob.glob(os.path.join("C:/firebaseprojects/REA", "scitools", "r6_evidence", "umlprofile_*.xml")))
    if not carved:
        pytest.skip("NOT MEASURED: the carved EA documents are not on this machine (the catalog asserts above ran)")
    passed = sum(1 for p in carved
        if os.path.isfile(p) and ea_rea6.validate_umlprofile(
            open(p, encoding="utf-8", errors="replace").read())["ok"])
    assert passed == 33


# ── Stage C: the 3-language contract catalog ──────────────────────────────────
def test_stage_c_contract_numbers_and_document_drift():
    r = ea_rea6.contract_report()
    assert r["typeinfo_total"] == 360 and r["members_total"] == 4784
    assert r["members_sum_check"] is True                          # 3,569 + 1,215 = 4,784
    assert r["typeinfo_sum_check"] is False                        # the source's own 43+210+106=359 - the
    assert "[U]" in r["breakdown_note"]                            # 1 unclassified kind stays honestly [U]
    assert r["java"]["match_pct"] == 92.3 and r["rot_caller_verification"] is False
    assert r["rot_moniker"] == "!Sparx.EA.App:{pid}"
    # the automation contract document must cite the SAME numbers (drift is a defect)
    doc = open(os.path.join(REPO, "automation", "CONTRACT.md"), encoding="utf-8").read()
    for cited in ("4,784", "360", "92.3", "!Sparx.EA.App:{pid}"):
        assert cited in doc, "CONTRACT.md lost the R6 citation: %s" % cited


def test_stage_c_pending_1722_recorded():
    pend = ea_rea6.EA_CONTRACT["pending_1722_automation"]
    assert "Element.PropertyTypeEx" in pend and "SecurityUser.HasPermission" in pend
    assert ea_rea6.EA_CONTRACT["release_rhythm_days"] == 142


# ── Stage D: the E2E flow ─────────────────────────────────────────────────────
def test_stage_d_build_snapshot_diff_verify(tmp_path):
    path = str(tmp_path / "e2e.db")
    db, a, b = _build_model(path)
    snap = db.snapshot_original()
    assert snap["snapshotted"] is True                             # the baseline taken (t_object/_connector -> _original)
    db.add_object("Auditor", "Component", package_id=1)            # the model evolves
    diff = db.diff_with_original()
    assert diff["added_count"] == 1 and diff["added"][0]["Name"] == "Auditor"   # the delta is measured, not guessed
    summary = db.model_summary()
    assert summary["objects"] >= 3
    db.close()
    r = ea_rea6.verify_model_tables(path)
    assert r["core_complete"] is True                              # the evolved store still carries the core
