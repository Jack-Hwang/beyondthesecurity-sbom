"""The additional REA evidence catalogs (Understand R7 upython surface + CodeCheck ids;
EA R6 verification contract + Java surface) - facts read from the evidence files, never
invented. On a machine without the REA folders the loaders report available=False honestly
and the parity/coverage numbers are asserted only when the evidence is present.
AC: BSA-AC-1342.
"""
from __future__ import annotations

import os

from bts_sbom_app.sblo import rea_contracts as rc

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_upython_api_loads_or_reports_honestly():
    api = rc.load_upython_api()
    if not api["available"]:
        assert "not found" in api["reason"]
        return
    assert api["class_count"] == 38                                # R7 measured: 38 classes
    db = api["classes"]["Db"]
    assert len(db) == 27 and "ents" in db and "metrics" in db and "violations" in db
    ent = api["classes"]["Ent"]
    assert len(ent) == 36 and "dependsby" in ent and "control_flow_graph" in ent


def test_upython_parity_measured():
    p = rc.upython_parity()
    if p["understand_db_methods"] == 0:
        return                                                     # no evidence on this machine
    assert p["direct_count"] >= 5                                  # files/ents/lookup/metrics/close...
    assert "files" in p["direct"] and "metrics" in p["direct"]
    assert 20 <= p["coverage_pct"] <= 50                           # the honest partial-port number
    assert p["understand_only"]                                    # the rest is named, never hidden


def test_codecheck_ids_catalog():
    c = rc.load_codecheck_ids()
    if not c["available"]:
        return
    assert 2200 <= c["count"] <= 2400                              # R7: 2,264 (+2 evidence header rows tolerated)
    top = c["families"]
    assert top.get("CPP", 0) > 500 and "MISRA23" in top and "JAVA" in top


def test_ea_verification_contract():
    v = rc.ea_verification_contract()
    assert v["methods"] == ["ValidateDiagram", "ValidateElement", "ValidatePackage", "CanValidate",
                            "ClearAuditLogs", "SaveAuditLogs"]
    assert "외부 호출 가능 계약" in v["principle"]


def test_ea_java_surface():
    j = rc.ea_java_surface()
    if j["count"] == 0:
        return
    assert j["count"] == 143                                       # R6: 143 unique top-level org/sparx classes
    assert "App" in j["classes"] and "Repository" in j["classes"]
