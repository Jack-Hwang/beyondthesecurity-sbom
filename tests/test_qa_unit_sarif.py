"""QA unit-coverage pass: bts_sbom/_internal/sarif.py (SARIF 2.1.0 export for
MISRA findings and SCA/CVE findings).

The SARIF 2.1.0 schema is not vendored in this repo (confirmed: jsonschema is
installed but no schema file ships with it), so the normative structure is
encoded here by hand from the OASIS SARIF 2.1.0 spec's own mandatory shape:
  - top-level: "$schema", "version" == "2.1.0", "runs": [...]
  - each run: "tool"."driver"."name" (string), "results": [...]
  - each result: "ruleId" (string), "level" in {none,note,warning,error},
    "message"."text" (string), "locations": [...] each with either
    physicalLocation.artifactLocation.uri or logicalLocations.
A helper (_assert_sarif_shape) checks exactly this across every build_* entry
point so the structural contract is verified the same way for all of them.
"""
from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bts_sbom._internal import sarif  # noqa: E402

_VALID_LEVELS = {"none", "note", "warning", "error"}


def _assert_sarif_shape(doc):
    assert doc.get("version") == "2.1.0"
    assert "$schema" in doc and isinstance(doc["$schema"], str) and doc["$schema"]
    assert isinstance(doc.get("runs"), list)
    for run in doc["runs"]:
        driver = run["tool"]["driver"]
        assert isinstance(driver["name"], str) and driver["name"]
        assert isinstance(run["results"], list)
        for result in run["results"]:
            assert isinstance(result["ruleId"], str) and result["ruleId"]
            assert result["level"] in _VALID_LEVELS
            assert isinstance(result["message"]["text"], str)
            assert isinstance(result["locations"], list) and result["locations"]
            for loc in result["locations"]:
                has_physical = ("physicalLocation" in loc and
                                 "uri" in loc["physicalLocation"]["artifactLocation"])
                has_logical = "logicalLocations" in loc and loc["logicalLocations"]
                assert has_physical or has_logical, "SARIF result location must be physical or logical"


def _violation(**kw):
    defaults = dict(rule_id="RULE-1", severity="required", description="a finding",
                     file="src/main.c", line=10, false_positive=False,
                     finding_type="misra", standard=None, cwe=None, engine="cppcheck",
                     detected_by=None, verified=False, confidence=None, is_new=False,
                     suppressed=False, suppression_reason=None, rationale=None,
                     taint_flow_steps=None)
    defaults.update(kw)
    return SimpleNamespace(**defaults)


def _vuln(**kw):
    defaults = dict(cve_id="CVE-2024-0001", package_name="left-pad", package_version="1.0.0",
                     severity="HIGH", cvss_score=7.5, description="desc", references=None,
                     fixed_version=None, match_method="osv", match_confidence="high",
                     priority_score=0.0, priority_label=None, priority_factors=None,
                     corroborated_by=None, component_source=None, component_evidence=None,
                     component_evidence_path=None, reachability="unknown",
                     symbol_reachability="unknown", symbol_evidence=None, relationship="unknown",
                     triage_status="open", auto_triaged=False, triage_suggestion=None,
                     cpe=None, epss_score=None, kev=False)
    defaults.update(kw)
    return SimpleNamespace(**defaults)


# --------------------------------------------------------------------------- build_sarif (MISRA)
def test_build_sarif_overall_shape_is_valid_sarif_210():
    doc = sarif.build_sarif([_violation()])
    _assert_sarif_shape(doc)
    assert doc["runs"][0]["tool"]["driver"]["name"] == "AutoGuard MISRA Guard"


def test_build_sarif_severity_to_level_mapping():
    sev_to_rule = {"mandatory": "R0", "required": "R1", "advisory": "R2", "unknown": "R3"}
    violations = [_violation(rule_id=rid, severity=sev) for sev, rid in sev_to_rule.items()]
    doc = sarif.build_sarif(violations)
    level_by_rule = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
    assert level_by_rule["R0"] == "error"      # mandatory
    assert level_by_rule["R1"] == "warning"    # required
    assert level_by_rule["R2"] == "note"       # advisory
    assert level_by_rule["R3"] == "warning"    # unknown severity -> documented default


def test_build_sarif_excludes_false_positives_by_default_but_can_include():
    violations = [_violation(rule_id="R1"), _violation(rule_id="R2", false_positive=True)]
    doc = sarif.build_sarif(violations)
    assert len(doc["runs"][0]["results"]) == 1
    doc2 = sarif.build_sarif(violations, include_fp=True)
    assert len(doc2["runs"][0]["results"]) == 2
    fp_result = next(r for r in doc2["runs"][0]["results"] if r["ruleId"] == "R2")
    assert fp_result["suppressions"][0]["kind"] == "external"


def test_build_sarif_line_number_is_clamped_to_at_least_one():
    doc = sarif.build_sarif([_violation(line=0), _violation(rule_id="R2", line=-5)])
    starts = [r["locations"][0]["physicalLocation"]["region"]["startLine"]
              for r in doc["runs"][0]["results"]]
    assert all(s >= 1 for s in starts)


def test_build_sarif_standard_prefixed_rule_ids():
    doc = sarif.build_sarif([
        _violation(rule_id="Rule 8.2.5", standard="MISRA C:2012"),
        _violation(rule_id="A5-2-4", standard="AUTOSAR C++14"),
        _violation(rule_id="RAW-ID", standard=None),
    ])
    ids = {r["ruleId"] for r in doc["runs"][0]["results"]}
    assert "MISRA-C-2012-Rule-8.2.5" in ids
    assert "AUTOSAR-A5-2-4" in ids
    assert "RAW-ID" in ids   # no standard -> falls back to raw rule_id unchanged


def test_build_sarif_dedupes_rule_descriptors_for_repeated_rule_id():
    doc = sarif.build_sarif([_violation(rule_id="SAME"), _violation(rule_id="SAME")])
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == 1
    assert len(doc["runs"][0]["results"]) == 2


def test_build_sarif_code_flow_from_taint_steps():
    v = _violation(taint_flow_steps=[{"line": 5, "desc": "source"}, {"line": 9, "desc": "sink"}])
    doc = sarif.build_sarif([v])
    flow = doc["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(flow) == 2
    assert flow[0]["location"]["message"]["text"] == "source"
    assert flow[1]["location"]["physicalLocation"]["region"]["startLine"] == 9


def test_build_sarif_no_code_flow_key_when_no_taint_steps():
    doc = sarif.build_sarif([_violation(taint_flow_steps=None)])
    assert "codeFlows" not in doc["runs"][0]["results"][0]


# --------------------------------------------------------------------------- build_sca_sarif (CVE)
def test_build_sca_sarif_overall_shape_is_valid_sarif_210():
    doc = sarif.build_sca_sarif([_vuln()])
    _assert_sarif_shape(doc)
    assert doc["runs"][0]["tool"]["driver"]["name"] == "AutoGuard SCA Guard"


def test_build_sca_sarif_severity_level_mapping():
    sevs = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    for sev, expected in sevs.items():
        doc = sarif.build_sca_sarif([_vuln(cve_id=f"CVE-{sev}", severity=sev)])
        assert doc["runs"][0]["results"][0]["level"] == expected


def test_build_sca_sarif_falls_back_to_cvss_score_thresholds_when_severity_unknown():
    cuts = {9.5: "error", 7.5: "error", 5.0: "warning", 2.0: "note"}
    for score, expected in cuts.items():
        doc = sarif.build_sca_sarif([_vuln(cve_id=f"CVE-{score}", severity="UNKNOWN", cvss_score=score)])
        assert doc["runs"][0]["results"][0]["level"] == expected


def test_build_sca_sarif_rank_and_fingerprint_and_fixed_version_message():
    v = _vuln(cve_id="CVE-2024-9999", package_name="pkg", package_version="1.0.0",
               priority_score=87.5, fixed_version="1.2.0")
    doc = sarif.build_sca_sarif([v])
    result = doc["runs"][0]["results"][0]
    assert result["rank"] == 87.5
    assert result["partialFingerprints"]["cveComponentVersion"] == "CVE-2024-9999:pkg:1.0.0"
    assert "Fixed in 1.2.0." in result["message"]["text"]


def test_build_sca_sarif_no_fixed_version_omits_the_fixed_in_clause():
    v = _vuln(cve_id="CVE-2024-0002", fixed_version=None)
    doc = sarif.build_sca_sarif([v])
    assert "Fixed in" not in doc["runs"][0]["results"][0]["message"]["text"]


def test_build_sca_sarif_suppressions_added_for_resolved_triage_states():
    for status in ("resolved", "not_affected", "false_positive", "accepted"):
        v = _vuln(cve_id=f"CVE-{status}", triage_status=status)
        doc = sarif.build_sca_sarif([v])
        assert "suppressions" in doc["runs"][0]["results"][0]
    v = _vuln(cve_id="CVE-open", triage_status="open")
    doc = sarif.build_sca_sarif([v])
    assert "suppressions" not in doc["runs"][0]["results"][0]


def test_build_sca_sarif_component_location_physical_vs_logical():
    with_path = _vuln(component_evidence_path="C:/pkgs/left-pad/package.json")
    doc = sarif.build_sca_sarif([with_path])
    loc = doc["runs"][0]["results"][0]["locations"][0]
    assert "physicalLocation" in loc

    without_path = _vuln(cve_id="CVE-nopath", component_evidence_path=None,
                          package_name="left-pad", package_version="1.0.0")
    doc2 = sarif.build_sca_sarif([without_path])
    loc2 = doc2["runs"][0]["results"][0]["locations"][0]
    assert loc2["logicalLocations"][0]["name"] == "left-pad@1.0.0"


def test_build_sca_sarif_rule_cwe_property_reflects_the_vuln_cwe():
    v = _vuln(cve_id="CVE-2024-1234", cwe="CWE-79")
    doc = sarif.build_sca_sarif([v])
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["cwe"] == "CWE-79", (
        "rule properties.cwe is %r -- the vuln's cwe attribute never reaches the SARIF rule "
        "descriptor, it is hardcoded to None in build_sca_sarif()" % (rule["properties"]["cwe"],)
    )


def test_build_sca_sarif_dedupes_rules_by_cve_across_multiple_affected_components():
    v1 = _vuln(cve_id="CVE-SHARED", package_name="a")
    v2 = _vuln(cve_id="CVE-SHARED", package_name="b")
    doc = sarif.build_sca_sarif([v1, v2])
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == 1
    assert len(doc["runs"][0]["results"]) == 2


# --------------------------------------------------------------------------- build_combined_sarif
def test_build_combined_sarif_no_input_means_no_runs():
    doc = sarif.build_combined_sarif(violations=None, vulns=None)
    assert doc["version"] == "2.1.0" and doc["runs"] == []


def test_build_combined_sarif_empty_list_still_emits_a_run():
    doc = sarif.build_combined_sarif(violations=[], vulns=None)
    assert len(doc["runs"]) == 1
    assert doc["runs"][0]["results"] == []


def test_build_combined_sarif_merges_both_subsystems_as_separate_runs():
    doc = sarif.build_combined_sarif(violations=[_violation()], vulns=[_vuln()])
    _assert_sarif_shape(doc)
    assert len(doc["runs"]) == 2
    names = [r["tool"]["driver"]["name"] for r in doc["runs"]]
    assert names == ["AutoGuard MISRA Guard", "AutoGuard SCA Guard"]


# --------------------------------------------------------------------------- export_* (file I/O, tmp_path only)
def test_export_sarif_writes_valid_json_to_the_given_path(tmp_path):
    out = tmp_path / "misra.sarif"
    returned_path = sarif.export_sarif([_violation()], out_path=str(out))
    assert returned_path == str(out)
    with open(out, encoding="utf-8") as f:
        doc = json.load(f)
    _assert_sarif_shape(doc)


def test_export_sca_sarif_writes_valid_json_to_the_given_path(tmp_path):
    out = tmp_path / "sca.sarif"
    sarif.export_sca_sarif([_vuln()], out_path=str(out))
    with open(out, encoding="utf-8") as f:
        doc = json.load(f)
    _assert_sarif_shape(doc)


def test_export_combined_sarif_writes_valid_json_with_both_runs(tmp_path):
    out = tmp_path / "combined.sarif"
    sarif.export_combined_sarif(violations=[_violation()], vulns=[_vuln()], out_path=str(out))
    with open(out, encoding="utf-8") as f:
        doc = json.load(f)
    _assert_sarif_shape(doc)
    assert len(doc["runs"]) == 2


def test_export_sarif_default_path_lands_under_reports_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(sarif, "REPORTS_DIR", str(tmp_path / "reports"))
    returned_path = sarif.export_sarif([_violation()])
    assert returned_path == os.path.join(str(tmp_path / "reports"), "misra", "results.sarif")
    assert os.path.exists(returned_path)
