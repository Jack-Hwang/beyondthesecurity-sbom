"""Round 12 (AC-1520..1521): SARIF 2.1.0 export (the GitHub Code Scanning format) and the
GoF catalog completed at 23 recognizers with visitor and interpreter.
AC: BSA-AC-1520, BSA-AC-1521.
"""
from __future__ import annotations

import json
import os
import tempfile

from bts_sbom_app.sarif_export import (_LEVEL, export_record, validate,
                                       workflow_findings_to_sarif, write_log)
from bts_sbom_app.sblo.patterns import _COURSE, detect_path


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "engine": {"data_status": "complete"},
            "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
                            "license": "Apache-2.0", "purl": "pkg:pypi/requests@2.31.0",
                            "files": ["package-lock.json"]}],
            "vulns": [{"id": "CVE-2023-32681", "package": "requests", "ecosystem": "pypi",
                       "severity": "HIGH", "version": "2.31.0",
                       "purl": "pkg:pypi/requests@2.31.0", "files": ["package-lock.json"]}],
            "supply_chain": [{"name": "reqests", "kind": "typosquat", "severity": "HIGH",
                              "detail": "'reqests' is within edit distance 1 of 'requests'"}]}


def test_sarif_shape_rules_results_levels():
    doc = export_record(_rec())
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-schema-2.1.0.json")
    run = doc["runs"][0]
    ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {"BTS/advisory", "BTS/supply-chain-candidate"} <= ids
    for r in run["results"]:
        assert r["ruleId"] in ids
        assert r["level"] in ("error", "warning", "note")
    assert validate(doc) == []


def test_severity_mapping_measured():
    rec = _rec()
    rec["vulns"][0]["severity"] = "CRITICAL"
    assert export_record(rec)["runs"][0]["results"][0]["level"] == "error"
    rec["vulns"][0]["severity"] = "LOW"
    assert export_record(rec)["runs"][0]["results"][0]["level"] == "note"


def test_locations_are_relative_and_data_status_carried():
    doc = export_record(_rec())
    r0 = doc["runs"][0]["results"][0]
    uri = r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "package-lock.json" and ":" not in uri                 # no machine leakage
    props = doc["runs"][0]["properties"]
    assert props["advisory_data_status"] == "complete"
    assert props["severity_counts"].get("HIGH") == 1


def test_workflow_findings_to_sarif_has_regions(tmp_path):
    data = {"workflows": 1, "findings": [{"rule": "unpinned-action", "severity": "MEDIUM",
                                          "path": ".github/workflows/ci.yml", "line": 12,
                                          "evidence": "actions/checkout@v4"}]}
    doc = workflow_findings_to_sarif(data)
    assert doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 12
    assert validate(doc) == []


def test_write_log_file(tmp_path):
    p = write_log(export_record(_rec()), str(tmp_path / "out" / "scan.sarif"))
    doc = json.load(open(p, encoding="utf-8"))
    assert validate(doc) == []


# ---- GoF completion: visitor + interpreter ------------------------------------------

FIXTURE = {
    "visitor.py": '''
class DiskFile:
    def accept(self, v):
        return v.visit_diskfile(self)

class MemoryFile:
    def accept(self, v):
        return v.visit_memoryfile(self)

class SizeVisitor:
    def visit_diskfile(self, f):
        return 1
    def visit_memoryfile(self, f):
        return 2
''',
    "interpreter.py": '''
class Expression:
    def interpret(self):
        raise NotImplementedError

class Literal(Expression):
    def interpret(self):
        return 42

class And(Expression):
    def interpret(self):
        return 1

class Parser:
    def parse(self):
        return [Literal(), And()]
''',
    "plain.py": '''
class Utils:
    def add(self, a, b):
        return a + b
''',
}


def _detect(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    for name, src in FIXTURE.items():
        (root / name).write_text(src, encoding="utf-8")
    return detect_path(str(root), str(tmp_path / "db.sqlite"))


def test_visitor_double_dispatch_detected(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["visitor"]
    # both element classes genuinely dispatch visit_* - each is a visitor ELEMENT candidate
    assert {r["class"].rsplit(".", 1)[-1] for r in rows} == {"DiskFile", "MemoryFile"}


def test_interpreter_needs_overrides_and_tree_builder(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["interpreter"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Expression")


def test_gof_catalog_complete_at_23():
    assert len(_COURSE) == 23


def test_plain_yields_no_round12_claim(tmp_path):
    res = _detect(tmp_path)
    for p, cands in res["patterns"].items():
        assert not any(c["class"].endswith("Utils") for c in cands)
