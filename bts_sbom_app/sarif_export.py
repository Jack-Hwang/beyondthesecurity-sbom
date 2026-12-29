"""SARIF 2.1.0 export (round 12 - the output format GitHub Code Scanning and every commercial
gate speaks): the record's advisories, supply-chain candidates and (given a workflow scan) the
workflow hardening findings become one SARIF log - rules declared for every ruleId that
results reference, severity mapped CRITICAL/HIGH to error, MEDIUM to warning, the rest to note,
locations pointing at the recorded manifest paths, and the advisory-data status carried in the
run's properties so incomplete data is visible to the gate reading the file. Writing the file
is the tool's whole job here: uploading it to a code-scanning service stays with the operator.
AC: BSA-AC-1520.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from . import __version__

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note",
          "UNKNOWN": "note", "NONE": "note"}
_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def _uri(path: str) -> str:
    """A recorded file path becomes a relative repo URI; absolute paths keep only their tail (no machine leakage)."""
    p = str(path or "").replace("\\", "/")
    tail = p.rsplit("/", 1)[-1] if "/" in p else p
    return quote(tail)


def _vuln_rules() -> List[Dict[str, Any]]:
    return [{
        "id": "BTS/advisory",
        "name": "KnownAdvisory",
        "shortDescription": {"text": "Known vulnerability advisory on an installed component"},
        "fullDescription": {"text": "OSV-advisory matched to a component of this record by ecosystem and version."},
        "help": {"text": "Triage in the tool (fix plan / VEX / risk acceptance); the SARIF entry carries the advisory id, the component and the manifest location."},
        "defaultConfiguration": {"level": "warning"},
    }, {
        "id": "BTS/supply-chain-candidate",
        "name": "SupplyChainCandidate",
        "shortDescription": {"text": "Supply-chain impersonation candidate (typosquat / dependency-confusion / homoglyph)"},
        "fullDescription": {"text": "Offline supply-chain analyzer flagged the package name; candidates are suspects, never verdicts."},
        "defaultConfiguration": {"level": "warning"},
    }]


def _level(sev: Any) -> str:
    return _LEVEL.get(str(sev or "").upper(), "note")


def export_record(rec: Dict[str, Any], root: Optional[str] = None) -> Dict[str, Any]:
    """Advisories + supply-chain candidates -> one SARIF 2.1.0 log for the record."""
    rules: List[Dict[str, Any]] = _vuln_rules()
    results: List[Dict[str, Any]] = []
    for v in rec.get("vulns") or []:
        locs = []
        for f in (v.get("files") or [])[:3]:
            locs.append({"physicalLocation": {"artifactLocation": {"uri": _uri(f), "uriBaseId": "%SRCROOT%"}}})
        sev = str(v.get("severity") or "UNKNOWN").upper()
        results.append({
            "ruleId": "BTS/advisory",
            "level": _level(sev),
            "message": {"text": "%s on %s@%s (%s)%s" % (
                v.get("id"), v.get("package"), v.get("version") or "", sev,
                ", fixed in %s" % v["fixed_version"] if v.get("fixed_version") else ", no fix known")},
            "locations": locs,
            "partialFingerprints": {"btsAdvisoryId/v1": str(v.get("id") or "")},
        })
    for f in rec.get("supply_chain") or []:
        results.append({
            "ruleId": "BTS/supply-chain-candidate",
            "level": _level(str(f.get("severity") or "medium").upper()),
            "message": {"text": "%s: %s" % (f.get("kind"), str(f.get("detail") or "")[:160])},
            "locations": [],
            "partialFingerprints": {"btsSupplyCandidate/v1": "%s|%s" % (f.get("name"), f.get("kind"))},
        })
    sev_counts: Dict[str, int] = {}
    for v in rec.get("vulns") or []:
        k = str(v.get("severity") or "UNKNOWN").upper()
        sev_counts[k] = sev_counts.get(k, 0) + 1
    engine = rec.get("engine") or {}
    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "bts-sbom",
                "version": __version__,
                "informationUri": "https://github.com/Jack-Hwang/beyondthesecurity-sbom",
                "rules": rules,
            }},
            "properties": {
                "project": rec.get("name", ""),
                "advisory_data_status": engine.get("data_status") or "unknown",
                "severity_counts": sev_counts,
                "honesty": "incomplete advisory data is not a pass; the status is carried so the gate can decide",
            },
            "results": results,
        }],
    }


def workflow_findings_to_sarif(data: Dict[str, Any]) -> Dict[str, Any]:
    """Workflow-hardening findings -> SARIF (each finding already carries path+line)."""
    results = [{
        "ruleId": "BTS/workflow-%s" % f["rule"],
        "level": "error" if f.get("severity") == "HIGH" else "warning",
        "message": {"text": "%s — %s" % (f["rule"], str(f.get("evidence") or "")[:160])},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(f.get("path") or ""),
                                                                 "uriBaseId": "%SRCROOT%"},
                                            "region": {"startLine": int(f.get("line") or 1)}}}],
        "partialFingerprints": {"btsWorkflowFinding/v1": "%s:%s" % (f.get("path"), f.get("line"))},
    } for f in data.get("findings") or []]
    rule_ids = sorted({r["ruleId"] for r in results})
    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "bts-sbom",
                "version": __version__,
                "informationUri": "https://github.com/Jack-Hwang/beyondthesecurity-sbom",
                "rules": [{"id": rid, "shortDescription": {"text": rid.split("BTS/workflow-", 1)[-1]}}
                          for rid in rule_ids],
            }},
            "properties": {"workflows": data.get("workflows"), "surface": data.get("note") or ""},
            "results": results,
        }],
    }


def write_log(doc: Dict[str, Any], path: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(doc, ensure_ascii=False, indent=1))
    return path


def validate(doc: Dict[str, Any]) -> List[str]:
    """Minimal SARIF self-check: version, per-run tool+rules, every result ruleId declared."""
    problems: List[str] = []
    if doc.get("version") != "2.1.0":
        problems.append("version must be 2.1.0")
    for run in doc.get("runs") or []:
        declared = {r.get("id") for r in (run.get("tool") or {}).get("driver", {}).get("rules") or []}
        for r in run.get("results") or []:
            if r.get("ruleId") not in declared:
                problems.append("result ruleId %r not declared in tool.driver.rules" % r.get("ruleId"))
            if r.get("level") not in ("error", "warning", "note", None):
                problems.append("bad level %r" % r.get("level"))
    return problems
