"""SPDX 3.0 JSON-LD export (spdx3.py) of a project-shaped record, checked against the structural rules the
module's own validate() enforces (not the full OASIS model - see spdx3.NOT_VALIDATED)."""
from __future__ import annotations

from bts_sbom_app import spdx3


def record(**overrides):
    rec = {"name": "demo-app", "imported": False, "app_package": None,
           "engine": {"sources": [{"file": "requirements.txt", "type": "lockfile", "components": 2}]},
           "components": [
               {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI", "purl": "pkg:pypi/requests@2.19.0",
                "relationship": "direct", "license": "Apache-2.0"},
               {"name": "urllib3", "version": "1.25.0", "ecosystem": "PyPI", "purl": "pkg:pypi/urllib3@1.25.0",
                "relationship": "", "license": ""},
           ]}
    rec.update(overrides)
    return rec


def test_document_core_and_software_profile_structure():
    """AC: BSA-AC-1387 - document() emits one SpdxDocument, a software_Sbom element, a software_Package per
    component with its version/purl in the Software-profile field names copied from the model's own
    examples, a root package, and a root -> direct-dependency Relationship - validate() reports 0 problems."""
    doc = spdx3.document(record(), created="2026-01-01T00:00:00Z", tool_version="1.2.3")
    assert doc["@context"] == spdx3.CONTEXT_URL
    types = [el.get("type") for el in doc["@graph"]]
    assert types.count("SpdxDocument") == 1 and types.count("software_Sbom") == 1 and types.count("Tool") == 1
    pkgs = {el["name"]: el for el in doc["@graph"] if el.get("type") == "software_Package"}
    assert set(pkgs) == {"demo-app", "requests", "urllib3"}
    assert pkgs["requests"]["software_packageVersion"] == "2.19.0"
    assert pkgs["requests"]["software_packageUrl"] == "pkg:pypi/requests@2.19.0"
    assert "Apache-2.0" in pkgs["requests"]["comment"]
    assert pkgs["demo-app"]["software_primaryPurpose"] == "application"
    assert pkgs["requests"]["software_primaryPurpose"] == "library"

    root_id = pkgs["demo-app"]["spdxId"]
    dep_rel = next(el for el in doc["@graph"] if el.get("type") == "Relationship" and el.get("relationshipType") == "dependsOn")
    assert dep_rel["from"] == root_id and dep_rel["to"] == [pkgs["requests"]["spdxId"]]       # only the DIRECT dependency

    sbom_elem = next(el for el in doc["@graph"] if el.get("type") == "software_Sbom")
    assert sbom_elem["software_sbomType"] == ["source"]        # manifests read directly from source -> 'source'

    assert spdx3.validate(doc) == []


def test_imported_record_gets_no_guessed_sbom_type():
    """AC: BSA-AC-1387 - a record flagged imported=True (sbom_import.py's output) never gets a guessed
    software_sbomType: we were not there when the supplier produced it, so the field is simply absent."""
    doc = spdx3.document(record(imported=True))
    sbom_elem = next(el for el in doc["@graph"] if el.get("type") == "software_Sbom")
    assert "software_sbomType" not in sbom_elem


def test_validate_catches_dangling_relationship_and_wrong_spdxdocument_count():
    """AC: BSA-AC-1388 - validate() reports a Relationship endpoint that is not an element in the graph, a
    document with zero SpdxDocument elements, and one with two - none of these passes silently."""
    doc = spdx3.document(record())
    broken = dict(doc, **{"@graph": doc["@graph"] + [{"type": "Relationship", "spdxId": "urn:x#bad",
                                                       "creationInfo": "_:creationInfo", "from": "urn:x#ghost",
                                                       "to": ["urn:x#also-ghost"], "relationshipType": "dependsOn"}]})
    problems = spdx3.validate(broken)
    assert any("from" in p and "ghost" in p for p in problems)
    assert any("to" in p and "also-ghost" in p for p in problems)

    zero_docs = dict(doc, **{"@graph": [el for el in doc["@graph"] if el.get("type") != "SpdxDocument"]})
    assert any("exactly one SpdxDocument" in p for p in spdx3.validate(zero_docs))

    spdx_doc_elem = next(el for el in doc["@graph"] if el.get("type") == "SpdxDocument")
    two_docs = dict(doc, **{"@graph": doc["@graph"] + [dict(spdx_doc_elem, spdxId=spdx_doc_elem["spdxId"] + "-2")]})
    assert any("exactly one SpdxDocument" in p for p in spdx3.validate(two_docs))


def test_not_validated_gaps_are_named():
    """AC: BSA-AC-1388 - the module states, machine-readably, which parts of the SPDX 3.0 spec it does not
    map or validate (Licensing profile, Security profile, full JSON Schema) rather than implying completeness."""
    assert any("Licensing profile" in g for g in spdx3.NOT_VALIDATED)
    assert any("Security profile" in g for g in spdx3.NOT_VALIDATED)
    assert any("JSON Schema" in g for g in spdx3.NOT_VALIDATED)
