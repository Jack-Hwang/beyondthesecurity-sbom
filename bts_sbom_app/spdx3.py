"""SPDX 3.0 JSON-LD export of a project/import record (the SAME record shape ``pipeline.run_project()``
writes and ``sbom_import.import_sbom()`` produces: a flat ``components``/``vulns`` list) - Core + Software
profile. Property names and ``relationshipType`` values below (``software_packageVersion``,
``software_packageUrl``, ``"contains"``/``"dependsOn"``/``"describes"``, the ``@graph`` + shared blank-node
``CreationInfo`` shape) are copied from the SPDX 3.0 model repository's OWN worked examples
(github.com/spdx/spdx-3-model, ``serialization/jsonld/examples/*.json``, fetched 2026-12-25), not guessed at
from the prose spec - a field this module emits that is not in ``NOT_VALIDATED`` below was checked against
one of those example files.

NOT VALIDATED / NOT MAPPED here (named gaps, never silently assumed complete - see ``NOT_VALIDATED``):
  * the Licensing profile (``AnyLicenseInfo``/``License``/``WithAdditionOperator`` graph,
    ``hasConcludedLicense``/``hasDeclaredLicense`` relationships) - a component's license STRING is carried
    as plain ``comment`` text on its ``software_Package``, never as a validated SPDX-3.0 license expression
    node graph;
  * the Security profile (``security_Vulnerability``, ``security_VulnAssessmentRelationship``) - this module
    reads ``rec["components"]`` only and deliberately never touches ``rec["vulns"]``; ``csaf.py`` and
    ``sbom.openvex()`` are this repo's VEX-shaped exports for that data;
  * the full normative JSON Schema / SHACL shapes the model repository publishes - ``validate()`` below
    checks only the structural rules this module's own OUTPUT relies on (graph connectivity, exactly one
    ``SpdxDocument``, every relationship endpoint resolves), not the complete model;
  * ``namespaceMap``/``ExternalMap``/IRI dereferenceability - every ``spdxId`` here is a synthesised local
    IRI (``urn:bts-sbom:...#...``) that is never resolved against, or checked against, a real namespace
    registry;
  * the dependency graph is SHALLOW (root -> each DIRECT dependency only, matching this repo's own
    ``sbom.cyclonedx()`` precedent, which records the identical root-only ``dependsOn`` edge) - a
    transitive-dependency ``dependsOn`` chain between two non-root components is not emitted.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .util import clip, now_iso, safe_name

SPEC_VERSION = "3.0.1"
CONTEXT_URL = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
SCHEMA = "bts-sbom.spdx3.v1"
NOT_VALIDATED = (
    "Licensing profile (license strings are plain `comment` text, not AnyLicenseInfo nodes)",
    "Security profile (no vulnerability mapping here - see csaf.py / sbom.openvex())",
    "the full JSON Schema / SHACL model (only the structural checks in validate() below)",
    "namespaceMap / IRI dereferenceability (spdxId values are synthesised, never resolved)",
    "transitive dependsOn edges (only root -> direct dependency, matching sbom.cyclonedx()'s own shallow graph)",
)
_SBOM_TYPES = ("design", "source", "build", "deployed", "runtime", "analyzed")  # SPDX3 Software/Vocabularies/SbomType.md


def _ns(name: str) -> str:
    return "urn:bts-sbom:%s" % (safe_name(name, limit=80) or "project")


def _id(ns: str, *parts: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", "-".join(p for p in parts if p)).strip("-") or "x"
    return "%s#%s" % (ns, slug)


def _sbom_type(rec: Dict[str, Any]) -> Optional[str]:
    """One of ``_SBOM_TYPES``, or ``None`` when the record gives no honest basis to claim one (an imported
    supplier document: we were not there when it was produced, so we never guess its SbomType)."""
    if rec.get("imported"):
        return None
    if rec.get("app_package"):
        return "analyzed"          # built by inspecting a packaged binary (APK/MSIX/ASAR/.app) after the build
    kinds = {str(s.get("type") or "") for s in ((rec.get("engine") or {}).get("sources") or [])}
    if kinds and kinds != {"sbom"}:
        return "source"            # manifests/lockfiles read directly from the source tree
    return None


def document(rec: Dict[str, Any], *, created: Optional[str] = None, tool_name: str = "bts_sbom_app",
             tool_version: str = "") -> Dict[str, Any]:
    """``rec``: a project-shaped record (``pipeline.run_project()`` / ``sbom_import.import_sbom()``) - reads
    ``rec["name"]`` and ``rec["components"]`` (``engine.py``'s own shape: ``name``/``version``/``ecosystem``/
    ``purl``/``relationship``/``license``) only. ``rec["vulns"]`` is deliberately never read (see the
    Security-profile gap in the module docstring)."""
    ts = re.sub(r"(?:\.\d+)?\+00:00$", "Z", created or now_iso())          # the 3.0 schema accepts only the ...Z form
    ns = _ns(rec.get("name") or "project")
    creation_id = "_:creationInfo"
    tool_id = _id(ns, "tool", tool_name)
    doc_id = _id(ns, "document")
    sbom_id = _id(ns, "sbom")
    root_id = _id(ns, "package", "root")

    creation_info: Dict[str, Any] = {"@id": creation_id, "type": "CreationInfo", "specVersion": SPEC_VERSION,
                                     "created": ts, "createdBy": [tool_id]}
    if tool_version:
        creation_info["comment"] = "generated by %s %s" % (tool_name, tool_version)
    tool = {"type": "Tool", "spdxId": tool_id, "name": clip(tool_name, 200), "creationInfo": creation_id}

    comps = list(rec.get("components") or [])
    pkg_elems: List[Dict[str, Any]] = []
    pkg_ids: Dict[tuple, str] = {}
    direct_ids: List[str] = []
    for c in comps:
        key = (str(c.get("ecosystem") or ""), str(c.get("name") or ""), str(c.get("version") or ""))
        pid = _id(ns, "package", key[1], key[2])
        pkg_ids[key] = pid
        pkg: Dict[str, Any] = {"type": "software_Package", "spdxId": pid, "creationInfo": creation_id,
                                "name": clip(c.get("name") or "", 200), "software_primaryPurpose": "library"}
        if c.get("version"):
            pkg["software_packageVersion"] = clip(c["version"], 200)
        if c.get("purl"):
            pkg["software_packageUrl"] = clip(c["purl"], 400)
        if c.get("license"):
            pkg["comment"] = "license (plain text, not a validated SPDX-3.0 Licensing-profile expression): %s" % clip(c["license"], 200)
        pkg_elems.append(pkg)
        if c.get("relationship") == "direct":
            direct_ids.append(pid)

    root = {"type": "software_Package", "spdxId": root_id, "creationInfo": creation_id,
            "name": clip(rec.get("name") or "project", 200), "software_primaryPurpose": "application"}

    rels: List[Dict[str, Any]] = []
    if direct_ids:
        rels.append({"type": "Relationship", "spdxId": _id(ns, "rel", "root-depends"), "creationInfo": creation_id,
                     "from": root_id, "to": sorted(set(direct_ids)), "relationshipType": "dependsOn"})
    if pkg_elems:
        rels.append({"type": "Relationship", "spdxId": _id(ns, "rel", "document-describes"), "creationInfo": creation_id,
                     "from": doc_id, "to": [root_id], "relationshipType": "describes"})
        rels.append({"type": "Relationship", "spdxId": _id(ns, "rel", "sbom-describes"), "creationInfo": creation_id,
                     "from": sbom_id, "to": [root_id], "relationshipType": "describes"})

    sorted_pkg_ids = [pkg_ids[k] for k in sorted(pkg_ids)]
    element_ids = [tool_id, root_id] + sorted_pkg_ids + [r["spdxId"] for r in rels] + [sbom_id]

    spdx_doc: Dict[str, Any] = {"type": "SpdxDocument", "spdxId": doc_id, "creationInfo": creation_id,
                                "name": clip((rec.get("name") or "project") + " SBOM", 200),
                                "profileConformance": ["core", "software"], "element": element_ids,
                                "rootElement": [root_id]}
    sbom_elem: Dict[str, Any] = {"type": "software_Sbom", "spdxId": sbom_id, "creationInfo": creation_id,
                                 "element": element_ids, "rootElement": [root_id]}
    sbom_type = _sbom_type(rec)
    if sbom_type:
        sbom_elem["software_sbomType"] = [sbom_type]

    graph = [creation_info, tool, spdx_doc, sbom_elem, root] + pkg_elems + rels
    return {"@context": CONTEXT_URL, "@graph": graph}


def validate(doc: Dict[str, Any]) -> List[str]:
    """Structural checks this module's own output relies on (NOT the full spec - see ``NOT_VALIDATED``):
    returns a list of problem strings, ``[]`` means those checks passed."""
    errs: List[str] = []
    if "@context" not in doc:
        errs.append("missing @context")
    graph = doc.get("@graph")
    if not isinstance(graph, list) or not graph:
        errs.append("@graph must be a non-empty list")
        return errs
    ids = set()
    doc_count = 0
    for el in graph:
        if not isinstance(el, dict):
            errs.append("a @graph entry is not an object")
            continue
        if not el.get("type"):
            errs.append("a @graph entry is missing type")
        key = el.get("spdxId") or el.get("@id")
        if not key:
            errs.append("a @graph entry of type %r has neither spdxId nor @id" % el.get("type"))
        elif key in ids:
            errs.append("duplicate element id %r" % key)
        else:
            ids.add(key)
        if el.get("type") == "SpdxDocument":
            doc_count += 1
    if doc_count != 1:
        errs.append("exactly one SpdxDocument element is required, found %d" % doc_count)
    for el in graph:
        if not isinstance(el, dict) or el.get("type") != "Relationship":
            continue
        if el.get("from") not in ids:
            errs.append("relationship %r: from %r is not an element in this graph" % (el.get("spdxId"), el.get("from")))
        for t in el.get("to") or []:
            if t not in ids:
                errs.append("relationship %r: to %r is not an element in this graph" % (el.get("spdxId"), t))
    for el in graph:
        if isinstance(el, dict) and el.get("type") == "SpdxDocument":
            for rid in el.get("rootElement") or []:
                if rid not in ids:
                    errs.append("SpdxDocument rootElement %r is not an element in this graph" % rid)
    return errs


def render(doc: Dict[str, Any]) -> str:
    import json
    return json.dumps(doc, indent=2, ensure_ascii=False)


__all__ = ["SPEC_VERSION", "CONTEXT_URL", "NOT_VALIDATED", "document", "validate", "render"]
