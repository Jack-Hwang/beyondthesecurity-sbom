"""Supplier SBOM ingestion (sbom_import.py) on synthetic CycloneDX / SPDX documents built here - no network,
no scan: the module only parses an untrusted JSON document into the project-record shape."""
from __future__ import annotations

import datetime
import json

from bts_sbom_app import changes, sbom_import, triage


def cdx_doc(**overrides):
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z", "component": {"type": "application", "bom-ref": "app:demo", "name": "demo"},
                     "tools": {"components": [{"type": "application", "name": "VendorScan", "version": "9.0"}]}},
        "components": [
            {"type": "library", "bom-ref": "pkg:pypi/requests@2.19.0", "name": "requests", "version": "2.19.0",
             "purl": "pkg:pypi/requests@2.19.0", "licenses": [{"license": {"id": "Apache-2.0"}}]},
            {"type": "library", "bom-ref": "pkg:pypi/flask@1.0", "name": "flask", "version": "1.0", "purl": "pkg:pypi/flask@1.0"},
        ],
        "dependencies": [{"ref": "app:demo", "dependsOn": ["pkg:pypi/requests@2.19.0"]}],
        "vulnerabilities": [
            {"id": "CVE-2020-1111", "ratings": [{"source": {"name": "OSV"}, "severity": "critical", "score": 9.8}],
             "description": "requests vuln", "affects": [{"ref": "pkg:pypi/requests@2.19.0"}]},
        ],
    }
    doc.update(overrides)
    return doc


def spdx_doc(**overrides):
    doc = {
        "spdxVersion": "SPDX-2.3", "name": "demo-spdx", "SPDXID": "SPDXRef-DOCUMENT",
        "documentNamespace": "https://example.invalid/demo-spdx",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: VendorScan-9.0"]},
        "packages": [
            {"SPDXID": "SPDXRef-Pkg-requests", "name": "requests", "versionInfo": "2.19.0",
             "licenseConcluded": "Apache-2.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.19.0"}]},
        ],
    }
    doc.update(overrides)
    return doc


def test_cyclonedx_import_becomes_a_project_record_with_provenance_and_conformance():
    """AC: BSA-AC-1380 - a CycloneDX document becomes a project record (components/vulns in engine.py shape,
    purl/ecosystem/license resolved, provenance naming the supplier tool, a conformance matrix computed)."""
    rec = sbom_import.import_sbom(json.dumps(cdx_doc()), name="supplier-a", supplied_by="Vendor Co")
    assert rec["error"] is None
    assert rec["schema"] and rec["imported"] is True
    names = {c["name"]: c for c in rec["components"]}
    assert set(names) == {"requests", "flask"}
    assert names["requests"]["ecosystem"] == "PyPI" and names["requests"]["purl"] == "pkg:pypi/requests@2.19.0"
    assert names["requests"]["license"] == "Apache-2.0"
    assert rec["vulns"][0]["id"] == "CVE-2020-1111" and rec["vulns"][0]["package"] == "requests" and rec["vulns"][0]["severity"] == "CRITICAL"
    assert rec["provenance"]["format"] == "cyclonedx" and rec["provenance"]["supplied_by"] == "Vendor Co"
    assert "VendorScan" in rec["provenance"]["generating_tools"]
    assert rec["provenance"]["sha256"] and rec["provenance"]["size_bytes"] > 0
    assert rec["conformance"].get("status") == "OK"
    assert rec["import_gaps"] == []


def test_spdx_import_has_no_vulns_and_names_the_gap():
    """AC: BSA-AC-1380 - an SPDX 2.3 document becomes the same project-record shape; it carries 0 components
    unverified for vulnerabilities, and the gap is a named import_gaps entry, never a silent clean scan."""
    rec = sbom_import.import_sbom(json.dumps(spdx_doc()), name="supplier-b")
    assert rec["error"] is None
    assert rec["vulns"] == []
    assert len(rec["components"]) == 1 and rec["components"][0]["name"] == "requests"
    assert any("no vulnerability section" in g for g in rec["import_gaps"])
    assert rec["provenance"]["format"] == "spdx" and "VendorScan-9.0" in rec["provenance"]["generating_tools"]


def test_hostile_input_is_refused_not_thrown():
    """AC: BSA-AC-1381 - an oversized document, invalid JSON, a non-object top level and an unrecognised
    format are all refused via rec['error'] (components/vulns stay empty); none of them raises."""
    big = sbom_import.import_sbom(b"x" * (sbom_import.MAX_BYTES + 1))
    assert big["error"] and "byte import limit" in big["error"] and big["components"] == [] and big["vulns"] == []

    bad_json = sbom_import.import_sbom("{not json")
    assert bad_json["error"] and "not valid JSON" in bad_json["error"]

    not_obj = sbom_import.import_sbom("[1, 2, 3]")
    assert not_obj["error"] and "top-level JSON value must be an object" in not_obj["error"]

    unknown = sbom_import.import_sbom(json.dumps({"hello": "world"}))
    assert unknown["error"] and "neither bomFormat" in unknown["error"]


def test_component_truncation_is_counted_never_silent():
    """AC: BSA-AC-1381 - a component list past MAX_ITEMS is truncated and the truncation is a counted
    import_gaps entry (a lower-bound statement), never a quietly shorter total."""
    doc = cdx_doc()
    doc["components"] = [{"type": "library", "name": "pkg%d" % i, "version": "1.0", "purl": "pkg:pypi/pkg%d@1.0" % i}
                          for i in range(15)]
    doc["dependencies"] = []
    doc["vulnerabilities"] = []
    real_max = sbom_import.MAX_ITEMS
    sbom_import.MAX_ITEMS = 10
    try:
        rec = sbom_import.import_sbom(json.dumps(doc), name="bulk")
        assert len(rec["components"]) == 10
        assert any("truncated at 10 entries" in g for g in rec["import_gaps"])
    finally:
        sbom_import.MAX_ITEMS = real_max


def test_imported_record_is_triaged_and_diffed_like_a_scanned_project():
    """AC: BSA-AC-1382 - an imported record's findings run through triage.evaluate() exactly like a scanned
    project's, and changes.snapshot()/diff() reads it (schema accepted) to compare it with a later import."""
    rec = sbom_import.import_sbom(json.dumps(cdx_doc()), name="supplier-a")
    store = {"CVE-2020-1111": {"status": "false-positive", "justification": "vulnerable_code_not_present",
                               "note": "the vendor confirmed this code path is excluded from the build", "ts": "t"}}
    ev = triage.evaluate(rec["vulns"], store, today=datetime.date(2026, 1, 1))
    assert ev["counts"]["not_affected"] == 1 and ev["counts"]["undecided"] == 0

    snap = changes.snapshot(rec)
    assert snap["kind"] == "record" and snap["name"] == rec["name"]
    later = sbom_import.import_sbom(json.dumps(cdx_doc()), name="supplier-a")
    later["vulns"] = []     # the vendor shipped a fixed version: the finding is gone from the later import
    d = changes.diff(rec, later)
    assert any(r["id"] == "CVE-2020-1111" for r in d["vulnerabilities"]["resolved"])


def test_a_component_of_a_release_no_advisory_database_covers_is_imported_as_a_gap():
    """AC: BSA-AC-1477 - a supplier's Debian 5 or Alpine 3.1 package was asked and answered with 0, which read as clean."""
    components = [
        {"type": "library", "name": "openssl", "version": "0.9.8-4", "purl": "pkg:deb/debian/openssl@0.9.8-4?distro=debian-5"},
        {"type": "library", "name": "musl", "version": "1.1.5-r0", "purl": "pkg:apk/alpine/musl@1.1.5-r0?distro=3.1.4"},
        {"type": "library", "name": "zlib1g", "version": "1.2.13", "purl": "pkg:deb/debian/zlib1g@1.2.13?distro=debian-12"},
    ]
    rec = sbom_import.import_sbom(json.dumps(cdx_doc(components=components, vulnerabilities=[], dependencies=[])), name="old")
    by = {c["name"]: c for c in rec["components"]}
    assert "no data for debian 5" in by["openssl"]["query_gap"] and "no data for alpine 3.1" in by["musl"]["query_gap"]
    assert not by["zlib1g"].get("query_gap")
