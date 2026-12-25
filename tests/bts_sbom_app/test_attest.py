"""The in-toto statement export (AC-1440): the subject digest re-verified against the predicate
document's own canonical bytes, and the unsigned declaration that never implies a signature.
AC: BSA-AC-1440.
"""
from __future__ import annotations

import hashlib
import json
import os

from bts_sbom_app.sbom import cyclonedx, intoto_statement


def _doc():
    comps = [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0",
              "purl": "pkg:pypi/requests@2.31.0"}]
    return cyclonedx("Demo", comps, [], lifecycle="pre-build")


def test_statement_shape_and_subject_digest():
    doc = _doc()
    st = intoto_statement(doc)
    assert st["_type"] == "https://in-toto.io/Statement/v1"
    assert st["predicateType"] == "https://cyclonedx.org/bom"
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert st["subject"][0]["digest"]["sha256"] == hashlib.sha256(canonical).hexdigest()
    assert st["predicate"] == doc


def test_unsigned_is_declared_never_implied():
    st = intoto_statement(_doc())
    assert "not-signed" in st["metadata"]["signing"]
    assert not any(k in st for k in ("signatures", "annotations"))       # no implied signature envelope


def test_cli_attest_from_record_file(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo",
           "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0",
                           "purl": "pkg:pypi/requests@2.31.0"}], "vulns": []}
    (runs / "Demo.json").write_text(json.dumps(rec), encoding="utf-8")
    (runs / "Demo.cdx.json").write_text(json.dumps(cyclonedx("Demo", rec["components"], [])), encoding="utf-8")
    rc = main(["attest", "--source", str(runs / "Demo.json"), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "statement.json")
    st = json.load(open(tmp_path / "out" / "statement.json", encoding="utf-8"))
    assert st["_type"].endswith("/Statement/v1") and st["predicate"]["bomFormat"] == "CycloneDX"


def test_cli_attest_refuses_a_non_sbom(tmp_path):
    from bts_sbom_app.cli import main
    junk = tmp_path / "junk.json"
    junk.write_text("{\"hello\": 1}", encoding="utf-8")
    rc = main(["attest", "--source", str(junk), "--json"])
    assert rc == 2
