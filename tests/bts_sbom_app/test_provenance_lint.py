"""Round 35: the SLSA provenance structural lint (clean-room, first SLSA coverage) -
statement and predicate level field presence with section paths, refused vs not_provenance
vs legacy_shape distinct from linted, structure only (no signature or build claims).
AC: BSA-AC-1550.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.provenance_lint import lint, write_report


def _v1_doc(**over):
    doc = {"_type": "https://in-toto.io/Statement/v1",
           "subject": [{"name": "app.cdx.json", "digest": {"sha256": "a" * 64}}],
           "predicateType": "https://slsa.dev/provenance/v1",
           "predicate": {"buildDefinition": {
               "buildType": "https://example.com/builders/bts-sbom",
               "externalParameters": {"project": "demo"},
               "resolvedDependencies": []},
               "runDetails": {"builder": {"id": "https://example.com/builders/bts"},
                              "metadata": {"invocationId": "run-1"}}}}
    doc.update(over)
    return doc


def test_full_v1_lints_clean():
    res = lint(_v1_doc())
    assert res["verdict"] == "linted" and res["ok"] is True
    assert res["coverage"] == 100.0 and res["missing"] == []


def test_missing_fields_named_with_paths():
    doc = _v1_doc()
    del doc["predicate"]["runDetails"]["builder"]["id"]
    del doc["predicate"]["buildDefinition"]["buildType"]
    res = lint(doc)
    assert res["coverage"] == 60.0                                # 3 of 5 required fields
    assert set(res["missing"]) == {"predicate.buildDefinition.buildType",
                                   "predicate.runDetails.builder.id"}
    assert res["ok"] is False


def test_refused_when_not_in_toto():
    res = lint({"foo": "bar"})
    assert res["verdict"] == "refused" and "refused" in res["reason"]


def test_not_provenance_distinct():
    doc = _v1_doc(predicateType="https://cyclonedx.org/bom")
    res = lint(doc)
    assert res["verdict"] == "not_provenance" and "cyclonedx" in res["reason"]


def test_legacy_v02_detected_not_judged():
    doc = {"_type": "https://in-toto.io/Statement/v1",
           "subject": [{"name": "x", "digest": {"sha256": "b" * 64}}],
           "predicateType": "https://slsa.dev/provenance/v0.2",
           "predicate": {"builder": {"id": "https://b"}, "invocation": {},
                         "materials": []}}
    res = lint(doc)
    assert res["verdict"] == "legacy_shape" and res["shape"] == "v0.2"
    assert "심판하지 않는다" in res["note"]


def test_subject_digest_problems_named():
    doc = _v1_doc(subject=[{"name": "x"}])                        # no digest at all
    res = lint(doc)
    assert any("digest" in p for p in res["subject_problems"])
    assert res["ok"] is False


def test_report_written(tmp_path):
    res = lint(_v1_doc())
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "구조만 본다" in md and "100.0%" in md
    assert json.load(open(arts[1], encoding="utf-8"))["ok"] is True


def test_cli_provenance_lint(tmp_path):
    from bts_sbom_app.cli import main
    p = tmp_path / "stmt.json"
    p.write_text(json.dumps(_v1_doc()), encoding="utf-8")
    rc = main(["provenance-lint", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "provenance_lint.json")
