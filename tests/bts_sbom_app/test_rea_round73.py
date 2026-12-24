"""The remaining REA evidence catalogs (round 0.7.3): the R7 clang mapping counts, the EA
language-hit catalog, the carved UMLProfile stats, and the annotation-template loader
(the Understand 1270 templates.py port).
AC: BSA-AC-1344.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.sblo import annotation_templates, rea_contracts as rc

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_clang_catalog_counts():
    c = rc.understand_clang_catalog()
    assert c["mappings"]["misra"] == 141 and c["mappings"]["autosar"] == 34
    assert c["mappings"]["sei-cert"] == 35 and c["mappings"]["clang-tidy"] == 18


def test_ea_language_catalog():
    langs = rc.ea_language_catalog()["languages"]
    assert langs["perl"] == 75 and langs["scala"] == 11          # new in R6
    assert langs["C#"] == 716 and langs["Ada"] == 446
    assert "kotlin" in rc.ea_language_catalog()["zero_hits"]


def test_umlprofile_stats_measured():
    carve = os.path.join("C:/firebaseprojects/REA", "scitools", "r6_evidence")
    if not os.path.isdir(carve):
        return                                                    # no evidence on this machine
    s = rc.umlprofile_stats(carve)
    assert s["documents"] == 33 and s["all_pass"] is True
    assert s["total_stereotypes"] == 127 and s["total_tags"] == 550   # measured 2026-12-24
    names = {r["profile"] for r in s["per_file"]}
    assert "UML::UseCase" in names


def test_annotation_templates_load_and_fallback(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "annotation_templates.json").write_text(json.dumps({
        "templates": [
            {"id": "t1", "name": "Defect Report", "body": "## defect",
             "offerOnIgnore": True,
             "fields": [{"key": "severity", "label": "Severity", "type": "enum", "required": True},
                        {"label": "Notes"}]},                    # key defaults to label; type defaults to text
        ]}), encoding="utf-8")
    t = annotation_templates.load(str(proj))
    assert len(t) == 1
    f = t[0]["fields"]
    assert f[0]["required"] is True and f[0]["type"] == "enum"
    assert f[1]["key"] == "Notes" and f[1]["type"] == "text" and f[1]["required"] is False
    assert t[0]["offerOnIgnore"] is True
    # missing / unreadable file reads as no templates - never an error
    assert annotation_templates.load(str(tmp_path)) == []
    (proj / "other.json").write_text("{torn", encoding="utf-8")
    assert annotation_templates.load(str(proj), "other.json") == []
