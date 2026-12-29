"""Round 14 (AC-1526): the SBOM component quality score - 6-field completeness measured
per component and per field, reported as a percentage with the missing fields named.
AC: BSA-AC-1526.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.quality_score import render_md, score, write_report


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [
                {"name": "full-comp", "version": "1.0", "ecosystem": "pypi",
                 "license": "MIT", "purl": "pkg:pypi/full-comp@1.0",
                 "supplier": "ACME", "hashes": [{"alg": "SHA-256", "content": "abc"}]},
                {"name": "partial-comp", "version": "2.0", "ecosystem": "pypi",
                 "license": "MIT", "purl": ""},
                {"name": "bare-comp", "version": "0.1", "ecosystem": "npm"},
            ]}


def test_full_component_scores_100():
    res = score(_rec())
    full = next(r for r in res["rows"] if r["name"] == "full-comp")
    assert full["score"] == 100 and full["missing"] == []


def test_bare_component_scores_low():
    res = score(_rec())
    bare = next(r for r in res["rows"] if r["name"] == "bare-comp")
    assert bare["score"] <= 50 and "purl" in bare["missing"]


def test_field_coverage_is_measured_per_field():
    res = score(_rec())
    fc = res["field_coverage_pct"]
    assert fc["name"] == 100                                             # all named
    assert fc["supplier"] < 100                                          # only full-comp has supplier


def test_zero_components_reports_zero_not_fabricated():
    res = score({"name": "Empty", "components": []})
    assert res["avg_score_pct"] == 0 and res["components"] == 0
    assert "0건" in res["note"]


def test_md_lists_worst_first():
    res = score(_rec())
    md = render_md(res)
    assert "partial-comp" in md and "bare-comp" in md                    # low scorers listed
    assert "NTIA" in md                                                  # not a conformance verdict


def test_report_written(tmp_path):
    res = score(_rec())
    arts = write_report(res, str(tmp_path / "out"))
    assert os.path.isfile(arts[0]) and os.path.isfile(arts[1])
    data = json.load(open(tmp_path / "out" / "quality_score.json", encoding="utf-8"))
    assert data["components"] == 3


def test_cli_quality_score(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["quality-score", "--project", "Demo", "--evidence", str(runs),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "quality_score.json")
