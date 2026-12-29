"""Round 16 (AC-1528): cross-project component version-spread analysis - packages appearing
in multiple projects at different versions flagged with unified-upgrade recommendations.
AC: BSA-AC-1528.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.component_overlap import analyse, render_md, write_report
from bts_sbom_app.component_overlap import Tuple  # noqa: F401 - re-export check


def _seed(tmp_path, projects: dict):
    runs = tmp_path / "runs"
    for name, comps in projects.items():
        d = runs / name
        d.mkdir(parents=True)
        (d / f"{name}.json").write_text(json.dumps(
            {"schema": "bts-sbom.project.v1", "name": name, "components": comps,
             "vulns": [], "license": {}, "engine": {}}), encoding="utf-8")
    return str(runs)


def test_version_spread_detected(tmp_path):
    runs = _seed(tmp_path, {
        "Alpha": [{"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                  {"name": "axios", "version": "0.21.0", "ecosystem": "npm"}],
        "Beta": [{"name": "lodash", "version": "4.17.21", "ecosystem": "npm"},
                 {"name": "axios", "version": "0.21.0", "ecosystem": "npm"}],
    })
    res = analyse(runs)
    assert res["spread_count"] == 1                                      # lodash has version spread
    s = res["spread_packages"][0]
    assert s["package"] == "lodash" and s["latest"] == "4.17.21"
    assert s["consolidation_count"] >= 1                                 # at least Alpha can upgrade


def test_same_version_across_projects_is_consistent(tmp_path):
    runs = _seed(tmp_path, {
        "A": [{"name": "react", "version": "18.0", "ecosystem": "npm"}],
        "B": [{"name": "react", "version": "18.0", "ecosystem": "npm"}],
    })
    res = analyse(runs)
    assert res["spread_count"] == 0
    assert res["consistent_count"] >= 1


def test_empty_evidence_reports_empty():
    import tempfile
    res = analyse(tempfile.mkdtemp())
    assert res["projects"] == 0 and "먼저" in res.get("note", "")


def test_md_spread_table(tmp_path):
    runs = _seed(tmp_path, {
        "A": [{"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}],
        "B": [{"name": "lodash", "version": "4.17.21", "ecosystem": "npm"}],
    })
    res = analyse(runs)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "버전 분산" in md and "통합" in md


def test_cli_component_overlap(tmp_path):
    from bts_sbom_app.cli import main
    runs = _seed(tmp_path, {
        "A": [{"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}],
        "B": [{"name": "lodash", "version": "4.17.21", "ecosystem": "npm"}],
    })
    rc = main(["component-overlap", "--evidence", runs, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "component_overlap.json")
