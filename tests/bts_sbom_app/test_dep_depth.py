"""Round 14 (AC-1525): the dependency depth analysis - direct vs transitive counts,
max depth, per-ecosystem breakdown, and the deepest vulnerable components named.
AC: BSA-AC-1531.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.dep_depth import analyse, render_md, write_report


def _rec(relationship=True):
    comps = [
        {"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
         "relationship": "direct", "depth": 0},
        {"name": "urllib3", "version": "2.0.0", "ecosystem": "pypi",
         "relationship": "transitive", "depth": 1},
        {"name": "certifi", "version": "2024.1.1", "ecosystem": "pypi",
         "relationship": "transitive", "depth": 3},
        {"name": "no-depth-pkg", "version": "1.0", "ecosystem": "npm"},
    ]
    if not relationship:
        for c in comps:
            c.pop("relationship", None)
    return {"schema": "bts-sbom.project.v1", "name": "Demo", "components": comps,
            "vulns": [{"id": "CVE-D", "package": "certifi", "severity": "HIGH"}]}


def test_direct_and_transitive_counts():
    res = analyse(_rec())
    assert res["direct_count"] == 1 and res["transitive_count"] == 2
    assert res["unknown_relationship"] == 1                          # no-depth-pkg has no relationship


def test_max_depth_measured():
    res = analyse(_rec())
    assert res["max_depth"] == 3


def test_deepest_vuln_identified():
    rec = _rec()
    rec["vulns"] = [{"id": "CVE-D", "package": "certifi", "severity": "HIGH"}]
    res = analyse(rec)
    assert len(res["deepest_vulns"]) == 1
    assert res["deepest_vulns"][0]["depth"] == 3


def test_eco_breakdown():
    res = analyse(_rec())
    eco = res["eco_breakdown"]
    assert eco.get("pypi", {}).get("direct", 0) >= 1
    assert eco.get("pypi", {}).get("transitive", 0) >= 2


def test_no_relationship_means_unmeasured(tmp_path):
    res = analyse(_rec(relationship=False))
    assert res["unknown_relationship"] == 4
    assert res["has_depth_metadata"] is True                           # depth values still exist


def test_report_md_and_json(tmp_path):
    res = analyse(_rec())
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "직접" in md and "전이" in md and "조작하지 않는다" in md
    data = json.load(open(tmp_path / "out" / "dep_depth.json", encoding="utf-8"))
    assert data["total_components"] == 4


def test_cli_dep_depth(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["dep-depth", "--project", "Demo", "--evidence", str(runs),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "dep_depth.json")
