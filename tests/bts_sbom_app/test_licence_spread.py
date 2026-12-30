"""Round 39: licence spread across records (the multi-project consistency audit, clean-room)
- same (name, version) grouped across projects, drifted licence splits named with both
sides, unknowns excluded from comparison.
AC: BSA-AC-1554.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.licence_spread import analyse, collect, write_report


def _rec(name, comps):
    return {"name": name, "components": comps}


def C(n, v, lic):
    return {"name": n, "version": v, "license": lic}


def _tree(tmp_path, records):
    for proj, comps in records.items():
        d = tmp_path / "runs" / proj
        d.mkdir(parents=True)
        (d / (proj + ".json")).write_text(json.dumps(_rec(proj, comps)), encoding="utf-8")


def test_collect_groups_by_name_version(tmp_path):
    _tree(tmp_path, {
        "alpha": [C("libx", "1.0", "MIT"), C("liby", "2.0", "GPL-3.0-only")],
        "beta": [C("libx", "1.0", "MIT")],
    })
    groups = collect(str(tmp_path))
    assert len(groups) == 2 and len(groups[("libx", "1.0")]) == 2


def test_drift_named_both_sides(tmp_path):
    _tree(tmp_path, {
        "alpha": [C("libx", "1.0", "MIT")],
        "beta": [C("libx", "1.0", "GPL-2.0-only")],
        "gamma": [C("libx", "1.0", "unknown")],               # unknown excluded from drift
    })
    res = analyse(str(tmp_path))
    assert res["drifted_count"] == 1 and res["unknown_licence"] == 0
    d = res["drifted"][0]
    assert d["licences"] == {"GPL-2.0-ONLY": ["beta"], "MIT": ["alpha"]}


def test_consistent_and_unknown_counts(tmp_path):
    _tree(tmp_path, {
        "alpha": [C("same", "1.0", "MIT"), C("nolic", "1.0", "UNKNOWN")],
        "beta": [C("same", "1.0", "MIT"), C("nolic", "1.0", "")],
    })
    res = analyse(str(tmp_path))
    assert res["consistent"] == 1 and res["unknown_licence"] == 1 and res["drifted_count"] == 0


def test_most_split_counted(tmp_path):
    _tree(tmp_path, {
        "alpha": [C("wide", "1.0", "MIT")],
        "beta": [C("wide", "1.0", "Apache-2.0")],
        "gamma": [C("wide", "1.0", "GPL-3.0-only")],
    })
    res = analyse(str(tmp_path))
    assert res["most_split_licence_count"] == 3 and res["drifted_count"] == 1


def test_absent_root_zero(tmp_path):
    res = analyse(str(tmp_path / "nope"))
    assert res["component_groups"] == 0 and res["drifted_count"] == 0


def test_sbom_docs_skipped(tmp_path):
    d = tmp_path / "runs" / "p"
    d.mkdir(parents=True)
    (d / "p.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "libx", "version": "1.0", "license": "GPL-3.0-only"}]}), encoding="utf-8")
    res = analyse(str(tmp_path))
    assert res["component_groups"] == 0                    # SBOM docs are not records


def test_report_written(tmp_path):
    _tree(tmp_path, {"alpha": [C("libx", "1.0", "MIT")], "beta": [C("libx", "1.0", "GPL-2.0-only")]})
    res = analyse(str(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "판단하지 않" in md and "결측이며" in md
    assert json.load(open(arts[1], encoding="utf-8"))["drifted_count"] == 1


def test_cli_licence_spread(tmp_path):
    from bts_sbom_app.cli import main
    _tree(tmp_path, {"alpha": [C("libx", "1.0", "MIT")], "beta": [C("libx", "1.0", "GPL-2.0-only")]})
    rc = main(["licence-spread", "--evidence", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "licence_spread.json")
