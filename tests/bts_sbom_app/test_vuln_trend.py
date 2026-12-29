"""Round 27: the vulnerability trend series (Dependency-Track portfolio trend convergence,
clean-room) - points from record files, per-project direction across consecutive points,
1-point series reported as data not trend, machine-readable CSV.
AC: BSA-AC-1542.
"""
from __future__ import annotations

import csv
import json
import os
import time

from bts_sbom_app.vuln_trend import collect_point, series, write_csv, write_report


def _record(name, vulns, commit="abc123def456"):
    return {"name": name, "components": [{"name": "x", "version": "1"}],
            "vulns": vulns, "lineage": {"commit": commit}}


def _write_tree(tmp_path, files):
    for rel, secs in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(secs), encoding="utf-8")
    # make mtimes distinct and ordered by list order
    base = 1_600_000_000
    for i, rel in enumerate(files):
        t = base + i * 3600
        os.utime(str(tmp_path / rel), (t, t))


V = lambda sev: {"id": "CVE-1", "severity": sev}         # noqa: E731


def test_collect_point_shape(tmp_path):
    p = tmp_path / "proj.json"
    p.write_text(json.dumps(_record("proj", [V("HIGH"), V("HIGH"), V("LOW"), V("weird")])), encoding="utf-8")
    pt = collect_point(str(p))
    assert pt["project"] == "proj" and pt["total"] == 4
    assert pt["counts"] == {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 1, "UNKNOWN": 1}
    assert pt["commit"] == "abc123def456"


def test_non_records_skipped(tmp_path):
    p = tmp_path / "doc.cdx.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}), encoding="utf-8")
    assert collect_point(str(p)) is None                    # SBOM doc, not an analysed record
    assert collect_point(str(tmp_path / "absent.json")) is None


def test_two_point_direction_decreasing(tmp_path):
    _write_tree(tmp_path, {
        "proj/proj.prev.json": _record("proj", [V("CRITICAL"), V("HIGH"), V("HIGH")]),
        "proj/proj.json": _record("proj", [V("HIGH")]),
    })
    res = series(str(tmp_path))
    proj = res["projects"][0]
    assert proj["points"] == 2 and proj["direction"] == "decreasing"
    assert proj["total_delta"] == -2 and "HIGH -2" in str(proj["severity_delta"]) or \
        proj["severity_delta"] == {"CRITICAL": -1, "HIGH": -1}
    assert "decreasing over 2 points" in proj["verdict"]


def test_one_point_is_data_not_trend(tmp_path):
    _write_tree(tmp_path, {"solo/solo.json": _record("solo", [V("LOW")])})
    res = series(str(tmp_path))
    proj = res["projects"][0]
    assert proj["points"] == 1 and proj["direction"] is None
    assert "data, not a trend" in proj["verdict"] and proj["total_delta"] is None


def test_missing_root_is_zero_projects(tmp_path):
    res = series(str(tmp_path / "nope"))
    assert res["records_scanned"] == 0 and res["project_count"] == 0


def test_csv_rows_written(tmp_path):
    _write_tree(tmp_path, {
        "a/a.prev.json": _record("a", [V("CRITICAL")]),
        "a/a.json": _record("a", [V("CRITICAL"), V("LOW")]),
        "b/b.json": _record("b", [V("MEDIUM")]),
    })
    res = series(str(tmp_path))
    csv_path = write_csv(res, str(tmp_path / "out"))
    rows = list(csv.reader(open(csv_path, encoding="utf-8")))
    assert rows[0] == ["project", "timestamp", "commit", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "total"]
    assert len(rows) == 4                                   # header + 2 points for a + 1 for b


def test_report_written(tmp_path):
    _write_tree(tmp_path, {"p/p.json": _record("p", [V("LOW")])})
    res = series(str(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "데이터지 트렌드가 아니다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["records_scanned"] == 1
    assert os.path.isfile(arts[2])                          # csv artifact


def test_cli_vuln_trend(tmp_path, monkeypatch):
    from bts_sbom_app.cli import main
    _write_tree(tmp_path, {"runs/p/p.json": _record("p", [V("HIGH")])})
    rc = main(["vuln-trend", "--evidence", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "vuln_trend.json")
