"""Round 76: fix-MTTR (the Snyk remediation-report convergence - mean time to remediate
and SLA compliance, clean-room, the metrics axis of the owner's fix loop) - file mtime as
the honest scan-time proxy (records carry no internal timestamp, the sbom-freshness
convention), first appearance to first later disappearance as time-to-fix, still-present
advisories OPEN with age measured to the latest record's mtime (never the wall clock),
alias grouping, SLA ratio per the operator's policy, unmeasured records counted as data.
AC: BSA-AC-1597.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.fix_mttr import _load_record, analyse, write_report

DAY = 86400.0
T0 = 1700000000.0


def _rec(root, name, fname, ids, mtime):
    p = root / (name or "proj")
    p.mkdir(parents=True, exist_ok=True)
    f = p / fname
    f.write_text(json.dumps({"name": name, "vulns": [{"id": i} for i in ids]}), encoding="utf-8")
    os.utime(f, (mtime, mtime))
    return f


def test_time_to_fix_and_open(tmp_path):
    _rec(tmp_path, "web", "r1.json", ["A", "B"], T0)
    _rec(tmp_path, "web", "r2.json", ["B"], T0 + 5 * DAY)          # A fixed in 5 days
    _rec(tmp_path, "web", "r3.json", ["B", "C"], T0 + 12 * DAY)    # C open
    res = analyse(str(tmp_path))
    p = [p for p in res["projects"] if p["project"] == "web"][0]
    assert p["status"] == "measured"
    assert p["fixed_count"] == 1 and p["open_count"] == 2          # B still present, C open
    assert p["mttr_mean_days"] == 5.0 and p["mttr_median_days"] == 5.0
    assert p["sla_ratio"] == 1.0                                    # 5 <= 30
    # the portfolio rolls the same numbers up
    assert res["portfolio"]["fixed_total"] == 1
    assert res["portfolio"]["mttr_mean_days"] == 5.0


def test_sla_ratio_and_median(tmp_path):
    _rec(tmp_path, "app", "r1.json", ["A", "B", "C"], T0)
    _rec(tmp_path, "app", "r2.json", [], T0 + 40 * DAY)            # all fixed, all late
    res = analyse(str(tmp_path), sla_days=30)
    p = res["projects"][0]
    assert p["fixed_count"] == 3 and p["sla_ratio"] == 0.0
    assert p["mttr_mean_days"] == 40.0


def test_alias_groups_one_advisory(tmp_path):
    p1 = tmp_path / "web"
    p1.mkdir(parents=True, exist_ok=True)
    f1 = p1 / "r1.json"
    f1.write_text(json.dumps({"name": "web", "vulns": [
        {"id": "GHSA-1", "aliases": ["CVE-2026-1111"]}]}), encoding="utf-8")
    os.utime(f1, (T0, T0))
    _rec(tmp_path, "web", "r3.json", ["CVE-2026-1111"], T0 + 4 * DAY)  # same advisory by alias
    res = analyse(str(tmp_path))
    proj = res["projects"][0]
    assert proj["fixed_count"] == 0 and proj["open_count"] == 1      # grouped, still open


def test_single_record_no_interval(tmp_path):
    _rec(tmp_path, "solo", "r1.json", ["A"], T0)
    res = analyse(str(tmp_path))
    assert res["projects"][0]["status"] == "no_interval"


def test_unmeasured_records_counted(tmp_path):
    _rec(tmp_path, "web", "r1.json", ["A"], T0)
    (tmp_path / "web" / "broken.json").write_text("{bad", encoding="utf-8")
    _rec(tmp_path, "web", "r3.json", [], T0 + DAY)
    res = analyse(str(tmp_path))
    assert res["unmeasured_records"] == 1
    p = [p for p in res["projects"] if p["project"] == "web"][0]
    assert p["fixed_count"] == 1                                    # A fixed despite the broken record


def test_load_record_shape(tmp_path):
    f = _rec(tmp_path, "proj", "r.json", ["A", "B"], T0)
    name, idlists = _load_record(str(f))
    assert name == "proj" and idlists == [["A"], ["B"]]
    assert _load_record(str(tmp_path / "nope.json")) is None


def test_absent_unmeasured(tmp_path):
    assert analyse(str(tmp_path / "nope"))["status"] == "not_present"
    (tmp_path / "void").mkdir()
    assert analyse(str(tmp_path / "void"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    _rec(tmp_path, "web", "r1.json", ["A"], T0)
    _rec(tmp_path, "web", "r2.json", [], T0 + 2 * DAY)
    res = analyse(str(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "mtime" in md and "운영자" in md
    assert json.load(open(arts[1], encoding="utf-8"))["portfolio"]["fixed_total"] == 1


def test_cli_fix_mttr(tmp_path):
    from bts_sbom_app.cli import main
    _rec(tmp_path, "web", "r1.json", ["A"], T0)
    _rec(tmp_path, "web", "r2.json", [], T0 + 2 * DAY)
    rc = main(["fix-mttr", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "fix_mttr.json")
