"""Round 47: the finding provenance rollup (windshock's provenance grading, clean-room,
integration series finale) - 3 measured classes from the record's own stamps, confirmation
transitions by advisory id, semantics stated (match confirmation, not exploitation).
AC: BSA-AC-1562.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.provenance_rollup import analyse, grade_record, write_report


def _rec(vulns, name="demo"):
    return {"name": name, "vulns": vulns}


def test_three_classes_measured():
    counts = grade_record(_rec([
        {"id": "CVE-1", "affects_confirmed": True},
        {"id": "CVE-2", "affects_confirmed": False, "files": ["app.py"]},
        {"id": "CVE-3", "affects_confirmed": False},
        {"id": "CVE-4"},                                   # key absent -> ungraded
    ]))
    assert counts == {"confirmed": 1, "source_evidence": 1, "neither": 1, "ungraded": 1}


def test_ungraded_is_absence_not_clean():
    res = analyse(_rec([{"id": "CVE-9"}]))
    assert res["counts"]["ungraded"] == 1
    md = write_report(res, __import__("tempfile").mkdtemp())
    assert "결측을 깨끗한 청구서로 읽지 않는다" in open(md[0], encoding="utf-8").read()


def test_all_confirmed_is_scanner_property_stated():
    res = analyse(_rec([{"id": "CVE-1", "affects_confirmed": True},
                        {"id": "CVE-2", "affects_confirmed": True}]))
    assert res["counts"]["confirmed"] == 2
    assert "배지가 아니다" in res["note"]


def test_transitions_lost_gained_stable():
    prev = _rec([
        {"id": "CVE-1", "package": "a", "affects_confirmed": True},
        {"id": "CVE-2", "package": "b", "affects_confirmed": False},
        {"id": "CVE-3", "package": "c", "affects_confirmed": True}], name="p")
    cur = _rec([
        {"id": "CVE-1", "package": "a", "affects_confirmed": False},   # lost
        {"id": "CVE-2", "package": "b", "affects_confirmed": True},    # gained
        {"id": "CVE-3", "package": "c", "affects_confirmed": True}])   # stable
    res = analyse(cur, prev)
    t = res["transitions"]
    assert t["lost"] == ["CVE-1"] and t["gained"] == ["CVE-2"] and t["stable"] == 1


def test_no_prev_no_transitions():
    res = analyse(_rec([{"id": "CVE-1", "affects_confirmed": True}]))
    assert res["transitions"] is None


def test_report_written(tmp_path):
    res = analyse(_rec([{"id": "CVE-1", "affects_confirmed": True}]))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "매칭의 확인이지 악용 확인이 아니다" in md and "kev-check" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["confirmed"] == 1


def test_cli_provenance_rollup(tmp_path):
    from bts_sbom_app.cli import main
    cur = tmp_path / "cur.json"
    cur.write_text(json.dumps(_rec([{"id": "CVE-1", "affects_confirmed": True}])), encoding="utf-8")
    prev = tmp_path / "prev.json"
    prev.write_text(json.dumps(_rec([{"id": "CVE-1", "affects_confirmed": False}])), encoding="utf-8")
    rc = main(["provenance-rollup", "--file", str(cur), "--prev", str(prev),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "provenance_rollup.json")
