"""Round 67: the ENISA EUVD feed check (the third feed consumer closing the AC-1245 named
gap, clean-room) - operator offline export matched by CVE and ENISA ID, report-only.
AC: BSA-AC-1585.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.euvd_check import check_record, load_euvd, write_report

FEED = [
    {"id": "EUVD-2024-0001", "cve": "CVE-2024-0001", "baseScore": "9.8",
     "description": "critical remote code execution"},
    {"id": "EUVD-2024-0002", "cve": "CVE-2024-0002", "baseScore": "5.5",
     "description": "moderate issue"},
]


def _rec():
    return {"name": "demo", "vulns": [
        {"id": "CVE-2024-0001", "package": "lib-a", "severity": "CRITICAL"},
        {"id": "CVE-9999-9999", "package": "lib-b", "severity": "LOW"},
        {"id": "EUVD-2024-0002", "package": "lib-c", "aliases": ["CVE-2024-0002"],
         "severity": "MEDIUM"},
        {"package": "no-id"},
    ]}


def test_load_and_refuse(tmp_path):
    p = tmp_path / "euvd.json"
    p.write_text(json.dumps(FEED), encoding="utf-8")
    feed = load_euvd(str(p))
    assert feed is not None and "CVE-2024-0001" in feed and "EUVD-2024-0001" in feed
    (tmp_path / "bad.json").write_text('{"not": "a list"}', encoding="utf-8")
    assert load_euvd(str(tmp_path / "bad.json")) is None
    assert load_euvd(str(tmp_path / "absent.json")) is None


def test_match_by_cve_and_enisa_alias(tmp_path):
    p = tmp_path / "euvd.json"
    p.write_text(json.dumps(FEED), encoding="utf-8")
    feed = load_euvd(str(p))
    res = check_record(_rec(), feed)
    assert res["counts"]["matched"] == 2
    assert res["counts"]["not_in_feed"] == 1 and res["counts"]["no_id"] == 1
    by_id = {r["id"]: r for r in res["matches"]}
    assert by_id["CVE-2024-0001"]["base_score"] == "9.8"
    assert by_id["EUVD-2024-0002"]["matched_by"] == "EUVD-2024-0002"  # first id wins


def test_no_feed_honest(tmp_path):
    res = check_record(_rec(), {"CVE-X": {}})
    assert res["feed_size"] == 1


def test_report_written(tmp_path):
    p = tmp_path / "euvd.json"
    p.write_text(json.dumps(FEED), encoding="utf-8")
    feed = load_euvd(str(p))
    res = check_record(_rec(), feed)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "ENISA" in md and "아무것도 내려받지 않는다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["matched"] == 2


def test_cli_euvd_check(tmp_path):
    from bts_sbom_app.cli import main
    fp = tmp_path / "euvd.json"
    fp.write_text(json.dumps(FEED), encoding="utf-8")
    rp = tmp_path / "rec.json"
    rp.write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["euvd-check", "--file", str(rp), "--feed", str(fp),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "euvd_check.json")
