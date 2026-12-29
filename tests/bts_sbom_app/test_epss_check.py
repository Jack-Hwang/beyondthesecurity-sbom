"""Round 32: the FIRST.org EPSS feed check (exploitation-probability complement to KEV,
report-only, clean-room) - operator CSV consumed, findings ranked by probability,
0.5 high-exposure heuristic counted, no mutation.
AC: BSA-AC-1547.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.epss_check import check_record, load_feed, write_report


def _feed_file(tmp_path, content):
    p = tmp_path / "epss.csv"
    p.write_text(content, encoding="utf-8")
    return load_feed(str(p))


CSV = ("cve,epss,percentile,date\n"
       "CVE-2021-44228,0.94,0.99,2026-12-29\n"
       "CVE-2020-9999,0.12,0.45,2026-12-29\n"
       "CVE-2023-1,0.55,0.80\n")                      # 3-column row (older format) must parse


def test_feed_parses_3_and_4_column_rows(tmp_path):
    feed = _feed_file(tmp_path, CSV)
    assert feed["CVE-2021-44228"]["epss"] == 0.94 and feed["CVE-2021-44228"]["date"] == "2026-12-29"
    assert feed["CVE-2023-1"]["epss"] == 0.55 and "date" not in feed["CVE-2023-1"]


def test_feed_refuses_non_csv(tmp_path):
    assert _feed_file(tmp_path, '{"not":"csv"}') is None
    assert _feed_file(tmp_path, "name,score\nx,1\n") is None     # wrong header refused
    assert _feed_file(tmp_path, "\x00\x01binary") is None        # header gate still applies
    assert _feed_file(tmp_path, "") is None


def test_ranked_desc_and_threshold_counted(tmp_path):
    feed = _feed_file(tmp_path, CSV)
    rec = {"name": "demo", "vulns": [
        {"id": "CVE-2020-9999", "package": "b"},
        {"id": "CVE-2021-44228", "package": "a", "severity": "CRITICAL"},
        {"id": "CVE-2023-1"},
        {"id": "CVE-NOPE"},
        {"package": "no-id"},
    ]}
    res = check_record(rec, feed)
    assert res["counts"] == {"matched": 3, "above_threshold": 2,
                             "not_in_feed": 1, "no_id": 1}
    assert res["ranked"][0]["id"] == "CVE-2021-44228"     # highest probability first
    assert res["max_epss"] == 0.94
    assert res["ranked"][0]["above_threshold"] is True
    assert res["ranked"][2]["above_threshold"] is False   # 0.12 below 0.5


def test_custom_threshold(tmp_path):
    feed = _feed_file(tmp_path, CSV)
    res = check_record({"name": "d", "vulns": [{"id": "CVE-2023-1"}]}, feed, threshold=0.55)
    assert res["counts"]["above_threshold"] == 1 and res["threshold"] == 0.55


def test_no_mutation(tmp_path):
    feed = _feed_file(tmp_path, CSV)
    rec = {"name": "d", "vulns": [{"id": "CVE-2021-44228"}]}
    before = json.dumps(rec, sort_keys=True)
    check_record(rec, feed)
    assert json.dumps(rec, sort_keys=True) == before


def test_empty_record_and_missing_feed(tmp_path):
    res = check_record({"name": "d", "vulns": []}, _feed_file(tmp_path, CSV))
    assert res["checked"] == 0 and res["max_epss"] is None
    assert load_feed(str(tmp_path / "absent.csv")) is None


def test_report_written(tmp_path):
    feed = _feed_file(tmp_path, CSV)
    res = check_record({"name": "d", "vulns": [{"id": "CVE-2021-44228"}]}, feed)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "추정치" in md and "KEV가 알려준다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["matched"] == 1


def test_cli_epss_check(tmp_path):
    from bts_sbom_app.cli import main
    csv_p = tmp_path / "epss.csv"
    csv_p.write_text(CSV, encoding="utf-8")
    rec_p = tmp_path / "rec.json"
    rec_p.write_text(json.dumps({"name": "d", "vulns": [{"id": "CVE-2021-44228"}]}), encoding="utf-8")
    rc = main(["epss-check", "--file", str(rec_p), "--feed", str(csv_p),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "epss_check.json")
