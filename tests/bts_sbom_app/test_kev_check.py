"""Round 31: the CISA KEV feed check (report-only consumption of the operator's offline
catalog copy, clean-room) - listed findings carry the feed's own dates and ransomware flag,
overdue measured against today, no-id findings unmatchable, no mutation.
AC: BSA-AC-1546.
"""
from __future__ import annotations

import datetime
import json
import os

from bts_sbom_app.kev_check import check_record, load_feed, render_md, write_report


FEED = {
    "CVE-2021-44228": {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10",
                       "dueDate": "2021-12-20", "knownRansomwareCampaignUse": "Known"},
    "CVE-2020-9999": {"cveID": "CVE-2020-9999", "dateAdded": "2026-01-05",
                      "dueDate": "2027-06-01", "knownRansomwareCampaignUse": "Unknown"},
}


def _rec(vulns):
    return {"name": "demo", "vulns": vulns}


def test_feed_loads_and_refuses_non_catalog(tmp_path):
    good = tmp_path / "kev.json"
    good.write_text(json.dumps({"cves": list(FEED.values())}), encoding="utf-8")
    loaded = load_feed(str(good))
    assert len(loaded) == 2 and "CVE-2021-44228" in loaded
    p = tmp_path / "bad.json"
    p.write_text('{"title": "not a catalog"}', encoding="utf-8")
    assert load_feed(str(p)) is None
    p.write_text("{broken", encoding="utf-8")
    assert load_feed(str(p)) is None


def test_listed_with_dates_and_overdue():
    res = check_record(_rec([{"id": "CVE-2021-44228", "package": "log4j", "severity": "CRITICAL"}]), FEED,
                       today=datetime.date(2026, 12, 30))
    assert res["counts"]["listed"] == 1 and res["counts"]["overdue"] == 1
    r = res["listed"][0]
    assert r["dueDate"] == "2021-12-20" and r["days_overdue"] > 1800 and r["ransomware"] is True


def test_not_listed_and_no_id_separate():
    res = check_record(_rec([{"id": "CVE-2099-1111"},
                             {"package": "no-id-here"},
                             {"id": "CVE-2020-9999"}]), FEED)
    assert res["counts"] == {"listed": 1, "overdue": 0, "ransomware": 0,
                             "not_listed": 1, "no_id": 1}
    assert res["listed"][0]["days_overdue"] == 0                # future due date is not overdue


def test_sorted_overdue_first():
    res = check_record(_rec([{"id": "CVE-2020-9999"}, {"id": "CVE-2021-44228"}]), FEED,
                       today=datetime.date(2026, 12, 30))
    assert res["listed"][0]["id"] == "CVE-2021-44228"           # heavily overdue first


def test_report_only_no_mutation():
    rec = _rec([{"id": "CVE-2021-44228", "package": "log4j"}])
    before = json.dumps(rec, sort_keys=True)
    check_record(rec, FEED)
    assert json.dumps(rec, sort_keys=True) == before            # record untouched


def test_missing_feed_is_unmeasured(tmp_path):
    feed = load_feed(str(tmp_path / "absent.json"))
    assert feed is None                                         # caller reports unmeasured, never clean


def test_md_and_files(tmp_path):
    res = check_record(_rec([{"id": "CVE-2021-44228", "package": "log4j"}]), FEED,
                       today=datetime.date(2026, 12, 30))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "BOD 22-01" in md and "아무것도 내려받지 않는다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["listed"] == 1


def test_cli_kev_check(tmp_path):
    from bts_sbom_app.cli import main
    feed_p = tmp_path / "kev.json"
    feed_p.write_text(json.dumps({"cves": list(FEED.values())}), encoding="utf-8")
    rec_p = tmp_path / "rec.json"
    rec_p.write_text(json.dumps(_rec([{"id": "CVE-2021-44228"}])), encoding="utf-8")
    rc = main(["kev-check", "--file", str(rec_p), "--feed", str(feed_p),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "kev_check.json")
