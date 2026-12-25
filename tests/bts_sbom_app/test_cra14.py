"""EU CRA Article 14 report drafts + deadline ledger (cra14.py). AC: BSA-AC-1358, BSA-AC-1359, BSA-AC-1360, BSA-AC-1361.

Everything here is local file I/O under ``tmp_path`` (cra.py's own JSON store + cra14.py's own JSONL ledger) -
no network, no injected transport needed: the module never calls out anywhere, which is itself the point of
AC-1360 ("it only drafts; it never submits anywhere").
"""
from __future__ import annotations

import json
import os

from bts_sbom_app import cra, cra14


def _rec(vulns):
    return {"name": "demo", "vulns": vulns}


def _kev_vuln(id_, package="pkg", version="1.0", severity="CRITICAL", kev=True, source="live-api"):
    return {"id": id_, "aliases": [], "package": package, "version": version, "severity": severity,
            "exploit": {"epss": 0.9, "epss_percentile": 0.99, "kev": kev, "source": source, "priority": "kev_confirmed" if kev else "low"}}


def test_kev_candidates_surfaces_only_kev_flagged_findings():
    """AC: BSA-AC-1358 - a KEV-flagged finding is surfaced with its id/package/version/evidence; a
    non-KEV finding (even one with high EPSS) is not."""
    kev_v = _kev_vuln("CVE-2021-44228", package="log4j-core")
    other_v = {"id": "CVE-2099-1", "aliases": [], "package": "safe-pkg", "version": "2.0", "severity": "LOW",
              "exploit": {"epss": 0.8, "kev": False, "source": "live-api", "priority": "critical"}}
    cands = cra14.kev_candidates(_rec([kev_v, other_v]))
    assert len(cands) == 1
    assert cands[0]["id"] == "CVE-2021-44228" and cands[0]["package"] == "log4j-core"
    assert "KEV" in cands[0]["evidence"]


def test_declare_from_candidate_requires_an_explicit_aware_at_and_keeps_aev_and_incident_separate(tmp_path):
    """AC: BSA-AC-1358 - the caller's aware_at (never "now") becomes the stored T0 for both of the 2 Article
    14 kinds, and the two kinds for the SAME id are recorded as 2 separate entries (cra.py dedups by id+kind)."""
    folder = str(tmp_path)
    cand = {"id": "CVE-2021-44228", "package": "log4j-core", "evidence": "CISA KEV (source: live-api)"}
    e1 = cra14.declare_from_candidate(folder, cand, aware_at="2026-12-01T00:00:00Z", kind="aev")
    e2 = cra14.declare_from_candidate(folder, cand, aware_at="2026-12-02T00:00:00Z", kind="incident")
    assert e1["aware_at"] == "2026-12-01T00:00:00Z" and e1["kind"] == "aev"
    assert e2["aware_at"] == "2026-12-02T00:00:00Z" and e2["kind"] == "incident"
    entries = cra.load_awareness(folder, now="2026-12-03T00:00:00Z")
    assert len(entries) == 2 and {e["kind"] for e in entries} == {"aev", "incident"}


def test_draft_early_warning_not_declared_reports_status_without_fabricating_a_draft(tmp_path):
    """AC: BSA-AC-1359 - an id never declared gets status "not_declared" and an EMPTY body, never invented text."""
    d = cra14.draft_early_warning(str(tmp_path), "CVE-9999-0001")
    assert d["status"] == "not_declared" and d["body"] == "" and d["submitted"] is False


def test_draft_early_warning_and_notification_use_scan_data_when_matched_and_todo_when_not(tmp_path):
    """AC: BSA-AC-1359 - severity pulled from the matched analysed record; manufacturer/channel/contact (fields
    the scan cannot know) are the literal TODO marker; the deadline/status come from cra.py's own clock."""
    folder = str(tmp_path)
    cand = {"id": "CVE-2021-44228", "package": "log4j-core", "evidence": "CISA KEV (source: live-api)"}
    cra14.declare_from_candidate(folder, cand, aware_at="2026-12-01T00:00:00Z", kind="aev")
    rec = _rec([_kev_vuln("CVE-2021-44228", package="log4j-core", severity="CRITICAL")])

    ew = cra14.draft_early_warning(folder, "CVE-2021-44228", rec=rec, now="2026-12-03T00:00:00Z")
    assert ew["status"] == "overdue"                             # 2026-12-02T00:00:00Z due, "now" is a day later
    assert ew["due"] == "2026-12-02T00:00:00Z"
    assert "CRITICAL" in ew["body"]
    assert cra14.TODO in ew["body"]                               # manufacturer/channel/contact stay TODO
    assert "DRAFT ONLY" in ew["body"]

    nt = cra14.draft_notification(folder, "CVE-2021-44228", rec=rec, now="2026-12-03T00:00:00Z")
    assert nt["due"] == "2026-12-04T00:00:00Z" and nt["status"] == "open"
    assert "CRITICAL" in nt["body"]


def test_draft_final_report_awaits_mitigation_then_drafts_with_the_14_day_due_once_recorded(tmp_path):
    """AC: BSA-AC-1360 - before mitigation_available is recorded the final-report draft is "awaiting_input"
    with an empty body (never a guessed due date); once recorded, the draft's due is mitigation + 14 days for
    an aev entry, and the draft body is never submitted/sent (submitted stays False, channel stays blank)."""
    folder = str(tmp_path)
    cand = {"id": "CVE-2021-44228", "package": "log4j-core"}
    cra14.declare_from_candidate(folder, cand, aware_at="2026-12-01T00:00:00Z", kind="aev")

    before = cra14.draft_final_report(folder, "CVE-2021-44228", now="2026-12-10T00:00:00Z")
    assert before["status"] == "awaiting_input" and before["body"] == ""

    cra14.declare_from_candidate(folder, cand, aware_at="2026-12-01T00:00:00Z", kind="aev",
                                 mitigation_available="2026-12-05T00:00:00Z")
    after = cra14.draft_final_report(folder, "CVE-2021-44228", now="2026-12-10T00:00:00Z")
    assert after["due"] == "2026-12-19T00:00:00Z"                 # 2026-12-05 + 14 days
    assert after["status"] == "open"
    assert after["submitted"] is False and after["channel"] == ""
    assert "Corrective measure implemented" in after["body"]
    assert "not submitted, not sent" in after["body"]


def test_poll_deadlines_appends_one_jsonl_row_per_entry_and_overdue_lists_only_breached_entries(tmp_path):
    """AC: BSA-AC-1361 - exactly 1 JSONL line per declared entry per poll (2 entries x 2 polls = 4 lines), and
    overdue() returns only the entry with a breached slot, not the one still within its deadlines."""
    folder = str(tmp_path)
    cra14.declare_from_candidate(folder, {"id": "CVE-OVERDUE"}, aware_at="2026-01-01T00:00:00Z", kind="aev")
    cra14.declare_from_candidate(folder, {"id": "CVE-FRESH"}, aware_at="2026-12-24T00:00:00Z", kind="aev")
    now = "2026-12-25T00:00:00Z"

    rows1 = cra14.poll_deadlines(folder, now=now)
    rows2 = cra14.poll_deadlines(folder, now=now)
    assert len(rows1) == 2 and len(rows2) == 2
    ledger_path = os.path.join(folder, "cra14", "deadlines.jsonl")
    with open(ledger_path, "r", encoding="utf-8") as fh:
        lines = [json.loads(l) for l in fh if l.strip()]
    assert len(lines) == 4
    assert all(l["event"] == "deadline_polled" for l in lines)

    breached = cra14.overdue(folder, now=now)
    assert {e["id"] for e in breached} == {"CVE-OVERDUE"}
