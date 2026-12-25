"""Re-match stored analysed projects against current advisories (watch.py). AC: BSA-AC-1362, BSA-AC-1363, BSA-AC-1364.

Every OSV/local-DB lookup is injected (``query_fn``/``local_db_fn``) and every webhook send is injected
(``send_fn``) or refused before any sender is called - no test here touches the network, and the suite's
autouse ``no_network`` fixture (conftest.py) would fail loudly (AssertionError) if anything tried through
``net.py``'s real transport path.
"""
from __future__ import annotations

import json
import os

import pytest
from conftest import V3_98, adv

from bts_sbom_app import pipeline, watch


def _write_project(evidence: str, name: str, components, vulns):
    folder = os.path.join(evidence, name)
    os.makedirs(folder, exist_ok=True)
    rec = {"schema": pipeline.PROJECT_SCHEMA, "name": name, "components": components, "vulns": vulns, "error": None}
    with open(os.path.join(folder, name + ".json"), "w", encoding="utf-8") as fh:
        json.dump(rec, fh)
    return rec


def _comp(name="requests", version="2.19.0", ecosystem="pypi"):
    return {"name": name, "version": version, "ecosystem": ecosystem, "purl": "pkg:pypi/%s@%s" % (name, version)}


def _ok_query(raw):
    def qf(name, version, ecosystem):
        return raw, True
    return qf


def test_rematch_project_reports_a_new_alert_for_a_freshly_found_critical_vulnerability():
    """AC: BSA-AC-1362 - a component with NO stored vulns now has a live CRITICAL hit: reported as a NEW
    alert using changes.py's own "new_at_or_above_threshold" vocabulary, not a bespoke kind."""
    rec = {"name": "demo", "components": [_comp()], "vulns": []}
    raw = [adv("GHSA-req1-aaaa-aaaa", ["CVE-2020-1111"], "requests", "PyPI", "0", "2.20.0", V3_98)]
    res = watch.rematch_project("demo", rec, query_fn=_ok_query(raw))

    assert res["components_checked"] == 1 and res["unmeasured"] == []
    assert len(res["new_alerts"]) == 1
    alert = res["new_alerts"][0]
    assert alert["kind"] == "new_at_or_above_threshold" and alert["severity"] == "critical"
    assert len(res["new_vulns"]) == 1 and res["new_vulns"][0]["id"] in ("CVE-2020-1111", "GHSA-req1-aaaa-aaaa")


def test_rematch_project_reports_0_new_alerts_when_the_advisory_is_already_in_the_stored_record():
    """AC: BSA-AC-1364 - the SAME advisory the stored scan already recorded is re-queried: 0 new alerts, 0 new
    vulns, verdict "same" (never re-reported as if it just appeared)."""
    raw = [adv("GHSA-req1-aaaa-aaaa", ["CVE-2020-1111"], "requests", "PyPI", "0", "2.20.0", V3_98)]
    baseline_vulns = watch._vulns_from_osv_raw(raw, "requests", "2.19.0", "pypi", _comp()["purl"])
    rec = {"name": "demo", "components": [_comp()], "vulns": baseline_vulns}

    res = watch.rematch_project("demo", rec, query_fn=_ok_query(raw))
    assert res["new_alerts"] == [] and res["new_vulns"] == [] and res["verdict"] == "same"


def test_rematch_project_marks_a_component_unmeasured_when_osv_and_the_local_db_both_miss():
    """AC: BSA-AC-1362 - OSV unreachable (ok=False) AND no local-DB entry: the component is named unmeasured
    with a reason, never silently counted as "0 vulnerabilities found"."""
    rec = {"name": "demo", "components": [_comp()], "vulns": []}

    def failing_query(name, version, ecosystem):
        return None, False

    res = watch.rematch_project("demo", rec, query_fn=failing_query, local_db_fn=lambda n, v, e: None)
    assert res["components_checked"] == 0
    assert res["unmeasured"] == [{"name": "requests", "version": "2.19.0", "ecosystem": "pypi", "reason": "osv_unreachable_no_local_db"}]
    assert res["new_alerts"] == []


def test_rematch_project_offline_flag_never_calls_the_live_query_fn():
    """AC: BSA-AC-1362 - offline=True skips the live query entirely (a component with no local-DB entry is
    "unmeasured"/"offline"; one the local DB DOES have is still measured from that cache)."""
    def forbidden_query(name, version, ecosystem):
        raise AssertionError("query_fn must never be called when offline=True")

    raw = [adv("GHSA-req1-aaaa-aaaa", ["CVE-2020-1111"], "requests", "PyPI", "0", "2.20.0", V3_98)]
    rec = {"name": "demo", "components": [_comp(name="requests"), _comp(name="flask", version="0.9")], "vulns": []}

    def local_db(name, version, ecosystem):
        return raw if name == "requests" else None

    res = watch.rematch_project("demo", rec, offline=True, query_fn=forbidden_query, local_db_fn=local_db)
    assert res["components_checked"] == 1
    assert res["unmeasured"] == [{"name": "flask", "version": "0.9", "ecosystem": "pypi", "reason": "offline"}]
    assert len(res["new_alerts"]) == 1


def test_watch_all_enumerates_every_stored_project_and_appends_one_ledger_row_each(tmp_path):
    """AC: BSA-AC-1364 - cli.project_records' own enumeration of the evidence folder is what watch_all walks;
    2 stored projects -> 2 results and exactly 2 "watch_checked" ledger rows."""
    evidence = str(tmp_path)
    _write_project(evidence, "alpha", [_comp(name="requests")], [])
    _write_project(evidence, "beta", [_comp(name="flask", version="0.8")], [])

    def empty_query(name, version, ecosystem):
        return [], True

    out = watch.watch_all(evidence, query_fn=empty_query)
    assert out["projects_checked"] == 2
    ledger = os.path.join(evidence, "watch", "watch_ledger.jsonl")
    with open(ledger, "r", encoding="utf-8") as fh:
        rows = [json.loads(l) for l in fh if l.strip()]
    assert sorted(r["project"] for r in rows if r["event"] == "watch_checked") == ["alpha", "beta"]


def test_watch_all_webhook_stays_off_without_an_explicit_dry_run_false(tmp_path):
    """AC: BSA-AC-1363 - a configured webhook URL with the DEFAULT dry_run=True never calls send_fn, and the
    payload it builds carries only aggregate/advisory fields - 0 local paths, 0 secret-looking values."""
    evidence = str(tmp_path)
    raw = [adv("GHSA-req1-aaaa-aaaa", ["CVE-2020-1111"], "requests", "PyPI", "0", "2.20.0", V3_98)]
    _write_project(evidence, "alpha", [_comp()], [])

    def forbidden_send(url, payload):
        raise AssertionError("send_fn must never be called while dry_run is True")

    out = watch.watch_all(evidence, query_fn=_ok_query(raw), webhook_url="http://pypi.org/hook", send_fn=forbidden_send)
    wh = out["results"][0]["webhook"]
    assert wh["sent"] is False and wh["reason"] == "dry_run"
    blob = json.dumps(wh["payload"])
    assert evidence not in blob and os.sep not in blob
    assert set(wh["payload"]) == {"schema", "project", "checked_at", "new_count", "alerts"}


def test_notify_refuses_a_private_or_metadata_host_without_ever_calling_send_fn(tmp_path):
    """AC: BSA-AC-1363 - even with dry_run=False, a loopback/metadata URL is refused by the SAME SSRF guard
    (netaddr.py, via net.py) every other outbound call in this app obeys, and send_fn is never invoked."""
    evidence = str(tmp_path)

    def forbidden_send(url, payload):
        raise AssertionError("send_fn must never be called for an SSRF-refused URL")

    res = {"checked_at": "2026-12-25T00:00:00Z", "new_alerts": [{"kind": "new_at_or_above_threshold", "severity": "critical", "id": "CVE-X", "package": "p", "version": "1"}]}
    for bad_url in ("http://127.0.0.1:9999/hook", "http://169.254.169.254/latest/meta-data"):
        out = watch.notify(evidence, "alpha", res, url=bad_url, dry_run=False, send_fn=forbidden_send)
        assert out["sent"] is False
        assert out["reason"] == "egress_blocked_host"


def test_notify_sends_through_an_injected_send_fn_and_logs_the_outcome(tmp_path):
    """AC: BSA-AC-1363 - a public, allow-listed host with dry_run=False DOES call the injected sender, and the
    webhook ledger records exactly 1 "webhook_sent" row."""
    evidence = str(tmp_path)
    sent = []

    def fake_send(url, payload):
        sent.append((url, payload))
        return True

    res = {"checked_at": "2026-12-25T00:00:00Z",
          "new_alerts": [{"kind": "new_at_or_above_threshold", "severity": "critical", "id": "CVE-X", "package": "p", "version": "1"}]}
    out = watch.notify(evidence, "alpha", res, url="http://pypi.org/hook", dry_run=False, send_fn=fake_send)
    assert out["sent"] is True and len(sent) == 1
    ledger = os.path.join(evidence, "watch", "watch_ledger.jsonl")
    with open(ledger, "r", encoding="utf-8") as fh:
        rows = [json.loads(l) for l in fh if l.strip()]
    assert [r["event"] for r in rows] == ["webhook_sent"]
