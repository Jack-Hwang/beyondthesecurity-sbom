"""AC: BSA-AC-1285. The 30-day retention view over the escalation ledger (the course corpus's ROA02
B17/B18 compliance-log contract, adapted honestly): the ledger itself is append-only evidence and is
NEVER modified or deleted; the view splits loaded escalations into within/past_retention by opened_at,
an unparsable or absent timestamp counts as unparsable (never silently inside the window), and the
boundary is exact (29d23h stays within, 30d is past)."""
from __future__ import annotations

import bts_sbom_app.escalation as esc


NOW = "2026-11-29T12:00:00+00:00"


def test_boundary_exact_and_report_shape():
    state = {
        "E-1": {"opened_at": "2026-11-28T12:00:00+00:00"},   # 1 day old -> within
        "E-2": {"opened_at": "2026-10-30T12:00:59+00:00"},   # 29d23h -> still within (ROA02-B18's edge)
        "E-3": {"opened_at": "2026-10-30T12:00:00+00:00"},   # exactly 30d -> past
        "E-4": {"opened_at": "2026-08-01T00:00:00+00:00"},   # far past
        "E-5": {"opened_at": ""},                            # absent timestamp -> unparsable, never "within"
        "E-6": {"opened_at": "not-a-date"},
    }
    v = esc.retention_view(state, now=NOW)
    assert v["days"] == 30 and v["total"] == 6
    assert v["within"] == ["E-1", "E-2"]
    assert v["past_retention"] == ["E-3", "E-4"]
    assert v["unparsable"] == ["E-5", "E-6"]


def test_ledger_file_is_never_touched(tmp_path):
    log = tmp_path / "escalations.jsonl"
    payload = esc.build("no_progress", "what about CVE-2020-7610?", "demo")
    esc.record(str(tmp_path), payload, now="2026-10-01T00:00:00+00:00")
    before = log.read_bytes()
    state = esc.load(str(tmp_path))
    v = esc.retention_view(state, now=NOW)
    assert v["past_retention"] == [payload["id"]]          # the record is 59 days old: past the window
    assert log.read_bytes() == before                      # append-only evidence: the view deleted nothing
