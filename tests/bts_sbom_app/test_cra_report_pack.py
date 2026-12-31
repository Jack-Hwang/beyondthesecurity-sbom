"""Round 60: the CRA Article 14 report pack (the SRP filing-pack gaps, clean-room) - three
stage drafts pre-filled from the record, character-limit validation with over-by counts,
awareness-time ledger the platform lacks, PEC annotation, CSIRT checklist, manual filing.
AC: BSA-AC-1578.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.cra_report_pack import _check_limit, build, write_report


def _rec():
    return {"name": "demo", "vulns": [
        {"id": "CVE-1", "severity": "CRITICAL", "package": "lib-a", "kev": True,
         "fixed_version": "2.0.0"},
        {"id": "CVE-2", "severity": "HIGH", "package": "lib-b", "kev": True},
        {"id": "CVE-3", "severity": "LOW", "package": "lib-c", "kev": False},
    ]}


def _ctx(**over):
    ctx = {"manufacturer": "ACME", "product": "edge-gw",
           "awareness": "2026-12-30T09:00:00+00:00", "malicious_suspected": True}
    ctx.update(over)
    return ctx


def test_limit_checker():
    assert _check_limit("title", "x" * 300) == {"field": "title", "over_by": 45, "limit": 255}
    assert _check_limit("title", "short") is None
    assert _check_limit("narrative", "y" * 4001)["over_by"] == 1


def test_three_stage_drafts_built():
    res = build(_rec(), _ctx())
    assert set(res["stages"]) == {"24h_early_warning", "72h_notification", "final_report"}
    fields = res["stages"]["24h_early_warning"]["fields"]
    assert fields["manufacturer"] == "ACME" and fields["product"] == "edge-gw"
    assert fields["malicious_action_suspected"] is True


def test_only_high_critical_kev_findings_flagged():
    res = build(_rec(), _ctx())
    assert res["flagged_findings"] == 2                     # LOW and non-KEV excluded
    assert "CVE-1" in res["stages"]["72h_notification"]["fields"]["general_nature"]


def test_deadlines_from_t0():
    res = build(_rec(), _ctx())
    d = res["deadlines"]
    assert d["24h"].startswith("2026-12-31T09:00")
    assert d["72h"].startswith("2027-01-02T09:00")


def test_awareness_ledger_and_platform_gap_note():
    res = build(_rec(), _ctx())
    assert res["awareness_t0"].startswith("2026-12-30")
    assert "기록하지 않으므로" in res["note"]
    assert "카운터를 믿지 말고" in res["note"]


def test_pec_annotation_only_72h():
    res = build(_rec(), _ctx(pec_requested=True))
    stages = res["stages"]
    assert stages["72h_notification"]["fields"]["pec_requested"] is True
    assert "REQUEST" in stages["72h_notification"]["pec_note"] or "요청" in stages["72h_notification"]["pec_note"]
    assert "pec_requested" not in stages["24h_early_warning"]["fields"]
    assert "pec_requested" not in stages["final_report"]["fields"]


def test_over_limit_named(tmp_path):
    long_title = "x" * 300
    res = build(_rec(), _ctx(product=long_title))
    assert any(o["field"] == "product" and o["over_by"] == 45 for o in res["over_limit"])
    md = write_report(res, str(tmp_path / "out"))
    assert "글자수 한도 초과" in open(md[0], encoding="utf-8").read()


def test_csirt_checklist_emitted(tmp_path):
    res = build(_rec(), _ctx())
    assert len(res["csirt_checklist"]) == 5
    assert any("main establishment" in q for q in res["csirt_checklist"])


def test_report_written(tmp_path):
    res = build(_rec(), _ctx())
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "초안이다" in md and "API가 없고" in md
    assert json.load(open(arts[1], encoding="utf-8"))["flagged_findings"] == 2


def test_cli_cra_report_pack(tmp_path):
    from bts_sbom_app.cli import main
    rec = tmp_path / "rec.json"
    rec.write_text(json.dumps(_rec()), encoding="utf-8")
    ctx = tmp_path / "ctx.json"
    ctx.write_text(json.dumps(_ctx()), encoding="utf-8")
    rc = main(["cra-report-pack", "--file", str(rec), "--context", str(ctx),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "cra_report_pack.json")
