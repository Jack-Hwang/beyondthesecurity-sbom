"""The S5 RFP pack and the response kit (AC-1436): the mapping TEMPLATE (human-confirmed),
the SLA table, the tool proof, and the one-incident export folder.
AC: BSA-AC-1436.
"""
from __future__ import annotations

import os

from bts_sbom_app import incidents
from bts_sbom_app.rfp_pack import response_kit, rfp_pack

RFP_TEXT = "\n".join([
    "1. 개요: 침해사고 대응 서비스 용역",
    "2. 접수 후 1영업일 이내 담당자를 지정할 것",
    "3. 증거수집 완료 후 7일 이내 원인분석 보고서를 제출할 것",
    "4. IoC를 수집·관리할 것",
]) + "\n"


def test_pack_is_a_template_not_an_auto_claim(tmp_path):
    rfp = tmp_path / "rfp.txt"
    rfp.write_text(RFP_TEXT, encoding="utf-8")
    res = rfp_pack(str(rfp), str(tmp_path / "out"))
    assert res["rfp_lines"] == 4
    md = open(res["out"], encoding="utf-8").read()
    assert "확정 전" in md and "자동 주장하지 않는다" in md            # the mapping column stays for the human
    assert "1영업일" in md and "7일" in md and "14일" in md            # the clocks the machine enforces
    assert "법적" in md or "AI 판정이 아니다" in md                    # the disclaimer section exists
    assert os.path.isfile(tmp_path / "out" / "rfp_pack.md")


def test_pack_tool_proof_measured(tmp_path):
    rfp = tmp_path / "rfp.txt"
    rfp.write_text(RFP_TEXT, encoding="utf-8")
    res = rfp_pack(str(rfp), str(tmp_path / "out"))
    assert res["capabilities"] >= 8
    assert res["test_count"] > 500                                     # counted statically from tests/
    md = open(res["out"], encoding="utf-8").read()
    assert "의존성: **0개**" in md                                     # the self-SBOM proof is in the pack


def test_response_kit_exports_the_live_incident(tmp_path):
    ev = str(tmp_path / "ev")
    rec, err = incidents.create_incident(ev, {"org": "ACME", "title": "랜섬웨어 침해", "source": "customer", "envs": []})
    assert rec is not None, err
    rec, err = incidents.advance_incident(ev, rec["id"], {"assignee": "responders"})
    assert rec is not None, err
    rec, err = incidents.add_ioc(ev, rec["id"], {"type": "hash", "value": "a" * 64})
    assert rec is not None, err
    res = response_kit(rec["id"], ev, str(tmp_path / "kit"))
    names = {os.path.basename(a) for a in res["artifacts"]}
    assert names == {"incident.json", "sla_state.json", "iocs.json", "intake_report.md",
                     "cause_report.md", "evidence_checklist.md", "playbook.md"}
    assert res["iocs"] == 1 and res["stage"] == "interview"
    import json
    sla = json.load(open(tmp_path / "kit" / "sla_state.json", encoding="utf-8"))
    assert isinstance(sla, dict)


def test_response_kit_refuses_unknown_incident(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        response_kit("IR-20990101-dead", str(tmp_path / "ev"), str(tmp_path / "kit"))


def test_cli_rfp_pack(tmp_path):
    from bts_sbom_app.cli import main
    rfp = tmp_path / "rfp.txt"
    rfp.write_text(RFP_TEXT, encoding="utf-8")
    rc = main(["rfp-pack", "--rfp", str(rfp), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "rfp_pack.md")
