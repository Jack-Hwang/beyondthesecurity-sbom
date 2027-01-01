# -*- coding: utf-8 -*-
"""turn_receipt.py: the turn receipt (round 60 - the YouTube agent-UX adoption, the receipt
pattern from the 피클·뮤즈·닷츠 comparison). AC: BSA-AC-1593.

계약: 매 턴이 끝나면 영수증이 붙는다 — 실행 도구 수, 변경 여부(뮤테이션 도구 상세+되돌리기 경로),
제3자 데이터 출처(OSV.dev·deps.dev 등), 인용 수. 영수증은 결정론 조립(모델이 쓰지 않음)이며,
검증된 ui_cards만 담는다. 도구가 하나도 안 돌면 영수증도 없다(None=정직 부재).
"""
import json

from bts_sbom_app.turn_receipt import build, as_cards

STAGE = {"route": 120, "retrieval": 900, "verify": 200, "generate": 300}
REC = {"claims": [{"t": 1}, {"t": 2}], "license": {"stats": {"by_source": {"deps.dev": 6, "osv.dev": 12}}}}
READ_TOOLS = ["overview", "top_vulns"]
MUT_TOOLS = ["apply_patch", "record_decision"]


def test_read_only_turn_receipt():
    """읽기 전용 턴: 변경 없음 + 제3자 출처 + 인용 수."""
    r = build(READ_TOOLS, STAGE, REC, [])
    assert r is not None
    cards = as_cards(r)
    assert [c["kind"] for c in cards] == ["stat_row", "kv", "table"]
    stat = {it["label"]: it["value"] for c in cards if c["kind"] == "stat_row" for it in c["items"]}
    assert stat["실행 도구"] == "2" and stat["변경"] == "0" and stat["되돌리기"] == "해당 없음"
    kv = {it["k"]: it["v"] for c in cards if c["kind"] == "kv" for it in c["items"]}
    assert "읽기 전용" in kv.get("변경", "") or kv.get("변경") == "없음 — 이 턴은 읽기 전용이었다"
    assert "OSV.dev" in kv.get("제3자 데이터", "") and "deps.dev" in kv.get("제3자 데이터", "")
    assert "2건" in kv.get("인용", "")
    table = [c for c in cards if c["kind"] == "table"][0]
    assert len(table["rows"]) == 2 and table["rows"][0][1] == "overview"


def test_mutation_turn_carries_undo_path():
    """apply_patch 턴: 되돌리기 상태 '가능' + patch_undo 경로 노출."""
    r = build(MUT_TOOLS, STAGE, REC, [])
    assert r["undo_state"] == "가능"
    assert len(r["mutations"]) == 2
    detail = " ".join(m["detail"] for m in r["mutations"])
    assert "patch_undo" in detail
    kv = {it["k"]: it["v"] for c in as_cards(r) if c["kind"] == "kv" for it in c["items"]}
    assert any("patch_undo" in v for v in kv.values())


def test_record_decision_says_ledger_permanent():
    """VEX 결정 기록: 되돌리기 불가(원장) 정직 고지."""
    r = build(["record_decision"], STAGE, REC, [])
    assert r["undo_state"] == "불가(원장)"
    assert any("원장" in m["detail"] for m in r["mutations"])


def test_empty_turn_gets_no_receipt():
    """도구가 하나도 안 돌면 영수증도 없다 — 정직 부재."""
    assert build([], STAGE, REC, []) is None


def test_total_ms_in_stat_row():
    """소요 = stage_ms 합계(초 단위 반올림)."""
    r = build(READ_TOOLS, STAGE, REC, [])
    stat = {it["label"]: it["value"] for c in as_cards(r) if c["kind"] == "stat_row" for it in c["items"]}
    assert stat["소요"] == "1.5s"


def test_surface_wire_integration():
    """영수증 카드가 validate_cards를 통과하고 surface_wire로 조립된다(A2UI wave 2 재사용)."""
    from bts_sbom_app import ui_cards, a2ui_surface
    r = build(MUT_TOOLS, STAGE, REC, [])
    clean, _ = ui_cards.validate_cards(r["cards"])
    assert len(clean) == len(r["cards"])
    wire = a2ui_surface.surface_wire("receipt", "turn-receipt", clean, {})
    assert wire is not None
    comps = wire["updateComponents"]["components"]
    assert comps[0]["kind"] == "heading" and "턴 영수증" in comps[0]["text"]
    assert comps[1]["kind"] == "row" and len(comps[1]["children"]) == 1  # compact(stat_row)만 row
    assert comps[2]["kind"] == "column" and len(comps[2]["children"]) >= 2  # kv+table → column
