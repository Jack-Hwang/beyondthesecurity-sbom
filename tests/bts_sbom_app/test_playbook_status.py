# -*- coding: utf-8 -*-
"""playbook_status: the SBOM lifecycle playbook loop state as a chat tool (docs/SBOM_LIFECYCLE_PLAYBOOK.md;
AC: BSA-AC-1327).

계약: 읽기 전용 — evidence/sbom_playbook.json의 실측 상태를 보고한다. 루프를 돌리지도 패치하지도 않고,
파일이 없거나 읽을 수 없으면 그 사실을 말할 뿐 상태를 지어내지 않는다. 카드는 검증기(validate_cards)를
통과한 데이터만이고, 도구가 카드를 붙이면 A2UI 서페이스 후처리가 자동으로 트리를 합성한다(_run 경로).
"""
import os

from bts_sbom_app import chat as chatmod


def _open_playbook():
    return open(os.path.join(chatmod._repo_root(), "evidence", "sbom_playbook.json"), encoding="utf-8")


def _run_tool():
    return chatmod.run_tool(None, "playbook_status", {}, None, None, None, None, None, None, None)[0]


def test_tool_reports_the_real_playbook_state():
    """AC: BSA-AC-1327 — 커밋된 플레이북 파일의 실측 상태를 보고한다(이 저장소는 이터레이션 7회 이상을 함께 커밋한다)."""
    out = _run_tool()
    assert out["source"] == "playbook:state"
    joined = "\n".join(out["lines"])
    assert "플레이북" in joined and "처방" in joined and "시나리오 2개" in joined
    cards = out["cards"]
    assert [c["kind"] for c in cards] == ["stat_row", "table"]
    stat = {it["label"]: it["value"] for it in cards[0]["items"]}
    assert int(stat["시나리오"]) == 2 and int(stat["처방"]) >= 9
    head = cards[1]["head"]
    assert head == ["시나리오", "Iter", "프로젝트", "취약점", "패치"]
    import json as _json
    pb = _json.load(_open_playbook())
    newest = [max(sc["iterations"], key=lambda r: r["iteration"])["project"]
              for sc in pb["scenarios"].values() if sc.get("iterations")]
    joined_rows = " ".join(" ".join(row) for row in cards[1]["rows"])
    assert all(p in joined_rows for p in newest)                                   # 시나리오별 최신 행은 항상 있다(최신 우선 정렬)
    assert len(cards[1]["rows"]) <= 8                                              # 검증기 상한을 검증기가 지휘한다


def test_missing_file_is_reported_never_synthesised(tmp_path, monkeypatch):
    """파일이 없으면 없다고 말한다 — 상태를 지어내지 않는다."""
    monkeypatch.setattr(chatmod, "_repo_root", lambda: str(tmp_path))
    out = _run_tool()
    assert out["source"] == "playbook:missing"
    assert "없다" in "\n".join(out["lines"]) and not out.get("cards")


def test_unreadable_file_is_reported_never_synthesised(tmp_path, monkeypatch):
    """깨진 파일도 정직하게: 읽을 수 없다고 말한다."""
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "sbom_playbook.json").write_text("{broken", encoding="utf-8")
    monkeypatch.setattr(chatmod, "_repo_root", lambda: str(tmp_path))
    out = _run_tool()
    assert out["source"] == "playbook:unreadable" and not out.get("cards")


def test_tool_is_catalogued_read_only_and_project_free():
    """카탈로그 등록·no-project 가용·예/경계 문장 — 도구 설명 규율(C53)."""
    doc = chatmod.TOOL_CATALOG["playbook_status"]["doc"]
    assert "EXAMPLE" in doc and "BOUNDARY" in doc
    assert "playbook_status" in chatmod.NO_PROJECT_TOOLS
    assert chatmod.TOOL_EXAMPLES["playbook_status"][0] == "플레이북 상태 보여줘"


def test_card_bearing_tool_gets_a_composed_surface():
    """AC: BSA-AC-1327 — 도구 카드가 붙으면 _run의 서페이스 후처리가 트리를 합성한다(A2UI wave 2 재사용)."""
    class DummyIndex:
        def search(self, q, k=4, filters=None):
            return {"found": False, "coverage": 0.0, "results": []}
    bot = chatmod.Chatbot(DummyIndex(), projects={})
    out = bot._run(None, [{"tool": "playbook_status", "args": {}}])
    res = out[0]
    assert res.get("cards") and res.get("surface")
    comps = res["surface"]["updateComponents"]["components"]
    assert comps[0]["kind"] == "heading" and "플레이북" in comps[0]["text"]
    kinds = [c["kind"] for c in comps[1].get("children", [])]
    assert "stat_row" in kinds
