# -*- coding: utf-8 -*-
"""a2ui_surface.py: A2UI 표면 프로토콜 2차 채택 - 컴포넌트 트리·와이어 봉투·중간 스트리밍 (docs/A2UI_INTEGRATION.md;
AC: BSA-AC-1317, BSA-AC-1318).

계약: UI는 결정론 후처리만 만든다(모델은 절대 컴포넌트를 쓰지 않는다). 트리는 폐쇄 카탈로그(잎 8종 + 구조 6종)로
검증되고, 검증 실패는 폐기+사유로 남으며 산문이 항상 대답을 운반한다. 서페이스는 createSurface/updateComponents/
updateDataModel 3봉투로 이동하고 같은 입력은 같은 와이어를 낳는다(결정론 - id는 턴별 s1, s2, ...). 스트리밍은
도구가 끝나는 즉시 surface_update로 나가고 final이 같은 서페이스를 다시 운반한다(늦게 붙은 클라이언트도 잃지 않는다).
렌더 경계는 도크의 esc()이고 서버 쪽은 데이터만 자른다(값이 마크업처럼 생겨도 데이터로 간주).
AC-1318 조합 규칙: compact 카드(stat_row·findings_badges)는 row로 옆배치, 나머지는 column으로 쌓는다.
"""
from bts_sbom_app import a2ui_surface as amod
from bts_sbom_app import chat as chatmod
from bts_sbom_app import chat_stream, cli, evals, pipeline, ui_cards
from conftest import FakeScanner


# --------------------------------------------------------------------------- 폐쇄 카탈로그 (구조 6종 + 잎 8종)
def test_structural_kinds_validate_and_reject():
    ok, why = amod.validate_component({"kind": "heading", "text": "현황", "level": 4})
    assert ok == {"kind": "heading", "text": "현황", "level": 4} and why is None
    c1, r1 = amod.validate_component({"kind": "heading", "text": "x", "level": 9})      # 수준 2~5 밖
    assert c1 is None and "폐기" in r1
    c2, r2 = amod.validate_component({"kind": "heading", "text": "x", "color": "red"})  # additionalProperties: false
    assert c2 is None and "color" in r2
    c3, r3 = amod.validate_component({"kind": "mystery"})                               # 카탈로그에 없는 kind
    assert c3 is None and "mystery" in r3
    assert "surface" not in amod.STRUCTURAL_CATALOG and "surface" not in ui_cards.CATALOG  # A2UI가 예약한 이름
    assert set(amod.STRUCTURAL_CATALOG) == {"heading", "text", "divider", "row", "column", "card"}


def test_tree_depth_and_component_budgets():
    deep = {"kind": "column", "children": [{"kind": "text", "text": "leaf"}]}
    for _ in range(amod.MAX_DEPTH + 2):                     # 한도를 넘게 중첩
        deep = {"kind": "column", "children": [deep]}
    c, r = amod.validate_component(deep)
    assert c is None and "깊이" in r
    kids = [{"kind": "text", "text": "t%d" % i} for i in range(12)]
    ok, _ = amod.validate_component({"kind": "row", "children": kids})
    assert ok and len(ok["children"]) == amod.MAX_CHILDREN  # 초과분은 잘라내고 유효한 트리는 산다
    root = [{"kind": "divider"}] * 30
    clean, reasons = amod.validate_tree(root)
    assert len(clean) == amod.MAX_COMPONENTS and reasons    # 24 예산: 넘는 것은 폐기 사유로 남는다


def test_leaf_kinds_delegate_to_the_single_field_truth():
    kv = {"kind": "kv", "title": "조회", "items": [{"k": "pkg", "v": "requests 2.19.1"}]}
    ok, why = amod.validate_component(kv)
    assert ok and ok["items"][0]["v"] == "requests 2.19.1" and why is None
    bad, rb = amod.validate_component({"kind": "kv", "title": "조회", "items": [], "extra": 1})
    assert bad is None and rb is not None                   # 잎도 같은 엄격 규칙(제목·선언 필드)
    notitle, rn = amod.validate_component({"kind": "kv", "items": [{"k": "a", "v": "b"}]})
    assert notitle is None and "제목" in rn
    badhex, rh = amod.validate_component({"kind": "approval_request", "title": "승인", "gate": "patch",
                                          "summary": "s", "code": "ZZZZ"})
    assert badhex is None and rh is not None                # 승인 코드는 hex만 (게이트 위조 차단)


# --------------------------------------------------------------------------- 와이어 3봉투 (결정론)
def test_wire_envelopes_shape_and_determinism():
    cards = ui_cards.validate_cards([{"kind": "stat_row", "title": "현황",
                                      "items": [{"label": "컴포넌트", "value": "2"}]}])[0]
    w1 = amod.surface_wire("s1", "overview", cards, {"source": "project:demo:overview"})
    w2 = amod.surface_wire("s1", "overview", cards, {"source": "project:demo:overview"})
    assert w1 == w2                                         # 같은 입력 = 같은 와이어 (결정론)
    assert set(w1) == {"createSurface", "updateComponents", "updateDataModel"}
    assert w1["createSurface"] == {"surfaceId": "s1", "catalogId": amod.CATALOG_ID}
    comps = w1["updateComponents"]["components"]
    assert comps[0]["kind"] == "heading" and comps[0]["text"] == "프로젝트 현황"
    assert comps[1]["kind"] == "row" and comps[1]["children"][0]["kind"] == "stat_row"   # compact card -> side-by-side row
    assert w1["updateDataModel"]["dataModel"]["tool"] == "overview"
    assert w1["updateDataModel"]["dataModel"]["source"] == "project:demo:overview"
    assert amod.surface_wire("s2", "unknown_tool", cards) is not None   # 라벨 없는 도구는 이름 그대로 (거짓 없음)


def test_empty_cards_never_compose_a_surface():
    assert amod.compose_surface("s1", "overview", []) is None
    assert amod.surface_wire("s1", "overview", []) is None


def test_hostile_text_stays_data_and_gets_clipped():
    long_bad = "<script>alert(1)</script> " * 20            # 마크업처럼 생긴 값도 데이터로 운반된다 - 렌더 경계는 esc()
    kv = {"kind": "kv", "title": "x" * 200, "items": [{"k": "a", "v": long_bad}]}
    ok, _ = amod.validate_component(kv)
    assert ok["title"] == "x" * ui_cards.MAX_STR            # 서버는 자르고
    assert "<script>" in ok["items"][0]["v"][:60]           # 해석하지 않는다(도크 esc가 실제 방어)
    assert len(ok["items"][0]["v"]) <= 60


# --------------------------------------------------------------------------- 조합 규칙 (compact는 row, 나머지는 column)
def test_composition_groups_compact_cards_side_by_side():
    """AC: BSA-AC-1318"""
    stat = ui_cards.validate_cards([{"kind": "stat_row", "title": "현황", "items": [{"label": "c", "value": "1"}]}])[0][0]
    badges = ui_cards.validate_cards([{"kind": "findings_badges", "title": "분포", "counts": {"HIGH": 2}}])[0][0]
    kv = ui_cards.validate_cards([{"kind": "kv", "title": "조회", "items": [{"k": "a", "v": "b"}]}])[0][0]
    w = amod.surface_wire("s1", "overview", [stat, badges])
    comps = w["updateComponents"]["components"]
    assert [c["kind"] for c in comps] == ["heading", "row"]                 # 전부 compact면 row 하나
    assert [c["kind"] for c in comps[1]["children"]] == ["stat_row", "findings_badges"]
    w2 = amod.surface_wire("s2", "vuln_lookup", [stat, kv, badges])
    kinds = [c["kind"] for c in w2["updateComponents"]["components"]]
    assert kinds == ["heading", "row", "column"]                            # mixed: compact는 row, kv는 column
    assert [c["kind"] for c in w2["updateComponents"]["components"][2]["children"]] == ["kv"]
    w3 = amod.surface_wire("s3", "top_vulns", [kv])
    assert [c["kind"] for c in w3["updateComponents"]["components"]] == ["heading", "column"]  # compact 없으면 column만
    assert w2["updateDataModel"]["dataModel"]["cards"] == 3                 # 카드 수는 레이아웃 무관하게 실측


# --------------------------------------------------------------------------- 카탈로그 협상 페이로드
def test_catalog_doc_is_the_leaf_plus_structural_union():
    rows = {r["kind"]: r["fields"] for r in amod.catalog_doc()}
    assert "kv" in rows and "approval_request" in rows       # 잎 8종 (ui_cards의 단일 진실)
    assert rows["column"] == ["children"] and rows["heading"] == ["level", "text"]
    assert len(rows) == len(ui_cards.CATALOG) + len(amod.STRUCTURAL_CATALOG)


# --------------------------------------------------------------------------- 챗 통합 (ask가 서페이스를 수집한다)
class RoutedBot:
    """route_search로 카드가 붙는 턴을 만드는 최소 봇 (test_route_rag와 같은 큐 인덱스)."""
    def __new__(cls, sets):
        from tests.bts_sbom_app.test_route_rag import QueueIndex

        class DI:
            def __init__(self, sets):
                self._qi = QueueIndex(sets)
            def search(self, q, k=4, filters=None):
                r = self._qi.search(q, k=k)
                r.setdefault("coverage", 1.0 if r.get("found") else 0.0)
                return r
        bot = chatmod.Chatbot.__new__(chatmod.Chatbot)
        chatmod.Chatbot.__init__(bot, DI(sets), projects={})
        return bot


def test_ask_collects_the_composed_surface_for_a_card_tool():
    from tests.bts_sbom_app.test_route_rag import _hit
    bot = RoutedBot([[_hit("rel-1"), _hit("rel-2")]])
    res = bot.ask("이 반품이 어느 배송 지연과 연결돼?")
    surf = [s for s in (res.get("surfaces") or []) if s["createSurface"]["surfaceId"] != "receipt"]
    assert surf and len(surf) == 1                          # 카드가 붙은 도구 하나 = 서페이스 하나
    comps = surf[0]["updateComponents"]["components"]
    assert surf[0]["createSurface"]["surfaceId"] == "s1"    # 턴별 결정론 id
    assert comps[0]["kind"] == "heading" and "질문 라우팅" in comps[0]["text"]
    assert comps[1]["kind"] == "column" and comps[1]["children"][0]["kind"] == "kv"


# --------------------------------------------------------------------------- 스트리밍 (도구가 끝나는 즉시 나간다)
def test_stream_emits_surface_update_and_final_carries_the_same_tree(tmp_path, make_repo):
    origin = make_repo({"requirements.txt": "requests==2.19.1\n"})
    rec = pipeline.run_project(origin, work_root=str(tmp_path / "w"), out_dir=str(tmp_path / "ev"),
                               use_llm=False, scanner=FakeScanner(), run_arch=False,
                               cache_dir=str(tmp_path / "cache"))
    assert rec["error"] is None, rec
    projs = cli.load_projects(str(tmp_path / "ev"))
    bot = chat_stream.StreamingChatbot(evals.build_index(), projs, None, None, {})
    res = bot.ask("requests 패치 계획 보여줘", project=next(iter(bot.projects)))
    kinds = [e["kind"] for e in bot.stream]
    assert "surface_update" in kinds and kinds[-1] == "final"
    sus = [e for e in bot.stream if e["kind"] == "surface_update"]
    for i, e in enumerate(bot.stream):                      # 도구 결과 바로 다음에 서페이스가 간다
        if e["kind"] == "surface_update":
            assert kinds[i - 1] == "tool_result"
            comps = e["surface"]["updateComponents"]["components"]
            assert comps[0]["kind"] == "heading" and comps[1]["kind"] == "column"
    assert any(any(c["kind"] == "approval_request" for c in e["surface"]["updateComponents"]["components"][1]["children"])
               for e in sus)                                # plan_patch의 승인 카드가 트리 안에 산다
    fin = next(e for e in bot.stream if e["kind"] == "final")
    tool_sus = [e["surface"] for e in sus if e["surface"]["createSurface"]["surfaceId"] != "receipt"]
    assert [s for s in fin["surfaces"] if s["createSurface"]["surfaceId"] != "receipt"] == tool_sus  # final = 스트림과 같은 와이어
    assert fin["surfaces"][0]["createSurface"]["surfaceId"] == "s1"
    assert (res.get("surfaces") or [])[0]["updateComponents"]["components"] == \
        fin["surfaces"][0]["updateComponents"]["components"]   # ask() 결과도 같은 트리


def test_surface_ids_are_dense_and_turn_scoped():
    """s1, s2, ... - ask()가 매 턴 리셋하는 시퀀스 카운터 계약."""
    bot = RoutedBot([])
    assert bot._surface_seq == 0
    bot._surface_seq = 3
    res = bot.ask("아무거나")                                # 카드가 없는 턴: 시퀀스는 리셋되고 서페이스는 없다
    assert bot._surface_seq == 0 and not (res.get("surfaces") or [])
    assert amod.MAX_SURFACES_PER_TURN == 6                  # 턴 상한 (ask가 잘라내는 값의 단일 진실)
