# -*- coding: utf-8 -*-
"""route_rag.py: MIG-LAB 07/08/10 채택 - 질문 유형 라우팅, 상한 3종, 저신뢰 기권 (docs/AZURE_RETRIEVAL_MIGRATION.md;
AC: BSA-AC-1315, BSA-AC-1316).

계약: 분류기는 판정 가능한 규칙(식별자/관계/복합/기본)이고 근거를 함께 반환한다. 상한 3종(횟수·토큰·시간)은
경로 레벨에서 강제되며 넘으면 실행을 중단하고 trace에 남긴다. 근거가 min_hits 미만이거나 선언된 min_score 미만이면
"모른다"로 기권한다(산문 폴백이 항상 함께 간다). 권한(scope) 필터는 검색 단계에서 강제된다. 병합은 반복 간
랭크 기반 RRF이며 같은 입력은 같은 순위를 낳는다(결정론).
"""
from bts_sbom_app import chat as chatmod
from bts_sbom_app import route_rag as rmod


class QueueIndex:
    """호출 순서대로 준비된 응답을 돌려주는 검색 인덱스(호출 자체는 기록 - 상한 검증에 쓴다)."""
    def __init__(self, result_sets):
        self.sets = list(result_sets)
        self.calls = []

    def search(self, q, k=4, **kw):
        self.calls.append(q)
        if self.sets:
            return {"found": True, "results": self.sets[min(len(self.calls), len(self.sets)) - 1]}
        return {"found": False, "results": []}


def _chunk(cid, heading="h", text="t", source="s", scope="public"):
    return {"id": cid, "heading": heading, "text": text, "source": source,
            "meta": {"kind": "knowledge", "scope": scope}}


def _hit(cid, rrf=0.03):
    return {"chunk": _chunk(cid), "rrf": rrf}


COMPOSITE_Q = "지난달 반품 급증 원인이 뭐고 어떤 상품군이 영향받았어?"


# --------------------------------------------------------------------------- 분류기 (판정 가능한 기준)
def test_classifier_routes_each_question_type_with_reasons():
    assert rmod.classify_query("RT-2025-07 규정이 뭐야?")[0] == "identifier"
    assert rmod.classify_query("이 반품이 어느 배송 지연과 연결돼?")[0] == "relational"
    assert rmod.classify_query(COMPOSITE_Q)[0] == "composite"
    assert rmod.classify_query("반품 기간이 며칠이야?")[0] == "hybrid"
    for q in ("RT-2025-07 규정이 뭐야?", "이 반품이 어느 배송 지연과 연결돼?",
              COMPOSITE_Q, "반품 기간이 며칠이야?"):
        assert rmod.classify_query(q)[1], q                             # every route carries its reasons


def test_identifier_pattern_has_the_documented_members():
    for tok in ("RT-2025-07", "CVE-2024-35195", "AC-645", "GHSA-abcd-ef01"):
        assert rmod._IDENTIFIER.search(tok), tok


# --------------------------------------------------------------------------- 상한 3종 (횟수·토큰·시간)
def test_iteration_cap_stops_the_reformulation_loop():
    idx = QueueIndex([[_hit("a")], [_hit("b")], [_hit("c")]])
    pol = rmod.RoutePolicy(max_iterations=1)
    res = rmod.retrieve_routed(idx, COMPOSITE_Q, policy=pol)
    assert res["iterations"] == 1 and len(idx.calls) == 1
    assert any(s.get("step") == "reformulate" for s in res["trace"])    # variants were planned, cap stopped them


def test_time_cap_is_enforced_and_recorded():
    import time as _t

    class SlowIndex:
        def __init__(self):
            self.calls = []
        def search(self, q, k=4, **kw):
            self.calls.append(q)
            _t.sleep(0.03)
            return {"found": True, "results": [_hit("a"), _hit("b"), _hit("c"), _hit("d")]}

    idx = SlowIndex()
    pol = rmod.RoutePolicy(max_iterations=6, time_budget_s=0.01)
    res = rmod.retrieve_routed(idx, COMPOSITE_Q, policy=pol)
    assert 1 < res["iterations"] <= 6                                   # ran, then the clock stopped it
    assert any(s.get("step") == "cap:time" for s in res["trace"])


def test_token_cap_records_the_stop():
    idx = QueueIndex([[_hit("a")], [_hit("b")], [_hit("c")]])
    pol = rmod.RoutePolicy(max_iterations=3, max_tokens=1)              # 1 토큰이면 반복 직후 상한
    res = rmod.retrieve_routed(idx, COMPOSITE_Q, policy=pol)
    assert any(s.get("step") == "cap:tokens" for s in res["trace"]) or len(idx.calls) <= 1


# --------------------------------------------------------------------------- 저신뢰 기권 ("모른다")
def test_zero_hits_means_abstain():
    res = rmod.retrieve_routed(QueueIndex([]), "아무거나 질문", policy=rmod.RoutePolicy())
    assert res["abstain"] is True and res["hits"] == []
    lines = rmod.lines_from_result(res)
    assert any("모른다" in ln for ln in lines)
    assert any("경로" in ln for ln in lines[:2])                        # the route disclosure always rides along


def test_min_score_gate_turns_low_confidence_into_abstain():
    idx = QueueIndex([[_hit("a")], [_hit("a")]])
    pol = rmod.RoutePolicy(min_hits=1, min_score=99.0)                  # unreachable threshold: declared, then enforced
    res = rmod.retrieve_routed(idx, "q", policy=pol)
    assert res["abstain"] is True and res["low_confidence"] is True
    assert any(s.get("step") == "abstain:low-score" for s in res["trace"])
    res2 = rmod.retrieve_routed(idx, "q", policy=rmod.RoutePolicy())    # 기본 임계(0)에서는 같은 적중이 정상 응답
    assert res2["abstain"] is False


# --------------------------------------------------------------------------- 권한 필터 (검색 단계 강제)
def test_scope_filter_enforced_at_search_step():
    idx = QueueIndex([[_hit("public-doc"), _chunk_hit("internal-doc", scope="internal")]])
    res = rmod.retrieve_routed(idx, "q", policy=rmod.RoutePolicy(), scope="internal")
    assert len(res["hits"]) == 1 and res["hits"][0]["id"] == "internal-doc"
    res2 = rmod.retrieve_routed(idx, "q", policy=rmod.RoutePolicy(), scope="public")
    assert [h["id"] for h in res2["hits"]] == ["public-doc"]


def _chunk_hit(cid, scope):
    return {"chunk": _chunk(cid, scope=scope), "rrf": 0.03}


# --------------------------------------------------------------------------- 결정론 병합 (반복 간 랭크 RRF)
def test_cross_iteration_merge_is_rank_based_and_deterministic():
    idx = QueueIndex([[_hit("b"), _hit("z")], [_hit("a"), _hit("b")]])   # a: 2회 적중, b: 2회(두 번째 1등)
    pol = rmod.RoutePolicy(max_iterations=2, max_tokens=4000)
    res = rmod.retrieve_routed(idx, COMPOSITE_Q, policy=pol)
    res2 = rmod.retrieve_routed(QueueIndex([[_hit("b"), _hit("z")], [_hit("a"), _hit("b")]]),
                                COMPOSITE_Q, policy=pol)
    ids = [h["id"] for h in res["hits"]]
    assert ids == [h["id"] for h in res2["hits"]]                       # 같은 입력 = 같은 순위 (결정론)
    assert "a" in ids and "b" in ids                                    # both iterations merged


def test_identifier_route_bumps_the_exact_hit():
    idx = QueueIndex([[_hit("generic-1"), _chunk_hit("rt-2025-07-doc", scope="public")]])
    res = rmod.retrieve_routed(idx, "RT-2025-07 규정이 뭐야?", policy=rmod.RoutePolicy())
    assert res["route"] == "identifier"
    assert res["hits"][0]["id"] == "rt-2025-07-doc" and res["hits"][0].get("exact_id_hit") is True


# --------------------------------------------------------------------------- 산문 (독이 읽을 정직 라인)
def test_lines_disclose_route_caps_and_the_honest_answer():
    idx = QueueIndex([[_hit("a"), _hit("b"), _hit("c"), _hit("d")]])
    res = rmod.retrieve_routed(idx, COMPOSITE_Q, policy=rmod.RoutePolicy(max_iterations=2, max_tokens=4000))
    lines = rmod.lines_from_result(res)
    assert any("경로" in ln for ln in lines[:1])                        # route disclosure
    assert any("상한" in ln and "소요" in ln for ln in lines[:2])       # caps + elapsed
    assert res["abstain"] is False or any("모른다" in ln for ln in lines)


def test_policy_caps_are_readable_by_the_caller():
    d = rmod.RoutePolicy().as_dict()
    assert d["max_iterations"] == 3 and d["max_tokens"] == 4000 and d["time_budget_s"] == 6.0


# --------------------------------------------------------------------------- 챗 통합 (도구·라우터·검증기)
class RoutedBot:
    """route_search 통합 시험용 최소 봇: 지식 인덱스는 큐 기반 FakeIndex를 그대로 쓴다."""
    def __new__(cls, sets):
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


def test_route_search_tool_emits_lines_and_cards():
    from bts_sbom_app import chat as chatmod
    bot = RoutedBot([[_hit("rel-1"), _hit("rel-2")]])
    res = chatmod.run_tool(None, "route_search", {"q": "이 반품이 어느 배송 지연과 연결돼?"},
                           None, None, None, None, None, None, None, index=bot.index)
    assert res[0]["lines"] and "경로" in res[0]["lines"][0]
    assert res[0]["cards"][0]["kind"] == "kv"
    assert res[0]["source"].startswith("route:")


def test_tool_doc_carries_a_worked_example_and_a_boundary():
    doc = chatmod.TOOL_CATALOG["route_search"]["doc"]
    assert "EXAMPLE" in doc and "->" in doc                       # worked example
    assert "BOUNDARY" in doc and "모른다" in doc                  # stated boundary (C53)


def test_validate_calls_accepts_q_and_requires_it():
    from bts_sbom_app import chat as chatmod
    ok, _ = chatmod.validate_calls([{"tool": "route_search", "args": {"q": "연결된 원인"}}], None, "연결된 원인")
    assert ok
    ok2, dropped = chatmod.validate_calls([{"tool": "route_search", "args": {}}], None, "x")
    assert not ok2 and dropped["args"] == 1


def test_ask_routes_relational_questions_and_collects_cards():
    from bts_sbom_app import chat as chatmod
    bot = RoutedBot([[_hit("rel-1"), _hit("rel-2")]])
    res = bot.ask("이 반품이 어느 배송 지연과 연결돼?")
    assert "route_search" in (res.get("tools") or [])
    cards = res.get("cards") or []
    assert cards and cards[0]["kind"] == "kv" and "질문 라우팅" in cards[0]["title"]


def test_no_project_tools_cover_route_search():
    assert "route_search" in chatmod.NO_PROJECT_TOOLS
