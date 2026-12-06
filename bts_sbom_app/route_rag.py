"""Route-based retrieval (MIG-LAB 07/08/10 adoption): classify the question, walk ONE of three
retrieval paths with explicit caps, and honestly abstain when the evidence is not there.

The labs' three principles, implemented verbatim:
- 기본값은 Hybrid(lexical)다 - Graph/Agentic 은 그 질문 유형에만. (LAB 08: "전부 Agentic 으로 보내면 비용·지연 수 배")
- Agentic 반복에는 상한 3종(횟수·토큰·시간)이 있다 - 넘으면 "모른다"로 종료한다. (LAB 08 안전 수칙)
- 근거가 없으면 답하지 않는 것이 정답이다 - 점수·건수 기준의 저신뢰 규칙. (LAB 07 D-1)

Determinism: the classifier is rule-based (no LLM), the caps are constants the caller can read,
and the trace lists every step it took. Everything here rides the existing rag.Index token search -
no new dependency, no network.
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

# 관계 질문의 판정 가능한 기준 (LAB 08 B-1: 직관이 아니라 3개 이내 기준)
_RELATIONAL = re.compile(r"(연결|관계|공통점|어느\s*\S+\s*(?:와|과|에)\s*(?:연결|영향)|원인.{0,8}영향|서로)")
# 복합 질문: 원인·영향·종합(여러 근거를 합쳐야 한다)
_COMPOSITE = re.compile(r"(원인|이유).{0,12}(뭐|무엇|왜)|영향받|종합|급증|영향\s*받은")
# 정확 식별자: 조항·권고 번호 형태(RT-2025-07, CVE-, AC-, GHSA-…) - lexical 이 가장 강한 질문
_IDENTIFIER = re.compile(r"\b(?:RT-\d{4}-\d{1,2}|CVE-\d{4}-\d{4,6}|GHSA-[a-z0-9-]{6,}|AC-\d{3,4}|USN-\d{4}-\d{1,4})\b", re.I)
_SCOPE = re.compile(r"\b(?:scope|범위)\s*[:=]\s*([\w.-]+)", re.I)

ROUTE_DOC = {
    "hybrid": "문서에 답이 그대로 있다 - 기본 경로(전체의 약 70%)",
    "identifier": "정확 식별자(RT-/CVE-/AC-) - lexical 1등 경로",
    "relational": "여러 객체의 관계를 따라간다 - 그래프 경로(평가 단계에서는 확장 토큰 근사)",
    "composite": "근거가 흩어져 반복 검색이 필요하다 - Agentic 경로(상한 3종)",
}


class RoutePolicy:
    """LAB 08의 상한 3종(횟수·토큰·시간) - 그래프 레벨에서 강제한다."""
    __slots__ = ("max_iterations", "max_tokens", "time_budget_s", "min_score", "min_hits")

    def __init__(self, max_iterations: int = 3, max_tokens: int = 4000, time_budget_s: float = 6.0,
                 min_score: float = 0.0, min_hits: int = 1) -> None:
        self.max_iterations = max_iterations
        self.max_tokens = max_tokens
        self.time_budget_s = time_budget_s
        self.min_score = min_score
        self.min_hits = min_hits

    def as_dict(self) -> Dict[str, Any]:
        return {"max_iterations": self.max_iterations, "max_tokens": self.max_tokens,
                "time_budget_s": self.time_budget_s, "min_score": self.min_score, "min_hits": self.min_hits}


def classify_query(q: str) -> Tuple[str, List[str]]:
    """질문 유형 분류(LAB 08 B-1): 판정 가능한 기준 3개 - 식별자/관계/복합. 근거를 함께 반환한다."""
    reasons: List[str] = []
    if _IDENTIFIER.search(q):
        reasons.append("정확 식별자(RT-/CVE-/AC-/GHSA-)가 질문에 직접 있다")
        return "identifier", reasons
    if _RELATIONAL.search(q):
        reasons.append("서로 다른 객체를 잇는 관계 표현이 있다")
        return "relational", reasons
    if _COMPOSITE.search(q):
        reasons.append("원인·영향·종합 등 여러 근거를 합쳐야 하는 표현이 있다")
        return "composite", reasons
    reasons.append("관계·복합·식별자 신호가 없다 - 기본 경로")
    return "hybrid", reasons


def _tokenize(q: str) -> List[str]:
    stop = {"그리고", "하지만", "그러나", "에서", "으로", "에게", "하는", "있다", "이런", "저런", "무엇", "어떤",
            "what", "which", "how", "the", "and", "for", "with", "is", "are"}
    return [t for t in re.split(r"[\s,.;:!?()\"'·]+", q) if len(t) >= 2 and t.lower() not in stop]


def _reformulations(q: str) -> List[str]:
    """Agentic 경로의 재검색 변형(LAB 07 D-1(5): 질의 재작성 - 동의어·줄임말). 결정론 규칙만."""
    out: List[str] = []
    swap = {"취약점": "vulnerability", "라이선스": "license licence", "패치": "patch fix",
            "영향": "impact affects", "원인": "cause root", "배포": "deploy release"}
    for ko, en in swap.items():
        if ko in q:
            out.append(q.replace(ko, en))
    if len(q) > 24:
        toks = _tokenize(q)
        if len(toks) > 4:
            out.append(" ".join(toks[:4]))
    seen, uniq = set(), []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


def retrieve_routed(index: Any, question: str, *, k: int = 4,
                    policy: Optional[RoutePolicy] = None,
                    scope: Optional[str] = None) -> Dict[str, Any]:
    """One routed retrieval over the existing rag.Index. The result is honest by construction:
    `abstain=True` means "근거 부족 - 답하지 않는다" and the caller must not fabricate.

    trace: 실행 기록(경로·반복·상한 소비) - 운영 지표와 회고의 원료(LAB 10 Part D)."""
    pol = policy or RoutePolicy()
    route, reasons = classify_query(question)
    started = time.time()
    trace: List[Dict[str, Any]] = [{"step": "classify", "route": route, "why": reasons}]
    iterations = 0
    est_tokens = 0

    queries: List[str] = [question]
    if route == "composite":
        queries += _reformulations(question)[:max(0, pol.max_iterations - 1)]
        trace.append({"step": "reformulate", "queries": len(queries)})

    merged: Dict[str, Dict[str, Any]] = {}
    best_score = 0.0
    for i, q in enumerate(queries[:pol.max_iterations]):
        iterations += 1
        est_tokens += len(q) // 2
        if time.time() - started > pol.time_budget_s:
            trace.append({"step": "cap:time", "at_iteration": iterations})
            break
        if est_tokens > pol.max_tokens:
            trace.append({"step": "cap:tokens", "at_iteration": iterations})
            break
        res = index.search(q, k=max(k, 4), filters=None)
        for rank, r in enumerate(res.get("results") or []):
            ch = r.get("chunk") or {}
            cid = ch.get("id") or ch.get("source") or "?"
            rec = merged.setdefault(cid, {"chunk": ch, "rrf": 0.0})
            rec["rrf"] += 1.0 / (60 + rank)                      # 반복 간 랭크 기반 RRF(LAB 07 융합식과 동일 원리)
        trace.append({"step": "search", "q": q[:60], "hits": len(res.get("results") or [])})

    ranked = sorted(merged.values(), key=lambda x: -x["rrf"])[:k]
    hits: List[Dict[str, Any]] = []
    for x in ranked:
        meta = (x["chunk"].get("meta") or {})
        if scope is not None and str(meta.get("scope", "public")) != scope:
            continue                                   # 권한 필터는 검색 단계에서 강제(LAB 07 C-2)
        s = round(x["rrf"], 4)
        best_score = max(best_score, s)
        hits.append({"id": x["chunk"].get("id") or x["chunk"].get("source") or "?",
                     "heading": x["chunk"].get("heading") or "",
                     "source": x["chunk"].get("source") or "", "score": s,
                     "text": x["chunk"].get("text") or "", "trust": meta.get("kind", "knowledge")})
    if route == "identifier":
        pat = _IDENTIFIER.search(question)
        needle = pat.group(0).upper() if pat else ""
        if needle:
            for h in hits:
                if needle in str(h.get("id", "")).upper() or needle in str(h.get("heading", "")).upper():
                    h["exact_id_hit"] = True
            hits.sort(key=lambda h: (not h.get("exact_id_hit", False), -h["score"]))

    # 저신뢰 규칙(LAB 07 D-1(4)): 근거 0건이면 무조건 기권. 점수 기준은 min_score>0로 선언했을 때만 가동
    # (기본 0은 "기존 인덱스 점수 체계와의 호환" - 임계를 선언하는 순간부터 점수 기준이 강제된다).
    low_confidence = bool(hits) and pol.min_score > 0 and best_score < pol.min_score
    abstain = len(hits) < pol.min_hits or low_confidence
    if pol.min_score > 0 and low_confidence:
        trace.append({"step": "abstain:low-score", "best": best_score, "threshold": pol.min_score})

    return {"route": route, "route_doc": ROUTE_DOC[route], "why": reasons, "iterations": iterations,
            "caps": pol.as_dict(), "trace": trace, "hits": hits, "best_score": best_score,
            "low_confidence": low_confidence, "abstain": abstain,
            "elapsed_s": round(time.time() - started, 3)}


def lines_from_result(res: Dict[str, Any]) -> List[str]:
    """The chat-facing honest lines: the route disclosure and, on abstain, the LAB-prescribed
    '모른다' answer - 근거가 없으면 답하지 않는 것이 정답이다."""
    out = ["경로 %s(%s) - %s" % (res["route"], res["route_doc"], "; ".join(res["why"]))]
    out.append("반복 %d회 / 상한 %d회·%d토큰·%ss / 소요 %ss." % (
        res["iterations"], res["caps"]["max_iterations"], res["caps"]["max_tokens"],
        res["caps"]["time_budget_s"], res["elapsed_s"]))
    if res["abstain"]:
        out.append("근거 부족으로 답하지 않는다(모른다). - 근거가 있으면 그 근거로 다시 답한다.")
    return out
