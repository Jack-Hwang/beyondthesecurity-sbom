"""Turn receipt (round 60 - the YouTube agent-UX analysis adoption: the receipt pattern from the
피클·뮤즈·닷츠 comparison, clean-room): "은행 창구 직원이 업무를 마치면 영수증을 건네듯" every
agent turn ends with an honest receipt - what ran, what changed, and what can be undone. The
lecture's 4 UX questions map here as: 위임의 경계 (mutations are named, never implied), 실행의
가시성 (the tool list with the stage timings already measured for C75), 제3자의 경험 (the
external data sources the turn consulted are attributed), and undo visibility (an applied patch
names its undo digest; a recorded VEX decision states the ledger is append-only - nothing is
made to look reversible that is not).

Deterministic: the receipt is assembled from the turn's own measured surfaces, tools and meta -
the model never writes it. The output is validated ui_cards (stat_row + kv + table) so the A2UI
surface post-processor composes it with ZERO renderer change; the flat card list rides along for
tree-less renderers. An empty receipt (no tools ran) is None - an honest absence, not padding.
Per-tool durations are not tracked (C75 measures the four stage buckets) - the receipt shows the
stage total once rather than inventing per-tool numbers.
AC: BSA-AC-1593 (the receipt) - the empty-state capability triad is the dock-side half of the
same adoption.
"""
from __future__ import annotations


MUTATING_TOOLS = {"analyze_project", "apply_patch", "record_decision", "confirm_decision"}
_THIRD_PARTY = (("OSV.dev", "osv"), ("deps.dev", "deps"), ("Maven Central", "maven"),
                ("PyPI", "pypi"), ("npm registry", "npm"), ("RubyGems", "ruby"))
_UNDO_NOTE = "VEX 결정은 원장 기록이라 되돌릴 수 없다 — 정정은 새 결정으로 기록한다"


def _third_party_sources(rec):
    """The external data sources this turn's evidence actually came from (license by_source)."""
    hits = []
    by_source = ((rec or {}).get("license") or {}).get("stats", {}).get("by_source", {}) or {}
    for label, _key in _THIRD_PARTY:
        for src, count in by_source.items():
            low = str(src).lower()
            if _key in low and int(count or 0) > 0:
                if label not in hits:
                    hits.append(label)
    return hits


def _undo_visibility(tools_used, surfaces):
    """(되돌리기 상태 문자열, 뮤테이션 행 목록) - surfaces의 dataModel에서 뮤테이션 도구를 찾는다."""
    mutations = []
    for tool in tools_used:
        if tool == "apply_patch":
            mutations.append({"tool": tool, "detail": "패치 적용 — 되돌리기: patch_undo <다이제스트> (원본 무변경·워크카피 대상)"})
        elif tool == "record_decision":
            mutations.append({"tool": tool, "detail": "VEX 결정 기록 — " + _UNDO_NOTE})
        elif tool == "confirm_decision":
            mutations.append({"tool": tool, "detail": "결정 확인 기록 — " + _UNDO_NOTE})
        elif tool == "analyze_project":
            mutations.append({"tool": tool, "detail": "분석 기록 추가(스캔 증거) — 재스캔으로 갱신 가능"})
    if mutations:
        if any("patch_undo" in m["detail"] for m in mutations):
            return "가능", mutations
        return "불가(원장)", mutations
    return "해당 없음", mutations


def build(tools_used, stage_ms, rec, surfaces):
    """Assemble the turn receipt from the turn's measured state. Returns the receipt dict (cards
    included) or None when no tool ran - an empty turn gets no receipt padding."""
    if not tools_used:
        return None
    undo_state, mutations = _undo_visibility(tools_used, surfaces)
    sources = _third_party_sources(rec)
    citations = len((rec or {}).get("claims") or [])

    total_ms = sum(int(v) for v in (stage_ms or {}).values())
    stat_items = [
        {"label": "실행 도구", "value": str(len(tools_used))},
        {"label": "변경", "value": str(len(mutations))},
        {"label": "되돌리기", "value": undo_state},
    ]
    if total_ms:
        stat_items.append({"label": "소요", "value": "%.1fs" % (total_ms / 1000.0)})

    kv_items = []
    if mutations:
        for m in mutations:
            kv_items.append({"k": "변경: " + m["tool"], "v": m["detail"]})
    else:
        kv_items.append({"k": "변경", "v": "없음 — 이 턴은 읽기 전용이었다"})
    if sources:
        kv_items.append({"k": "제3자 데이터", "v": ", ".join(sources)})
    kv_items.append({"k": "인용", "v": "%d건" % citations})

    cards = [
        {"kind": "stat_row", "title": "턴 영수증", "items": stat_items},
        {"kind": "kv", "title": "변경과 되돌리기", "items": kv_items},
        {"kind": "table", "title": "실행 도구(순서대로)", "head": ["#", "도구"],
         "rows": [[str(i + 1), t] for i, t in enumerate(tools_used)]},
    ]
    return {"cards": cards, "mutations": mutations, "undo_state": undo_state,
            "sources": sources, "kind": "turn-receipt"}


def as_cards(receipt):
    """The card list for the response payload (None receipt -> empty list)."""
    if not receipt:
        return []
    return receipt.get("cards", [])
