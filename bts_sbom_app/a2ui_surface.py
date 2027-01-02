"""A2UI Surface protocol - the second adoption wave (docs/A2UI_INTEGRATION.md): the flat card list
becomes a COMPOSABLE COMPONENT TREE riding an explicit wire protocol.

The A2UI v1.0 three-layer architecture, at our scale (spec-level clean-room adoption, Apache-2.0;
no code taken):
- Inference layer: ``surface_wire`` composes the tree from MEASURED tool output only - the model
  never writes a component (same discipline as ui_cards.py; execution boundary kept: no
  callRendererFunction, no agent action channel).
- Transport layer: a Surface travels as the A2UI envelope trio - createSurface(surfaceId, catalogId)
  + updateComponents(surfaceId, components) + updateDataModel(surfaceId, dataModel) - so a renderer
  can open a live region, lay out the tree, and bind data without one bespoke payload shape per tool.
- Rendering layer: the dock walks the tree and builds DOM with esc() only; an unknown kind is skipped
  and the prose lines always ride along (honest fallback, ui_cards.py rule 2 unchanged).

What the tree adds over the flat list: STRUCTURAL kinds (heading / text / divider / row / column /
card) that nest the validated leaf cards - a composed section (heading -> stats -> table -> divider)
arrives as ONE validated tree instead of four unrelated cards.

Honest deviations from A2UI v1.0 (documented, same as wave 1):
- No catalog NEGOTIATION round-trip: the catalog is closed (8 leaf + 6 structural kinds) and served
  read-only on GET /api/ui/catalog; a renderer that does not know a kind skips it.
- No ``@path`` dynamic data binding: components carry values inline. Our values are deterministic
  tool output, not model-written state, so indirect references would add indirection without adding
  safety. The dataModel still travels (per-surface facts: tool, card count, route) - the slot for a
  future binding wave is reserved.

Determinism: the same tool result over the same record yields the same wire bytes (ids are the
per-turn sequence s1, s2, ...; no timestamps, no randomness). Caps: depth 6, 8 children per node,
24 components per surface - enforced by the validator, never by hope.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from . import ui_cards

MAX_DEPTH = 6
MAX_CHILDREN = 8
MAX_COMPONENTS = 24
MAX_SURFACES_PER_TURN = 6
CATALOG_ID = "bts-sbom/v1"

# structural kinds: name -> declared fields (leaf kinds live in ui_cards.CATALOG; the union is the
# closed catalog served on GET /api/ui/catalog)
STRUCTURAL_CATALOG: Dict[str, Dict[str, Any]] = {
    "heading": {"doc": "section title", "fields": {"text": "str", "level": "int"}},
    "text": {"doc": "one clipped line of measured prose", "fields": {"text": "str"}},
    "divider": {"doc": "visual separator", "fields": {}},
    "row": {"doc": "horizontal composition", "fields": {"children": "component_list"}},
    "column": {"doc": "vertical composition", "fields": {"children": "component_list"}},
    "card": {"doc": "titled container", "fields": {"title": "str", "children": "component_list"}},
}

TOOL_LABELS = {
    "overview": "프로젝트 현황", "top_vulns": "취약점 상위", "vuln_lookup": "취약점 조회",
    "component_lookup": "컴포넌트 조회", "decide": "의사결정 추론", "decision": "의사결정 추론",
    "plan_patch": "패치 계획", "record_decision": "VEX 결정", "coverage": "결정 커버리지",
    "sbom_conformance": "SBOM 적합성", "license": "라이선스 현황", "what_if_upgrade": "업그레이드 시뮬레이션",
    "architecture": "구조 실측", "license_risks": "라이선스 리스크", "proposals": "수정 제안",
    "what_changed": "변경 비교", "export_vex": "OpenVEX 내보내기", "supply_chain": "공급망 리스크",
    "nl2sql": "로컬 OSV DB 질의", "route_search": "질문 라우팅", "draw_diagram": "다이어그램",
    "scan": "스캔", "report": "리포트", "book_search": "도서 검색",
    "turn-receipt": "턴 영수증",
    "playbook_status": "플레이북 루프",
    "supply_readiness": "공급망·PQC 준비도",
}

# composition rule (AC-1318): COMPACT cards carry numbers, not prose - they group SIDE-BY-SIDE into a
# row (max 4) while every other card stacks into a column. A tree that is all-row or all-column is
# still valid; the flat card list keeps its original order either way.
COMPACT_KINDS = ("stat_row", "findings_badges")
MAX_ROW_CHILDREN = 4


def _layout_children(cards: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    row = [c for c in cards if c.get("kind") in COMPACT_KINDS][:MAX_ROW_CHILDREN]
    rest = [c for c in cards if c.get("kind") not in COMPACT_KINDS]
    children: List[Dict[str, Any]] = []
    if row:
        children.append({"kind": "row", "children": row})
    if rest:
        children.append({"kind": "column", "children": rest})
    return children


def _clip(s: Any, limit: int = ui_cards.MAX_STR) -> str:
    return re.sub(r"\s+", " ", str(s or "")).strip()[:limit]


def validate_component(comp: Any, depth: int = 0) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate one component: structural kinds here (strict, additionalProperties: false), leaf kinds
    delegated to ui_cards.validate_cards so the field rules exist in exactly ONE place. Returns
    (clean, reason); reason is None when clean."""
    if depth > MAX_DEPTH:
        return None, "깊이 %d 초과 - 폐기" % MAX_DEPTH
    if not isinstance(comp, dict):
        return None, "컴포넌트가 객체가 아님 - 폐기"
    kind = comp.get("kind")
    if not isinstance(kind, str):
        return None, "kind 없음 - 폐기"
    if kind in STRUCTURAL_CATALOG:
        spec = STRUCTURAL_CATALOG[kind]
        unknown = sorted(set(comp) - {"kind"} - set(spec["fields"]))
        if unknown:
            return None, "%s: 선언되지 않은 필드 %s - 폐기" % (kind, ",".join(unknown))
        out: Dict[str, Any] = {"kind": kind}
        for fname, ftype in spec["fields"].items():
            v = comp.get(fname)
            if ftype == "str":
                if not isinstance(v, str) or not v.strip():
                    return None, "%s.%s: 빈 문자열 - 폐기" % (kind, fname)
                out[fname] = _clip(v)
            elif ftype == "int":
                if not isinstance(v, int) or isinstance(v, bool) or not (2 <= v <= 5):
                    return None, "%s.%s: 수준 2~5 필요 - 폐기" % (kind, fname)
                out[fname] = v
            elif ftype == "component_list":
                children: List[Dict[str, Any]] = []
                child_reasons: List[str] = []
                if isinstance(v, list):
                    for ch in v[:MAX_CHILDREN]:
                        clean, reason = validate_component(ch, depth + 1)
                        if clean:
                            children.append(clean)
                        elif reason:
                            child_reasons.append(reason)
                if not children:
                    depth_hit = next((r for r in child_reasons if "깊이" in r), None)
                    if depth_hit:                                  # the aggregate would hide WHY - depth is the diagnosis
                        return None, depth_hit
                    return None, "%s.%s: 유효한 자식이 없음 - 폐기" % (kind, fname)
                out[fname] = children
        return out, None
    if kind in ui_cards.CATALOG:                                  # leaf: the single source of field truth
        clean, reasons = ui_cards.validate_cards([comp])
        if clean:
            return clean[0], None
        return None, reasons[0] if reasons else "%s: 잎 카드 검증 실패 - 폐기" % kind
    return None, "카탈로그에 없는 kind %r - 폐기" % kind


def validate_tree(components: Any) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Top-level tree validation with the per-surface component budget (24). Returns (clean, reasons)."""
    clean: List[Dict[str, Any]] = []
    reasons: List[str] = []
    if not isinstance(components, list):
        return [], ["트리가 목록이 아님 - 전부 폐기"]
    for comp in components[:MAX_COMPONENTS * 2]:
        if len(clean) >= MAX_COMPONENTS:
            reasons.append("서페이스 컴포넌트 상한 %d 초과 - 나머지 폐기" % MAX_COMPONENTS)
            break
        c, reason = validate_component(comp)
        if c:
            clean.append(c)
        elif reason:
            reasons.append(reason)
    return clean, reasons


class Surface:
    """One A2UI surface: a component tree plus a small data model, addressable by surfaceId."""
    __slots__ = ("surface_id", "components", "data_model")

    def __init__(self, surface_id: str, components: List[Dict[str, Any]],
                 data_model: Optional[Dict[str, Any]] = None) -> None:
        self.surface_id = surface_id
        self.components = components
        self.data_model = data_model or {}

    def wire(self) -> Dict[str, Any]:
        """The A2UI envelope trio (createSurface + updateComponents + updateDataModel). One flat object
        on our wire - a renderer that only wants the tree reads updateComponents.components."""
        return {"createSurface": {"surfaceId": self.surface_id, "catalogId": CATALOG_ID},
                "updateComponents": {"surfaceId": self.surface_id, "components": self.components},
                "updateDataModel": {"surfaceId": self.surface_id, "dataModel": self.data_model}}


def compose_surface(surface_id: str, tool: str, cards: List[Dict[str, Any]],
                    result: Optional[Dict[str, Any]] = None) -> Optional[Surface]:
    """The deterministic composer: a validated card list becomes ONE composed section -
    heading(tool label) over a layout of the cards (compact cards group side-by-side into a row,
    the rest stack into a column). Cards are already validator-clean (ui_cards or the route_search
    inline builder), so composition never invents content; anything malformed is dropped by
    validate_tree, not repaired."""
    if not cards:
        return None
    tree: List[Dict[str, Any]] = [{"kind": "heading", "text": TOOL_LABELS.get(tool, tool), "level": 4}]
    tree += _layout_children(list(cards))
    clean, _ = validate_tree(tree)
    if not clean:
        return None
    model: Dict[str, Any] = {"tool": tool, "cards": sum(len(n.get("children") or []) for n in clean[1:])}
    if result and result.get("source"):
        model["source"] = _clip(result["source"], 60)
    return Surface(surface_id, clean, model)


def surface_wire(surface_id: str, tool: str, cards: List[Dict[str, Any]],
                 result: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """One-call helper the chatbot post-processor uses: cards -> validated surface -> wire dict
    (or None when nothing composable survived validation)."""
    s = compose_surface(surface_id, tool, cards, result)
    return s.wire() if s else None


def catalog_doc() -> List[Dict[str, Any]]:
    """The negotiation payload for GET /api/ui/catalog: leaf kinds (ui_cards) + structural kinds here."""
    rows = ui_cards.catalog_doc()
    rows += [{"kind": k, "doc": v["doc"], "fields": sorted(v["fields"])} for k, v in sorted(STRUCTURAL_CATALOG.items())]
    return rows
