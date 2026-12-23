"""The PICKLE agent-defense port for OUR agent surface (the SDD §5.2 + §3.4 mechanisms adopted as code).

Three mechanisms, all additive (default behaviour is unchanged, the corpus lesson is that the
host decides which capability slots it provides - GAP-06 closed on ourselves):

1. capability grades + the ``ja.g()`` slot gate: every agent-callable tool (the 19 MCP tools
   and the chat TOOL_CATALOG) carries a grade (read/write/mutating); ``gate(name)`` normalizes
   a grade the current context does not provide (env ``BTS_SBOM_AGENT_SLOTS``, default all
   provided) to the corpus' ``unprovided`` failure instead of executing it.
2. the monotonic event ledger (AD5, the ``card_states`` rank machine): ``append_ledger``
   refuses a seq regression - a ledger row can never move backwards.
3. the A5 input-context contract: chat turns may carry a typed ``input_context``
   (origin/kind/option_id/item_path/quote, capped); ``normalize_context`` validates it and
   ``record_input_context`` lands it in the ledger as a first-class field.

No network, no execution; everything is deterministic and testable.
AC: BSA-AC-1333.
"""
from __future__ import annotations

import json
import os
import re
import threading
from typing import Any, Dict, List, Optional

LEDGER_NAME = "agent_context_ledger.jsonl"

# grade order doubles as the slot names the env var may list
GRADES = {"read": 0, "write": 1, "mutating": 2}
SLOT_ORDER = ("read", "write", "mutating")
SLOTS_ENV = "BTS_SBOM_AGENT_SLOTS"

# ── the capability registry (GAP-06: declared AND enforced) ────────────────────
# MCP TOOL_DEFS: everything that only reads measured state is `read`; the two tools that
# write files (BOM export, delta re-scan into the db) are `write`; nothing at the MCP level
# patches code - patching is chat-only and stays behind the approval-token chain (AD4).
MCP_GRADES: Dict[str, str] = {
    "engine_status": "read", "book_search": "read", "project_overview": "read",
    "chat_ask": "read", "nl2sql": "read",
    "run_scan": "write",
    "sblo_list_bom": "read", "sblo_search_components": "read", "sblo_find_dependencies": "read",
    "sblo_cycles_layers": "read", "sblo_get_provenance": "read", "sblo_get_violations": "read",
    "sblo_export": "write", "sblo_diff_bom": "read", "sblo_reparse_changed": "write",
    "sblo_arch_qa": "read", "sblo_get_tool_help": "read",
    "sblo_patterns": "read", "sblo_harness": "read",
    "sblo_clones": "read",
    "duet_run": "write",
    "extension_points": "read",
}
# chat TOOL_CATALOG: the two tools that write project state are `mutating` - they stay behind
# the 16-hex approval token / 12-hex confirm code chain regardless of the slot gate;
# analyze_project prepares a work copy, so it is `write`.
CHAT_GRADES: Dict[str, str] = {
    "analyze_project": "write",
    "apply_patch": "mutating",
    "confirm_decision": "mutating",
}
_DEFAULT_CHAT_GRADE = "read"                                  # chat tools not listed are readers


# ── the G1~G8 functional-bundle taxonomy (the corpus' 224-action MECE re-classification
# method applied to OUR tool vocabulary: every agent-callable tool lands in exactly ONE bundle,
# first matching rule wins; the MECE property is pinned by test) ──────────────────────────
BUNDLES = ("G1 조회·검색", "G2 아키텍처·추론", "G3 감사·무결성", "G4 스캔·수집",
           "G5 산출·내보내기", "G6 지식·도움말", "G7 운영·상태·세션", "G8 변경·승인")
BUNDLE_RULES: List[tuple] = [
    ("G8 변경·승인", ("apply_patch", "confirm_decision", "plan_patch", "decision_preview")),
    ("G5 산출·내보내기", ("sblo_export", "sblo_diff_bom")),
    ("G4 스캔·수집", ("run_scan", "sblo_reparse_changed", "analyze_project")),
    ("G3 감사·무결성", ("sblo_harness", "sblo_get_violations", "sblo_get_provenance", "sblo_patterns",
                    "sblo_clones")),
    ("G2 아키텍처·추론", ("sblo_cycles_layers", "sblo_arch_qa", "arch_qa", "latest_arch",
                     "draw_diagram", "decide")),
    ("G6 지식·도움말", ("sblo_get_tool_help", "book_search")),
    ("G1 조회·검색", ("sblo_list_bom", "sblo_search_components", "sblo_find_dependencies",
                  "nl2sql", "route_search", "search_components", "find_dependencies")),
    ("G7 운영·상태·세션", ("duet_run",)),            # the orchestrator; the catch-all LAST (MECE: still exactly one)
]


def bundle_of(name: str) -> str:
    """The one functional bundle a tool belongs to (G7 is the MECE catch-all)."""
    for b, names in BUNDLE_RULES:
        if name in names:
            return b
    return "G7 운영·상태·세션"


def grade_of(name: str) -> Optional[str]:
    """The capability grade of one agent tool, or None for names outside both registries
    (the dispatcher's own unknown-tool error stays authoritative for those)."""
    if name in MCP_GRADES:
        return MCP_GRADES[name]
    if name in CHAT_GRADES:
        return CHAT_GRADES[name]
    return _DEFAULT_CHAT_GRADE if isinstance(name, str) and _looks_like_chat_tool(name) else None


def _looks_like_chat_tool(name: str) -> bool:
    # chat tool names are snake_case identifiers; the MCP host's external tools arrive as
    # mcp__<server>__<tool> and are never graded here.
    return bool(re.fullmatch(r"[a-z][a-z0-9_]*", str(name))) and "__" not in str(name)


def provided_slots(env: Optional[Dict[str, str]] = None) -> tuple:
    """The capability slots the current context provides (env ``BTS_SBOM_AGENT_SLOTS``, a
    comma list of grades; default = all provided, i.e. today's behaviour)."""
    raw = os.environ.get(SLOTS_ENV, "") if env is None else env.get(SLOTS_ENV, "")
    if not raw.strip():
        return SLOT_ORDER
    slots = tuple(s.strip() for s in raw.split(",") if s.strip() in GRADES)
    return slots or ()                                          # an empty/invalid list provides nothing


def gate(name: str, env: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
    """The ``ja.g()`` slot gate: None when the tool may run, else the corpus-normalized
    ``unprovided`` failure the caller returns instead of executing anything (AC-1333)."""
    g = grade_of(name)
    if g is None:
        return None                                             # unknown name: not this gate's verdict
    if g in provided_slots(env):
        return None
    return {"status": "unprovided", "tool": str(name), "grade": g,
            "reason": "capability %r is not provided in this context (set %s to change; "
                      "default provides all slots)" % (g, SLOTS_ENV)}


# ── the monotonic event ledger (AD5) ───────────────────────────────────────────
_LOCK = threading.Lock()


def read_ledger(path: str) -> List[Dict[str, Any]]:
    out = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue                                # a torn line is skipped, never resurrected
    return out


def append_ledger(path: str, event: Dict[str, Any]) -> Dict[str, Any]:
    """Append one event with a monotonic seq. A caller-supplied seq that regresses (or
    reuses the last seq) is refused - the ledger never moves backwards (AD5)."""
    with _LOCK:
        rows = read_ledger(path)
        last = rows[-1]["seq"] if rows else 0
        seq = int(event.get("seq") or 0) or last + 1
        if seq <= last:
            raise ValueError("seq regression blocked: last=%s, got=%s (PICKLE AD5: the ledger "
                             "never moves backwards)" % (last, seq))
        row = dict(event)
        row["seq"] = seq
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        return row


# ── the A5 input-context contract ──────────────────────────────────────────────
CONTEXT_FIELDS = ("origin", "kind", "option_id", "item_path", "quote")
_FIELD_CAP = 200                                              # a context field is a tag, not a payload


def normalize_context(raw: Any) -> Optional[Dict[str, str]]:
    """Validate an optional ``input_context`` body field (A5): known keys only, short strings
    only. Returns None for absent/empty; raises ValueError on anything else."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("input_context must be an object with keys from %s" % (CONTEXT_FIELDS,))
    out: Dict[str, str] = {}
    for k, v in raw.items():
        if k not in CONTEXT_FIELDS:
            raise ValueError("unknown input_context key %r (allowed: %s)" % (k, ", ".join(CONTEXT_FIELDS)))
        if not isinstance(v, str):
            raise ValueError("input_context.%s must be a string" % k)
        if len(v) > _FIELD_CAP:
            raise ValueError("input_context.%s exceeds %d chars" % (k, _FIELD_CAP))
        if v.strip():
            out[k] = v
    return out or None


def record_input_context(evidence_dir: str, cid: str, ctx: Optional[Dict[str, str]]) -> Optional[Dict[str, Any]]:
    """Land one validated context in the evidence ledger (first-class field, monotonic seq)."""
    if not ctx:
        return None
    return append_ledger(os.path.join(evidence_dir, LEDGER_NAME),
                         {"event": "chat_input_context", "cid": cid, "input_context": ctx})
