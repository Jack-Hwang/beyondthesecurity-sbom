"""SBLO architecture Q&A - the Understand undprompts.json pattern generalised (REA R1 PART 8:
"AI 질문의 상당수는 kind 질의+포맷 템플릿, LLM 아님"). Every answer here is DETERMINISTIC - computed
from the sblo graph store, never generated. The AI connection is one-way and honest: these facts are
the GROUNDING an LLM receives (ai_context), so the model phrases architecture answers from measured
numbers instead of inventing them."""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from .db import Db

TEMPLATES = [
    {"id": "what_calls", "display": "What does {ent} call?", "kind": "function"},
    {"id": "who_calls", "display": "Which functions call {ent}?", "kind": "function"},
    {"id": "includes", "display": "What does {ent} include?", "kind": "file"},
    {"id": "included_by", "display": "What includes {ent}?", "kind": "file"},
    {"id": "cycles", "display": "Which components sit in dependency cycles?", "kind": "project"},
    {"id": "layers", "display": "What are the supply-chain layers?", "kind": "project"},
    {"id": "oldest", "display": "Which components are least maintained?", "kind": "project"},
]


def _file_id(db: Db, name: str) -> Optional[int]:
    row = db.conn.execute(
        "SELECT f.id FROM files f WHERE f.path=? OR f.path LIKE ? ORDER BY LENGTH(f.path) LIMIT 1",
        (name, "%/" + name)).fetchone()
    return row["id"] if row else None


def answer(db: Db, question: str, ent: Optional[str] = None) -> Dict[str, Any]:
    """Deterministic architecture answers from the graph store. ``question`` is one of the TEMPLATES
    ids (or a close free-text match on their display text). Every answer names its measurement."""
    q = question.strip().lower()
    ent = ent or ""

    if "call" in q and "who" in q:
        fid = _file_id(db, ent)
        rows = db.conn.execute(
            "SELECT DISTINCT e1.longname AS caller, r.line AS line FROM refs r "
            "JOIN entities e2 ON r.to_id=e2.id JOIN entities e1 ON r.from_id=e1.id "
            "WHERE e2.name=? AND r.kind='call' ORDER BY r.line", (ent,)).fetchall()
        return {"q": "who_calls", "ent": ent,
                "facts": [dict(r) for r in rows],
                "answer": "%d call site(s) call %s." % (len(rows), ent or "the entity")}
    if "call" in q:
        fid = _file_id(db, ent)
        rows = db.conn.execute(
            "SELECT DISTINCT r.to_name AS callee, r.line AS line FROM refs r "
            "JOIN entities e1 ON r.from_id=e1.id "
            "WHERE e1.name=? AND r.kind='call' ORDER BY r.line", (ent,)).fetchall()
        return {"q": "what_calls", "ent": ent,
                "facts": [dict(r) for r in rows],
                "answer": "%s calls %d function(s)." % (ent or "the entity", len(rows))}
    if "include" in q and ("by" in q or "who" in q):
        rows = db.conn.execute(
            "SELECT DISTINCT f1.path AS includer FROM refs r "
            "JOIN entities e1 ON r.from_id=e1.id JOIN files f1 ON e1.file_id=f1.id "
            "JOIN entities e2 ON r.to_id=e2.id JOIN files f2 ON e2.file_id=f2.id "
            "WHERE f2.path LIKE ? AND r.kind='include' ORDER BY f1.path",
            ("%/" + ent if "/" not in ent else ent,)).fetchall()
        return {"q": "included_by", "ent": ent,
                "facts": [dict(r) for r in rows],
                "answer": "%d file(s) include %s." % (len(rows), ent or "the file")}
    if "include" in q:
        rows = db.conn.execute(
            "SELECT DISTINCT r.to_name AS included FROM refs r "
            "JOIN entities e1 ON r.from_id=e1.id JOIN files f1 ON e1.file_id=f1.id "
            "WHERE f1.path LIKE ? AND r.kind='include' ORDER BY r.line",
            ("%/" + ent if "/" not in ent else ent,)).fetchall()
        return {"q": "includes", "ent": ent,
                "facts": [dict(r) for r in rows],
                "answer": "%s includes %d file(s)." % (ent or "the file", len(rows))}
    if "cycle" in q:
        rows = db.conn.execute(
            "SELECT name, layer, reach_count FROM components WHERE in_cycle=1 ORDER BY name").fetchall()
        return {"q": "cycles", "facts": [dict(r) for r in rows],
                "answer": "%d component(s) sit in dependency cycles - ship-blocker risk."
                          % len(rows) if rows else "no dependency cycles."}
    if "layer" in q:
        layers: Dict[Any, List[str]] = {}
        for r in db.conn.execute(
                "SELECT layer, name FROM components ORDER BY layer, name").fetchall():
            layers.setdefault(r["layer"], []).append(r["name"])
        return {"q": "layers", "facts": [{"layer": k, "components": v} for k, v in sorted(layers.items())],
                "answer": "%d supply-chain layer(s)." % len(layers)}
    if "old" in q or "maintain" in q or "age" in q:
        rows = db.conn.execute(
            "SELECT f.path AS component, p.days_since_modified AS days, p.authors AS authors "
            "FROM provenance p JOIN files f ON p.file_id=f.id "
            "WHERE p.days_since_modified IS NOT NULL ORDER BY p.days_since_modified DESC LIMIT 10").fetchall()
        return {"q": "oldest", "facts": [dict(r) for r in rows],
                "answer": "%d least-recently-modified component(s)." % len(rows)}
    return {"q": "unknown", "answer": "unknown question - try: what_calls / who_calls / includes / "
                                      "included_by / cycles / layers / oldest"}


def ai_context(db: Db, question: str, ent: Optional[str] = None, max_facts: int = 12) -> str:
    """The grounding block an LLM receives: the deterministic facts formatted as context lines. This
    is the ONE-WAY AI connection - the model phrases its answer FROM these measured facts and cannot
    invent architecture (anything absent from the facts is absent from its knowledge)."""
    a = answer(db, question, ent)
    lines = ["Measured facts from the sblo dependency graph (%s):" % a["q"]]
    for f in a["facts"][:max_facts]:
        lines.append("- " + json_one_line(f))
    lines.append("Answer the user's question using ONLY these facts; anything not present is unknown.")
    return "\n".join(lines)


def json_one_line(obj: Any) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False, default=str)
