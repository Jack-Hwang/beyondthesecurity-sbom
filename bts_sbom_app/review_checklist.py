"""Review checklist from measured facts (round 49 - windshock's REVIEW_CHECKLIST.md
equivalent, clean-room, the checklist lane over the cluster lane): every checklist item is
a question backed by a measured fact from the sblo graph store, never a verdict. Four item
kinds are generated from the store's own stamps - cycle (a module the scan marked in_cycle,
review the import cycle), entry (a cluster module that nothing inside the cluster imports,
start the review there), fanout (a module importing 3 or more modules outside its cluster,
check the external coupling), and singleton (an isolated module, confirm it is genuinely
standalone) - each carrying its cluster, the modules concerned and the field or count that
triggered it. The graph store is read only; the reviewer ticks the items, the tool only
asks them.
AC: BSA-AC-1564.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from .cluster_report import _clusters
from .sblo.db import Db


def _store_facts(db_path: str) -> Optional[Dict[str, Any]]:
    """Modules, import edges and in-cycle flags read from the store (read-only)."""
    if not os.path.isfile(db_path):
        return None
    db = Db(db_path)
    try:
        modules = [dict(r) for r in db.conn.execute(
            "SELECT id, name FROM entities WHERE kind='py file'")]
        names = {m["name"] for m in modules}
        edges: List[Tuple[str, str]] = []
        for r in db.conn.execute(
                "SELECT from_id, to_id FROM refs WHERE kind='import' AND to_id IS NOT NULL"):
            f = db.conn.execute("SELECT name FROM entities WHERE id=?", (r["from_id"],)).fetchone()
            t = db.conn.execute("SELECT name FROM entities WHERE id=?", (r["to_id"],)).fetchone()
            if f and t and f["name"] in names and t["name"] in names:
                edges.append((f["name"], t["name"]))
        in_cycle: Dict[str, int] = {}
        for r in db.conn.execute(
                "SELECT e.name AS name, c.in_cycle AS in_cycle FROM components c "
                "JOIN entities e ON e.name = c.name WHERE e.kind='py file'"):
            in_cycle[r["name"]] = int(r["in_cycle"] or 0)
    finally:
        db.close()
    return {"modules": modules, "edges": edges, "in_cycle": in_cycle}


def _checklist(items: Dict[str, Any]) -> List[Dict[str, Any]]:
    modules = [m["name"] for m in items["modules"]]
    edges = items["edges"]
    in_cycle = items["in_cycle"]
    clusters = _clusters(items["modules"], edges)
    cluster_of: Dict[str, Dict[str, Any]] = {}
    for c in clusters:
        for m in c["members"]:
            cluster_of[m] = c
    imported_by: Dict[str, set] = {m: set() for m in modules}
    for a, b in edges:
        imported_by[b].add(a)
    fanout: Dict[str, set] = {m: set() for m in modules}
    for a, b in edges:
        fanout[a].add(b)

    items_out: List[Dict[str, Any]] = []
    for m in sorted(modules):
        if in_cycle.get(m):
            items_out.append({"kind": "cycle", "module": m,
                              "cluster_size": cluster_of[m]["module_count"] if m in cluster_of else 1,
                              "evidence": "scan marked this module in_cycle=1"})
    for m in sorted(modules):
        if len(fanout[m]) >= 4:
            items_out.append({"kind": "fanout", "module": m,
                              "cluster_size": cluster_of[m]["module_count"] if m in cluster_of else 1,
                              "evidence": "hub: imports %d modules (%s)" % (
                                  len(fanout[m]), ", ".join(sorted(fanout[m])[:5]))})
    seen_entries: set = set()
    for c in clusters:
        if c["module_count"] < 2:
            continue
        entries = [m for m in c["members"] if not (imported_by[m] & set(c["members"]))]
        for m in entries:
            if m not in seen_entries:
                seen_entries.add(m)
                items_out.append({"kind": "entry", "module": m, "cluster_size": c["module_count"],
                                  "evidence": "no module inside the cluster imports it - start here"})
    for m in sorted(modules):
        if m not in cluster_of or cluster_of[m]["module_count"] != 1:
            continue
        items_out.append({"kind": "singleton", "module": m, "cluster_size": 1,
                          "evidence": "no import edges - confirm the module is genuinely standalone"})
    return items_out


def checklist(db_path: str) -> Dict[str, Any]:
    """Build the review checklist from measured facts; read-only."""
    if not os.path.isfile(db_path):
        return {"status": "not_present", "reason": "graph store %r does not exist" % db_path}
    facts = _store_facts(db_path)
    if facts is None:
        return {"status": "not_present", "reason": "graph store %r does not exist" % db_path}
    items = _checklist(facts)
    counts: Dict[str, int] = {}
    for i in items:
        counts[i["kind"]] = counts.get(i["kind"], 0) + 1
    return {"status": "measured", "db_path": db_path,
            "module_count": len(facts["modules"]), "items": items, "item_count": len(items),
            "counts": counts,
            "note": "체크리스트 항목은 측정 사실이 붙은 질문이지 판정이 아니다 - 검토자가 체크한다. "
                    "이 도구는 스토어를 읽기만 하고 아무것도 바꾸지 않는다."}


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") == "not_present":
        return "# 검토 체크리스트\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 검토 체크리스트 [O]", ""]
    lines += ["- 모듈 %d개 → 항목 %d개 (cycle %d · entry %d · fanout %d · singleton %d)" % (
        res["module_count"], res["item_count"], res["counts"].get("cycle", 0),
        res["counts"].get("entry", 0), res["counts"].get("fanout", 0),
        res["counts"].get("singleton", 0))]
    for i in res["items"][:25]:
        lines.append("- [ ] **%s** %s — %s" % (i["kind"].upper(), i["module"], i["evidence"]))
    if len(res["items"]) > 25:
        lines.append("- 외 %d항목 (review_checklist.json)" % (len(res["items"]) - 25))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "review_checklist.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "review_checklist.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
