"""Entry-point reachability (round 5 - the depth under the reach grade): for one source tree
the sblo call graph is scanned, and every function that lives in a file importing a given
component's module is walked BACKWARD through the call graph to the graph roots - functions
nothing calls. A path to a root means the usage site is reachable from the application's own
entry surface (entry-reachable); no path means the usage sits in a library-only island
(called, but nothing that runs on its own reaches it). The third grade is unmapped - no
graph for that component. Every grade is a measured graph fact, and none of them means
"safe": an island is one new call away from being an entry path.
AC: BSA-AC-1448.
"""
from __future__ import annotations

import os
import tempfile
from typing import Any, Dict, List, Optional

from .sblo.db import Db, scan

_ENTRY_BONUS = {"entry-reachable": 18, "library-only": 0, "unmapped": 0}


def _module_names(package: str) -> List[str]:
    """The import spellings a package name maps to (requests→requests; python-dateutil→dateutil stays honest:
    both the raw name and the underscore form are measured - an unlisted real module name simply misses)."""
    p = str(package or "").replace("-", "_")
    return sorted({str(package or ""), p})


def analyze(root: str, packages: List[str], db_path: Optional[str] = None) -> Dict[str, Any]:
    """Scan the tree and grade every package: entry-reachable / library-only / unmapped."""
    if not db_path:
        db_path = os.path.join(tempfile.gettempdir(), "bts_entry_reach_%d.db" % os.getpid())
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    scan(root, db_path)
    db = Db(db_path)
    try:
        eid_index: Dict[int, Dict[str, Any]] = {}
        funcs: Dict[int, Dict[str, Any]] = {}
        file_imports: Dict[int, set] = {}
        for e in db.ents():
            eid_index[e["id"]] = e
            if e.get("kind") == "py function":
                funcs[e["id"]] = {"longname": e.get("longname") or "", "file_id": e.get("file_id"),
                                  "calls": set(), "called_by": set()}
        for r in db.conn.execute("SELECT from_id, kind, to_id, to_name FROM refs"):
            if r["kind"] == "import":
                fr = eid_index.get(r["from_id"])
                if fr is not None and r["to_name"]:
                    file_imports.setdefault(fr.get("file_id"), set()).add(str(r["to_name"]).split(".")[0])
            elif r["kind"] == "call" and r["from_id"] in funcs and r["to_id"] in funcs:
                funcs[r["from_id"]]["calls"].add(r["to_id"])
                funcs[r["to_id"]]["called_by"].add(r["from_id"])
        roots = {fid for fid, f in funcs.items() if not f["called_by"]}

        def entry_reachable(fid: int) -> bool:
            seen, stack = {fid}, [fid]
            while stack:
                cur = stack.pop()
                if cur in roots:
                    return True
                for caller in funcs[cur]["called_by"]:
                    if caller not in seen:
                        seen.add(caller)
                        stack.append(caller)
            return False

        out: Dict[str, str] = {}
        for pkg in packages:
            mods = set(_module_names(pkg))
            usage_fids = [fid for fid, f in funcs.items()
                          if mods & file_imports.get(f.get("file_id"), set())]
            if not usage_fids:
                out[pkg] = "unmapped"
                continue
            out[pkg] = "entry-reachable" if any(entry_reachable(fid) for fid in usage_fids) else "library-only"
        return {"root": root, "functions": len(funcs), "roots": len(roots),
                "grades": out, "note": "library-only는 안전이 아니라 '자체 진입면에서 닿지 않음'이다 - 호출 하나로 진입 경로가 된다."}
    finally:
        db.close()


def apply_grades(res: Dict[str, Any], rows: List[Dict[str, Any]]) -> None:
    """Stamp the entry grade (and its bonus) onto priority rows in place, by package name."""
    grades = (res or {}).get("grades") or {}
    for r in rows:
        g = grades.get(str(r.get("package") or ""), "unmapped")
        r["entry_grade"] = g
        r["priority_score"] = int(r.get("priority_score") or 0) + _ENTRY_BONUS.get(g, 0)
    rows.sort(key=lambda x: (-int(x.get("priority_score") or 0), str(x.get("id") or "")))
