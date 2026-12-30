"""Lockfile resolved tree (round 56 - the npm ls / cargo tree / pnpm why surface, clean-room):
package-lock.json's packages map carries every resolved node (its node_modules path and the
dependencies map naming what it pulls in), from which a name-level graph is built and printed
as a depth-first tree from the direct dependencies - a node already printed higher in the tree
prints once more marked (dup) with its depth, a node whose recursion re-enters itself marks
[cycle] and stops descending (the cycle is real data, not an error), and nodes named in the
graph but absent from the packages map are marked (missing) because the lockfile references a
package it never resolved - data a human needs, never silently dropped. The printer reads the
lockfile only; reinstall stays the operator's command.
AC: BSA-AC-1571.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_KEY_RE = re.compile(r"^node_modules/(.+)$")


def parse_lock(path: str) -> Optional[Dict[str, Dict[str, Any]]]:
    """{name: {version, deps: [names]}} from packages{} keys; None when unreadable/empty.
    Nested node_modules paths (node_modules/a/node_modules/b) file under the innermost name."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return None
    out: Dict[str, Dict[str, Any]] = {}
    for key, val in packages.items():
        if not isinstance(val, dict) or not key:
            continue
        m = _KEY_RE.match(key)
        if not m:
            continue
        path_parts = m.group(1).split("/node_modules/")
        name = path_parts[-1]
        deps = [str(d) for d in (val.get("dependencies") or {}).keys()]
        entry = out.setdefault(name, {"version": str(val.get("version") or ""),
                                      "deps": [], "paths": 0})
        if name == path_parts[-1] and entry["paths"] == 0:
            entry["version"] = str(val.get("version") or "")
        entry["paths"] += 1
        for d in deps:
            if d not in entry["deps"]:
                entry["deps"].append(d)
    return out or None


def tree_lines(lock: Dict[str, Dict[str, Any]], roots: Optional[List[str]] = None,
               max_depth: int = 40) -> List[str]:
    """Depth-first tree lines from the direct roots; (dup) on repeats, [cycle] on re-entry,
    (missing) for names the lockfile never resolved."""
    deps_of = {name: e.get("deps", []) for name, e in lock.items()}
    roots = roots if roots is not None else sorted(
        n for n, e in lock.items() if e["paths"] >= 1 and "/node_modules/" not in n)
    lines: List[str] = []

    def walk(name: str, depth: int, seen: Tuple[str, ...]) -> None:
        if depth > max_depth:
            lines.append("%s%s (depth limit %d)" % ("  " * depth, name, max_depth))
            return
        entry = lock.get(name)
        ver = entry["version"] if entry else ""
        if name in seen:
            lines.append("%s%s %s [cycle]" % ("  " * depth, name, ver))
            return
        if not entry:
            lines.append("%s%s (missing)" % ("  " * depth, name))
            return
        shown_dup = name in seen[:0] or False
        marker = " (dup)" if name in _printed else ""
        lines.append("%s%s %s%s" % ("  " * depth, name, ver, marker))
        if name in _printed:
            return                                       # subtree already printed once
        _printed.add(name)
        for dep in sorted(deps_of.get(name, [])):
            walk(dep, depth + 1, seen + (name,))

    _printed: set = set()
    for root in sorted(roots):
        walk(root, 0, ())
    return lines


def analyse(root: str, roots: Optional[List[str]] = None) -> Dict[str, Any]:
    """Build the resolved tree from a project's package-lock.json."""
    lock_path = os.path.join(root, "package-lock.json")
    if not os.path.isfile(lock_path):
        return {"status": "absent", "reason": "no package-lock.json in this tree"}
    lock = parse_lock(lock_path)
    if lock is None:
        return {"status": "unmeasured", "reason": "package-lock.json unreadable or has no packages map"}
    lines = tree_lines(lock, roots)
    cycles = sum(1 for l in lines if "[cycle]" in l)
    missing = sum(1 for l in lines if "(missing)" in l)
    dups = sum(1 for l in lines if "(dup)" in l)
    return {"status": "measured", "file": "package-lock.json", "nodes": len(lock),
            "roots": sorted(roots) if roots is not None else "(all direct)",
            "lines": lines, "cycles": cycles, "missing": missing, "dups": dups,
            "note": "순환은 오류가 아니라 락의 실측 구조다 - (dup)은 위에서 이미 프린트한 하위트리를 "
                    "한 번 더 펼치지 않는다는 뜻이고 (missing)은 락이 참조하지만 해소하지 않은 이름이다. "
                    "재설치는 운영자의 수동 명령이다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# 락 해소 트리\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# 락 해소 트리\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 락 해소 트리 [O]", ""]
    lines += ["- 노드 %d개 · 순환 %d · 누락 %d · 중복 프린트 %d" % (
        res["nodes"], res["cycles"], res["missing"], res["dups"]), ""]
    lines += ["```"]
    lines += res["lines"][:60]
    if len(res["lines"]) > 60:
        lines.append("... 외 %d줄 (lock_tree.json)" % (len(res["lines"]) - 60))
    lines += ["```", "", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "lock_tree.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "lock_tree.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
