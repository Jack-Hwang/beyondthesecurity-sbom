"""Dependency bloat scoring (round 69 - the per-direct-dependency supply-chain-surface
aggregation that Socket and Snyk's dependency graph provide, clean-room): from a
package-lock.json's packages map a name-level graph is built and for each DIRECT dependency
(the root entry's declared dependencies) the transitive closure is computed - total packages
pulled in, depth reached, and the packages UNIQUE to that direct dependency (not reachable
through any other direct dependency) - so the operator sees which direct dependency carries
the heaviest supply-chain surface and which packages would disappear if that direct dependency
were removed. A shared package (reachable through multiple direct deps) is counted once for
each direct dep that can reach it, with the unique-only count stated separately because
removal only shrinks the tree by the unique count. A tree with neither a package-lock.json
nor a root entry is absent; the printer reads the lockfile only and reinstall stays the
operator's command.
AC: BSA-AC-1587.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Set, Tuple


def parse_lock(path: str) -> Optional[Dict[str, Any]]:
    """{name: {version, deps}} from packages{} keys; None when unreadable."""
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
        if not isinstance(val, dict) or not key.startswith("node_modules/"):
            continue
        # innermost package name from the path (npm v7+ keys: node_modules/x[/node_modules/y])
        name = key.rsplit("node_modules/", 1)[-1]
        deps = [str(d) for d in (val.get("dependencies") or {}).keys()]
        out.setdefault(name, {"version": str(val.get("version") or ""),
                              "deps": [], "paths": 0})
        for d in deps:
            if d not in out[name]["deps"]:
                out[name]["deps"].append(d)
        out[name]["paths"] += 1
    # root project entry (empty key) carries the direct dependency declarations
    root = packages.get("") or {}
    direct = [str(d) for d in (root.get("dependencies") or {}).keys()]
    if direct:
        out["__direct__"] = {"deps": direct}
    return out or None


def _closure(graph: Dict[str, List[str]], start: str) -> Set[str]:
    """All packages reachable from start (excluding start itself)."""
    seen: Set[str] = set()
    stack = [start]
    while stack:
        cur = stack.pop()
        for dep in graph.get(cur, []):
            if dep not in seen and dep != start:
                seen.add(dep)
                stack.append(dep)
    return seen


def analyse(root: str) -> Dict[str, Any]:
    """Compute per-direct-dependency transitive aggregation from a package-lock.json."""
    lock_path = os.path.join(root, "package-lock.json")
    if not os.path.isfile(lock_path):
        return {"status": "absent", "reason": "no package-lock.json in this tree"}
    lock = parse_lock(lock_path)
    if lock is None:
        return {"status": "unmeasured", "reason": "package-lock.json unreadable or has no packages map"}
    direct_deps = lock.pop("__direct__", {}).get("deps", [])
    if not direct_deps:
        return {"status": "measured", "root_deps": [], "per_direct": [],
                "shared_packages": 0, "unique_packages": 0, "total_unique": 0,
                "note": "직접 의존성 선언이 없어 per-direct 집계를 수행하지 않는다 - "
                        "루트 엔트리의 dependencies 맵이 비어 있다."}
    # name-level graph excluding the root project
    graph = {name: e.get("deps", []) for name, e in lock.items() if name != "__direct__"}
    all_reachable: Dict[str, Set[str]] = {d: _closure(graph, d) for d in direct_deps}
    all_packages: set = set()
    for s in all_reachable.values():
        all_packages |= s
    # reach count: through how many direct dependencies a package is used - a direct
    # dependency counts as used by itself, so removing it removes the package itself too
    reach_count: Dict[str, int] = {}
    for d, s in all_reachable.items():
        for p in s:
            reach_count[p] = reach_count.get(p, 0) + 1
        reach_count[d] = reach_count.get(d, 0) + 1
    # unique-only = used through exactly one direct dependency = what actually
    # disappears when that direct dependency is removed
    unique_only = {p for p, cnt in reach_count.items() if cnt == 1}
    per_direct = []
    for d in sorted(direct_deps):
        s = all_reachable.get(d, set())
        unique_to_it = {p for p in s if reach_count.get(p, 0) == 1}
        per_direct.append({"name": d, "closure_size": len(s),
                           "unique_count": len(unique_to_it),
                           "unique_packages": sorted(unique_to_it)[:10]})
    per_direct.sort(key=lambda e: (-e["closure_size"], e["name"]))
    shared = all_packages - unique_only
    return {"status": "measured", "root_deps": sorted(direct_deps),
            "total_packages": len(all_packages), "direct_count": len(direct_deps),
            "per_direct": per_direct, "unique_only": sorted(unique_only),
            "shared_count": len(shared), "unique_only_count": len(unique_only),
            "note": "unique_only는 그 직접 의존성을 제거했을 때 실제로 공급망에서 사라지는 패키지다 - "
                    "공유 패키지는 다른 직접 의존성도 사용하므로 제거해도 남는다. 이 분석은 락파일을 "
                    "읽을 뿐이고 재설치는 운영자의 수동 명령이다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# 의존성 Bloat 점수\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# 의존성 Bloat 점수\n\n- 측정 불가: %s\n" % res["reason"]
    if not res.get("root_deps"):
        return "# 의존성 Bloat 점수\n\n- 직접 의존성 선언 없음\n"
    lines = ["# 의존성 Bloat 점수 [O]", ""]
    lines += ["- 총 패키지 %d · 직접 %d · 고유(제거 시 사라짐) %d · 공유 %d" % (
        res["total_packages"], res["direct_count"],
        res["unique_only_count"], res["shared_count"])]
    lines += ["", "| 직접 의존성 | 전이 크기 | 고유 |", "|---|---|---|"]
    for e in res["per_direct"]:
        lines.append("| %s | %d | %d |" % (e["name"], e["closure_size"], e["unique_count"]))
    if res["unique_only"]:
        lines += ["", "**고유 패키지** (제거 시 실제 사라짐): %s" % ", ".join(res["unique_only"][:15])]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "dep_bloat.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "dep_bloat.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
