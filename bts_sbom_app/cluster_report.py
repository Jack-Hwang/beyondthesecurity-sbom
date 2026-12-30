"""Module clustering report (round 48 - the sec-cluster workflow from windshock's
oh-my-secuaudit, clean-room over the sblo graph store's real import data): file-level
modules are grouped into clusters by import connectivity through a union-find over the
graph store's import references - two modules sharing an import edge land in one cluster -
and each cluster reports its module list, internal edge count and the external edges that
leave it (coupling out). A review-strategy hint per cluster is derived from the size
statistics (many modules or high external coupling suggests an architecture review; a
small isolated cluster suggests a spot check) and is stated as a heuristic function of the
counts, never a verdict - the reviewer decides. Modules with no import edges at all are
isolated singletons, counted as their own clusters. The graph store is read only; no scan
is re-run.
AC: BSA-AC-1563.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from .sblo.db import Db


def _clusters(modules: List[Dict[str, Any]], import_edges: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """Union-find clusters over module names with import edges."""
    parent: Dict[str, str] = {m["name"]: m["name"] for m in modules}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in import_edges:
        if a in parent and b in parent:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb
    groups: Dict[str, List[str]] = {}
    for m in modules:
        groups.setdefault(find(m["name"]), []).append(m["name"])
    internal: Dict[str, int] = {}
    external: Dict[str, int] = {}
    for a, b in import_edges:
        if a in parent and b in parent:
            ra, rb = find(a), find(b)
            key = ra if ra == rb else None
            if key:
                internal[key] = internal.get(key, 0) + 1
            else:
                external[ra] = external.get(ra, 0) + 1
    clusters = []
    for root, members in sorted(groups.items(), key=lambda kv: (-len(kv[1]), sorted(kv[1])[0])):
        clusters.append({"members": sorted(members), "module_count": len(members),
                         "internal_edges": internal.get(root, 0),
                         "external_edges": external.get(root, 0),
                         "root": root})
    return clusters


def _hint(c: Dict[str, Any]) -> str:
    """Stated heuristic: size and coupling suggest a review strategy - never a verdict."""
    if c["module_count"] >= 8 or c["external_edges"] >= 6:
        return "architecture review (large or highly coupled cluster)"
    if c["module_count"] == 1 and c["external_edges"] == 0:
        return "spot check (isolated single module)"
    return "standard review"


def cluster(db_path: str) -> Dict[str, Any]:
    """Cluster the sblo graph store's file modules by import connectivity."""
    if not os.path.isfile(db_path):
        return {"status": "not_present", "reason": "graph store %r does not exist" % db_path}
    db = Db(db_path)
    try:
        modules = [dict(r) for r in db.conn.execute(
            "SELECT id, longname, name FROM entities WHERE kind='py file'")]
        names = {m["name"] for m in modules}
        import_edges: List[Tuple[str, str]] = []
        for r in db.conn.execute(
                "SELECT from_id, to_id FROM refs WHERE kind='import' AND to_id IS NOT NULL"):
            f = db.conn.execute("SELECT name FROM entities WHERE id=?", (r["from_id"],)).fetchone()
            t = db.conn.execute("SELECT name FROM entities WHERE id=?", (r["to_id"],)).fetchone()
            if f and t and f["name"] in names and t["name"] in names:
                import_edges.append((f["name"], t["name"]))
    finally:
        db.close()
    clusters = _clusters(modules, import_edges)
    for c in clusters:
        c["hint"] = _hint(c)
    multi = [c for c in clusters if c["module_count"] > 1]
    return {"status": "measured", "db_path": db_path,
            "module_count": len(modules), "import_edges": len(import_edges),
            "cluster_count": len(clusters),
            "multi_module_clusters": len(multi),
            "isolated_singletons": sum(1 for c in clusters if c["module_count"] == 1),
            "clusters": clusters,
            "note": "검토 전략 힌트는 크기와 결합 통계의 함수다 - 정답이 아니라 우선순위 제안이며 "
                    "검토자가 판단한다. 클러스터링은 sblo 저장소의 import 연결성 기반이고 데이터플로 "
                    "수준 분석은 이후 라운드의 영역이다."}


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") == "not_present":
        return "# 모듈 클러스터\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 모듈 클러스터 [O]", ""]
    lines += ["- 모듈 %d개 · import 엣지 %d개 → 클러스터 %d개 (다중 모듈 %d · 고립 싱글톤 %d)" % (
        res["module_count"], res["import_edges"], res["cluster_count"],
        res["multi_module_clusters"], res["isolated_singletons"])]
    for c in res["clusters"][:15]:
        lines.append("- **클러스터(%d 모듈)**: %s" % (c["module_count"], ", ".join(c["members"][:8]))
                     + (" …" if c["module_count"] > 8 else ""))
        lines.append("  - 내부 엣지 %d · 외부 결합 %d · 전략: %s" % (
            c["internal_edges"], c["external_edges"], c["hint"]))
    if len(res["clusters"]) > 15:
        lines.append("- 외 %d개 클러스터 (cluster_report.json)" % (len(res["clusters"]) - 15))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "cluster_report.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "cluster_report.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
