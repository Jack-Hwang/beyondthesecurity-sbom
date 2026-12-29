"""Dependency depth analysis (round 14 - the transitive chain visibility that Snyk's
dependency tree view and Endor Labs' reachability reports provide): from a record's
component metadata (relationship=direct/transitive, depth field), the report measures
the maximum dependency depth, counts direct vs transitive components, identifies the
deepest components with open advisories (the "tip of the iceberg" risk), and breaks
the statistics down per ecosystem. A record without depth metadata reports that the
depth is unmeasured rather than fabricating a number.
AC: BSA-AC-1531.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .util import read_json


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def analyse(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Analyse the dependency depth from a record's component metadata."""
    comps = rec.get("components") or []
    direct = [c for c in comps if str(c.get("relationship") or "") == "direct"]
    transitive = [c for c in comps if str(c.get("relationship") or "") == "transitive"]
    unknown_rel = [c for c in comps if str(c.get("relationship") or "") not in ("direct", "transitive")]

    depths = [c.get("depth") for c in comps if isinstance(c.get("depth"), (int, float))]
    max_depth = max(depths) if depths else None

    vuln_ids = {id(v) for v in rec.get("vulns") or []}
    vuln_pkgs = {str(v.get("package") or "").lower() for v in rec.get("vulns") or []}

    deepest_vuln: List[Dict[str, Any]] = []
    for c in transitive:
        pkg = str(c.get("name") or "").lower()
        if pkg in vuln_pkgs:
            matching = [v for v in rec.get("vulns") or []
                        if str(v.get("package") or "").lower() == pkg]
            for m in matching:
                deepest_vuln.append({
                    "id": m.get("id"), "package": pkg, "severity": m.get("severity"),
                    "depth": c.get("depth"), "ecosystem": c.get("ecosystem")})

    eco_breakdown: Dict[str, Dict[str, int]] = {}
    for c in comps:
        eco = str(c.get("ecosystem") or "unknown").lower()
        rel = str(c.get("relationship") or "unknown")
        eco_breakdown.setdefault(eco, {"direct": 0, "transitive": 0, "unknown": 0})
        if rel in ("direct", "transitive"):
            eco_breakdown[eco][rel] += 1
        else:
            eco_breakdown[eco]["unknown"] += 1

    total = len(comps)
    return {"project": rec.get("name", ""), "total_components": total,
            "direct_count": len(direct), "transitive_count": len(transitive),
            "unknown_relationship": len(unknown_rel),
            "max_depth": max_depth,
            "has_depth_metadata": bool(depths) or any(c.get("depth") is not None for c in comps),
            "deepest_vulns": sorted(deepest_vuln,
                                    key=lambda d: -(d["depth"] if isinstance(d["depth"], (int, float)) else 0))[:10],
            "eco_breakdown": eco_breakdown,
            "note": "depth 메타데이터가 없는 레코드는 잠금파일 기반 스캔이 아닐 수 있다 - 숫자를 조작하지 않는다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 의존성 깊이 분석 — %s" % res["project"], ""]
    if res["total_components"] == 0:
        lines.append("- 구성요소 0건 — 측정 대상 없음.")
        return "\n".join(lines) + "\n"
    lines += ["- 총 구성요소: %d (직접 %d · 전이 %d · 관계 미확인 %d)" % (
        res["total_components"], res["direct_count"], res["transitive_count"],
        res["unknown_relationship"])]
    if res["max_depth"] is not None:
        lines.append("- 최대 깊이: %s" % res["max_depth"])
    else:
        lines.append("- 깊이 메타데이터 없음 — 잠금파일 기반 스캔이 아닐 수 있다")
    if res["eco_breakdown"]:
        lines += ["", "| 생태계 | 직접 | 전이 | 미확인 |", "|---|---|---|---|"]
        lines += ["| %s | %d | %d | %d |" % (eco, v.get("direct", 0), v.get("transitive", 0), v.get("unknown", 0))
                  for eco, v in sorted(res["eco_breakdown"].items())]
    if res["deepest_vulns"]:
        lines += ["", "## 전이 의존성의 취약점 (깊은 곳의 위험)", ""]
        lines += ["| 취약점 | 패키지 | 심각도 | 생태계 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (d["id"], d["package"], d["severity"], d["ecosystem"])
                  for d in res["deepest_vulns"][:10]]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "dep_depth.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "dep_depth.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
