"""Cross-project component version-spread analysis (round 16 - the enterprise portfolio
view commercial dashboards provide): across all analysed projects in an evidence folder,
packages that appear in MULTIPLE projects at DIFFERENT versions are flagged with the
per-project version map and a unified-upgrade recommendation showing which single version
consolidates the most duplicates. Packages at the same version across projects are counted
as consistent (also measured). A project with 0 components is reported as empty, not as a
fabricated score. The analysis reads existing records only - nothing is scanned or fetched.
AC: BSA-AC-1528.
"""
from __future__ import annotations

import json
import os
from collections import defaultdict
from typing import Any, Dict, List, Optional

from .util import read_json


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _semver_major(version: str) -> str:
    """Extract the major version prefix for grouping."""
    v = str(version or "").lstrip("v")
    return v.split(".")[0] if v else "?"


def analyse(evidence: str, *, ecosystems: Optional[List[str]] = None) -> Dict[str, Any]:
    """Load every record in the evidence folder and analyse cross-project version spread."""
    from .cli import project_records
    recs = project_records(evidence)
    if not recs:
        return {"projects": 0, "spread_packages": [], "consistent_packages": [],
                "total_packages": 0, "note": "분석 레코드가 없다 — 먼저 스캔을 실행한다."}
    # package key = (ecosystem, canonical name)
    pkg_versions: Dict[Tuple[str, str], Dict[str, set]] = defaultdict(lambda: defaultdict(set))
    pkg_projects: Dict[Tuple[str, str], set] = defaultdict(set)
    total_comps = 0
    for name, (folder, rec) in recs.items():
        for c in rec.get("components") or []:
            eco = str(c.get("ecosystem") or "").lower()
            nm = str(c.get("name") or "").lower()
            ver = str(c.get("version") or "")
            if not nm or (ecosystems and eco not in ecosystems):
                continue
            total_comps += 1
            key = (eco, nm)
            pkg_versions[key][ver].add(name)
            pkg_projects[key].add(name)
    spread: List[Dict[str, Any]] = []
    consistent: List[Dict[str, Any]] = []
    for (eco, nm), versions in sorted(pkg_versions.items()):
        projects = pkg_projects[(eco, nm)]
        if len(projects) < 2:
            continue                                             # single-project packages aren't spread
        vers = sorted(versions.keys())
        if len(vers) > 1:
            # version spread: recommend the latest version (highest semver-ish sort)
            latest = max(vers, key=lambda v: [int(x) if x.isdigit() else 0 for x in v.split(".")])
            projects_per_ver = {v: sorted(pkg_versions[(eco, nm)][v]) for v in vers}
            spread.append({"ecosystem": eco, "package": nm, "versions": vers,
                           "latest": latest, "project_count": len(projects),
                           "projects_per_version": projects_per_ver,
                           "consolidation_count": sum(len(pv) for v, pv in projects_per_ver.items()
                                                      if v != latest)})
        else:
            consistent.append({"ecosystem": eco, "package": nm, "version": vers[0],
                               "project_count": len(projects)})
    spread.sort(key=lambda s: (-s["consolidation_count"], s["package"]))
    consistent.sort(key=lambda c: (-c["project_count"], c["package"]))
    return {"evidence": evidence, "projects": len(recs), "total_packages": total_comps,
            "spread_packages": spread, "consistent_packages": consistent[:30],
            "consistent_count": len(consistent),
            "spread_count": len(spread),
            "consolidation_potential": sum(s["consolidation_count"] for s in spread),
            "note": "latest는 문자열 semver 정렬 기준의 최대값이다 - 실제 최신 릴리스는 상류 확인이 필요하다."}


Tuple = tuple


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 크로스 프로젝트 구성요소 버전 분산 — %d 프로젝트" % res.get("projects", 0), ""]
    if not res.get("projects"):
        lines.append(res.get("note", "분석 레코드가 없다."))
        return "\n".join(lines) + "\n"
    lines += ["- 총 구성요소 인스턴스 %d개 · 분산 패키지 %d개 · 일관 패키지 %d개 · 통합 잠재력 %d건" % (
        res["total_packages"], res["spread_count"], res["consistent_count"],
        res.get("consolidation_potential", 0)), ""]
    if res.get("spread_packages"):
        lines += ["## 버전 분산 (여러 프로젝트에서 서로 다른 버전)", ""]
        lines += ["| 생태계 | 패키지 | 버전 분산 | 권장 버전 | 프로젝트 수 | 통합 절감 |", "|---|---|---|---|---|---|"]
        for s in res["spread_packages"][:15]:
            lines.append("| %s | %s | %s | **%s** | %d | %d |" % (
                s["ecosystem"], s["package"], " / ".join(s["versions"]),
                s["latest"], s["project_count"], s["consolidation_count"]))
        if len(res["spread_packages"]) > 15:
            lines.append("- 외 %d건 (overlap.json)" % (len(res["spread_packages"]) - 15))
        lines.append("")
    if res.get("consistent_packages"):
        lines += ["## 버전 일관 (같은 버전 유지 중)", ""]
        lines += ["- " + "; ".join("%s@%s (%d 프로젝트)" % (c["package"], c["version"], c["project_count"])
                                    for c in res["consistent_packages"][:10])]
    lines += ["", res.get("note", "")]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "component_overlap.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "component_overlap.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
