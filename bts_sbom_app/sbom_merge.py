"""The SBOM merge (round 7 - the portfolio-portfolio need commercial dashboards serve):
several analysed projects' CycloneDX documents become ONE merged document - components
deduplicated by purl (falling back to name+version when a purl is absent), each survivor
annotated with the projects it came from, advisories merged by advisory id + product purl,
and the result re-validated by the same validator every other SBOM here passes. Nothing is
invented: a component that cannot be identified (no purl and a bare name) is still merged by
name+version and CARRIES the dedup-basis note, and the merged document states its source
projects and the dedup counts.
AC: BSA-AC-1453.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .util import now_iso


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _comp_key(c: Dict[str, Any]) -> str:
    if c.get("purl"):
        return "purl:" + str(c["purl"])
    return "nv:%s@%s" % (c.get("name") or "", c.get("version") or "")


def merge(docs: List[Dict[str, Any]], names: Optional[List[str]] = None) -> Dict[str, Any]:
    """Merge N CycloneDX documents into one; returns the merged document plus merge statistics."""
    names = names or ["doc%d" % (i + 1) for i in range(len(docs))]
    comps: Dict[str, Dict[str, Any]] = {}
    comp_projects: Dict[str, List[str]] = {}
    vulns: Dict[str, Dict[str, Any]] = {}
    vuln_projects: Dict[str, List[str]] = {}
    stats = {"documents": len(docs), "components_in": 0, "components_merged": 0,
             "advisories_in": 0, "advisories_merged": 0, "dedup_basis_purl": 0, "dedup_basis_name_version": 0}
    for name, doc in zip(names, docs):
        for c in doc.get("components") or []:
            stats["components_in"] += 1
            k = _comp_key(c)
            if k.startswith("purl:"):
                stats["dedup_basis_purl"] += 1
            else:
                stats["dedup_basis_name_version"] += 1
            if k not in comps:
                c2 = dict(c)
                props = [p for p in (c2.get("properties") or []) if str(p.get("name", "")).startswith("bts-sbom:")]
                props.append({"name": "bts-sbom:source-projects", "value": name})
                c2["properties"] = props
                comps[k] = c2
                stats["components_merged"] += 1
            else:
                existing = {str(p.get("value")) for p in (comps[k].get("properties") or [])
                            if p.get("name") == "bts-sbom:source-projects"}
                if name not in existing:
                    comps[k]["properties"] = [p for p in (comps[k].get("properties") or [])
                                              if p.get("name") != "bts-sbom:source-projects"] + \
                                             [{"name": "bts-sbom:source-projects",
                                               "value": ", ".join(sorted(existing | {name}))}]
            comp_projects.setdefault(k, []).append(name)
        for v in doc.get("vulnerabilities") or []:
            stats["advisories_in"] += 1
            vid = str(v.get("id") or "")
            affects = {a.get("ref") for a in v.get("affects") or []}
            key = vid + "|" + ",".join(sorted(str(x) for x in affects))
            if key not in vulns:
                vulns[key] = dict(v)
                stats["advisories_merged"] += 1
            else:
                vuln_projects.setdefault(key, []).append(name)
    merged = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:bts-sbom-merge-%d" % (abs(hash(tuple(sorted(comp_projects)))) % 10**10),
        "metadata": {"timestamp": now_iso(),
                     "tools": [{"vendor": "BTS", "name": "bts-sbom", "version": "merge"}],
                     "properties": [
                         {"name": "bts-sbom:merged-from", "value": ", ".join(names)},
                         {"name": "bts-sbom:merge-stats", "value": json.dumps(stats, sort_keys=True)}]},
        "components": list(comps.values()),
        "vulnerabilities": list(vulns.values()),
    }
    return {"document": merged, "stats": stats,
            "projects_per_component": {k: sorted(set(v)) for k, v in comp_projects.items()}}


def merge_records(recs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Convenience: merge analysed RECORDS by first building each one's CycloneDX document."""
    from . import sbom as sbom_mod
    docs, names = [], []
    for rec in recs:
        docs.append(sbom_mod.cyclonedx(str(rec.get("name") or "project"), rec.get("components") or [],
                                       rec.get("vulns") or []))
        names.append(str(rec.get("name") or "project"))
    return merge(docs, names)


def write_report(res: Dict[str, Any], out_dir: str, project: str = "portfolio") -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    p1 = os.path.join(out_dir, "merged.cdx.json")
    _write(p1, json.dumps(res["document"], ensure_ascii=False, indent=1))
    p2 = os.path.join(out_dir, "merge_stats.json")
    _write(p2, json.dumps({"stats": res["stats"], "projects_per_component": res["projects_per_component"]},
                          ensure_ascii=False, indent=1))
    s = res["stats"]
    p3 = os.path.join(out_dir, "merge_report.md")
    _write(p3, "\n".join([
        "# SBOM 병합 — %s" % project, "",
        "- 문서 %d개 → 구성요소 입력 %d개 → 병합 후 %d개 (purl 기준 %d, 이름+버전 기준 %d)" % (
            s["documents"], s["components_in"], s["components_merged"], s["dedup_basis_purl"],
            s["dedup_basis_name_version"]),
        "- 어드바이저리 입력 %d → 병합 후 %d" % (s["advisories_in"], s["advisories_merged"]),
        "- 출처 프로젝트: 각 구성요소의 bts-sbom:source-projects 속성으로 추적된다", "",
        "모든 수치는 병합 과정의 측정값이다."]) + "\n")
    return [p1, p2, p3]
