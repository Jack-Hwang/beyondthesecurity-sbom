"""Fix-MTTR (round 76 - the Snyk remediation-report convergence: mean time to remediate
and SLA compliance per project, clean-room, the metrics axis of the owner's fix loop
after fix-verify audited individual claims): a tree of analysed records is walked and
grouped by project name, each record's FILE MTIME serves as the scan-time proxy (records
carry no internal scan timestamp - the same honest convention sbom-freshness uses, and a
copied tree can lie about mtimes which the report states), each advisory's first
appearance and first later disappearance are located across the project's ordered records
and the time between them is its time-to-fix in days, an advisory still present in the
latest record is OPEN with its age measured to that latest record's mtime (never the wall
clock), aliases resolve to the same advisory, and the per-project metrics are fixed count,
open count, mean and median days-to-fix, and the SLA ratio - the share of fixed advisories
resolved within --sla-days (the operator's policy, default 30). Projects whose records are
unreadable or carry no vulns list are counted unmeasured as data, a project with a single
record has no measurable interval, and the portfolio rolls the per-project numbers up.
The metric observes history only - SLA setting and remediation decisions stay the
operator's.
AC: BSA-AC-1597.
"""
from __future__ import annotations

import json
import os
import statistics
from typing import Any, Dict, List, Optional, Tuple

from .fix_verify import _ids_of

_SKIP_DIRS = {".git", "node_modules", "_attic", "runs"}


def _load_record(path: str) -> Optional[Tuple[str, List[List[str]]]]:
    """(project_name, per-vuln id lists) from a record; None when unusable."""
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict):
        return None
    name = str(rec.get("name") or os.path.basename(os.path.dirname(path)) or "project")
    idlists: List[List[str]] = []
    for v in rec.get("vulns") or []:
        if isinstance(v, dict):
            ids = [i for i in _ids_of(v) if i]
            if ids:
                idlists.append(ids)
    return name, idlists


def _walk_records(root: str) -> List[str]:
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in sorted(filenames):
            if fn.endswith(".json"):
                out.append(os.path.join(dirpath, fn))
    return out


def analyse(root: str, sla_days: int = 30) -> Dict[str, Any]:
    """MTTR and SLA metrics from a tree of records (report-only)."""
    if not os.path.isdir(root):
        return {"status": "not_present", "reason": "tree %r does not exist" % root}
    paths = _walk_records(root)
    if not paths:
        return {"status": "unmeasured", "reason": "no record JSON files in this tree"}
    projects: Dict[str, List[Tuple[float, List[List[str]]]]] = {}
    unmeasured_records = 0
    for p in paths:
        loaded = _load_record(p)
        if loaded is None:
            unmeasured_records += 1
            continue
        name, idlists = loaded
        try:
            mtime = os.path.getmtime(p)
        except OSError:
            unmeasured_records += 1
            continue
        projects.setdefault(name, []).append((mtime, idlists))
    per_project: List[Dict[str, Any]] = []
    portfolio_fixed: List[float] = []
    portfolio_sla_ok = 0
    portfolio_sla_total = 0
    for name in sorted(projects):
        entries = sorted(projects[name], key=lambda e: e[0])
        if len(entries) < 2:
            per_project.append({"project": name, "records": len(entries), "status": "no_interval",
                                "reason": "a single record has no measurable interval"})
            continue
        # merge per-vuln id lists that share ANY id across records into one advisory group
        # (a record may name an advisory by its GHSA id and a later one by the CVE alias)
        id2rep: Dict[str, str] = {}
        groups: Dict[str, set] = {}

        def _group(ids: List[str]) -> str:
            reps = {id2rep[i] for i in ids if i in id2rep}
            if reps:
                rep = sorted(reps)[0]
                merged = groups[rep] | set(ids)
                for r in reps - {rep}:
                    merged |= groups.pop(r)
                for i in merged:
                    id2rep[i] = rep
                groups[rep] = merged
            else:
                rep = sorted(ids)[0]
                groups[rep] = set(ids)
                for i in ids:
                    id2rep[i] = rep
            return rep

        for _, idlists in entries:
            for ids in idlists:
                _group(ids)
        latest_union = set()
        for ids in entries[-1][1]:
            latest_union |= set(ids)
        latest_groups = {id2rep[i] for i in latest_union if i in id2rep}
        # first appearance per GROUP across the project's ordered records
        first_seen: Dict[str, float] = {}
        for ts, idlists in entries:
            for ids in idlists:
                rep = id2rep[sorted(ids)[0]]
                if rep not in first_seen:
                    first_seen[rep] = ts
        # OPEN when the latest record's group set still carries the group; otherwise the
        # time-to-fix is the first record AFTER the first appearance whose id-union misses
        # the whole group
        open_ids = sorted(g for g in first_seen if g in latest_groups)
        ttf: List[float] = []
        for g, t0 in first_seen.items():
            if g in latest_groups:
                continue
            gids = groups[g]
            fix_ts = next((ts for ts, idlists in entries if ts > t0
                           and not any(i in gids for ids in idlists for i in ids)), None)
            if fix_ts is None:
                continue                  # never absent after appearance - skip as data
            ttf.append(max(0.0, (fix_ts - t0) / 86400.0))
        sla_total = len(ttf)
        sla_ok = sum(1 for d in ttf if d <= sla_days)
        portfolio_fixed.extend(ttf)
        portfolio_sla_ok += sla_ok
        portfolio_sla_total += sla_total
        per_project.append({
            "project": name, "records": len(entries), "status": "measured",
            "fixed_count": len(ttf), "open_count": len(open_ids),
            "open_sample": sorted(open_ids)[:8],
            "mttr_mean_days": round(statistics.mean(ttf), 2) if ttf else None,
            "mttr_median_days": round(statistics.median(ttf), 2) if ttf else None,
            "sla_ratio": round(sla_ok / sla_total, 3) if sla_total else None,
            "sla_days": sla_days,
        })
    portfolio = {
        "fixed_total": len(portfolio_fixed),
        "mttr_mean_days": round(statistics.mean(portfolio_fixed), 2) if portfolio_fixed else None,
        "mttr_median_days": round(statistics.median(portfolio_fixed), 2) if portfolio_fixed else None,
        "sla_ratio": round(portfolio_sla_ok / portfolio_sla_total, 3) if portfolio_sla_total else None,
        "sla_days": sla_days,
    }
    return {"status": "measured", "tree": os.path.basename(os.path.abspath(root)),
            "records": len(paths), "unmeasured_records": unmeasured_records,
            "projects": per_project, "portfolio": portfolio, "sla_days": sla_days,
            "note": "기록에는 내장 스캔 타임스탬프가 없어 파일 mtime이 스캔 시각 프록시다(sbom-freshness와 "
                    "동일한 정직 관례 - 복사된 트리는 mtime이 거짓말할 수 있다). 판정 기준 시각은 벽시계가 "
                    "아니라 최신 기록의 mtime이고 SLA 일수는 운영자의 정책이다. 이 지표는 이력의 관측일 뿐 "
                    "수습 결정은 운영자의 몫이다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# 수정 MTTR\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# 수정 MTTR\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 수정 MTTR (Snyk remediation-report 수렴) [O]", ""]
    pf = res["portfolio"]
    lines += ["- 포트폴리오: 고침 %d건 · MTTR 평균 %s일 · 중앙값 %s일 · SLA %s (≤%d일)" % (
        pf["fixed_total"], pf["mttr_mean_days"], pf["mttr_median_days"],
        pf["sla_ratio"], pf["sla_days"])]
    lines += ["- 기록 %d개(측정불가 %d) · 프로젝트 %d개" % (
        res["records"], res["unmeasured_records"], len(res["projects"]))]
    lines += ["", "| 프로젝트 | 고침 | 미해결 | MTTR 평균 | SLA |", "|---|---|---|---|---|"]
    for p in res["projects"]:
        if p["status"] != "measured":
            lines.append("| %s | - | - | 측정불가(%s) | - |" % (p["project"], p["status"]))
        else:
            lines.append("| %s | %d | %d | %s | %s |" % (
                p["project"], p["fixed_count"], p["open_count"],
                p["mttr_mean_days"], p["sla_ratio"]))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "fix_mttr.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "fix_mttr.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
