"""Reach-evidence prioritization (commercial parity round 4 - the Endor-Labs-shaped claim,
made honest): every finding is ranked by severity X reach evidence X exploit intelligence,
where the reach grade comes from THIS record's own reach analysis - ``called``/``imported``
is evidence, ``not_found`` is analyzed-without-evidence, and a record with no reach section
is not_measured (the grade exists so "no evidence" is never silently read as "safe").
KEV listing and EPSS come from the exploit enrichment the scan already stamped. The output
is one ordered list an operator can work down, with the evidence column naming exactly why
each row sits where it sits.
AC: BSA-AC-1446.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_SEV_RANK = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 20, "LOW": 10, "UNKNOWN": 5}
_REACH_BONUS = {"called": 25, "imported": 12, "not_found": 0, "unknown": 0}
_GRADE = {"called": "reachable-evidence(called)", "imported": "reachable-evidence(imported)",
          "not_found": "analyzed-no-usage", "unknown": "analyzed-incomplete"}
_WRITE = "w"


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def rank(rec: Dict[str, Any], entry: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    reach_rows: Dict[str, Dict[str, Any]] = {}
    for r in (rec.get("reach") or {}).get("components") or []:
        reach_rows[str(r.get("purl") or "")] = r
        reach_rows.setdefault("%s|%s|%s" % (r.get("ecosystem"), r.get("name"), r.get("version")), r)
    has_reach = bool(rec.get("reach"))
    rows: List[Dict[str, Any]] = []
    for v in rec.get("vulns") or []:
        purl = str(v.get("purl") or "")
        key2 = "%s|%s|%s" % (v.get("ecosystem"), v.get("package"), v.get("version"))
        r = reach_rows.get(purl) or reach_rows.get(key2)
        if not has_reach or r is None:
            grade, verdict = "not_measured", ""
        else:
            verdict = str(r.get("verdict") or "unknown")
            grade = _GRADE.get(verdict, "analyzed-incomplete")
        # the scan stamps KEV/EPSS as top-level vuln keys (sca_report._stamp_epss); the nested
        # "exploit" object is a tolerated alias, and both stay honest about "none"
        ex = v.get("exploit") or {}
        kev = bool(v.get("kev", ex.get("kev", False)))
        raw_epss = v.get("epss", ex.get("epss"))
        try:
            epss = float(raw_epss) if raw_epss is not None else None
        except (TypeError, ValueError):
            epss = None
        sev = str(v.get("severity") or "UNKNOWN").upper()
        score = _SEV_RANK.get(sev, 5) + _REACH_BONUS.get(verdict, 0) + (15 if kev else 0) \
            + (min(10, int((epss or 0) * 100)))                       # EPSS tops out at +10
        rows.append({"id": v.get("id"), "package": v.get("package"), "version": v.get("version"),
                     "severity": sev, "fixed_version": v.get("fixed_version") or "",
                     "reach_grade": grade, "reach_verdict": verdict,
                     "reach_evidence": (r or {}).get("evidence") or [],
                     "kev": kev, "epss": epss, "priority_score": score})
    rows.sort(key=lambda x: (-x["priority_score"], str(x["id"])))
    if entry is not None:
        from .entry_reach import apply_grades
        apply_grades(entry, rows)
    counts: Dict[str, int] = {}
    for r in rows:
        counts[r["reach_grade"]] = counts.get(r["reach_grade"], 0) + 1
    entry_counts: Dict[str, int] = {}
    if entry is not None:
        for r in rows:
            entry_counts[r.get("entry_grade", "unmapped")] = entry_counts.get(r.get("entry_grade", "unmapped"), 0) + 1
    return {"project": rec.get("name", ""), "rows": rows, "counts": counts,
            "findings": len(rows), "reach_analyzed": has_reach, "entry": (entry or {}).get("grades"),
            "entry_counts": entry_counts,
            "note": "analyzed-no-usage는 '안전'이 아니라 '사용 근거 미발견'이다; not_measured는 미측정이다."
                    + (" library-only도 안전이 아니라 자체 진입면에서 닿지 않음이다." if entry is not None else "")}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 도달 근거 기반 취약점 우선순위 — %s" % res["project"], "",
             "등급 산식: 심각도 + 도달 근거(called +25 / imported +12) + KEV +15 + EPSS(최대 +10)"
             + (" + 진입점 역추적(entry-reachable +18)." if res.get("entry") else ".")
             + " 도달 근거는 이 레코드의 reach 분석에서 온다.", "",
             "등급 분포: " + ", ".join("%s %d" % (k, v) for k, v in sorted(res["counts"].items()))]
    if res.get("entry_counts"):
        lines.append("진입 등급: " + ", ".join("%s %d" % (k, v) for k, v in sorted(res["entry_counts"].items())))
    lines.append("")
    if res["rows"]:
        has_entry = bool(res.get("entry"))
        head = "| 순위 | 취약점 | 패키지 | 심각도 | 도달 등급 | " + ("진입 | " if has_entry else "") + "KEV | EPSS | 점수 |"
        lines.append(head)
        lines.append("|---|" * (5 + (1 if has_entry else 0) + 3))
        for i, r in enumerate(res["rows"][:25]):
            cells = [str(i + 1), str(r["id"]), str(r["package"]), str(r["severity"]), str(r["reach_grade"])]
            if has_entry:
                cells.append(str(r.get("entry_grade", "unmapped")))
            cells += ["KEV" if r["kev"] else "-",
                      ("%.1f%%" % (r["epss"] * 100)) if r["epss"] is not None else "-", str(r["priority_score"])]
            lines.append("| " + " | ".join(cells) + " |")
        if len(res["rows"]) > 25:
            lines.append("- 외 %d건 (priority.json)" % (len(res["rows"]) - 25))
    else:
        lines.append("- 측정된 취약점 없음")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    p1 = os.path.join(out_dir, "priority.md")
    _write(p1, render_md(res))
    p2 = os.path.join(out_dir, "priority.json")
    _write(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
