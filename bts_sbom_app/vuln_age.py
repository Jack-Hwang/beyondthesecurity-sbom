"""Vulnerability age and remediation-debt report (round 13 - the MTTR context commercial
tools sell): for every open finding the OSV ``published`` date is measured against the
local clock, bucketed into fresh (<90d), aging (90-365d), stale (1-3y) and ancient (>3y),
crossed with fix availability and KEV listing, so the operator sees not just WHAT is
vulnerable but HOW LONG the exposure has existed. Findings with no published date are
counted as undated and never guessed. A fleet-level remediation-debt score summarises the
total exposure in one number: severity-weighted days-since-publication summed across all
open findings. The report states clearly that the published date is the advisory's first
publication, not the detection date - detection age requires run history this report does
not fabricate.
AC: BSA-AC-1524.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional

_SEV_WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 1}
_BUCKETS = ("fresh(<90d)", "aging(90-365d)", "stale(1-3y)", "ancient(>3y)", "undated")


def _bucket(age_days: int) -> str:
    if age_days < 90:
        return "fresh(<90d)"
    if age_days < 365:
        return "aging(90-365d)"
    if age_days < 1095:
        return "stale(1-3y)"
    return "ancient(>3y)"


def _parse_date(s: Optional[str]) -> Optional[datetime.datetime]:
    if not s:
        return None
    s = s.rstrip("Zz")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%Y-%m-%dT%H:%M"):
        try:
            return datetime.datetime.strptime(s, fmt).replace(tzinfo=datetime.timezone.utc)
        except (ValueError, TypeError):
            continue
    return None


def report(rec: Dict[str, Any], *, today: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """Build the vulnerability age + remediation-debt report from a record's own measurements."""
    now = today or datetime.datetime.now(datetime.timezone.utc)
    rows: List[Dict[str, Any]] = []
    bucket_counts: Dict[str, int] = {b: 0 for b in _BUCKETS}
    debt_score = 0
    for v in rec.get("vulns") or []:
        pub = _parse_date(v.get("published"))
        sev = str(v.get("severity") or "UNKNOWN").upper()
        kev = bool(v.get("kev"))
        if pub is None:
            age_days = -1
            bucket = "undated"
        else:
            age_days = max(0, (now - pub).days)
            bucket = _bucket(age_days)
        bucket_counts[bucket] += 1
        fix = v.get("fixed_version") or ""
        weight = _SEV_WEIGHT.get(sev, 1)
        if age_days >= 0:
            debt_score += weight * age_days
            if kev:
                debt_score += 500
        rows.append({"id": v.get("id"), "package": v.get("package"), "severity": sev,
                     "published": v.get("published") or "", "age_days": age_days, "bucket": bucket,
                     "fixed_version": fix, "kev": kev, "priority_score": score_row(v)})
    rows.sort(key=lambda r: (-r["priority_score"], str(r["id"] or "")))
    total_open = len(rows)
    undated = bucket_counts.get("undated", 0)
    ancient = bucket_counts.get("ancient(>3y)", 0)
    stale = bucket_counts.get("stale(1-3y)", 0)
    return {"project": rec.get("name", ""), "total_open": total_open,
            "buckets": {k: v for k, v in bucket_counts.items() if v > 0} if total_open else {},
            "debt_score": debt_score,
            "kev_open": sum(1 for r in rows if r["kev"]),
            "unfixed_critical_high": sum(1 for r in rows
                                         if r["severity"] in ("CRITICAL", "HIGH") and not r["fixed_version"]),
            "ancient_stale_pct": round(100 * (ancient + stale) / total_open) if total_open else 0,
            "undated_pct": round(100 * undated / total_open) if total_open else 0,
            "rows": rows[:50],
            "note": ("published 날짜는 어드바이저리 최초 공개일이지 탐지일이 아니다 - 탐지 경과는 "
                     "스캔 이력이 필요하며 이 리포트는 조작하지 않는다. undated는 미측정이다.")}


def score_row(v: Dict[str, Any]) -> int:
    """One finding's sort priority: severity weight + KEV boost + stale boost."""
    sev = str(v.get("severity") or "UNKNOWN").upper()
    score = _SEV_WEIGHT.get(sev, 1) * 10
    if v.get("kev"):
        score += 50
    pub = _parse_date(v.get("published"))
    if pub:
        now = datetime.datetime.now(datetime.timezone.utc)
        days = (now - pub).days
        if days > 1095:
            score += 30
        elif days > 365:
            score += 15
    if not v.get("fixed_version"):
        score += 5
    return score


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 취약점 경과·정비 부채 리포트 — %s" % res["project"], ""]
    lines += ["- 오픈 발견 %d건 · KEV 오픈 %d건 · 미해소 CRITICAL/HIGH %d건" % (
        res["total_open"], res["kev_open"], res["unfixed_critical_high"])]
    if res["buckets"]:
        lines.append("- 경과 분포: " + ", ".join("%s %d건" % (k, v) for k, v in sorted(res["buckets"].items())))
    lines += ["- 정비 부채 점수(심각도×경과일 합, KEV +500): **%d**" % res["debt_score"], ""]
    lines += ["| 취약점 | 패키지 | 심각도 | 공개일 | 경과일 | 버킷 | KEV | 수정 버전 |", "|---|---|---|---|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s | %s | %s | %s | %s |" % (
        r["id"], r["package"], r["severity"],
        (r["published"] or "-")[:10], r["age_days"] if r["age_days"] >= 0 else "-",
        r["bucket"], "KEV" if r["kev"] else "-", r["fixed_version"] or "미확보")
        for r in res["rows"][:25]]
    if len(res["rows"]) > 25:
        lines.append("- 외 %d건" % (len(res["rows"]) - 25))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "vuln_age.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "vuln_age.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
