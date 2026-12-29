"""FIRST.org EPSS feed check (round 32 - the exploitation-probability complement to the
KEV confirmed-exploitation check, clean-room, report-only): the operator supplies their
offline copy of the daily EPSS CSV (cve,epss,percentile with an optional date column -
downloading it is a human step, nothing is fetched), the record's findings are matched
against the feed, and matched findings are ranked by exploitation probability with the
count above the 0.5 high-exposure heuristic named. EPSS is a 30-day probability estimate,
not confirmed exploitation - KEV confirms and EPSS ranks; neither replaces the other.
Findings without a CVE id are unmatchable and never guessed; the check writes nothing
back - stamping stays the scan-time enrichment's job. A missing, unreadable or non-CSV
feed is unmeasured.
AC: BSA-AC-1547.
"""
from __future__ import annotations

import csv
import json
import os
from typing import Any, Dict, List, Optional

_THRESHOLD = 0.5


def load_feed(path: str) -> Optional[Dict[str, Dict[str, float]]]:
    """{cve: {epss, percentile, date}} from the operator's EPSS CSV copy; None when not a feed."""
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            rows = list(csv.reader(fh))
    except (OSError, ValueError):
        return None
    if not rows or [c.strip().lower() for c in rows[0][:3]] != ["cve", "epss", "percentile"]:
        return None
    out: Dict[str, Dict[str, float]] = {}
    for r in rows[1:]:
        if len(r) < 3 or not r[0].strip():
            continue
        try:
            epss, pct = float(r[1]), float(r[2])
        except ValueError:
            continue                                       # a torn line is skipped, not guessed
        entry = {"epss": epss, "percentile": pct}
        if len(r) >= 4:
            entry["date"] = r[3].strip()
        out[r[0].strip()] = entry
    return out


def check_record(rec: Dict[str, Any], feed: Dict[str, Dict[str, float]],
                 threshold: float = _THRESHOLD) -> Dict[str, Any]:
    """Match findings against EPSS scores; rank by probability, count the high-exposure set."""
    rows: List[Dict[str, Any]] = []
    counts = {"matched": 0, "above_threshold": 0, "not_in_feed": 0, "no_id": 0}
    for v in rec.get("vulns") or []:
        if not isinstance(v, dict):
            continue
        vid = str(v.get("id") or "").strip()
        if not vid:
            counts["no_id"] += 1
            continue
        e = feed.get(vid)
        if e is None:
            counts["not_in_feed"] += 1
            continue
        counts["matched"] += 1
        above = e["epss"] >= threshold
        if above:
            counts["above_threshold"] += 1
        rows.append({"id": vid, "package": v.get("package"), "severity": str(v.get("severity") or "").upper(),
                     "epss": e["epss"], "percentile": e["percentile"], "above_threshold": above})
    rows.sort(key=lambda r: (-r["epss"], r["id"]))
    max_epss = rows[0]["epss"] if rows else None
    return {"project": rec.get("name", ""), "feed_size": len(feed), "threshold": threshold,
            "checked": len(rows) + counts["not_in_feed"] + counts["no_id"],
            "counts": counts, "max_epss": max_epss, "ranked": rows,
            "note": "EPSS는 향후 30일 내 악용 확률의 추정치다 - 확인된 악용은 KEV가 알려준다. 피드는 "
                    "운영자의 오프라인 사본이며 이 검사는 보고 전용으로 발견에 아무것도 기록하지 않는다. "
                    "%.1f 이상은 흔히 쓰는 고노출 휴리스틱이다 - 통계적 추정치를 임계로 읽는 주의를 요한다." % _THRESHOLD}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# EPSS 노출 랭킹 [O]", ""]
    lines += ["- %s: 발견 %d건 · 피드 %d건 → 매칭 %d (≥%.1f 고노출 %d) · 피드 밖 %d · id 없음 %d" % (
        res["project"] or "(project)", res["checked"], res["feed_size"],
        res["counts"]["matched"], res["threshold"], res["counts"]["above_threshold"],
        res["counts"]["not_in_feed"], res["counts"]["no_id"])]
    if res["max_epss"] is not None:
        lines.append("- 최대 EPSS: %.3f" % res["max_epss"])
    lines.append("")
    if res["ranked"]:
        lines += ["| id | 패키지 | 심각도 | EPSS | 백분위 | 고노출 |", "|---|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %.3f | %.1f | %s |" % (
            r["id"], r["package"], r["severity"], r["epss"], r["percentile"],
            "예" if r["above_threshold"] else "-") for r in res["ranked"][:20]]
        if len(res["ranked"]) > 20:
            lines.append("- 외 %d건 (epss_check.json)" % (len(res["ranked"]) - 20))
    else:
        lines.append("- 피드와 일치하는 발견 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "epss_check.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "epss_check.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
