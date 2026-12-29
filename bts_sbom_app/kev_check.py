"""CISA KEV feed check (round 31 - the known-exploited-vulnerabilities act-now list that
Grype/Snyk flag and CISA BOD 22-01 mandates, clean-room, report-only): the operator
supplies their offline copy of the CISA Known Exploited Vulnerabilities catalog JSON
(downloading it is a human step - nothing is fetched), the record's findings are matched
against the catalog's cveID list, and listed findings are reported with the feed's own
dateAdded, dueDate (with days-overdue measured against today) and ransomware-use flag.
Findings without a CVE id are counted unmatchable and never guessed; the check writes
nothing back - stamping findings stays the scan-time enrichment's job, this is the
complementary reporting surface. A missing or unreadable feed is unmeasured.
AC: BSA-AC-1546.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional


def load_feed(path: str) -> Optional[Dict[str, str]]:
    """{cveID: entry} from the operator's CISA catalog copy; None when unreadable/not a catalog."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    cves = data.get("cves") if isinstance(data, dict) else None
    if not isinstance(cves, list):
        return None
    out: Dict[str, Dict[str, Any]] = {}
    for e in cves:
        if isinstance(e, dict) and e.get("cveID"):
            out[str(e["cveID"])] = e
    return out


def _days_overdue(due: str, today: datetime.date) -> Optional[int]:
    try:
        d = datetime.date.fromisoformat(str(due)[:10])
    except ValueError:
        return None
    return max(0, (today - d).days)


def check_record(rec: Dict[str, Any], feed: Dict[str, Any], today: Optional[datetime.date] = None) -> Dict[str, Any]:
    """Match a record's findings against the KEV catalog; report-only, no mutation."""
    today = today or datetime.date.today()
    rows: List[Dict[str, Any]] = []
    counts = {"listed": 0, "overdue": 0, "ransomware": 0, "not_listed": 0, "no_id": 0}
    for v in rec.get("vulns") or []:
        if not isinstance(v, dict):
            continue
        vid = str(v.get("id") or "").strip()
        if not vid:
            counts["no_id"] += 1
            continue
        entry = feed.get(vid)
        if entry is None:
            counts["not_listed"] += 1
            continue
        counts["listed"] += 1
        overdue = _days_overdue(entry.get("dueDate") or "", today)
        ransom = str(entry.get("knownRansomwareCampaignUse") or "") == "Known"
        if overdue:
            counts["overdue"] += 1
        if ransom:
            counts["ransomware"] += 1
        rows.append({"id": vid, "package": v.get("package"), "severity": str(v.get("severity") or "").upper(),
                     "dateAdded": str(entry.get("dateAdded") or ""), "dueDate": str(entry.get("dueDate") or ""),
                     "days_overdue": overdue, "ransomware": ransom})
    rows.sort(key=lambda r: (-(r["days_overdue"] or 0), r["id"]))
    return {"project": rec.get("name", ""), "feed_size": len(feed),
            "checked": len(rows) + counts["not_listed"] + counts["no_id"],
            "counts": counts, "listed": rows,
            "note": "피드는 운영자의 오프라인 사본이다 - 이 도구는 아무것도 내려받지 않는다. listed는 "
                    "CISA가 실제 악용을 확인한 취약점이며 수정은 BOD 22-01의 의무다. 이 검사는 보고 "
                    "전용이고 발견에 아무것도 기록하지 않는다 - 스탬프는 스캔 시 인리처의 몫이다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# CISA KEV 매칭 [O]", ""]
    lines += ["- %s: 발견 %d건 · 피드 %d건 → **listed %d** (기한 초과 %d · 랜섬웨어 연계 %d) · 미목록 %d · id 없음 %d" % (
        res["project"] or "(project)", res["checked"], res["feed_size"],
        res["counts"]["listed"], res["counts"]["overdue"], res["counts"]["ransomware"],
        res["counts"]["not_listed"], res["counts"]["no_id"]), ""]
    if res["listed"]:
        lines += ["| id | 패키지 | 심각도 | 등록일 | 기한 | 초과일 | 랜섬웨어 |", "|---|---|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s | %s | %s | %s |" % (
            r["id"], r["package"], r["severity"], r["dateAdded"] or "-",
            r["dueDate"] or "-", r["days_overdue"] if r["days_overdue"] is not None else "-",
            "Known" if r["ransomware"] else "-") for r in res["listed"][:20]]
        if len(res["listed"]) > 20:
            lines.append("- 외 %d건 (kev_check.json)" % (len(res["listed"]) - 20))
    else:
        lines.append("- 피드와 일치하는 발견 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "kev_check.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "kev_check.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
