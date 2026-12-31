"""ENISA EUVD feed check (round 67 - the third feed consumer closing the gap AC-1245 names
explicitly: KEV and EUVD are not wired, clean-room, report-only): the operator supplies their
offline copy of the ENISA EU Vulnerability Database export (a JSON array of entries with ENISA
ID, CVE ID, base score, description - downloading it is a human step, nothing is fetched), and
the record's findings are matched against it by CVE ID and by alias. Matches carry the ENISA
ID, base score and description preview; findings with no advisory id are counted unmatchable;
findings matching neither feed are not_in_feed data. The check is report-only - it mutates
nothing and the exploitation column of the ledger stays the operator's call. A missing,
unreadable or non-feed file is an error exit rather than a clean bill.
AC: BSA-AC-1583.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional


def load_euvd(path: str) -> Optional[Dict[str, Dict[str, str]]]:
    """{cve_id: entry} (plus {enisa_id: entry}) from the operator's EUVD export; None when
    the file is missing, unreadable or not a EUVD-shaped JSON array."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, list):
        return None
    by_cve: Dict[str, Dict[str, str]] = {}
    for e in data:
        if not isinstance(e, dict):
            continue
        cve = str(e.get("cve") or "").strip()
        enisa_id = str(e.get("id") or "").strip()
        if cve:
            by_cve.setdefault(cve, e)
        if enisa_id:
            by_cve.setdefault(enisa_id, e)
    return by_cve or None


def _aliases(v: Dict[str, Any]) -> List[str]:
    out = [str(v.get("id") or "")]
    for a in v.get("aliases") or []:
        out.append(str(a))
    return [a for a in out if a]


def check_record(rec: Dict[str, Any], feed: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    """Match a record's findings against the EUVD export; report-only."""
    rows: List[Dict[str, Any]] = []
    counts = {"matched": 0, "not_in_feed": 0, "no_id": 0}
    for v in rec.get("vulns") or []:
        if not isinstance(v, dict):
            continue
        ids = _aliases(v)
        if not ids:
            counts["no_id"] += 1
            continue
        hit: Optional[Dict[str, str]] = None
        hit_by = ""
        for i in ids:
            if i in feed:
                hit = feed[i]
                hit_by = i
                break
        if hit is None:
            counts["not_in_feed"] += 1
            continue
        counts["matched"] += 1
        rows.append({"id": ids[0], "package": v.get("package"), "severity": str(v.get("severity") or "").upper(),
                     "enisa_id": hit.get("id", ""), "cve": hit.get("cve", ""),
                     "base_score": str(hit.get("baseScore") or hit.get("base_score") or ""),
                     "preview": str(hit.get("description") or "")[:120],
                     "matched_by": hit_by})
    return {"status": "measured", "project": rec.get("name", ""), "feed_size": len(feed),
            "checked": len(rows) + counts["not_in_feed"] + counts["no_id"],
            "counts": counts, "matches": rows,
            "note": "EUVD는 ENISA의 유럽 취약점 데이터베이스다 - KEV(확인 악용)와 EPSS(확률)와 상호 "
                    "보완 관계다. 피드는 운영자의 오프라인 사본이며 이 도구는 아무것도 내려받지 않는다. "
                    "이 검사는 보고 전용이고 기록을 바꾸지 않는다 - 악용 판단은 운영자가 한다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# ENISA EUVD 매칭 [O]", ""]
    lines += ["- %s: 발견 %d건 · 피드 %d건 → matched %d · not_in_feed %d · no_id %d" % (
        res["project"] or "(project)", res["checked"], res["feed_size"],
        res["counts"]["matched"], res["counts"]["not_in_feed"], res["counts"]["no_id"])]
    if res["matches"]:
        lines += ["", "| id | 패키지 | 심각도 | ENISA ID | CVE | 점수 |", "|---|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s | %s | %s |" % (
            r["id"], r["package"], r["severity"], r["enisa_id"], r["cve"],
            r["base_score"] or "-") for r in res["matches"][:20]]
        if len(res["matches"]) > 20:
            lines.append("- 외 %d건 (euvd_check.json)" % (len(res["matches"]) - 20))
    else:
        lines.append("- 피드와 일치하는 발견 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "euvd_check.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "euvd_check.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]


def build_cli_entry(rec_path: str, feed_path: str, out_dir: str) -> int:
    """CLI-level helper: load, check, write, print; returns the exit code."""
    feed = load_euvd(feed_path)
    if feed is None:
        print("ERROR: EUVD feed %r missing, unreadable or not a EUVD export" % feed_path)
        return 2
    if not os.path.isfile(rec_path):
        print("ERROR: --file %r not found" % rec_path)
        return 2
    try:
        with open(rec_path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        rec = {}
    res = check_record(rec, feed)
    write_report(res, out_dir)
    return 0
