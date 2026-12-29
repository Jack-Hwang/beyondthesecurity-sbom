"""Triage coverage report (round 22 - Dependency-Track's analysis-state triage convergence,
clean-room): a record's findings are classified into 4 measured classes by their triage
state - closed (a human decision exists: not_affected, false_positive, resolved,
resolved_with_pedigree, fixed), in_triage (in_triage, under_investigation), open
(exploitable, affected, and expired which reopens a finding per the existing VEX semantics)
and untriaged (no state at all). The coverage number is closed over total findings; the
untriaged and in-triage high and critical findings are named first because those are the
work a human must do. A record whose vulns list is absent reports unmeasured; an empty
list reports a genuine 0 and both are stated distinctly.
AC: BSA-AC-1537.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_CLOSED = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree", "fixed"}
_IN_TRIAGE = {"in_triage", "under_investigation"}
_OPEN = {"exploitable", "affected", "expired"}
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def classify(state: Any) -> str:
    s = str(state or "").strip().lower()
    if not s:
        return "untriaged"
    if s in _CLOSED:
        return "closed"
    if s in _IN_TRIAGE:
        return "in_triage"
    if s in _OPEN:
        return "open"
    return "untriaged"                                  # unknown state is not a decision


def report(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Classify every finding of a record and measure triage coverage."""
    if "vulns" not in rec or not isinstance(rec.get("vulns"), list):
        return {"status": "unmeasured",
                "reason": "record holds no findings list (vulns) - coverage cannot be measured",
                "note": "발견 목록이 없는 기록은 측정 불가다 - 100%로 위장하지 않는다."}
    rows: List[Dict[str, Any]] = []
    counts = {"closed": 0, "in_triage": 0, "open": 0, "untriaged": 0}
    for v in rec["vulns"]:
        if not isinstance(v, dict):
            continue
        cls = classify(v.get("state"))
        counts[cls] += 1
        rows.append({"id": str(v.get("id") or ""), "package": v.get("package"),
                     "severity": str(v.get("severity") or "UNKNOWN").upper(),
                     "state": str(v.get("state") or "") or "(none)", "cls": cls})
    total = len(rows)
    open_work = [r for r in rows if r["cls"] != "closed"]
    open_work.sort(key=lambda r: (r["cls"] != "untriaged", _SEV_ORDER.get(r["severity"], 4), r["id"]))
    coverage = round(100.0 * counts["closed"] / total, 1) if total else 0.0
    return {"status": "measured", "project": rec.get("name", ""), "total": total,
            "counts": counts, "coverage_pct": coverage,
            "untriaged_high": [r for r in open_work if r["severity"] in ("HIGH", "CRITICAL")][:20],
            "open_work_count": len(open_work), "rows": rows,
            "note": "expired는 기존 VEX 의미론을 따라 재개된 발견으로 open에 합산한다. 커버리지는 "
                    "사람의 결정이 존재하는 비율이지 위험이 사라진 비율이 아니다."}


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") == "unmeasured":
        return "# 트라이아지 커버리지\n\n- 측정 불가: %s\n\n%s\n" % (res["reason"], res["note"])
    c = res["counts"]
    lines = ["# 트라이아지 커버리지 [O]", ""]
    lines += ["- %s: 발견 %d건 · 커버리지 %.1f%% (closed %d / in_triage %d / open %d / untriaged %d)" % (
        res["project"] or "(project)", res["total"], res["coverage_pct"],
        c["closed"], c["in_triage"], c["open"], c["untriaged"]), ""]
    if res["untriaged_high"]:
        lines += ["**미해결 HIGH/CRITICAL (사람 확인 필요)**", ""]
        lines += ["| id | 패키지 | 심각도 | 상태 | 분류 |", "|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s | %s |" % (r["id"], r["package"], r["severity"],
                                                  r["state"], r["cls"]) for r in res["untriaged_high"]]
    else:
        lines.append("- 미해결 HIGH/CRITICAL 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "triage_coverage.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "triage_coverage.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
