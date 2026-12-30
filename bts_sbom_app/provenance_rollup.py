"""Finding provenance rollup (round 47 - windshock's oh-my-secuaudit provenance grading,
clean-room, completing the integration series): a record's findings are graded into 3
measured provenance classes from the record's own stamps - confirmed (affects_confirmed is
true, the scanner's advisory-to-product match confirmation), source_evidence (files recorded
on the finding without the confirmation), and neither (no confirmation and no files). The
rollup distributes per project and portfolio-wide, and against a previous record measures
the transitions on the confirmation axis (confirmed, lost, gained) by advisory id. The
semantics are stated plainly: affects_confirmed confirms the ADVISORY-TO-PRODUCT MATCH, not
that the vulnerability was exploited - exploitation confirmation is the KEV feed's job
(cross-reference kev-check), and a portfolio where every finding reads confirmed is a
property of this scanner's matching, not a badge. Absence of the affects_confirmed key is
ungraded absence of measurement, never a clean bill.
AC: BSA-AC-1562.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple


def _grade(v: Dict[str, Any]) -> Optional[str]:
    if "affects_confirmed" not in v:
        return None                                      # ungraded: the stamp is absent
    if v.get("affects_confirmed"):
        return "confirmed"
    if v.get("files"):
        return "source_evidence"
    return "neither"


def _key(v: Dict[str, Any]) -> Tuple[str, str]:
    return (str(v.get("id") or ""), str(v.get("package") or ""))


def grade_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    counts = {"confirmed": 0, "source_evidence": 0, "neither": 0, "ungraded": 0}
    for v in rec.get("vulns") or []:
        if not isinstance(v, dict):
            continue
        g = _grade(v)
        counts[g if g else "ungraded"] += 1
    return counts


def analyse(rec: Dict[str, Any], prev_rec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Distribute provenance grades per record and measure confirmation transitions."""
    counts = grade_record(rec)
    by_id_now: Dict[Tuple[str, str], bool] = {}
    for v in rec.get("vulns") or []:
        if isinstance(v, dict) and "affects_confirmed" in v:
            by_id_now[_key(v)] = bool(v.get("affects_confirmed"))
    res: Dict[str, Any] = {
        "project": rec.get("name", ""), "total": sum(counts.values()), "counts": counts,
        "ungraded_ids": sum(1 for v in rec.get("vulns") or []
                            if isinstance(v, dict) and "affects_confirmed" not in v),
        "transitions": None,
        "note": "affects_confirmed는 어드바이저리-제품 매칭의 확인이지 악용 확인이 아니다 - 악용 확인은 "
                "KEV 피드(kev-check)가 담당한다. affects_confirmed 키가 아예 없는 발견은 미등급이며 "
                "결측을 깨끗한 청구서로 읽지 않는다. 모든 발견이 confirmed인 포트폴리오는 이 스캐너의 "
                "매칭 방식이 그렇다는 뜻이지 배지가 아니다."}
    if prev_rec is not None:
        by_id_prev: Dict[Tuple[str, str], bool] = {}
        for v in prev_rec.get("vulns") or []:
            if isinstance(v, dict) and "affects_confirmed" in v:
                by_id_prev[_key(v)] = bool(v.get("affects_confirmed"))
        lost = [k[0] for k in set(by_id_now) & set(by_id_prev)
                if by_id_prev[k] and not by_id_now[k]]
        gained = [k[0] for k in set(by_id_now) & set(by_id_prev)
                  if not by_id_prev[k] and by_id_now[k]]
        res["transitions"] = {"lost": sorted(lost), "gained": sorted(gained),
                              "stable": sum(1 for k in set(by_id_now) & set(by_id_prev)
                                            if by_id_now[k] == by_id_prev[k])}
    return res


def render_md(res: Dict[str, Any]) -> str:
    c = res["counts"]
    lines = ["# 발견 근거 등급 분포 [O]", ""]
    lines += ["- %s: 발견 %d건 → confirmed %d · source_evidence %d · neither %d · 미등급 %d" % (
        res["project"] or "(project)", res["total"],
        c["confirmed"], c["source_evidence"], c["neither"], c["ungraded"])]
    if res.get("transitions") is not None:
        t = res["transitions"]
        lines.append("- 확인 축 전이: lost %d · gained %d · stable %d" % (
            len(t["lost"]), len(t["gained"]), t["stable"]))
        if t["lost"]:
            lines.append("  - 확인 상실: %s" % ", ".join(t["lost"][:10]))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "provenance_rollup.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "provenance_rollup.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
