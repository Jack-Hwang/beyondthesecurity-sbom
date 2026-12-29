"""Remediation order optimiser (round 15 - Snyk Evo/Socket Fix's "maximum risk reduction
per change" feature): given a record's remediation plans, order the upgrades by how much
risk each one removes - advisories cleared weighted by severity, KEV listings boosted,
breaking-change risk penalised - and report the cumulative risk reduction as each upgrade
is applied in sequence. Plans with the same safe_version are grouped so the operator sees
that one version bump resolves multiple packages at once. Plans that are no_fix or failed
verification are listed separately, never mixed into the actionable order. The output is
an ordered list the operator works down; the tool does not apply any changes.
AC: BSA-AC-1527.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .util import read_json

_SEV_W = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 1}
_BREAKING_PENALTY = 3


def _plan_risk_reduction(p: Dict[str, Any], vulns_by_id: Dict[str, Dict[str, Any]]) -> int:
    score = 0
    for aid in p.get("clears") or []:
        v = vulns_by_id.get(aid)
        if v:
            score += _SEV_W.get(str(v.get("severity") or "UNKNOWN").upper(), 1)
            if v.get("kev"):
                score += 20
    if p.get("major_bump"):
        score = max(1, score - _BREAKING_PENALTY)                # breaking changes are penalised, not zeroed
    if (p.get("verification") or {}).get("clean") is False:
        score = max(0, score // 2)                               # failed verification halves the score
    return score


def order(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Order the record's upgrade plans by risk-reduction-per-change, with cumulative totals."""
    vulns_by_id = {str(v.get("id") or ""): v for v in rec.get("vulns") or []}
    plans = [p for p in rec.get("plans") or [] if p.get("status") == "upgrade"]
    scored: List[Dict[str, Any]] = []
    for p in plans:
        rr = _plan_risk_reduction(p, vulns_by_id)
        scored.append({
            "component": p.get("component"), "ecosystem": p.get("ecosystem"),
            "current_version": p.get("current_version") or "", "safe_version": p.get("safe_version") or "",
            "clears": p.get("clears") or [], "uncleared": p.get("uncleared") or [],
            "cve_count": p.get("cve_count") or 0, "major_bump": p.get("major_bump") or False,
            "breaking_risk": p.get("breaking_risk") or "low",
            "max_severity": p.get("max_severity") or "UNKNOWN",
            "verification": p.get("verification") or {},
            "risk_reduction": rr,
        })
    scored.sort(key=lambda x: (-x["risk_reduction"], x.get("component") or ""))
    cumulative = 0
    for s in scored:
        cumulative += s["risk_reduction"]
        s["cumulative_risk_reduction"] = cumulative
    # version groups: same safe_version across different components
    groups: Dict[str, List[str]] = {}
    for s in scored:
        sv = s.get("safe_version") or ""
        if sv:
            groups.setdefault(sv, []).append(s.get("component") or "")
    version_groups = [{"safe_version": sv, "components": sorted(set(comps))}
                      for sv, comps in sorted(groups.items(), key=lambda kv: -len(kv[1]))
                      if len(comps) > 1]
    no_fix = [p for p in rec.get("plans") or [] if p.get("status") != "upgrade"]
    return {"project": rec.get("name", ""), "ordered": scored,
            "no_fix_count": len(no_fix), "version_groups": version_groups,
            "total_risk_reduction": cumulative, "plan_count": len(scored),
            "note": "순서는 위험 감소량 기준 내림차순이다 - breaking change는 감점, 검증 실패는 절반 감점. 도구는 변경을 적용하지 않는다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 정비 순서 최적화 — %s" % res["project"], "",
             "위험 감소량 기준 내림차순. 1회 변경으로 최대한의 어드바이저리를 해소하는 순서다.", "",
             "| 순위 | 패키지 | 업그레이드 | 위험감소 | 누적 | 심각도 | 파괴위험 | 검증 |", "|---|---|---|---|---|---|---|---|"]
    for i, s in enumerate(res["ordered"][:20], 1):
        verif = s.get("verification") or {}
        vtag = "✓" if verif.get("clean") is True else ("✗" if verif.get("clean") is False else "미측정")
        lines.append("| %d | %s | %s→%s | %d | %d | %s | %s/%s |" % (
            i, s["component"], s["current_version"], s["safe_version"],
            s["risk_reduction"], s["cumulative_risk_reduction"],
            s["max_severity"], s["breaking_risk"], vtag))
    if len(res["ordered"]) > 20:
        lines.append("- 외 %d건" % (len(res["ordered"]) - 20))
    if res["version_groups"]:
        lines += ["", "## 버전 그룹 (동일 버전으로 여러 패키지 해소)"]
        lines += ["- %s: %s" % (vg["safe_version"], ", ".join(vg["components"][:5]))
                  for vg in res["version_groups"][:5]]
    if res["no_fix_count"]:
        lines += ["", "- no_fix %d건은 이 순서에 포함되지 않는다 (수정 버전 미확보)" % res["no_fix_count"]]
    lines += ["", res["note"], "- 도구는 변경을 적용하지 않는다 — 적용은 HITL 경계에 따라 사람이 수행한다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "remediation_order.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "remediation_order.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
