"""Security problem report register (round 45 - the SPR bridge from windshock's
oh-my-secuaudit methodology, clean-room): a record's HIGH and CRITICAL findings become
SPR-* security problem reports with a stable id (severity-then-advisory sorted numbering),
a requirement statement (fix the package to the known fixed version, or investigate when
no fix exists), acceptance criteria and an owner field left unassigned because the register
derives proposals - assigning an owner is a human decision, never automatic. With a previous
register the lifecycle delta is measured into added, closed, unchanged and updated (an SPR
whose severity or fix changed) classes by id; deferred and accepted-risk exist as explicit
statuses an operator may record but the tool never invents them. A register with no
HIGH/CRITICAL findings is empty and that emptiness is data.
AC: BSA-AC-1560.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, List, Optional

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1}


def _stable_id(prefix: str, sev: str, advisory: str) -> str:
    """SPR id derived from the advisory id so the same advisory keeps its number across
    runs even when the finding set around it shifts - positional numbering would collide."""
    tag = "C" if sev == "CRITICAL" else "H"
    return "%s-%s-%s" % (prefix, tag, hashlib.sha1(advisory.encode()).hexdigest()[:4].upper())


def build(rec: Dict[str, Any], prefix: str = "SPR") -> List[Dict[str, Any]]:
    """Derive SPR entries from a record's HIGH and CRITICAL findings."""
    flagged = [v for v in rec.get("vulns") or []
               if isinstance(v, dict) and str(v.get("severity") or "").upper() in _SEV_RANK]
    flagged.sort(key=lambda v: (_SEV_RANK[str(v["severity"]).upper()], str(v.get("id") or "")))
    sprs: List[Dict[str, Any]] = []
    for v in flagged:
        sev = str(v["severity"]).upper()
        advisory = str(v.get("id") or "")
        sid = _stable_id(prefix, sev, advisory)
        fix = str(v.get("fixed_version") or "")
        sprs.append({
            "id": sid, "severity": sev, "advisory": advisory,
            "package": v.get("package"), "purl": v.get("purl") or "",
            "requirement": ("upgrade %s to %s" % (v.get("package"), fix)) if fix
            else ("investigate %s in %s - no fixed version is known" % (v.get("id"), v.get("package"))),
            "acceptance": ("record shows %s at %s with no open advisory" % (v.get("package"), fix))
            if fix else "triage decision recorded with owner and justification",
            "owner": "unassigned", "status": "open",
        })
    return sprs


def delta(current: List[Dict[str, Any]], previous: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Lifecycle classes by id: added, closed, unchanged, updated (severity or fix moved)."""
    cur = {s["id"]: s for s in current}
    prev = {s["id"]: s for s in previous}
    classes: Dict[str, List[str]] = {"added": [], "closed": [], "unchanged": [], "updated": []}
    for sid in sorted(set(cur) - set(prev)):
        classes["added"].append(sid)
    for sid in sorted(set(prev) - set(cur)):
        classes["closed"].append(sid)
    for sid in sorted(set(cur) & set(prev)):
        if (cur[sid]["severity"], cur[sid].get("requirement")) != (prev[sid]["severity"], prev[sid].get("requirement")):
            classes["updated"].append(sid)
        else:
            classes["unchanged"].append(sid)
    return classes


def analyse(rec: Dict[str, Any], prev_rec: Optional[Dict[str, Any]] = None,
            prefix: str = "SPR") -> Dict[str, Any]:
    """Build the register from a record and measure the lifecycle delta against a previous one."""
    sprs = build(rec, prefix)
    res: Dict[str, Any] = {"project": rec.get("name", ""), "register": sprs,
                           "counts": {"total": len(sprs),
                                      "CRITICAL": sum(1 for s in sprs if s["severity"] == "CRITICAL"),
                                      "HIGH": sum(1 for s in sprs if s["severity"] == "HIGH")},
                           "delta": None,
                           "note": "SPR은 사람에게 오너를 배정받기 위한 제안이다 - 등록이 임명이 아니다. "
                                   "deferred와 accepted-risk는 운영자가 기록하는 명시적 상태이며 이 도구는 "
                                   "그 상태를 만들어내지 않는다. 빈 등록부도 데이터다."}
    if prev_rec is not None:
        prev_sprs = build(prev_rec, prefix)
        res["delta"] = delta(sprs, prev_sprs)
        res["previous_total"] = len(prev_sprs)
    return res


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 보안 문제 보고서 등록부 [O]", ""]
    lines += ["- %s: SPR %d건 (CRITICAL %d · HIGH %d) · 전부 open·unassigned에서 시작" % (
        res["project"] or "(project)", res["counts"]["total"],
        res["counts"]["CRITICAL"], res["counts"]["HIGH"])]
    if res.get("delta") is not None:
        d = res["delta"]
        lines.append("- 라이프사이클 델타: added %d · updated %d · closed %d · unchanged %d (이전 %d건)" % (
            len(d["added"]), len(d["updated"]), len(d["closed"]), len(d["unchanged"]),
            res.get("previous_total", 0)))
    if res["register"]:
        lines += ["", "| id | 심각도 | 어드바이저리 | 요구 | 수용 기준 | 오너 | 상태 |", "|---|---|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s | %s | %s | %s |" % (
            s["id"], s["severity"], s["advisory"], s["requirement"], s["acceptance"],
            s["owner"], s["status"]) for s in res["register"][:20]]
        if len(res["register"]) > 20:
            lines.append("- 외 %d건 (spr_register.json)" % (len(res["register"]) - 20))
    else:
        lines.append("- HIGH/CRITICAL 없음 - 빈 등록부는 데이터다 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "spr_register.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "spr_register.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
