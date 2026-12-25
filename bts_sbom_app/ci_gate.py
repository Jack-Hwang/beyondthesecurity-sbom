"""The CI regression gate (commercial parity round 4 - the `snyk test`/Dependabot behaviour
this tool lacked as ONE command): current record vs its kept previous analysis, judged on
measured limits - new criticals, new highs, licence-policy denies, supply-chain high
findings, and (opt-in) advisory-data completeness. Every check reports its measured number
against its limit; the process exit code (0 pass / 1 fail) is what CI consumes. A first run
without a baseline is judged on the current state and labelled as such - never passed
silently as "no comparison". Policy-only denials come from the licence policy the record
already carries; extra deny entries can be added on the command line.
AC: BSA-AC-1444-adjacent (registered as BSA-AC-1445).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import changes, licenses

_SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _count_new_sev(d: Dict[str, Any], sev: str) -> int:
    news = (d.get("vulnerabilities") or {}).get("new") or []
    return sum(1 for v in news if str(v.get("severity") or "").upper() == sev)


def evaluate(rec: Dict[str, Any], prev: Optional[Dict[str, Any]] = None, *,
             max_new_critical: int = 0, max_new_high: int = 0,
             licence_deny: Optional[List[str]] = None, distribution: str = "binary",
             require_complete: bool = False) -> Dict[str, Any]:
    """Judge the record against the limits; every check names its measured number."""
    checks: List[Dict[str, Any]] = []
    if isinstance(prev, dict):
        d = changes.diff(prev, rec)
        nc, nh = _count_new_sev(d, "CRITICAL"), _count_new_sev(d, "HIGH")
        checks.append({"check": "new_critical", "measured": nc, "limit": max_new_critical,
                       "pass": nc <= max_new_critical, "basis": "전월 대비 diff (변화 %s)" % d.get("verdict")})
        checks.append({"check": "new_high", "measured": nh, "limit": max_new_high,
                       "pass": nh <= max_new_high, "basis": "전월 대비 diff"})
    else:
        cur = [(str(v.get("severity") or "").upper()) for v in rec.get("vulns") or []]
        nc, nh = cur.count("CRITICAL"), cur.count("HIGH")
        checks.append({"check": "critical_total", "measured": nc, "limit": max_new_critical,
                       "pass": nc <= max_new_critical, "basis": "기준선 없음 — 현재 상태로 판정 (첫 실행 모드)"})
        checks.append({"check": "high_total", "measured": nh, "limit": max_new_high,
                       "pass": nh <= max_new_high, "basis": "기준선 없음 — 현재 상태로 판정"})
    policy = {"deny": set(licence_deny or [])} if licence_deny else None
    lic = licenses.policy_findings(rec.get("components") or [], policy,
                                   (rec.get("license") or {}).get("project_license", ""))
    denies = [f for f in lic if f.get("verdict") in ("deny", "conflict")]
    checks.append({"check": "licence_deny", "measured": len(denies), "limit": 0,
                   "pass": not denies, "basis": "라이선스 정책 (%s 배포 기준; deny·conflict)" % distribution})
    sc = [f for f in rec.get("supply_chain") or [] if str(f.get("severity") or "").lower() == "high"]
    checks.append({"check": "supply_chain_high", "measured": len(sc), "limit": 0,
                   "pass": not sc, "basis": "typosquat/confusion/homoglyph 고심각 후보"})
    ds = str((rec.get("engine") or {}).get("data_status") or "unknown")
    complete = ds in ("complete", "empty_project")
    checks.append({"check": "advisory_data_complete", "measured": ds, "limit": "complete" if require_complete else "(warn-only)",
                   "pass": complete or not require_complete,
                   "basis": "미완료 데이터는 '없음'을 뜻하지 않는다" + ("" if require_complete else " — 경고로만 기록")})
    failed = [c for c in checks if not c["pass"]]
    return {"project": rec.get("name", ""), "verdict": "fail" if failed else "pass",
            "exit_code": 1 if failed else 0, "checks": checks,
            "baseline": "previous-analysis" if isinstance(prev, dict) else "first-run(current-state)"}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# CI 회귀 게이트 — %s (%s)" % (res["project"], res["verdict"].upper()), "",
             "기준: %s · 종료 코드: %d" % (res["baseline"], res["exit_code"]), "",
             "| 검사 | 측정 | 한도 | 판정 | 근거 |", "|---|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s | %s |" % (c["check"], c["measured"], c["limit"],
                                              "OK" if c["pass"] else "FAIL", c["basis"]) for c in res["checks"]]
    bad = [c for c in res["checks"] if not c["pass"]]
    if bad:
        lines += ["", "실패 원인: " + ", ".join("%s=%s(한도 %s)" % (c["check"], c["measured"], c["limit"]) for c in bad)]
    lines += ["", "모든 수치는 측정값이다 — 미완료 데이터는 통과로 읽히지 않는다."]
    return "\n".join(lines) + "\n"
