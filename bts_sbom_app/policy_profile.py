"""Supply-chain policy profile evaluation (round 17 - the Snyk policy / FOSSA licence policy
/ Dependency-Track project policy convergence, clean-room): a user-defined JSON policy file
combines severity thresholds, licence deny lists, component deny lists, and data completeness
requirements into a reusable profile that is evaluated against any analysed record. Each rule
reports its measured value against its limit, the overall verdict drives the CI exit code, and
unknown rule names in the profile are refused (fail-closed: a typo in a policy file must not
silently disable a check). The tool evaluates only; enforcement (build failure, deployment
block) stays with the CI pipeline that consumes the exit code.
AC: BSA-AC-1530.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .util import read_json

_KNOWN_RULES = ("max_critical", "max_high", "licence_deny", "component_deny",
                "require_complete_data", "max_supply_chain_high")
_DEFAULT = {"max_critical": 0, "max_high": 0, "licence_deny": [], "component_deny": [],
            "require_complete_data": False, "max_supply_chain_high": 0}


def load_profile(path: str) -> Dict[str, Any]:
    """Load and validate a policy profile JSON; unknown rules are refused (fail-closed)."""
    doc = read_json(path, None)
    if not isinstance(doc, dict):
        raise ValueError("policy profile %r is not readable JSON" % path)
    unknown = [k for k in doc if k not in _KNOWN_RULES]
    if unknown:
        raise ValueError("unknown policy rule(s): %s — known: %s" % (
            ", ".join(unknown), ", ".join(_KNOWN_RULES)))
    profile = dict(_DEFAULT)
    for k in _KNOWN_RULES:
        if k in doc:
            profile[k] = doc[k]
    return profile


def evaluate(rec: Dict[str, Any], profile: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate a record against a policy profile; each rule reports measured vs limit."""
    from .licenses import category
    comps = rec.get("components") or []
    vulns = rec.get("vulns") or []
    checks: List[Dict[str, Any]] = []

    crit = sum(1 for v in vulns if str(v.get("severity") or "").upper() == "CRITICAL")
    high = sum(1 for v in vulns if str(v.get("severity") or "").upper() == "HIGH")
    checks.append({"rule": "max_critical", "measured": crit, "limit": profile.get("max_critical", 0),
                   "pass": crit <= profile.get("max_critical", 0)})
    checks.append({"rule": "max_high", "measured": high, "limit": profile.get("max_high", 0),
                   "pass": high <= profile.get("max_high", 0)})

    deny = set(profile.get("licence_deny") or [])
    if deny:
        lic_violations = [c for c in comps if str(c.get("license") or "").strip() in deny]
        checks.append({"rule": "licence_deny", "measured": len(lic_violations), "limit": 0,
                       "pass": not lic_violations,
                       "detail": ", ".join(c.get("name") + "=" + str(c.get("license")) for c in lic_violations[:5])})
    else:
        checks.append({"rule": "licence_deny", "measured": 0, "limit": 0, "pass": True, "detail": "no deny list"})

    comp_deny = set(profile.get("component_deny") or [])
    denied = [c for c in comps if str(c.get("name") or "").lower() in {d.lower() for d in comp_deny}]
    checks.append({"rule": "component_deny", "measured": len(denied), "limit": 0,
                   "pass": not denied,
                   "detail": ", ".join(c.get("name") + "@" + str(c.get("version")) for c in denied[:5])})

    sc = rec.get("supply_chain") or []
    sc_high = sum(1 for f in sc if str(f.get("severity") or "").lower() == "high")
    checks.append({"rule": "max_supply_chain_high", "measured": sc_high,
                   "limit": profile.get("max_supply_chain_high", 0),
                   "pass": sc_high <= profile.get("max_supply_chain_high", 0)})

    engine = rec.get("engine") or {}
    ds = str(engine.get("data_status") or "unknown")
    if profile.get("require_complete_data"):
        complete = ds in ("complete", "empty_project")
        checks.append({"rule": "require_complete_data", "measured": ds,
                       "limit": "complete|empty_project", "pass": complete})
    else:
        checks.append({"rule": "require_complete_data", "measured": ds, "limit": "(off)",
                       "pass": True, "detail": "require_complete_data not set - informational"})

    failed = [c for c in checks if not c["pass"]]
    verdict = "fail" if failed else "pass"
    return {"project": rec.get("name", ""), "verdict": verdict,
            "exit_code": 1 if failed else 0,
            "checks": checks, "failed_rules": [c["rule"] for c in failed]}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 정책 프로파일 평가 — %s (%s)" % (res["project"], res["verdict"].upper()), "",
             "종료 코드: %d (CI에서 게이트로 사용)" % res["exit_code"], "",
             "| 규칙 | 측정 | 한도 | 판정 |", "|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s |" % (c["rule"], str(c["measured"]), str(c["limit"]),
                                         "OK" if c["pass"] else "FAIL") for c in res["checks"]]
    if res.get("failed_rules"):
        lines += ["", "실패: " + ", ".join(res["failed_rules"])]
    lines += ["", "정책 파일은 사용자가 정의한다 — 도구는 측정값만 보고한다. enforcement는 CI 파이프라인이 수행한다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "policy_eval.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "policy_eval.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
