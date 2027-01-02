"""VEX auto-generation + vulnerability fixability classification (round 77 - the Snyk
Computed Fixability convergence, clean-room): the two features commercial SBOM tools
(Snyk Computed Fixability, Mend Remediate, Endor Labs reachability) provide that open-source
SBOM generators stop short of. This module closes both gaps from the record's own measured
data:

**fixability** - per-vulnerability classification into 4 states:
  auto_fixable      안전 버전 존재 + 직접 의존 → 패치 레인이 자동 적용 가능
  manual_pin        안전 버전 존재 + parent/BOM 관리 → dependencyManagement 오버라이드 핀 처방
  no_fix            수정 버전 없음 (EOL/unmaintained) — 대체 라이브러리 검토 또는 위험 수용
  transitive        전이적 의존성 — 직접 업그레이드 불가, 상위 의존성 업그레이드 대기

**vex-auto** - OpenVEX JSON auto-generation: the classification feeds sbom.openvex() to produce
machine-readable VEX statements. affected findings carry an action_statement naming the fix;
no_fix findings carry the honest "no fix available" framing. The output is a valid OpenVEX
document that Dependency-Track or any VEX consumer can ingest.

Deterministic: classification is computed from the record's own plans and components. The
model never writes a VEX statement - every status is the remediation lane's measured verdict.
AC: BSA-AC-1598 (fixability), BSA-AC-1599 (vex-auto).
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from .sbom import openvex


def classify(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Classify every vulnerability in the record by fixability (Snyk Computed Fixability convergence).

    Returns a dict with:
      findings: per-vulnerability {id, package, version, severity, fixability, safe_version, detail}
      summary: {auto_fixable, manual_pin, transitive, no_fix, total} counts
      verdict: "clean" | "actionable" | "manual_only" | "mixed" | "no_fix"
    """
    vulns = rec.get("vulns") or []
    plans = rec.get("plans") or []
    plan_by_component: Dict[str, Dict[str, Any]] = {}
    for p in plans:
        key = str(p.get("component") or "").lower()
        plan_by_component[key] = p
    rel_by_component: Dict[str, str] = {}
    for c in (rec.get("components") or []):
        key = str(c.get("name") or "").lower()
        if key:
            rel_by_component[key] = str(c.get("relationship") or "").strip().lower()

    findings: List[Dict[str, Any]] = []
    for v in vulns:
        vid = str(v.get("id") or "")
        pkg = str(v.get("package") or "")
        ver = str(v.get("version") or "")
        sev = str(v.get("severity") or "UNKNOWN")
        fixed = v.get("fixed_version")
        plan = plan_by_component.get(pkg.lower())
        rel = rel_by_component.get(pkg.lower(), "")

        if fixed:
            # a safe version exists - check if the patch lane can reach it
            if plan and plan.get("status") == "upgrade":
                fx = "auto_fixable"
                detail = "safe version %s → patch lane auto-apply" % (plan.get("safe_version") or fixed)
            elif plan and plan.get("status") == "transitive":
                fx = "transitive"
                detail = "safe version %s exists on transitive dependency — upgrade parent dependency" % (plan.get("safe_version") or fixed)
            elif plan and plan.get("status") in ("no_fix", "manual"):
                fx = "manual_pin"
                sv = plan.get("safe_version") or fixed
                detail = "safe version %s exists but requires a manual pin or dependencyManagement override" % sv
            elif rel == "transitive":
                fx = "transitive"
                detail = "safe version %s exists on transitive dependency — upgrade parent dependency" % fixed
            else:
                fx = "manual_pin"
                detail = "safe version %s exists — manual upgrade required" % fixed
        else:
            # no safe version in OSV
            if plan and plan.get("status") == "no_fix":
                fx = "no_fix"
                detail = "no fixed version known — evaluate clean-room replacement or risk acceptance"
            else:
                fx = "no_fix"
                detail = "no fixed version known — 클린룸 대체 검토 또는 위험 수용"
        findings.append({"id": vid, "package": pkg, "version": ver, "severity": sev,
                         "fixability": fx, "safe_version": fixed or "", "detail": detail})

    summary = {"auto_fixable": sum(1 for f in findings if f["fixability"] == "auto_fixable"),
               "manual_pin": sum(1 for f in findings if f["fixability"] == "manual_pin"),
               "transitive": sum(1 for f in findings if f["fixability"] == "transitive"),
               "no_fix": sum(1 for f in findings if f["fixability"] == "no_fix"),
               "total": len(findings)}
    total = summary["total"]
    fixable = summary["auto_fixable"] + summary["manual_pin"] + summary["transitive"]
    if total == 0 or summary["auto_fixable"] == total:
        verdict = "clean"
    elif summary["no_fix"] == total:
        verdict = "no_fix"
    elif summary["no_fix"] > 0 and fixable > 0:
        verdict = "mixed"
    elif summary["auto_fixable"] == 0 and fixable > 0:
        verdict = "manual_only"
    else:
        verdict = "actionable"
    return {"status": "measured", "verdict": verdict, "findings": findings,
            "summary": summary,
            "note": "fixability 분류는 패치 레인의 OSV 재조회 결과를 위임한다 — 새 판정 로직이 아니다"}


def _action_statement(finding: Dict[str, Any]) -> str:
    fx = finding.get("fixability", "no_fix")
    pkg = finding.get("package", "")
    ver = finding.get("version", "")
    sv = finding.get("safe_version", "")
    if fx == "auto_fixable":
        return "Auto-fixable: upgrade %s from %s to %s (patch lane ready)" % (pkg, ver, sv)
    if fx == "manual_pin":
        return "Manual pin required: upgrade or pin %s from %s to %s (e.g. dependencyManagement override)" % (pkg, ver, sv)
    if fx == "transitive":
        return "Transitive dependency: upgrade parent dependency to pull %s %s" % (pkg, sv)
    return "No fixed version known; evaluate clean-room replacement or risk acceptance"


def vex_auto(rec: Dict[str, Any], author: str = "bts_sbom_app",
             verified_fixed_ids: Optional[List[str]] = None) -> Dict[str, Any]:
    """Auto-generate OpenVEX statements from the fixability classification.

    Honesty contract: unpatched vulnerabilities ALWAYS stay status='affected' with a
    fixability-specific action_statement — auto_fixable means a patch exists, NOT that
    the product is already fixed. Only explicitly verified_fixed_ids (confirmed absent by
    a re-scan) carry status='fixed'.
    """
    cls = classify(rec)
    vulns = rec.get("vulns") or []
    by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for f in cls.get("findings", []):
        by_key[(f["id"], f["package"])] = f
    fixed_set = set(verified_fixed_ids or ())
    vex_doc = openvex(rec.get("name", "project"), vulns, fixed_ids=fixed_set, author=author)
    for v, stmt in zip(vulns, vex_doc.get("statements") or []):
        if stmt.get("status") == "affected":
            f = by_key.get((str(v.get("id") or ""), str(v.get("package") or "")))
            if f:
                stmt["action_statement"] = _action_statement(f)
    vex_doc["summary"] = cls.get("summary", {})
    vex_doc["note"] = ("OpenVEX statements auto-generated from scan evidence — unpatched findings "
                       "stay affected with actionable remediation statements until verified absent by re-scan")
    return {"kind": "vex-auto", "status": "measured", "vex": vex_doc, "summary": cls.get("summary", {})}


def render_md(res: Dict[str, Any]) -> str:
    kind = res.get("kind", "")
    if kind == "fixability":
        s = res["summary"]
        lines = ["# 취약점별 수정 가능성 [O — Snyk Computed Fixability convergence]", "",
                 "- 판정: **%s** | 전체: %d" % (res["verdict"], s["total"]),
                 "- auto_fixable: %d | manual_pin: %d | transitive: %d | no_fix: %d" % (
                     s["auto_fixable"], s["manual_pin"], s.get("transitive", 0), s["no_fix"]),
                 "", "| Advisory | Package | Severity | Fixability | Safe Version |", "|---|---|---|---|---|"]
        for f in res["findings"][:16]:
            lines.append("| %s | %s %s | %s | %s | %s |" % (
                f["id"], f["package"], f["version"], f["severity"], f["fixability"], f["safe_version"] or "-"))
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    if kind == "vex-auto":
        s = res.get("summary", {})
        lines = ["# VEX 자동 생성 [O — OpenVEX]", "",
                 "- statements: %d | auto_fixable(affected, patch ready): %d | manual_pin: %d | no_fix: %d" % (
                     s.get("total", 0), s.get("auto_fixable", 0), s.get("manual_pin", 0), s.get("no_fix", 0)),
                 "- 문서: Dependency-Track 등 VEX 소비자가 직접 판독 가능한 OpenVEX JSON",
                 "- 미패치 취약점은 재스캔으로 부재가 검증되기 전까지 affected + action_statement로 정직하게 발행됨"]
        return "\n".join(lines) + "\n"
    return "# vex_auto\n\n- %s\n" % json.dumps(res, ensure_ascii=False, default=str)[:200]


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    kind = res.get("kind", "fixability")
    p1 = os.path.join(out_dir, kind + ".md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, kind + ".json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1, default=str))
    if kind == "vex-auto" and res.get("vex"):
        p3 = os.path.join(out_dir, "vex_auto.openvex.json")
        _w(p3, json.dumps(res["vex"], ensure_ascii=False, indent=1))
        return [p1, p2, p3]
    return [p1, p2]

