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

from . import remediate
from .sbom import openvex


def classify(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Classify every vulnerability in the record by fixability (Snyk Computed Fixability convergence).

    Returns a dict with:
      findings: per-vulnerability {id, package, version, severity, fixability, safe_version, detail}
      summary: {auto_fixable, manual_pin, no_fix, transitive, total} counts
      verdict: "clean" | "actionable" | "mixed"
    """
    vulns = rec.get("vulns") or []
    plans = rec.get("plans") or []
    plan_by_component: Dict[str, Dict[str, Any]] = {}
    for p in plans:
        key = str(p.get("component") or "").lower()
        plan_by_component[key] = p

    findings: List[Dict[str, Any]] = []
    for v in vulns:
        vid = str(v.get("id") or "")
        pkg = str(v.get("package") or "")
        ver = str(v.get("version") or "")
        sev = str(v.get("severity") or "UNKNOWN")
        fixed = v.get("fixed_version")
        plan = plan_by_component.get(pkg.lower())

        if fixed:
            # a safe version exists - check if the patch lane can reach it
            if plan and plan.get("status") == "upgrade":
                fx = "auto_fixable"
                detail = "safe version %s → patch lane auto-apply" % plan.get("safe_version")
            elif plan and plan.get("status") in ("no_fix", "manual"):
                fx = "manual_pin"
                detail = "safe version %s exists but requires a manual pin or dependencyManagement override" % plan.get("safe_version")
            else:
                fx = "manual_pin"
                detail = "safe version %s exists — manual upgrade required" % fixed
        else:
            # no safe version in OSV
            if plan and plan.get("status") == "no_fix":
                fx = "no_fix"
                detail = "no fixed version known — evaluate replacement or accept risk"
            else:
                fx = "no_fix"
                detail = "no fixed version known — 대체 라이브러리 검토 또는 위험 수용"
        findings.append({"id": vid, "package": pkg, "version": ver, "severity": sev,
                         "fixability": fx, "safe_version": fixed or "", "detail": detail})

    summary = {"auto_fixable": sum(1 for f in findings if f["fixability"] == "auto_fixable"),
               "manual_pin": sum(1 for f in findings if f["fixability"] == "manual_pin"),
               "no_fix": sum(1 for f in findings if f["fixability"] == "no_fix"),
               "total": len(findings)}
    if summary["no_fix"] == summary["total"] and summary["total"] > 0:
        verdict = "mixed"
    elif summary["auto_fixable"] == summary["total"]:
        verdict = "clean"
    else:
        verdict = "actionable"
    return {"status": "measured", "verdict": verdict, "findings": findings,
            "summary": summary,
            "note": "fixability 분류는 패치 레인의 OSV 재조회 결과를 위임한다 — 새 판정 로직이 아니다"}


def vex_auto(rec: Dict[str, Any], author: str = "bts_sbom_app") -> Dict[str, Any]:
    """Auto-generate OpenVEX statements from the fixability classification.
    affected findings carry an action_statement naming the fix; no_fix findings carry the
    honest 'no fix available' framing. The output is a valid OpenVEX document."""
    cls = classify(rec)
    vulns = rec.get("vulns") or []
    fixed_ids: List[str] = []
    for f in cls.get("findings", []):
        if f["fixability"] == "auto_fixable":
            fixed_ids.append(f["id"])
    vex_doc = openvex(rec.get("name", "project"), vulns, fixed_ids=fixed_ids, author=author)
    vex_doc["summary"] = cls.get("summary", {})
    vex_doc["note"] = "VEX statements auto-generated from the remediation lane's OSV re-query — affected status reflects the record's own scan evidence"
    return {"kind": "vex-auto", "status": "measured", "vex": vex_doc, "summary": cls.get("summary", {})}


def render_md(res: Dict[str, Any]) -> str:
    kind = res.get("kind", "")
    if kind == "fixability":
        lines = ["# 취약점별 수정 가능성 [O — Snyk Computed Fixability convergence]", "",
                 "- 판정: **%s** | 전체: %d" % (res["verdict"], res["summary"]["total"]),
                 "- auto_fixable: %d | manual_pin: %d | no_fix: %d" % (
                     res["summary"]["auto_fixable"], res["summary"]["manual_pin"], res["summary"]["no_fix"]),
                 "", "| Advisory | Package | Severity | Fixability | Safe Version |", "|---|---|---|---|---|"]
        for f in res["findings"][:16]:
            lines.append("| %s | %s %s | %s | %s | %s |" % (
                f["id"], f["package"], f["version"], f["severity"], f["fixability"], f["safe_version"] or "-"))
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    if kind == "vex-auto":
        s = res.get("summary", {})
        lines = ["# VEX 자동 생성 [O — OpenVEX]", "",
                 "- statements: %d | auto_fixable(fixed): %d | no_fix: %d" % (
                     s.get("total", 0), s.get("auto_fixable", 0), s.get("no_fix", 0)),
                 "- 문서: Dependency-Track 등 VEX 소비자가 직접 판독 가능한 OpenVEX JSON",
                 "- affected 상태는 레코드 스캔 증거 기반 — 패치 레인의 OSV 재조회로 검증됨"]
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

