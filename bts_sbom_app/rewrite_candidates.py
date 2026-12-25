"""The rewrite-candidate classifier (S? - the token-cut ``sbom-to-rewrite`` lane re-implemented on
the current architecture): from one analysed record, name the components a clean-room rewrite
should consider, with MEASURED reasons - a strong/network-copyleft licence, a verified upgrade
path that still leaves advisories on the target version, an EOL-ledger entry, or an
operator-declared incompatibility. Context-only signals (a scheduled future EOL, a fix that is
a major bump) attach as context and NEVER trigger a candidate alone. Every candidate carries a
developer dossier whose unmeasurable sections say so instead of padding. The clean-room ENGINE
itself is the existing ``reimpl`` workbench; this module only prioritises and documents.
AC: BSA-AC-1439.
"""
from __future__ import annotations

import datetime
import os
import re
from typing import Any, Dict, List, Optional

from . import versions

_PRIMARY = ("strong-copyleft", "network-copyleft")
_REA_CONTRACT = "bts_sbom_app reimpl <src> --component <파일> --out <폴더>"


def _scheme(c: Dict[str, Any]) -> str:
    return versions.scheme_of(str(c.get("ecosystem") or ""))


def _licence_category(c: Dict[str, Any]) -> str:
    from . import licenses
    try:
        return str(licenses.category(c["license"])) if c.get("license") else "unknown"
    except (KeyError, ValueError):
        return "unknown"


def _upgrade_leaves_advisories(c: Dict[str, Any], vulns: List[Dict[str, Any]], plan: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Measured: the recorded plan's safe version still receives advisories whose fixed version
    outranks it. None = no plan / not assessable (never inferred)."""
    if not plan:
        return None
    target = str(plan.get("safe_version") or plan.get("target") or "")
    if not target:
        return None
    scheme = _scheme(c)
    left = []
    for v in vulns:
        if str(v.get("package") or "") != str(c.get("name") or ""):
            continue
        fixed = str(v.get("fixed_version") or "")
        if not fixed:
            continue
        try:
            if versions.compare(fixed, target, scheme) > 0:
                left.append({"id": v.get("id"), "fixed_version": fixed})
        except (ValueError, TypeError):
            continue
    return {"target": target, "still_affected": left} if left else None


def _eol_entry(rec: Dict[str, Any], name: str) -> Optional[Dict[str, Any]]:
    """Measured only from the record's own EOL ledger; a missing ledger is not an EOL verdict."""
    for e in rec.get("eol_ledger") or []:
        if str(e.get("package") or "") == name:
            return e
    return None


def classify(rec: Dict[str, Any], *, operator_incompatible: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """The candidate list with measured primary reasons; context-only signals never trigger alone."""
    op_inc = {str(x) for x in (operator_incompatible or [])}
    vulns = rec.get("vulns") or []
    plans = {str(p.get("component") or p.get("package") or ""): p for p in rec.get("plans") or []}
    out: List[Dict[str, Any]] = []
    for c in rec.get("components") or []:
        name = str(c.get("name") or "")
        reasons: List[Dict[str, Any]] = []
        context: List[Dict[str, Any]] = []
        cat = _licence_category(c)
        if cat in _PRIMARY:
            reasons.append({"id": "licence", "detail": "licence category %s (%s)" % (cat, c.get("license")),
                            "evidence": "component licence field"})
        left = _upgrade_leaves_advisories(c, vulns, plans.get(name))
        if left:
            reasons.append({"id": "advisories-after-upgrade", "detail": "계획된 안전 버전 %s에도 %d건이 남는다" % (
                left["target"], len(left["still_affected"])),
                "evidence": "; ".join("%s(≥%s)" % (x["id"], x["fixed_version"]) for x in left["still_affected"][:4])})
        eol = _eol_entry(rec, name)
        if eol and str(eol.get("state") or "") == "eol":
            reasons.append({"id": "end-of-life", "detail": "EOL 원장: %s" % (eol.get("eol_date") or "기록된 EOL"),
                            "evidence": "record eol_ledger"})
        elif eol and str(eol.get("state") or "") in ("scheduled", "supported"):
            context.append({"id": "eol-scheduled", "detail": "예정 EOL %s — 단독 트리거 금지 규칙" % eol.get("eol_date"),
                            "evidence": "record eol_ledger"})
        if name in op_inc:
            reasons.append({"id": "operator-incompatible", "detail": "운영자 선언(호환성 없음)", "evidence": "operator flag"})
        if left and _is_major_bump(str(c.get("version") or ""), left["target"], _scheme(c)):
            context.append({"id": "major-bump-only-fix", "detail": "해소 경로가 메이저 업그레이드 — 단독 트리거 금지 규칙",
                            "evidence": "%s → %s" % (c.get("version"), left["target"])})
        if reasons:
            out.append({"package": name, "version": c.get("version") or "", "ecosystem": c.get("ecosystem") or "",
                        "licence": c.get("license") or "", "licence_category": cat,
                        "reasons": reasons, "context": context})
    out.sort(key=lambda x: (-len(x["reasons"]), x["package"]))
    return out


def _is_major_bump(cur: str, target: str, scheme: str) -> bool:
    try:
        a, b = versions._key(cur), versions._key(target)          # noqa: SLF001 - same package contract
        return bool(a) and bool(b) and str(a[0]) != str(b[0])
    except (ValueError, TypeError, IndexError):
        return False


def dossier(rec: Dict[str, Any], cand: Dict[str, Any]) -> Dict[str, Any]:
    """The developer dossier: what is measured, what is not, and the exact next commands."""
    name = cand["package"]
    vulns = [v for v in rec.get("vulns") or [] if str(v.get("package") or "") == name]
    reach = rec.get("reach") or {}
    sites = None
    for r in (reach.get("components") or []) if isinstance(reach, dict) else []:
        if str(r.get("name") or "") == name:
            sites = r
            break
    return {
        "package": name,
        "1_reasons": cand["reasons"],
        "2_exposure": {"advisories": len(vulns),
                       "unfixed": sum(1 for v in vulns if not v.get("fixed_version")),
                       "usage": sites or "not-measured (no reach analysis in this record)"},
        "3_licence_duty": {"licence": cand["licence"], "category": cand["licence_category"],
                           "note": "원문·통지 의무는 원천 라이선스 본문 기준 — 법적 판단 아님"},
        "4_usage_sites": sites or "not-measured",
        "5_legacy_interface": "not-measured (build-based graph needed: sblo lane)",
        "6_rea_facts": "not-run — 클린룸 단계에서 실물 REA를 붙이려면 아래 명령의 스펙 채널에 "
                       "fail-closed 허용목록으로만 주입한다(원문 비참조 유지)",
        "7_rea_commands": [_REA_CONTRACT],
        "8_pattern_guidance": "기존 reimpl 워크벤치의 오라클 테스트·복사 게이트(≤0.05)를 그대로 사용",
        "9_verification": ["reimpl 스펙→생성→게이트→테스트→publish-dest 순서 준수",
                           "copy gate 결과와 오라클 대조표를 산출 폴더에 보관"],
        "10_honest_gaps": ["사용 위치·레거시 인터페이스는 이 레코드만으로 미측정",
                           "REA 미실행 — facts 대신 명령만 제공"],
    }


def build_report(rec: Dict[str, Any], out_dir: Optional[str] = None,
                 operator_incompatible: Optional[List[str]] = None) -> Dict[str, Any]:
    cands = classify(rec, operator_incompatible=operator_incompatible)
    for c in cands:
        c["dossier"] = dossier(rec, c)
    lines = ["# 클린룸 재구현 후보 — %s" % rec.get("name", ""), "",
             "근거: 레코드 측정값(라이선스 필드·업그레이드 계획·EOL 원장·운영자 선언). 문맥 전용 신호는 단독 트리거가 아니다.", ""]
    if not cands:
        lines.append("- 측정된 1차 근거를 가진 구성요소가 없다 (0건 [O])")
    for c in cands:
        lines.append("## %s %s (%s)" % (c["package"], c["version"], c["ecosystem"]))
        for r in c["reasons"]:
            lines.append("- 근거: %s — %s (%s)" % (r["id"], r["detail"], r["evidence"]))
        for x in c["context"]:
            lines.append("- 문맥: %s — %s" % (x["id"], x["detail"]))
        lines += ["- 도시라리: 노출 %s · 사용위치 %s · 검증 %s" % (
            c["dossier"]["2_exposure"]["advisories"], "미측정" if isinstance(c["dossier"]["4_usage_sites"], str) else "측정",
            "; ".join(c["dossier"]["9_verification"])[:80])]
        lines.append("")
    lines += ["재구현 실행은 기존 엔진: `%s`" % _REA_CONTRACT,
              "", "법적 판단이 아니다 — 라이선스 최종 판단은 법률 검토를 따른다."]
    report = "\n".join(lines) + "\n"
    result = {"project": rec.get("name", ""), "candidates": cands, "count": len(cands), "report": report}
    if out_dir:
        import json
        os.makedirs(out_dir, exist_ok=True)
        p = os.path.join(out_dir, "rewrite_candidates.md")
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(report)
        p2 = os.path.join(out_dir, "rewrite_candidates.json")
        with open(p2, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(result, ensure_ascii=False, indent=1))
        result["artifacts"] = [p, p2]
    return result
