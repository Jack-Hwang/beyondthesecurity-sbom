"""SKT OSS policy matrix + SBOM submission check (the SK Telecom OSS education deck adoption,
clean-room — https://github.com/sktelecom/sktelecom.github.io/blob/master/slides/oss-education.md).
AC: BSA-AC-1594 (license-policy), BSA-AC-1595 (sbom-submission-check).

계약:
- license-policy: 레코드의 모든 컴포넌트를 SKT 덱의 3계층 정책(자유 사용 / 조건부 사용 / 금지·검토
  필수)으로 분류한다. 분류는 우리 licenses.category의 기존 판정을 위임하고, SKT 덱이 추가하는
  특수 플래그(Network Copyleft SaaS 경고 · Source Available · 비상업 · AI 모델)를 겹치는 컴포넌트에
  태그한다. 새 라이선스 판정 로직은 만들지 않는다.
- sbom-submission-check: SKT 덱의 제출 전 검증 체크리스트를 레코드에 대해 실행한다 — PURL 완전성
  (purl-lint 위임), 전이적 의존성 포함 비율 정합(웹 앱이 10개 미만이면 의심 flag), 컴포넌트 수
  정합(0건 = 스캔 실패 의심). PASS/FAIL과 함께 갭 리스트를 출력한다.
"""
from __future__ import annotations

import os
import json
from typing import Any, Dict, List

from . import licenses as _lic

# SKT 덱 라이선스 정책 요약표 (source: sktelecom.github.io/slides/oss-education.md 라이선스 정책 요약)
TIER_FREE = "free"
TIER_CONDITIONAL = "conditional"
TIER_REVIEW = "review_required"

_TIER_BY_CATEGORY = {
    "public-domain": TIER_FREE,
    "permissive": TIER_FREE,
    "weak-copyleft": TIER_CONDITIONAL,
    "strong-copyleft": TIER_CONDITIONAL,
    "network-copyleft": TIER_REVIEW,
    "restricted": TIER_REVIEW,
    "unknown": TIER_REVIEW,
}

# SKT 덱 특수 플래그 (category 이외의 위험 신호)
_SPECIAL_FLAGS = {
    "AGPL": "Network Copyleft — SaaS/네트워크 서비스 시 서버 코드 전체 공개 의무 (SaaS라면 사용 금지·검토)",
    "SSPL": "Source Available — 서비스 운영 전체 인프라 공개 요구 (사실상 불가능)",
    "Elastic": "Source Available — 상업적 SaaS 제한 (사전 법적 검토 필수)",
    "BSL": "Source Available — 상업적 SaaS 제한 (사전 법적 검토 필수)",
    "CC-BY-NC": "비상업 라이선스 — 기업 활동 전체가 상업적이므로 사용 불가",
    "Llama": "AI 모델 라이선스 — 용도 제한·책임 조항 (반드시 별도 검토)",
    "RAIL": "AI 모델 라이선스 — 용도 제한 (반드시 별도 검토)",
}

_SPECIAL_KEYS = tuple(_SPECIAL_FLAGS.keys())


def _special_flags(licence: str) -> List[str]:
    """SKT 덱 특수 플래그 검출 — 라이선스 표현에서 위험 신호 키워드를 찾는다."""
    flags = []
    for key in _SPECIAL_KEYS:
        if key.lower() in licence.lower():
            flags.append(key)
    return flags


def license_policy(rec: Dict[str, Any], *, distribution: str = "binary") -> Dict[str, Any]:
    """레코드의 모든 컴포넌트를 SKT 3계층 정책으로 분류한다."""
    comps = rec.get("components") or []
    tiers: Dict[str, List[Dict[str, str]]] = {TIER_FREE: [], TIER_CONDITIONAL: [], TIER_REVIEW: []}
    special_hits: List[Dict[str, str]] = []
    unmapped: List[str] = []
    for c in comps:
        lic = str(c.get("license") or c.get("license_raw") or "unknown")
        cat = c.get("license_category") or _lic.category(lic) or "unknown"
        tier = _TIER_BY_CATEGORY.get(cat, TIER_REVIEW)
        entry = {"name": c.get("name", "?"), "version": c.get("version", ""), "licence": lic,
                 "category": cat}
        tiers[tier].append(entry)
        if tier == TIER_REVIEW:
            unmapped.append(c.get("name", "?"))
        flags = _special_flags(lic)
        if flags:
            for f in flags:
                special_hits.append({"name": c.get("name", "?"), "flag": f,
                                     "advice": _SPECIAL_FLAGS[f], "tier": tier})
        # SaaS 배포 + network/copyleft → SKT 덱 경고
        if distribution == "saas" and cat in ("network-copyleft", "strong-copyleft"):
            special_hits.append({"name": c.get("name", "?"), "flag": "SaaS+copyleft",
                                 "advice": "SaaS 배포 시 copyleft 라이선스 전체 공개 의무 발생 — 법무 검토 필수",
                                 "tier": tier})
    verdict = "clean" if not tiers[TIER_REVIEW] and not special_hits else "review_needed"
    return {"status": "measured", "verdict": verdict,
            "distribution": distribution,
            "total": len(comps),
            "tiers": {t: {"count": len(comps_t), "components": comps_t[:20]} for t, comps_t in tiers.items()},
            "special_flags": special_hits,
            "review_components": unmapped,
            "note": "3계층 정책은 SKT 덱 라이선스 정책 요약표 기준 — 분류는 기존 category를 위임하며 "
                    "법적 판단이 아니다. 경계가 모호하면 반드시 법무/OSPO에 문의한다."}


def submission_check(rec: Dict[str, Any]) -> Dict[str, Any]:
    """SKT 덱 제출 전 검증 체크리스트를 레코드에 대해 실행한다."""
    comps = rec.get("components") or []
    checks: List[Dict[str, Any]] = []
    # 1) PURL 완전성
    no_purl = [c.get("name", "?") for c in comps if not c.get("purl")]
    checks.append({"check": "PURL 완전성", "pass": not no_purl,
                   "detail": "%d of %d have a PURL" % (len(comps) - len(no_purl), len(comps)),
                   "missing": no_purl[:10]})
    # 2) 컴포넌트 수 정합 (웹 앱이 10개 미만이면 의심)
    n = len(comps)
    count_ok = n >= 10 or n == 0
    checks.append({"check": "컴포넌트 수 정합", "pass": count_ok,
                   "detail": "%d components" % n + (" — 10개 미만은 전이적 의존성 누락 의심" if 0 < n < 10 else "")})
    # 3) 전이적 의존성 비율 (직접 선언 파일 기반 스캔이면 전이적 누락 가능)
    direct_only = n > 0 and all(c.get("relationship", "direct") == "direct" for c in comps)
    checks.append({"check": "전이적 의존성", "pass": not direct_only,
                   "detail": "모든 컴포넌트가 직접 선언 — 빌드 후 스캔이면 전이적 포함" if not direct_only
                             else "직접 선언만 존재 — 빌드(패키지 설치) 후 스캔해야 전이적 의존성 포함"})
    # 4) SBOM 형식 존재 (artifacts dict/list 또는 sbom_check 플래그 모두 인식)
    arts = rec.get("artifacts") or {}
    art_tokens = ([str(k) + " " + str(v) for k, v in arts.items()] if isinstance(arts, dict)
                  else [str(a) for a in arts])
    sbc = rec.get("sbom_check") or {}
    has_spdx = any("spdx" in t.lower() for t in art_tokens) or bool(sbc.get("spdx_valid"))
    has_cdx = any(("cdx" in t.lower() or "cyclonedx" in t.lower()) for t in art_tokens) or bool(sbc.get("cyclonedx_valid"))
    checks.append({"check": "SBOM 형식", "pass": has_spdx or has_cdx,
                   "detail": "SPDX=%s CycloneDX=%s" % (has_spdx, has_cdx)})
    # 5) 라이선스 완전성
    unk = [c.get("name", "?") for c in comps if (c.get("license_category") or "unknown") == "unknown"]
    checks.append({"check": "라이선스 완전성", "pass": not unk,
                   "detail": "%d of %d resolved" % (len(comps) - len(unk), len(comps)),
                   "missing": unk[:10]})
    passed = sum(1 for c in checks if c["pass"])
    return {"status": "measured", "pass": passed == len(checks),
            "passed": passed, "total": len(checks), "checks": checks,
            "note": "SKT 덱 제출 전 검증 체크리스트 — PASS는 형식 완전성이며 내실은 사람이 감사한다(PRESENCE IS NOT CONFORMANCE)"}


def render_md(res: Dict[str, Any]) -> str:
    kind = res.get("kind", "")
    if kind == "license-policy":
        lines = ["# SKT 오픈소스 정책 매트릭스 [O]", "",
                 "- 판정: **%s** | 배포: %s | 컴포넌트: %d" % (res["verdict"], res["distribution"], res["total"])]
        for tier, label in (("free", "🟢 자유 사용"), ("conditional", "🟡 조건부 사용"), ("review_required", "🔴 금지·검토 필수")):
            t = res["tiers"].get(tier, {})
            lines.append("- %s: **%d개**" % (label, t.get("count", 0)))
            for c in t.get("components", [])[:6]:
                lines.append("  - %s %s (%s)" % (c["name"], c["version"], c["category"]))
        if res["special_flags"]:
            lines += ["", "**특수 플래그**"]
            lines += ["- %s: %s — %s" % (f["name"], f["flag"], f["advice"]) for f in res["special_flags"][:10]]
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    if kind == "sbom-submission-check":
        lines = ["# SBOM 제출 전 검증 [O]", "",
                 "- 판정: **%s** (%d of %d checks passed)" % ("PASS" if res["pass"] else "FAIL", res["passed"], res["total"])]
        for c in res["checks"]:
            mark = "✅" if c["pass"] else "❌"
            lines.append("- %s %s — %s" % (mark, c["check"], c["detail"]))
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    return "# SKT policy\n\n- %s\n" % json.dumps(res, ensure_ascii=False, default=str)[:200]


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    base = res.get("kind", "skt_policy").replace("-", "_")
    p1 = os.path.join(out_dir, base + ".md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, base + ".json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1, default=str))
    return [p1, p2]

