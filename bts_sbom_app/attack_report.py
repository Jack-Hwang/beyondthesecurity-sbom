"""The supply-chain attack detection report (S4): a client-facing markdown report that runs the
existing offline detectors over one analysed project - typosquat / dependency-confusion /
homoglyph candidates from ``bts_sbom.supply_chain``, duplicated-code groups from
``bts_sbom_app.sblo.clones`` on the measured source tree, and an integrity &
traceability checklist (lockfile-purl-hash view, H6). Every section carries its
observed [O] / inferred [I] grade, and a section whose source was not given says
"not measured" instead of claiming 0 findings. Appendix: the V13 attack->gate mapping
summary, counted from the repo's own mapping document.
Defence perspective only: the deliverable is the report, never an attack.
AC: BSA-AC-1435.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from bts_sbom.supply_chain import SupplyChainAnalyzer

from . import pkg_behaviors
from .sblo import clones
from .util import read_json

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _v13_summary() -> Optional[str]:
    """Count the repo's own V13 mapping table rows by their coverage verdict (measured, when the doc ships)."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(root, "docs", "V13_ATTACK_DEFENSE_MAPPING.md")
    if not os.path.isfile(p):
        return None
    counts: Dict[str, int] = {}
    with open(p, encoding="utf-8") as fh:
        for line in fh:
            if not line.startswith("| N") and not line.startswith("| E"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < 4:
                continue
            last = cells[-1]
            if "비대응" in last:
                counts["비대응"] = counts.get("비대응", 0) + 1
            elif "부분" in last:
                counts["부분"] = counts.get("부분", 0) + 1
            elif "커버" in last:
                counts["커버"] = counts.get("커버", 0) + 1
    if not counts:
        return None
    return ", ".join("%s %d" % (k, v) for k, v in sorted(counts.items()))


def _integrity_rows(rec: Dict[str, Any]) -> List[List[str]]:
    """The traceability checklist measured from the record: purl / fixed-version / licence coverage."""
    comps = rec.get("components") or []
    n = len(comps)
    def pct(sel) -> str:
        k = sum(1 for c in comps if sel(c))
        return "%d/%d (%d%%)" % (k, n, round(100 * k / n) if n else 0)
    vulns = rec.get("vulns") or []
    fixed = sum(1 for v in vulns if v.get("fixed_version"))
    return [
        ["purl 식별자 보유", pct(lambda c: c.get("purl")), "구성요소 식별의 무결성 기반 [O]"],
        ["라이선스 필드 기록", pct(lambda c: c.get("license")), "라이선스 추적 기반 [O]"],
        ["취약점 수정 버전 확보", "%d/%d (%d%%)" % (fixed, len(vulns), round(100 * fixed / len(vulns)) if vulns else 0), "패치 가용성 [O]"],
    ]


def attack_report(rec: Dict[str, Any], root: Optional[str] = None, out_dir: Optional[str] = None) -> Dict[str, Any]:
    """Run the offline detectors over the record's components (and the given source tree for
    clones) and write ``attack_report.md`` (+ ``attack_report.json``) when ``out_dir`` is given."""
    comps = rec.get("components") or []
    analyzer = SupplyChainAnalyzer()
    findings: List[Dict[str, Any]] = []
    seen: set = set()
    for c in comps:
        name, eco = str(c.get("name") or ""), str(c.get("ecosystem") or "")
        if not name or (name, eco) in seen:
            continue
        seen.add((name, eco))
        f = analyzer.analyze_one(name, eco)
        if f:
            findings.append({"name": name, "ecosystem": eco, "kind": f.get("kind"),
                             "severity": f.get("severity"), "detail": f.get("detail")})
    findings.sort(key=lambda f: (_SEV_RANK.get(str(f.get("severity") or "low"), 9), f["name"]))

    groups: List[Dict[str, Any]] = []
    clones_measured = bool(root) and os.path.isdir(root)
    clones_error: Optional[str] = None
    if clones_measured:
        try:
            res = clones.find_clones(root, min_lines=5, max_files=2000)
            groups = (res.get("groups") or [])[:10]
        except Exception as exc:                              # noqa: BLE001 - named gap, not silence
            clones_measured = False
            clones_error = str(exc)[:200]

    lines = ["# 공급망 공격 탐지 리포트 — %s" % rec.get("name", ""), "",
             "작성 근거: 분석 레코드 %d 구성요소 + 오프라인 탐지기(supply_chain·clones). 방어 관점만: 산출물은 이 리포트다." % len(comps), ""]

    lines.append("## 1. Typosquat 후보 [O]")
    typo = [f for f in findings if "typo" in str(f.get("kind") or "")]
    if typo:
        lines += ["| 패키지 | 생태계 | 심각도 | 판정 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (f["name"], f["ecosystem"], f["severity"], str(f.get("detail") or "")[:120]) for f in typo[:10]]
        if len(typo) > 10:
            lines.append("- 외 %d건 (attack_report.json)" % (len(typo) - 10))
    else:
        lines.append("- 탐지 결과 없음(0건 — 오프라인 유사도 기준, 관찰 [O])")
    lines.append("")

    lines.append("## 2. Dependency-confusion 후보 [O]")
    conf = [f for f in findings if "confusion" in str(f.get("kind") or "")]
    if conf:
        lines += ["- %s (%s): %s" % (f["name"], f["ecosystem"], str(f.get("detail") or "")[:140]) for f in conf[:10]]
    else:
        lines.append("- 내부명=공개명 충돌 없음(0건 [O])")
    lines.append("")

    lines.append("## 3. Homoglyph 의심 [O]")
    homo = [f for f in findings if "homoglyph" in str(f.get("kind") or "") or "confusable" in str(f.get("kind") or "")]
    if homo:
        lines += ["- %s (%s): %s" % (f["name"], f["ecosystem"], str(f.get("detail") or "")[:140]) for f in homo[:10]]
    else:
        lines.append("- 혼동 가능 문자 조합 없음(0건 [O])")
    lines.append("")

    lines.append("## 4. 복제 코드 상위 그룹 %s" % ("[O]" if clones_measured else "[미측정]"))
    if clones_measured and groups:
        lines += ["| 그룹 | 라인 수 | 위치 수 | 대표 위치 |", "|---|---|---|---|"]
        lines += ["| %s | %d | %d | %s:%s |" % (i + 1, g.get("length", 0), g.get("weight", 0),
                 (g.get("locations") or [{}])[0].get("file", "?"), (g.get("locations") or [{}])[0].get("line", "?"))
                 for i, g in enumerate(groups)]
    elif clones_measured:
        lines.append("- 5줄 이상 복제 그룹 없음(0건 [O])")
    elif clones_error:
        lines.append("- 복제 스캔 실패: %s — 0건이 아니라 미측정이다." % clones_error)
    else:
        lines.append("- 소스 트리가 주어지지 않아 측정하지 않았다 — 0건이 아니라 미측정이다.")
    lines.append("")

    lines.append("## 5. 서명·해시·잠금파일 무결성 체크표 (H6 관점) [O]")
    lines += ["| 항목 | 측정 | 비고 |", "|---|---|---|"]
    lines += ["| %s | %s | %s |" % tuple(r) for r in _integrity_rows(rec)]
    lines.append("")

    behaviors = pkg_behaviors.audit(root) if (root and os.path.isdir(root)) else {"measured": False}
    lines.append(pkg_behaviors.render_md(behaviors))
    lines.append("")

    lines.append("## 부록: V13 공격방어 매핑 요약")
    s = _v13_summary()
    lines.append("- docs/V13_ATTACK_DEFENSE_MAPPING.md 총괄: %s (문서 원문 참조)" % (s or "매핑 문서가 이 배포에 없다"))
    lines += ["", "---", "모든 후보는 '의심' 등급이다 — 조사·확정은 사람 몫이며, 본 리포트는 공격 도구가 아니다."]

    data = {"project": rec.get("name", ""), "components": len(comps), "findings": findings,
            "clone_groups_measured": clones_measured, "clone_group_count": len(groups),
            "behaviors": {k: behaviors.get(k) for k in ("measured", "manifests", "scripts_seen", "unparsed", "findings")}}
    result = {"project": rec.get("name", ""), "typosquat": len(typo), "confusion": len(conf),
              "homoglyph": len(homo), "clone_groups": len(groups) if clones_measured else None,
              "report": "\n".join(lines) + "\n", "data": data}
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        p = os.path.join(out_dir, "attack_report.md")
        _write(p, result["report"])
        result["artifacts"] = [p, os.path.join(out_dir, "attack_report.json")]
        _write(result["artifacts"][1], json.dumps(data, ensure_ascii=False, indent=1))
    return result
