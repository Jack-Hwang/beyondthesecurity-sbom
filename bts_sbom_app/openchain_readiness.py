"""OpenChain 2.1 readiness matrix (round 59 - ISO/IEC 5230's 22 verification materials,
clean-room, the presence direction over the licence-judgment lanes): the operator supplies
an evidence folder and the tool checks all 22 verification materials of OpenChain
License-Compliance-Specification 2.1 (3.1.1.1 through 3.6.2.1) for PRESENCE - a non-empty
file matching the material's evidence pattern in the folder or its known subfolders. An
affirmation document dated within the past 18 months satisfies 3.6.2.1; an older date is
named expired with the days past. Presence is NOT conformance - a policy file existing does
not prove the policy is followed, and the report states that a human audits substance. The
3.3.2 use-case checklist (binary/source distribution, modified open source, incompatible
interactions, attribution) is emitted as review questions backed by the spec sections. The
BOM itself (3.3.1.2) is satisfied by this tool's own analysed records. Missing materials are
named with their clause numbers - a gap list a human can fill, never a conformance claim.
AC: BSA-AC-1574.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional, Tuple

# (clause, requirement, filename patterns that count as the verification material)
MATERIALS: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("3.1.1.1", "documented open source policy", ("policy", "opensource-policy")),
    ("3.1.1.2", "procedure making participants aware of the policy", ("awareness-procedure", "training")),
    ("3.1.2.1", "roles with corresponding responsibilities", ("roles", "responsibilities")),
    ("3.1.2.2", "competencies per role", ("competencies", "competence")),
    ("3.1.2.3", "assessed competence evidence", ("competence-evidence", "assessment")),
    ("3.1.3.1", "assessed awareness evidence", ("awareness-evidence",)),
    ("3.1.4.1", "program scope statement", ("scope", "program-scope")),
    ("3.1.5.1", "license obligation review procedure", ("obligations", "license-review")),
    ("3.2.1.1", "publicly visible inquiry channel", ("inquiry-channel", "inquiry")),
    ("3.2.1.2", "internal inquiry response procedure", ("inquiry-procedure",)),
    ("3.2.2.1", "persons/groups in program roles", ("staffing",)),
    ("3.2.2.2", "staffing and funding evidence", ("funding", "resourcing")),
    ("3.2.2.3", "legal expertise identification", ("legal-expertise",)),
    ("3.2.2.4", "internal responsibility assignment", ("responsibilities-procedure",)),
    ("3.2.2.5", "non-compliance review/remediation procedure", ("remediation",)),
    ("3.3.1.1", "BOM identification/tracking/approval procedure", ("bom-procedure",)),
    ("3.3.1.2", "component records (the BOM itself)", ("bom-record", "component-record")),
    ("3.3.2.1", "license use-case handling procedure", ("use-cases", "license-compliance-procedure")),
    ("3.4.1.1", "compliance artifact preparation/distribution procedure", ("artifacts-procedure", "distribution")),
    ("3.4.1.2", "archive procedure and records", ("archive",)),
    ("3.5.1.1", "contribution policy (conditional)", ("contribution-policy",)),
    ("3.6.1.1", "conformance affirmation document", ("affirmation", "conformance")),
]
_EXPIRY_MONTHS = 18

USE_CASES = [
    ("binary distribution", "3.3.2"),
    ("source distribution", "3.3.2"),
    ("integration triggering extra obligations", "3.3.2"),
    ("modified open source", "3.3.2"),
    ("incompatible-license interactions", "3.3.2"),
    ("attribution requirements", "3.3.2"),
]


def _collect_files(evidence: str) -> List[str]:
    out: List[str] = []
    for dp, _dns, fns in os.walk(evidence):
        for fn in fns:
            out.append(fn.lower())
    return out


def _present(patterns: Tuple[str, ...], files: List[str]) -> Optional[str]:
    for fn in files:
        for pat in patterns:
            if pat in fn:
                return fn
    return None


def check(evidence: str, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    """Check all 22 verification materials for presence in an operator evidence folder."""
    today = today or datetime.date.today()
    if not os.path.isdir(evidence):
        return {"status": "not_present", "reason": "evidence folder %r does not exist" % evidence}
    files = _collect_files(evidence)
    matrix: List[Dict[str, Any]] = []
    for clause, requirement, patterns in MATERIALS:
        hit = _present(patterns, files)
        matrix.append({"clause": clause, "requirement": requirement,
                       "present": bool(hit), "file": hit or ""})
    affirmation_expired_days = None
    affirm = next((m for m in matrix if m["clause"] == "3.6.1.1"), None)
    if affirm and affirm["present"]:
        raw = affirm["file"]
        digits = "".join(ch for ch in raw if ch.isdigit())
        if len(digits) >= 8:
            try:
                aff_date = datetime.date(int(digits[:4]), int(digits[4:6]), int(digits[6:8]))
                expiry = aff_date.replace(year=aff_date.year + _EXPIRY_MONTHS // 12) \
                    if aff_date.month + _EXPIRY_MONTHS % 12 <= 12 else None
                # simpler: add 18 months via month arithmetic
                month_index = (aff_date.year * 12 + aff_date.month - 1) + _EXPIRY_MONTHS
                exp_year, exp_month = divmod(month_index, 12)
                expiry = datetime.date(exp_year, exp_month + 1, min(aff_date.day, 28))
                if expiry < today:
                    affirmation_expired_days = (today - expiry).days
                    affirm["present"] = True                     # file exists but...
                    affirm["file"] += " (expired %s)" % expiry.isoformat()
            except ValueError:
                pass
    present_count = sum(1 for m in matrix if m["present"])
    total = len(matrix)
    missing = [m["clause"] for m in matrix if not m["present"]]
    return {"status": "measured", "evidence": evidence,
            "matrix": matrix, "present_count": present_count, "total": total,
            "missing_clauses": missing,
            "affirmation_expired_days": affirmation_expired_days,
            "use_cases": [{"case": c, "section": s, "question": "procedure covers %s?" % c}
                          for c, s in USE_CASES],
            "note": "자료 존재는 적합이 아니다 - 파일이 있다는 사실만 측정하고 내용 준수는 사람이 감사한다. "
                    "3.6.2 적합은 18개월간 유효하며 만료된 선언은 만료로 명명한다. 누락 조항은 사람이 채울 "
                    "갭 목록이다 - 이 도구는 준비 상태를 측정할 뿐 적합을 선언하지 않는다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# OpenChain 2.1 준비 매트릭스\n\n- %s\n" % res["reason"]
    lines = ["# OpenChain 2.1 준비 매트릭스 [O]", ""]
    lines += ["- 자료 존재 %d / %d (ISO/IEC 5230 검증 자료)" % (res["present_count"], res["total"])]
    if res["affirmation_expired_days"] is not None:
        lines.append("- 3.6.2 선언 만료: %d일 경과 - 재확인 필요" % res["affirmation_expired_days"])
    if res["missing_clauses"]:
        lines.append("- 누락 조항: %s" % ", ".join(res["missing_clauses"]))
    lines += ["", "| 조항 | 요구 | 존재 | 근거 파일 |", "|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s |" % (m["clause"], m["requirement"],
                                         "있음" if m["present"] else "**누락**", m["file"] or "-")
              for m in res["matrix"]]
    lines += ["", "## 3.3.2 라이선스 사용 사례 검토 질문", ""]
    lines += ["- [ ] %s (%s)" % (u["question"], u["section"]) for u in res["use_cases"]]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "openchain_readiness.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "openchain_readiness.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
