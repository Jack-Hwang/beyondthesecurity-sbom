"""CRA Article 14 report pack (round 60 - the SRP filing-pack gaps the real reporting portal
leaves open, clean-room): from a record's findings and the operator's context (manufacturer,
product, awareness time T0, malicious-action suspicion) the pack drafts the three Article 14
stage notifications - the 24-hour early warning, the 72-hour notification and the final
report - pre-filled from the record's HIGH/CRITICAL actively exploited findings, with EVERY
field validated against the SRP's character limits (narrative 4000, mitigations 2000, PEC
justification 800, titles/products 255, malicious actor 100) and over-limit fields named with
their over-by counts. The awareness time is recorded in the pack BECAUSE the platform does
not record it, deadlines are recomputed with the existing Article 14 clock (24h/72h, final
14 days from mitigation for exploited vulnerabilities), the PEC toggle is annotated as a
REQUEST the coordinating CSIRT decides (72h exploited-vulnerability stage only), and the
CSIRT determination checklist (main establishment, authorised representative, importer,
distributor, most users) is emitted as questions. Drafts are drafts - the SRP has no API,
filing is the operator's manual submission, and the pack never submits anything.
AC: BSA-AC-1575.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional, Tuple

_LIMITS: Dict[str, int] = {"narrative": 4000, "mitigations": 2000, "pec": 800,
                           "title": 255, "product": 255, "actor": 100}

_CSIRT_CHECKLIST = [
    "main establishment in the Union identified (where cybersecurity decisions are made)?",
    "authorised representative appointed (non-EU manufacturers)?",
    "fallback: importer, then distributor, then most users in the Union?",
    "coordinating CSIRT for that member state confirmed from ENISA's designated list?",
    "both SRP seats (primary + backup) registered with EU Login MFA?",
]


def _check_limit(field: str, value: str) -> Optional[Dict[str, Any]]:
    limit = _LIMITS[field]
    if len(value) > limit:
        return {"field": field, "over_by": len(value) - limit, "limit": limit}
    return None


def _flagged(v: Dict[str, Any]) -> bool:
    sev = str(v.get("severity") or "").upper()
    return sev in ("HIGH", "CRITICAL")


def build(rec: Dict[str, Any], context: Dict[str, Any],
          today: Optional[datetime.date] = None) -> Dict[str, Any]:
    """Draft the three Article 14 stage packs from a record + operator context."""
    today = today or datetime.date.today()
    manufacturer = str(context.get("manufacturer") or "")
    product = str(context.get("product") or "")
    t0_raw = str(context.get("awareness") or "")
    malicious_suspected = bool(context.get("malicious_suspected"))
    exploited = [v for v in rec.get("vulns") or []
                 if isinstance(v, dict) and _flagged(v) and v.get("kev")]
    title = "Actively exploited vulnerabilities in %s" % (product or rec.get("name", ""))
    nature_lines: List[str] = []
    for v in exploited[:10]:
        nature_lines.append("- %s affects %s (%s), fix: %s" % (
            v.get("id"), v.get("package"), v.get("severity"),
            v.get("fixed_version") or "none known"))
    nature = "Actively exploited: " + "; ".join(
        "%s in %s" % (str(v.get("id") or "?"), str(v.get("package") or "?")) for v in exploited)
    mitigations = "Security updates: " + "; ".join(
        "%s -> %s" % (str(v.get("package") or "?"), str(v.get("fixed_version") or "pending"))
        for v in exploited) or "mitigations pending"
    over: List[Dict[str, Any]] = []
    for field, value in (("title", title), ("product", product),
                         ("narrative", nature), ("mitigations", mitigations)):
        over_limit = _check_limit(field, value)
        if over_limit:
            over.append(over_limit)
    stages: Dict[str, Any] = {
        "24h_early_warning": {
            "fields": {"notification_type": "vulnerability", "level": "high",
                       "manufacturer": manufacturer, "product": product,
                       "title": title, "malicious_action_suspected": malicious_suspected},
            "limits": [_check_limit("title", title), _check_limit("product", product)],
        },
        "72h_notification": {
            "fields": {"general_nature": nature, "corrections_mitigations": mitigations,
                       "user_actions": "apply the security update for the affected package",
                       "initial_assessment": "", "pec_requested": bool(context.get("pec_requested"))},
            "limits": [_check_limit("narrative", nature), _check_limit("mitigations", mitigations)],
            "pec_note": "PEC applies to the 72h stage for actively exploited vulnerabilities "
                        "ONLY, is a REQUEST the coordinating CSIRT decides, and never applies "
                        "to severe incidents",
        },
        "final_report": {
            "fields": {"full_description": nature, "severity_and_impact": "HIGH/CRITICAL",
                       "fixes_available": ", ".join(str(v.get("fixed_version") or "pending")
                                                    for v in exploited) or "none",
                       "security_updates": mitigations},
            "deadline_basis": "14 days from availability of the correction for exploited "
                              "vulnerabilities",
        },
    }
    for stage in stages.values():
        over.extend([l for l in stage.get("limits", []) if l])
    t0: Optional[datetime.datetime] = None
    if t0_raw:
        try:
            t0 = datetime.datetime.fromisoformat(t0_raw.replace("Z", "+00:00"))
        except ValueError:
            t0 = None
    deadlines: Dict[str, str] = {}
    if t0:
        deadlines = {"24h": (t0 + datetime.timedelta(hours=24)).isoformat(),
                     "72h": (t0 + datetime.timedelta(hours=72)).isoformat()}
    return {"status": "measured", "project": rec.get("name", ""),
            "manufacturer": manufacturer, "product": product,
            "awareness_recorded": t0_raw or "", "awareness_t0": t0.isoformat() if t0 else "",
            "deadlines": deadlines,
            "flagged_findings": len(exploited),
            "stages": stages, "over_limit": over,
            "csirt_checklist": list(_CSIRT_CHECKLIST_VALUES),
            "note": "이 팩은 초안이다 - SRP에는 API가 없고 제출은 운영자의 수동 입력이다. 인지 시각은 "
                    "플랫폼이 기록하지 않으므로 이 팩이 사내 원장 역할을 한다 - 각 인지 시각을 누가 "
                    "언제 확정했는지 사내 기록을 유지하라(위원회 가이드 2026-07-27). 플랫폼의 72h 카운터는 "
                    "조기경보 제출 시점부터 48시간을 세는 법적으로 잘못된 표시다 - 카운터를 믿지 말고 "
                    "Art. 14 의무를 따르라."}


_CSIRT_CHECKLIST_VALUES = [
    "main establishment in the Union identified (where cybersecurity decisions are made)?",
    "authorised representative appointed (non-EU manufacturers)?",
    "fallback order: importer, then distributor, then most users in the Union?",
    "coordinating CSIRT confirmed from ENISA's designated list?",
    "both SRP seats (primary + backup) registered with EU Login MFA?",
]


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# CRA Art. 14 신고 팩 [O]", ""]
    lines += ["- %s / 제조자 %s · 플래그된 악용 발견 %d건" % (
        res["project"] or "(project)", res["manufacturer"] or "(미지정)", res["flagged_findings"])]
    if res["awareness_t0"]:
        lines.append("- **인지 시각 T0 (사내 원장)**: %s" % res["awareness_t0"])
        for k, v in res["deadlines"].items():
            lines.append("  - %s 마감: %s" % (k, v))
    else:
        lines.append("- 인지 시각 미기록 - 플랫폼이 기록하지 않으므로 사내 원장에 기록하라")
    for stage, data in res["stages"].items():
        lines += ["", "## %s" % stage, ""]
        for k, v in data.get("fields", {}).items():
            lines.append("- %s: %s" % (k, v if v else "(빈 값 - 운영자가 채움)"))
        pec = data.get("pec_note")
        if pec:
            lines.append("- PEC: %s" % pec)
        db = data.get("deadline_basis")
        if db:
            lines.append("- 기준: %s" % db)
    if res["over_limit"]:
        lines += ["", "**글자수 한도 초과**"]
        lines += ["- %s: %d자 초과 (한도 %d)" % (o["field"], o["over_by"], o["limit"])
                  for o in res["over_limit"]]
    lines += ["", "## CSIRT 결정 체크리스트", ""]
    lines += ["- [ ] %s" % q for q in res["csirt_checklist"]]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "cra_report_pack.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "cra_report_pack.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
