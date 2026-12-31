"""EU Declaration of Conformity draft (round 61 - Annex V of Regulation (EU) 2024/2847,
completing the CRA series: classify, report pack, and now the DoC, clean-room): the
operator supplies a context JSON (product name/type/identifier, manufacturer name/address,
applied harmonised standards, optional notified body, place, date, signer) and the tool
validates every required Annex V field and renders the declaration draft - the sole
responsibility statement and the declaration statement are FIXED template text the tool
always emits, a notified body is optional for basic and important classes but its number is
required when present in the class path for critical, and any missing required field leaves
the draft incomplete with the missing fields named rather than padded. The document is a
DRAFT for the operator to sign: the tool writes the file, the signature is a human act, and
the render states it is not legal advice. Fields validated for presence; the class path is
carried from the operator's context for the notified-body logic.
AC: BSA-AC-1579.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_REQUIRED = ("product_name", "product_type", "product_identifier",
             "manufacturer_name", "manufacturer_address", "standards", "place", "date", "signer")

_SOLE_RESPONSIBILITY = ("This declaration of conformity is issued under the sole responsibility "
                        "of the manufacturer.")
_DECLARATION = ("The object of the declaration described above is in conformity with "
                "Regulation (EU) 2024/2847 (the Cyber Resilience Act).")


def _nb_path(cls: str) -> str:
    if cls == "critical":
        return "mandatory European cybersecurity certification (Art. 32(4)) - notified body involved"
    if cls == "important":
        return "harmonised standards fully met: self-assessment; otherwise notified body (Art. 32(2)-(3))"
    return "internal control - Module A self-assessment (Art. 32(1)); no notified body"


def draft(ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Validate the Annex V fields and render the DoC draft state."""
    missing = [f for f in _REQUIRED if not str(ctx.get(f) or "").strip()]
    cls = str(ctx.get("class") or "basic").lower()
    nb = ctx.get("notified_body") or {}
    nb_number = str((nb or {}).get("number") or "").strip()
    nb_name = str((nb or {}).get("name") or "").strip()
    problems: List[str] = []
    if cls not in ("basic", "important", "critical"):
        problems.append("class %r is not one of basic/important/critical" % cls)
    if cls == "critical" and not nb_number:
        problems.append("critical class requires the notified body number for the CE mark")
    standards = [str(s).strip() for s in (ctx.get("standards") or []) if str(s).strip()]
    return {"status": "complete" if not missing and not problems else "incomplete",
            "missing_fields": missing, "problems": problems,
            "class": cls, "nb_number": nb_number, "nb_name": nb_name,
            "nb_path": _nb_path(cls),
            "standards": standards,
            "sole_responsibility": _SOLE_RESPONSIBILITY,
            "declaration": _DECLARATION,
            "fields": {f: str(ctx.get(f) or "") for f in _REQUIRED},
            "note": "이 문서는 초안이다 - 파일 쓰기가 이 도구의 전부이고 서명은 인간의 행위다. "
                    "법률 자문이 아니며 실제 CE 마킹 절차(부속서 VII 기술문서 10년 보관 포함)는 "
                    "제조자가 수행한다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# EU 적합성 선언서 초안 (Annex V)", ""]
    if res["status"] == "incomplete":
        lines += ["- 상태: **incomplete** - 미비 필드: %s" % ", ".join(res["missing_fields"])]
        for p in res["problems"]:
            lines.append("- 문제: %s" % p)
    else:
        lines.append("- 상태: **complete** - 서명 대기 (운영자 서명 전까지 효력 없음)")
    lines += ["", "---", "",
              _SOLE_RESPONSIBILITY, "",
              "## 1. 제품", ""]
    f = res["fields"]
    lines += ["- 제품명: %s" % (f.get("product_name") or "(미지정)"),
              "- 제품 유형: %s" % (f.get("product_type") or "(미지정)"),
              "- 식별자: %s" % (f.get("product_identifier") or "(미지정)")]
    lines += ["", "## 2. 제조자", "",
              "- 명칭: %s" % (f.get("manufacturer_name") or "(미지정)"),
              "- 주소: %s" % (f.get("manufacturer_address") or "(미지정)")]
    lines += ["", "## 3. 선언", "", res["declaration"], ""]
    if res["standards"]:
        lines += ["- 적용 조화 표준: %s" % ", ".join(res["standards"])]
    if res["nb_number"] or res["nb_name"]:
        lines += ["- 공인 검증기관: %s (번호 %s)" % (res["nb_name"] or "?", res["nb_number"] or "?")]
        lines.append("- CE 마크 옆 검증기관 번호 표기 대상")
    lines += ["", "- 등급/경로: %s / %s" % (res["class"], res["nb_path"]),
              "- 서명 장소·날짜: %s, %s" % (f.get("place") or "(미지정)", f.get("date") or "(미지정)"),
              "- 서명자: %s" % (f.get("signer") or "(미지정)")]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "cra_doc.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "cra_doc.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
