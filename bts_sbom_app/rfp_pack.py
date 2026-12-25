"""The KISA incident-response RFP pack (S5): ``rfp_pack`` turns an RFP text file into a
5-section proposal markdown - a requirement-mapping TEMPLATE (the RFP lines verbatim on one
side, the tool's incident capabilities on the other, the mapping column left for the human -
never an automatic "we comply" claim), the SLA table (the clocks the incident machine actually
enforces), the deliverables list (the 4 reports + the IoC cross-check), the tool proof
(dependency-0 self-SBOM + the statically counted test functions), and the disclaimer.
``response_kit`` exports one live incident - SLA state, IoCs, the 4 reports - as a
submission folder. The pack and the kit state measurements only; nothing is sent anywhere.
AC: BSA-AC-1436.
"""
from __future__ import annotations

import datetime
import os
import re
from typing import Any, Dict, List, Optional

from . import incidents
from .util import read_json

# The tool's incident-response capabilities, stated as code facts (file:function) - the
# proposal cites what exists, the human decides which RFP line each one answers.
_CAPABILITIES = [
    ("SLA 단계 머신", "접수→면접→증거→분석→보고→종결 6단계 진행 관리", "bts_sbom_app/incidents.py:STAGES·advance_incident"),
    ("접수 SLA (1영업일)", "접수 후 담당 지정 시한 감시", "bts_sbom_app/incidents.py:ASSIGN_SLA_DAYS"),
    ("분석 SLA (7일)", "증거수집 완료 후 원인분석·보고서 시한 감시", "bts_sbom_app/incidents.py:ANALYSIS_SLA_DAYS"),
    ("장기 미완료 경계 (14일)", "마지막 단계 이동 후 14일 경과 표시", "bts_sbom_app/incidents.py:LONG_STALL_DAYS"),
    ("IoC 레지스트리", "md5/sha1/sha256·ip·c2·domain·package 등록(중복 제거)", "bts_sbom_app/incidents.py:add_ioc"),
    ("공급망 IoC 교차조회", "IoC package를 분석 프로젝트 구성요소·어드바이저리와 대조", "bts_sbom_app/incidents.py:sbom_impact"),
    ("초동보고서", "인테이크 리포트 생성", "bts_sbom_app/incidents.py:intake_report"),
    ("원인분석 결과보고서", "원인분석 리포트 생성", "bts_sbom_app/incidents.py:cause_report"),
    ("증거체크리스트", "증거 유형별 체크리스트", "bts_sbom_app/incidents.py:checklist_md"),
    ("대응방안 모음집", "케이스 플레이북 모음", "bts_sbom_app/incidents.py:playbook_md"),
]


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _read_rfp(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def _test_count() -> int:
    """Statically count ``def test_`` functions under the repo's tests folder (a measured number, not a run)."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    n = 0
    for dp, dns, fns in os.walk(os.path.join(root, "tests")):
        dns[:] = [d for d in dns if d not in ("__pycache__", ".claude")]
        for fn in fns:
            if not fn.endswith(".py"):
                continue
            try:
                with open(os.path.join(dp, fn), encoding="utf-8", errors="replace") as fh:
                    n += sum(1 for line in fh if re.match(r"\s*def test_", line))
            except OSError:
                continue
    return n


def rfp_pack(rfp_txt_path: str, out_dir: str) -> Dict[str, Any]:
    """Build the 5-section RFP proposal pack from the RFP text file."""
    lines = _read_rfp(rfp_txt_path)
    numbered = [(i + 1, ln.rstrip()) for i, ln in enumerate(lines) if ln.strip()]
    self_doc = None
    try:
        from bts_sbom.cli import build_self_sbom
        self_doc = build_self_sbom()
    except Exception as exc:                                      # noqa: BLE001 - named, not silent
        self_doc = {"error": str(exc)[:200]}
    dep0 = sorted({c.get("name") for c in (self_doc.get("components") or [])}) if self_doc else []
    tests = _test_count()

    out = ["# RFP 제안 팩 — 침해사고 대응", "",
           "작성: %s · 근거 RFP: %s (%d 유효 라인)" % (datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                                                  os.path.basename(rfp_txt_path), len(numbered)), ""]
    out.append("## 1. 요구사항 대응표 (매핑 템플릿 — 사람 확정 전까지 빈칸)")
    out.append("본 도구는 RFP 원문을 해석해 '대응 가능'을 자동 주장하지 않는다. 아래 두 표를 나란히 두고")
    out.append("사람이 1:1로 연결해 확정하는 2단계 절차다. 자동 매핑 문구는 생성하지 않는다.")
    out.append("")
    out.append("### 1-a. RFP 요구 라인 (원문 발췌)")
    out += ["| RFP 라인 | 원문 (앞 120자) | 대응 기능 (사람 확정) |", "|---|---|---|"]
    out += ["| %d | %s | (확정 전) |" % (n, re.sub(r"\|", r"\\|", ln[:120])) for n, ln in numbered[:40]]
    if len(numbered) > 40:
        out.append("- 외 %d라인 (원문 전체 참조)" % (len(numbered) - 40))
    out.append("")
    out.append("### 1-b. 도구 보유 기능 목록 (구현 근거 포함)")
    out += ["| 기능 | 내용 | 구현 근거 |", "|---|---|---|"]
    out += ["| %s | %s | %s |" % c for c in _CAPABILITIES]
    out.append("")

    out.append("## 2. SLA 대응 표 (도구가 실제 강제하는 시계)")
    out += ["| SLA | 시한 | 구현 |", "|---|---|---|",
            "| 접수 후 담당 지정 | %.0f영업일(달력일 근사) | incidents.ASSIGN_SLA_DAYS" % incidents.ASSIGN_SLA_DAYS,
            "| 증거수집 후 원인분석·보고 | %.0f일 | incidents.ANALYSIS_SLA_DAYS" % incidents.ANALYSIS_SLA_DAYS,
            "| 장기 미완료 경계 | %.0f일 | incidents.LONG_STALL_DAYS" % incidents.LONG_STALL_DAYS,
            "", "단계: " + " → ".join(incidents.STAGES), ""]

    out.append("## 3. 인도물 목록")
    out += ["- 초동보고서 (intake_report) · 원인분석 결과보고서 (cause_report)",
            "- 증거체크리스트 5유형 (checklist_md) · 대응방안 모음집 (playbook_md)",
            "- IoC 공급망 교차조회 실측 (sbom_impact: 구성요소·어드바이저리 대조)",
            "- 제출용 일괄 내보내기: `response-kit` (사고 상태·IoC·보고서 4종 폴더)"]
    out.append("")

    out.append("## 4. 도구 증명 (측정값)")
    if self_doc and "error" not in self_doc:
        out.append("- 도구 자체 SBOM(selfsbom) 외부 의존성: **%d개** (stdlib-only; 구성요소 %d개)"
                   % (len(dep0), len(self_doc.get("components") or [])))
    else:
        out.append("- selfsbom 생성 실패(측정 불가): %s" % (self_doc or {}).get("error"))
    out.append("- 테스트 함수 정적 계수: **%d개** (tests/ 하위 `def test_` — 실행 결과가 아닌 계수)" % tests)
    out.append("")

    out.append("## 5. 면책·경계")
    out += ["- 본 팩의 모든 수치는 측정값이며 AI 판정이 아니다. RFP 해석·대응 확정은 사람 몫이다.",
            "- SLA 수치는 도구가 강제하는 시계이며 계약상 공약이 아니다 — 제안서 최종본에서 별도 확정한다.",
            "- 생성 시점의 저장소 상태(테스트 계수·의존성 목록)를 따른다."]
    report = "\n".join(out) + "\n"

    os.makedirs(out_dir, exist_ok=True)
    p = os.path.join(out_dir, "rfp_pack.md")
    _write(p, report)
    return {"rfp": rfp_txt_path, "rfp_lines": len(numbered), "capabilities": len(_CAPABILITIES),
            "test_count": tests, "dependency0": len(dep0) == 0, "out": p, "artifacts": [p]}


def response_kit(incident_id: str, evidence: str, out_dir: str) -> Dict[str, Any]:
    """Export one live incident - state, SLA view, IoCs, the 4 reports - into a submission folder."""
    recs = {r.get("id"): r for r in incidents.all_incidents(evidence)}
    rec = recs.get(incident_id)
    if rec is None:
        raise ValueError("incident %r not found in %s" % (incident_id, evidence))
    os.makedirs(out_dir, exist_ok=True)
    import json
    arts: List[str] = []
    p = os.path.join(out_dir, "incident.json")
    _write(p, json.dumps(rec, ensure_ascii=False, indent=1, default=str))
    arts.append(p)
    sla = incidents.sla_view(rec)
    p = os.path.join(out_dir, "sla_state.json")
    _write(p, json.dumps(sla, ensure_ascii=False, indent=1, default=str))
    arts.append(p)
    iocs = [i for i in (rec.get("iocs") or [])]
    p = os.path.join(out_dir, "iocs.json")
    _write(p, json.dumps(iocs, ensure_ascii=False, indent=1))
    arts.append(p)
    for name, text in (("intake_report.md", incidents.intake_report(rec)),
                       ("cause_report.md", incidents.cause_report(rec)),
                       ("evidence_checklist.md", incidents.checklist_md(", ".join(rec.get("envs") or []) or "n/a")),
                       ("playbook.md", incidents.playbook_md([rec]))):
        p = os.path.join(out_dir, name)
        _write(p, text)
        arts.append(p)
    return {"incident": incident_id, "stage": rec.get("stage"), "iocs": len(iocs),
            "out": out_dir, "artifacts": arts}
