"""The clean-room reimplementation service frame (S6): the business-process documents an
engagement runs on - proposal, WBS with the tool's real commands, a measured legal
checklist, the deliverables list, and the Korean executive summary. The reimplementation
ENGINE already exists (the ``reimpl`` workbench: interface spec -> new code -> copy gate ->
tests -> publish) and is deliberately not reimplemented here; this module frames the
engagement around it. The legal checklist is measured (licence fields, EULA-like files in
the source tree, AI-prohibition wording such as the Understand 1271+ clause) and every
document states it is not a legal judgement.
AC: BSA-AC-1437.
"""
from __future__ import annotations

import datetime
import os
import re
from typing import Any, Dict, List, Optional

from .util import read_json

# An EULA that forbids AI/ML reverse engineering (the Understand 1271+ clause 2a wording family)
# makes the target automatically excluded from any AI-assisted RE engagement.
_AI_BAN_PATTERNS = (r"\bAI\b", r"artificial intelligence", r"machine learning",
                    r"reverse engineer", r"역분석", r"학습")
_EULA_NAMES = re.compile(r"^(eula|license|licence|licen[cs]e\.|readme.*licen)", re.I)


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _base(folder: str) -> str:
    return os.path.join(folder, os.path.basename(os.path.normpath(folder))) if folder else ""


def scan_eula(source_root: Optional[str]) -> Dict[str, Any]:
    """Measured scan: EULA/LICENCE-like files at the source root, their licence hints, and
    whether any forbids AI-assisted reverse engineering (Understand 1271+ rule)."""
    out: Dict[str, Any] = {"scanned_root": source_root, "files": [], "ai_ban": False, "measured": False}
    if not source_root or not os.path.isdir(source_root):
        return out
    out["measured"] = True
    for fn in sorted(os.listdir(source_root)):
        if not _EULA_NAMES.match(fn) or not os.path.isfile(os.path.join(source_root, fn)):
            continue
        p = os.path.join(source_root, fn)
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                head = fh.read(8192)
        except OSError:
            continue
        bans = [pat for pat in _AI_BAN_PATTERNS if re.search(pat, head, re.I)]
        entry = {"file": fn, "bytes": os.path.getsize(p), "ai_ban_hits": bans[:5]}
        out["files"].append(entry)
        if bans:
            out["ai_ban"] = True
    return out


def _licence_hist(rec: Dict[str, Any]) -> Dict[str, int]:
    hist: Dict[str, int] = {}
    for c in rec.get("components") or []:
        lic = str(c.get("license") or "").strip() or "(미기록)"
        hist[lic] = hist.get(lic, 0) + 1
    return hist


def service_frame(rec: Dict[str, Any], folder: str, out_dir: str, client: str) -> Dict[str, Any]:
    """Assemble the 5 engagement documents into ``out_dir`` from the analysed record."""
    client = client or rec.get("name", "고객")
    name = rec.get("name", "")
    comps = rec.get("components") or []
    source_root = str(rec.get("source") or "") or None
    eula = scan_eula(source_root)
    prev_exists = bool(folder) and os.path.isfile(_base(folder) + ".prev.json")
    hist = _licence_hist(rec)
    now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    arts: List[str] = []

    # 1 - the proposal
    lines = ["# 제안서 — 클린룸 재구현 (%s)" % name, "",
             "고객: %s · 작성: %s · 도구: bts-sbom" % (client, now), "",
             "## 재구현 범위 (측정 기반)",
             "- 대상 분석: **%s** — 구성요소 %d개, 레코드 보관 이전 분석 %s" % (
                 name, len(comps), "있음" if prev_exists else "없음"),
             "- 원천 판본: 레코드가 가리키는 소스 트리(%s) 기준" % (source_root or "미기록"),
             "- 방식: 인터페이스 명세 추출 → **클린룸 신규 코드 생성**(원천 비참조) → 복사 게이트(≤0.05) → 오라클 테스트 → 도시라리",
             "", "## EULA·라이선스 경계 확인표 (측정 — 법적 판정 아님)"]
    if eula["measured"]:
        if eula["files"]:
            lines += ["| 파일 | 크기 | AI 역분석 금지 조항 |", "|---|---|---|"]
            lines += ["| %s | %d | %s |" % (f["file"], f["bytes"], ", ".join(f["ai_ban_hits"]) or "미발견") for f in eula["files"]]
        else:
            lines.append("- 원천 루트에서 EULA/LICENCE 형식 파일 미발견 (0개 — 부재 관찰, 존재 보장 아님)")
        if eula["ai_ban"]:
            lines.append("- **AI 역분석 금지 조항 발견 → AI 보조 재구현 '대상 제외' 자동 표기** (Understand 1271+ 조항 2a 계열).")
            lines.append("  인간 전통 클린룸(명세 기반, 원천 비참조)만 검토 대상으로 남긴다.")
    else:
        lines.append("- 원천 트리 미확인 — EULA 조항 유무는 미측정이다. 계약 전 원천 판본 확보가 WBS 0단계다.")
    p = os.path.join(out_dir, "01_proposal.md")
    _write(p, "\n".join(lines) + "\n")
    arts.append(p)

    # 2 - the WBS with the tool's real commands
    lines = ["# 작업분할 (WBS) — 클린룸 재구현", "",
             "| 단계 | 작업 | 도구 명령 (실제 구현) | 산출 |", "|---|---|---|---|",
             "| 0 | 원천 판본 확보·라이선스 확인 | 본 확인표 + `scan` 재실행 | 판본 기록 |",
             "| 1 | 인터페이스 명세 추출 | `python -m bts_sbom_app.cli reimpl <src> --component pkg/legacy.py` (스펙 단계) | interface spec |",
             "| 2 | 클린룸 코드 생성 | 상기 명령의 생성 단계 (`--llm` 생략 시 결정론 스캐폴드) | 신규 코드 |",
             "| 3 | 복사 게이트 검증 | 상기 명령 내장 (≤0.05 유사도, 초과 시 verdict fail) | 게이트 결과 |",
             "| 4 | 오라클 테스트 | 상기 명령 내장 (원천 오라클 대비 best-of-N) | 테스트 결과 |",
             "| 5 | 도시라리 발행 | 상기 명령 `--publish-dest <폴더>` | 최종 산출물 |",
             "", "각 단계의 판정은 도구의 측정값이며, 계약 인정기준(AC)은 이 스펙 문서 기준으로 고객과 합의한다."]
    p = os.path.join(out_dir, "02_wbs.md")
    _write(p, "\n".join(lines) + "\n")
    arts.append(p)

    # 3 - the legal checklist (measured)
    lines = ["# 법적 확인표 (측정 기반 — 법적 판단이 아니다)", "",
             "**정직 규칙**: 아래는 레코드 필드와 파일 존재의 측정값일 뿐이다. 법적 판단·법적 조언은 아니다.",
             "", "## 라이선스 필드 분포 (레코드 측정)",
             "| 라이선스 | 구성요소 수 |", "|---|---|"]
    lines += ["| %s | %d |" % (k, v) for k, v in sorted(hist.items(), key=lambda kv: -kv[1])]
    lines += ["", "## EULA 조항 유무 (파일 측정)"]
    if not eula["measured"]:
        lines.append("- 미측정 (원천 트리 미확인)")
    else:
        lines += ["- 조사 파일: %d개" % len(eula["files"]),
                  "- AI 역분석 금지 조항: %s" % ("**발견 — 재구현 대상 제외 표기**" if eula["ai_ban"] else "미발견 (검색 패턴 %d종 기준)" % len(_AI_BAN_PATTERNS)),
                  "- Understand 1271+ 규칙: EULA에 AI/역분석 금지 문구가 관찰되면 본 서비스는 그 판본을 자동으로 '대상 제외'로 표기한다 (이미 선언된 REA 경계의 서비스 운영판)."]
    lines += ["", "## 판본 경계 절차",
              "- 판본(버전)마다 EULA를 다시 측정한다. 이전 판본의 확인 결과는 다음 판본에 상속되지 않는다.",
              "- 확인표에 없는 라이선스·조항은 '미측정'으로 남고, 추정으로 채우지 않는다."]
    p = os.path.join(out_dir, "03_legal_checklist.md")
    _write(p, "\n".join(lines) + "\n")
    arts.append(p)

    # 4 - the deliverables
    lines = ["# 인도물 목록", "",
             "| 인도물 | 근거 |", "|---|---|",
             "| 인터페이스 명세 | reimpl 스펙 단계 산출 |",
             "| 클린룸 신규 코드 | reimpl 생성 단계 산출 (원천 비참조) |",
             "| 복사 게이트·오라클 테스트 결과 | reimpl 검증 단계 산출 |",
             "| 도시라리(최종 산출 폴더) | reimpl `--publish-dest` 산출 |",
             "| 본 프레임 5문서 | 이 서비스(cleanroom-frame) 산출 |"]
    p = os.path.join(out_dir, "04_deliverables.md")
    _write(p, "\n".join(lines) + "\n")
    arts.append(p)

    # 5 - the executive summary
    lines = ["# 경영 요약 — 클린룸 재구현 (%s / 고객 %s)" % (name, client), "",
             "- 대상: 구성요소 %d개 (레코드 %s)" % (len(comps), name),
             "- 엔진: 기존 reimpl 워크벤치 사용(신규 엔진 개발 불필요) — 명세→생성→게이트→테스트→도시라리 원스톱",
             "- 법적 경계: EULA AI 금지 조항 %s — %s" % (
                 "관찰됨" if (eula["measured"] and eula["ai_ban"]) else ("미관찰" if eula["measured"] else "미측정(원천 미확인)"),
                 "해당 판본은 자동 제외 표기" if (eula["measured"] and eula["ai_ban"]) else "제외 표기 대상 아님(측정 기준)"),
             "", "## 정직 고지",
             "- 본 요약은 측정값과 절차만 담는다. 재구현 성공률·기간은 계약 전 산출 단계에서 측정해 확정한다.",
             "- 본 서비스의 어떤 문서도 법적 판단이 아니다. 라이선스 최종 판단은 법률 검토 절차를 따른다."]
    p = os.path.join(out_dir, "05_executive_summary.md")
    _write(p, "\n".join(lines) + "\n")
    arts.append(p)

    return {"client": client, "project": name, "out": out_dir, "artifacts": arts,
            "components": len(comps), "eula_files": len(eula["files"]),
            "ai_ban": bool(eula["measured"] and eula["ai_ban"]), "eula_measured": eula["measured"]}
