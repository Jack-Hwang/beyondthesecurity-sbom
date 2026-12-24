"""CRA diagnosis service (S1): gap -> fix roadmap, vulnerability remediation plan, re-diagnosis comparison, client bundle.

Everything is read from the recorded analysis and ``cra.readiness``; nothing is measured here.  A check that is not ``pass``
or ``partial`` is a gap (unjudged is never a pass).  WHICH STAGE an item belongs to, and its target date, are service policy
(an ordering judgement), not measurements - the documents say so.  A vulnerability count taken under a recorded coverage gap
(``gaps.of``: offline, unqueried, unresolved version, unsupported file ...) is never presented as "none", and a run with such a
gap is not compared.
AC: BSA-AC-1346, BSA-AC-1347, BSA-AC-1348, BSA-AC-1349.
"""
from __future__ import annotations

import datetime
import html
import json
import os
import re
import tempfile
from collections import Counter
from typing import Any, Dict, List, Optional

from . import consulting_pack, gaps as gapsmod, pipeline
from .util import read_json, safe_name

NO_FIX = "자료 보완 필요"
DISCLAIMER = "본 보고서는 자동 측정값이며 법적 자문이 아니다."
SCHEMA = "bts-sbom-cra-diagnosis/1"
CRA_APPLIES = datetime.date(2027, 12, 11)     # Regulation (EU) 2024/2847: the date conformance.py records for this regime
ART14_FROM = datetime.date(2026, 9, 11)       # Article 14 reporting duty (the date cra.py records)
STAGES = (("immediate", "즉시", 7), ("days30", "30일", 30), ("days90", "90일", 90))   # key, label, days from the report date
# gap -> stage: declarations/configuration first (the Article 14 duty already applies), then what one analysis cycle can
# produce, then what needs research or a second release.  An id that is not listed goes to the last stage.
_GAP_STAGE = {"security_txt_deployed": "immediate", "support_period": "immediate", "reporting_process": "immediate",
              "sbom_machine_readable": "days30", "vex_document": "days30", "triage_disclosure": "days30",
              "eol_ledger_maintained": "days90", "sbom_refresh_history": "days90"}
_SEV = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


# ------------------------------------------------------------------------------------------------ CRA readiness roadmap
def build_roadmap(readiness: Dict[str, Any], conformance: Optional[Dict[str, Any]], weeks: int = 12, *,
                  today: Optional[datetime.date] = None) -> Dict[str, Any]:
    """Place every non-pass readiness check into immediate / days30 / days90."""
    if weeks < 1:
        raise ValueError("weeks must be 1 or more, got %r" % (weeks,))
    today = today or datetime.date.today()
    checks = (readiness or {}).get("checks") or []
    out: Dict[str, Any] = {"immediate": [], "days30": [], "days90": [], "weeks": weeks, "assessed": bool(checks),
                           "start": today.isoformat()}
    due = {key: (today + datetime.timedelta(days=days)).isoformat() for key, _, days in STAGES}
    missing = [str(x.get("element")) for x in (conformance or {}).get("fix_once") or [] if x.get("element")]
    for c in checks:
        status = c.get("status")
        if status == "pass":
            continue
        cid = str(c.get("id") or "")
        stage = "days30" if status == "partial" else _GAP_STAGE.get(cid, "days90")
        fix = str(c.get("fix") or "").strip() or NO_FIX
        if cid == "sbom_machine_readable" and missing and fix != NO_FIX:
            fix = "%s (적합성 매트릭스의 빠진 요소: %s)" % (fix, ", ".join(missing[:5]))
        out[stage].append({"id": cid, "title": str(c.get("title") or ""), "status": "partial" if status == "partial" else "gap",
                           "ref": str(c.get("ref") or "-"), "basis": str(c.get("basis") or "-"), "fix": fix, "due": due[stage]})
    return out


def _cell(v: Any) -> str:
    return " ".join(str(v).split()).replace("|", "\\|")


def _row(*cells: Any) -> str:
    return "| %s |" % " | ".join(_cell(c) for c in cells)


def render_md(roadmap: Dict[str, Any]) -> str:
    """One table: check id, title, stage with target date, CRA reference, measured basis, fix."""
    weeks = int(roadmap.get("weeks") or 12)
    lines = ["# CRA 갭 → 수정 로드맵", "", "작성 기준일: %s · 계획 기간: %d주" % (roadmap.get("start") or "-", weeks), ""]
    if not roadmap.get("assessed"):
        return "\n".join(lines + ["**미판정**: CRA 준비도 점검 결과가 없어 로드맵을 만들지 못했다. 통과를 뜻하지 않는다.", ""])
    lines += ["| 체크 ID | 제목 | 기간(목표일) | CRA 조항 | 측정 근거 | 수정안 |", "|---|---|---|---|---|---|"]
    rows, over = 0, []
    for key, label, days in STAGES:
        for it in roadmap.get(key) or []:
            rows += 1
            lines.append(_row(it["id"], it["title"], "%s (~%s)" % (label, it["due"]), it["ref"], it["basis"], it["fix"]))
        if roadmap.get(key) and days > weeks * 7 + 6:
            over.append(label)
    if not rows:
        lines.append(_row("-", "자동 점검 범위에서 gap·partial 없음", "-", "-", "-", "-"))
    if over:
        lines += ["", "주의: %s 단계의 목표일은 계획 기간 %d주를 넘는다." % (", ".join(over), weeks)]
    lines += ["", "단계 배치와 목표일은 서비스의 우선순위 기준이며 측정값이 아니다.", ""]
    return "\n".join(lines)


# ------------------------------------------------------------------------------------------------ vulnerability remediation
def build_remediation(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Order the recorded upgrade plans: verified non-major upgrades of CRITICAL/HIGH first; unverified or unfixable ones are
    listed for a person, never scheduled as if they were a fix."""
    vulns = rec.get("vulns") or []
    severity = Counter(s if s in _SEV else "UNKNOWN" for s in (str(v.get("severity") or "").upper() for v in vulns))
    rows, covered = [], set()
    for p in rec.get("plans") or []:
        name = str(p.get("component") or "")
        covered.update((name, str(i)) for i in [*(p.get("clears") or []), *(p.get("uncleared") or [])])
        top = str(p.get("max_severity") or "UNKNOWN").upper()
        urgent = top in ("CRITICAL", "HIGH")
        target = str(p.get("safe_version") or "")
        if p.get("status") != "upgrade" or not target:
            stage, note = "review", "해결 버전 없음: 완화 또는 대체를 검토"
        elif (p.get("verification") or {}).get("clean") is not True:
            stage, note = "review", "후보 버전 미검증(남는 권고가 있거나 확인 못 함): 사람이 확인"
        elif p.get("major_bump"):
            stage, note = ("days30" if urgent else "days90"), "major 버전 상향: 호환성 검증 후 적용"
        else:
            stage, note = ("immediate" if urgent else "days30"), "검증된 후보 버전으로 업그레이드"
        if p.get("relationship") == "transitive":
            note += " (전이 의존성)"
        rows.append({"component": name, "current": str(p.get("current_version") or ""), "target": target, "severity": top,
                     "clears": len(p.get("clears") or []), "stage": stage, "note": note})
    order = [key for key, _, _ in STAGES] + ["review"]
    rows.sort(key=lambda r: (order.index(r["stage"]), _SEV.index(r["severity"]) if r["severity"] in _SEV else len(_SEV),
                             -r["clears"], r["component"]))
    unplanned = sum(1 for v in vulns
                    if not any((str(v.get("package")), str(i)) in covered for i in [v.get("id"), *(v.get("aliases") or [])]))
    return {"total": len(vulns), "severity": {s: severity[s] for s in _SEV if severity[s]}, "rows": rows, "unplanned": unplanned}


def render_remediation(rem: Dict[str, Any], measured_at: str, limits: List[str]) -> str:
    label = {key: text for key, text, _ in STAGES}
    label["review"] = "검토 필요"
    by_sev = " · ".join("%s %d" % kv for kv in rem["severity"].items())
    lines = ["# 취약점 조치 계획", "", "분석 시각(SBOM 생성): %s" % (measured_at or "미상"), "",
             "알려진 취약점 %d건%s" % (rem["total"], " (%s)" % by_sev if by_sev else ""), ""]
    if limits:
        lines += ["**측정 한계** (이 범위는 '없음'을 뜻하지 않는다)", ""] + ["- %s" % _cell(x) for x in limits] + [""]
    if rem["rows"]:
        lines += ["| 단계 | 구성요소 | 현재 | 후보 | 최고 심각도 | 해소 건수 | 비고 |", "|---|---|---|---|---|---|---|"]
        lines += [_row(label[r["stage"]], r["component"], r["current"], r["target"] or "-", r["severity"], r["clears"], r["note"])
                  for r in rem["rows"]]
    else:
        lines.append("이 분석 기록에는 업그레이드 계획이 없다.")
    if rem["unplanned"]:
        lines += ["", "조치 계획에 없는 취약점: %d건 (vex.json에서 확인)" % rem["unplanned"]]
    lines += ["", "'검증'은 OSV 재조회에 알려진 권고가 없다는 뜻이며 빌드·동작 호환성을 보장하지 않는다. "
                  "실제 악용 여부(KEV/EUVD)는 판정하지 않았다(미판정).", ""]
    return "\n".join(lines)


# ------------------------------------------------------------------------------------------------ re-diagnosis
def load_diagnosis(path: str) -> Dict[str, Any]:
    """The ``diagnosis.json`` of an earlier bundle (the file, or the bundle folder)."""
    f = os.path.join(path, "diagnosis.json") if os.path.isdir(path) else path
    obj = read_json(f)
    if not isinstance(obj, dict) or obj.get("schema") != SCHEMA:
        raise ValueError("not a diagnosis written by this service: %s" % f)
    return obj


def compare(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    if before.get("project") != after.get("project"):
        raise ValueError("the baseline is of another project: %r, not %r" % (before.get("project"), after.get("project")))
    out: Dict[str, Any] = {"since": before.get("report_date"), "now": after.get("report_date"),
                           "score": [before.get("score_pct"), after.get("score_pct")], "gaps": None, "vulns": None}
    if before.get("assessed") and after.get("assessed"):
        b, a = set(before.get("gaps") or []), set(after.get("gaps") or [])
        out["gaps"] = {"resolved": sorted(b - a), "new": sorted(a - b), "remaining": sorted(a & b)}
    if before.get("vulns_measured") and after.get("vulns_measured"):
        bv, av = {tuple(x) for x in before.get("vulns") or []}, {tuple(x) for x in after.get("vulns") or []}
        out["vulns"] = {"resolved": sorted(bv - av), "new": sorted(av - bv), "remaining": len(av & bv)}
    return out


def render_progress(c: Dict[str, Any]) -> str:
    pct = ["미판정" if x is None else "%s%%" % x for x in c["score"]]
    lines = ["# 재진단 비교", "", "지난 진단 %s → 이번 %s" % (c["since"], c["now"]), "", "- 준비도: %s → %s" % (pct[0], pct[1])]
    g, v = c["gaps"], c["vulns"]
    if g is None:
        lines.append("- 갭: 비교 불가 (한쪽이 미판정)")
    else:
        lines.append("- 갭: 해소 %d · 신규 %d · 유지 %d" % (len(g["resolved"]), len(g["new"]), len(g["remaining"])))
    if v is None:
        lines.append("- 취약점: 비교 불가 (한쪽 측정에 한계가 있어 '해소'를 말할 수 없다)")
    else:
        lines.append("- 취약점: 해소 %d · 신규 %d · 유지 %d" % (len(v["resolved"]), len(v["new"]), v["remaining"]))
    for title, block, fmt in (("갭", g, str), ("취약점", v, lambda x: "%s %s" % tuple(x))):
        for key, word in (("resolved", "해소"), ("new", "신규")):
            items = (block or {}).get(key) or []
            if items:
                lines += ["", "## %s %s" % (word, title), ""] + ["- %s" % _cell(fmt(x)) for x in items[:30]]
                if len(items) > 30:
                    lines.append("- 외 %d건" % (len(items) - 30))
    lines += ["", "'해소'는 이번 측정에서 보고되지 않았다는 뜻이다 (업그레이드·제거·권고 철회 포함).", ""]
    return "\n".join(lines)


# ------------------------------------------------------------------------------------------------ printable HTML
_CSS = ("body{font:13px/1.5 'Malgun Gothic',system-ui,sans-serif;margin:2rem;color:#1a1a1a}h1{font-size:20px}h2{font-size:15px}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;padding:4px 6px;text-align:left;vertical-align:top}"
        "th{background:#eee}blockquote{border-left:3px solid #666;margin:0;padding:.2rem .8rem}"
        "section+section{page-break-before:always;margin-top:3rem}@media print{body{margin:0}section+section{margin-top:0}}")


def to_html(title: str, documents: List[str]) -> str:
    """The bundle's own Markdown (headings, tables, lists, quotes, paragraphs, bold) as one escaped, printable page."""
    def inline(s: str) -> str:
        return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", html.escape(s.replace("\\|", "|")))

    sections = []
    for doc in documents:
        out: List[str] = []
        block = ""
        for line in doc.split("\n") + [""]:
            kind = "table" if line.startswith("|") else "ul" if line.startswith("- ") else ""
            if block and kind != block:
                out.append("</%s>" % block)
            if kind == "table":
                if re.fullmatch(r"\|(\s*:?-{3,}:?\s*\|)+", line):
                    continue
                tag = "td" if block == "table" else "th"
                if block != "table":
                    out.append("<table>")
                cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]
                out.append("<tr>%s</tr>" % "".join("<%s>%s</%s>" % (tag, inline(c), tag) for c in cells))
            elif kind == "ul":
                if block != "ul":
                    out.append("<ul>")
                out.append("<li>%s</li>" % inline(line[2:]))
            elif line.startswith("## "):
                out.append("<h2>%s</h2>" % inline(line[3:]))
            elif line.startswith("# "):
                out.append("<h1>%s</h1>" % inline(line[2:]))
            elif line.startswith("> "):
                out.append("<blockquote>%s</blockquote>" % inline(line[2:]))
            elif line.strip():
                out.append("<p>%s</p>" % inline(line))
            block = kind
        sections.append("<section>%s</section>" % "".join(out))
    return ("<!doctype html>\n<html lang='ko'><head><meta charset='utf-8'><title>%s</title><style>%s</style></head><body>%s</body></html>\n"
            % (html.escape(title), _CSS, "".join(sections)))


# ------------------------------------------------------------------------------------------------ the client bundle
def _cover(client_name: str, manifest: Dict[str, Any], road: Dict[str, Any], rem: Dict[str, Any], files: List[str],
           today: datetime.date, measured_at: str, limits: List[str]) -> str:
    score = (manifest.get("cra_readiness") or {}).get("score") or {}
    measured = ("준비도 %s%% (pass %s · partial %s · gap %s)" % (score.get("pct"), score.get("pass"), score.get("partial"), score.get("gap"))
                if score.get("pct") is not None else "준비도 **미판정** (점검 결과 없음, 통과가 아니다)")
    left = (CRA_APPLIES - today).days
    applies = ("CRA 주요 의무 적용일 %s까지 %d일" % (CRA_APPLIES, left) if left > 0 else "CRA 주요 의무 적용 중 (%s부터)" % CRA_APPLIES)
    applies += " (Article 14 보고 의무는 %s부터 %s)" % (ART14_FROM, "적용 중" if today >= ART14_FROM else "적용 예정")
    lines = ["# EU CRA 준비도 진단 보고서", "",
             "- 고객: %s" % _cell(client_name),
             "- 대상: %s" % _cell(manifest.get("project", "")),
             "- 작성일: %s" % today.isoformat(),
             "- 분석 시각(SBOM 생성): %s" % (measured_at or "미상"),
             "- 측정 결과: %s" % measured,
             "- 알려진 취약점: %d건%s" % (rem["total"], " (측정 한계 있음)" if limits else ""),
             "- 로드맵: 즉시 %d · 30일 %d · 90일 %d" % (len(road["immediate"]), len(road["days30"]), len(road["days90"])),
             "- 적용 일정: %s" % applies]
    lines += ["- 측정 한계: %s" % _cell(x) for x in limits]
    lines += ["", "> " + DISCLAIMER, "", "## 인도물", ""] + ["- %s" % f for f in files]
    lines += ["", "## 확인", "", "고객 확인자: ______________   서명: ______________   날짜: ______________", ""]
    return "\n".join(lines)


def _measured_at(folder: str) -> str:
    """When the analysis produced its SBOM: ``metadata.timestamp`` of the stored document ("" when unknown).  A file time is
    not used: copying a record changes it."""
    doc = read_json(consulting_pack._base(folder) + ".cdx.json")
    meta = doc.get("metadata") if isinstance(doc, dict) else None
    return str((meta or {}).get("timestamp") or "") if isinstance(meta, dict) else ""


def deliver(rec: Dict[str, Any], folder: str, out_dir: str, client_name: str, *, weeks: int = 12,
            today: Optional[datetime.date] = None, triage: Optional[Dict[str, Any]] = None,
            baseline: Optional[str] = None) -> Dict[str, Any]:
    """consulting pack + roadmap + remediation plan + (re-diagnosis) + cover for an analysed project record."""
    if weeks < 1:
        raise ValueError("weeks must be 1 or more, got %r" % (weeks,))
    before = load_diagnosis(baseline) if baseline else None
    if before is not None and before.get("project") != rec.get("name", ""):       # refuse before anything is written
        raise ValueError("the baseline is of another project: %r, not %r" % (before.get("project"), rec.get("name", "")))
    at = datetime.datetime(today.year, today.month, today.day, tzinfo=datetime.timezone.utc) if today else None
    today = today or datetime.date.today()
    manifest = consulting_pack.build_pack(rec, folder, out_dir, today=at, triage=triage)
    road = build_roadmap(manifest.get("cra_readiness") or {}, manifest.get("conformance"), weeks, today=today)
    rem = build_remediation(rec)
    measured_at = _measured_at(folder)
    found = gapsmod.of(rec)
    limits = [g["detail"] for g in found]
    diag = {"schema": SCHEMA, "client": client_name, "project": rec.get("name", ""), "report_date": today.isoformat(),
            "measured_at": measured_at, "score_pct": ((manifest.get("cra_readiness") or {}).get("score") or {}).get("pct"),
            "assessed": road["assessed"], "gaps": sorted(i["id"] for key, _, _ in STAGES for i in road[key]),
            "vulns_measured": not found,
            "vulns": sorted({(str(v.get("package")), str(v.get("id"))) for v in rec.get("vulns") or []})}
    docs = {"roadmap.md": render_md(road), "remediation.md": render_remediation(rem, measured_at, limits)}
    if before is not None:
        docs["progress.md"] = render_progress(compare(before, diag))
    files = [os.path.basename(a) for a in manifest["artifacts"]] + list(docs) + ["diagnosis.json", "report.html", "cover.md"]
    cover = _cover(client_name, manifest, road, rem, files, today, measured_at, limits)
    docs["diagnosis.json"] = json.dumps(diag, ensure_ascii=False, indent=1)
    docs["report.html"] = to_html("EU CRA 준비도 진단 - %s" % client_name,
                                  [cover] + [docs[n] for n in ("roadmap.md", "remediation.md", "progress.md") if n in docs])
    docs["cover.md"] = cover
    for name, text in docs.items():
        path = os.path.join(out_dir, name)
        consulting_pack._write(path, text)
        manifest["artifacts"].append(path)
    manifest.update(roadmap=road, client=client_name)
    return manifest


def client_onboarding(src: str, out_dir: str, client_name: str, *, weeks: int = 12, work_root: Optional[str] = None,
                      evidence_dir: Optional[str] = None, baseline: Optional[str] = None, **run_opts: Any) -> Dict[str, Any]:
    """Scan ``src`` (never modified) and assemble the deliverable bundle into ``out_dir``.

    The analysis record is kept OUTSIDE the client folder (``evidence_dir``, default ``<out_dir>.evidence``) because it
    holds local paths; being per client, its triage decisions are not shared with other clients.  No LLM is called unless
    ``use_llm=True`` is passed: client code does not leave by default.
    """
    if weeks < 1:
        raise ValueError("weeks must be 1 or more, got %r" % (weeks,))
    evidence_dir = evidence_dir or os.path.abspath(out_dir).rstrip("\\/") + ".evidence"
    work_root = work_root or tempfile.mkdtemp(prefix="bts-onboard-")
    run_opts.setdefault("use_llm", False)
    rec = pipeline.run_project(src, work_root=work_root, out_dir=evidence_dir, **run_opts)
    if rec.get("error"):
        raise RuntimeError("analysis failed, no bundle was written: %s" % rec["error"])
    folder = os.path.join(evidence_dir, safe_name(rec["name"]))
    return deliver(rec, folder, out_dir, client_name, weeks=weeks, baseline=baseline)
