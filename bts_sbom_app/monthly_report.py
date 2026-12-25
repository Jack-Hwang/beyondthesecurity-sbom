"""The monthly monitoring report (S3): the fixed-format deliverable of a supply-chain
monitoring subscription. One analysed project + its kept previous analysis (``.prev.json``
that the pipeline persists) become a 6-section report - totals vs previous, new/resolved
advisories from the diff, the policy gates, the top-10 risks, licence distribution changes,
and next-month advice. Every number is measured; no previous analysis means the report says
it is the first one instead of inventing a comparison, and no change means it says so.
``run_subscription`` walks N projects into ``월간/month_<YYYY-MM>/<project>/`` with an index.
AC: BSA-AC-1434.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional

from . import changes, govgate
from .util import read_json

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
_BASE_FORMAT = """# 월간 공급망 모니터링 리포트 — {project} ({month})

작성: {now} · 도구: bts-sbom (측정값만 기재, 변화 없으면 "변화 없음" 명시)
"""


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _base(folder: str) -> str:
    return os.path.join(folder, os.path.basename(os.path.normpath(folder))) if folder else ""


def _licence_hist(rec: Dict[str, Any]) -> Dict[str, int]:
    from . import licenses
    hist: Dict[str, int] = {}
    for c in rec.get("components") or []:
        cat = str(c.get("license_category") or (licenses.category(c["license"]) if c.get("license") else "unknown"))
        hist[cat] = hist.get(cat, 0) + 1
    return hist


def _top_risks(rec: Dict[str, Any], top: int = 10) -> List[Dict[str, Any]]:
    vs = sorted(rec.get("vulns") or [],
                key=lambda v: (_SEV_RANK.get(str(v.get("severity") or "UNKNOWN").upper(), 9), str(v.get("id") or "")))
    return [{"id": v.get("id"), "package": v.get("package"), "severity": v.get("severity"),
             "fixed_version": v.get("fixed_version") or "", "unfixed": not v.get("fixed_version")} for v in vs[:top]]


def _advice(rec: Dict[str, Any], d: Dict[str, Any]) -> List[str]:
    """Deterministic next-month advice from the measured findings; nothing invented."""
    out: List[str] = []
    unfixed_hi = [v for v in rec.get("vulns") or []
                  if not v.get("fixed_version") and str(v.get("severity") or "").upper() in ("CRITICAL", "HIGH")]
    if unfixed_hi:
        out.append("수정 버전 미확보 CRITICAL/HIGH %d건 — 상류 릴리스 확인 후 업그레이드 계획 수립" % len(unfixed_hi))
    new_v = (d.get("vulnerabilities") or {}).get("new") or []
    removed = (d.get("components") or {}).get("removed") or []
    changed = (d.get("components") or {}).get("changed") or []
    if new_v:
        out.append("신규 취약점 %d건 — 트리아지 처분(조치·위험수용·해당없음)을 이번 달 안에 기록" % len(new_v))
    if removed:
        out.append("제거된 구성요소 %d건 — 구성요소 목록·SBOM 재발행으로 반영 확인" % len(removed))
    if changed:
        out.append("버전 변경 %d건 — 업그레이드 건의 재스캔 결과를 다음 달 리포트와 대조" % len(changed))
    if not out:
        out.append("측정된 변화 없음 — 현행 구독 주기 유지")
    return out


def monthly_report(project: str, evidence: str, out_dir: str, month: Optional[str] = None,
                   *, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """Build the fixed 6-section monthly report for one analysed project."""
    from .cli import project_records
    now = now or datetime.datetime.now().astimezone()
    month = month or now.strftime("%Y-%m")
    hit = project_records(evidence).get(project)
    if hit is None:
        raise ValueError("project %r not found in %s" % (project, evidence))
    folder, rec = hit
    prev = read_json(_base(folder) + ".prev.json") if folder else None
    first = not isinstance(prev, dict)
    d = {} if first else changes.diff(prev, rec)

    lines = [_BASE_FORMAT.format(project=project, month=month, now=now.isoformat(timespec="seconds")), ""]
    comps, vulns = rec.get("components") or [], rec.get("vulns") or []
    lines.append("## 1. 구성요소·취약점 총계")
    if first:
        lines.append("- 이번 달이 첫 리포트다(보관된 이전 분석 없음) — 비교 절은 존재하지 않는다.")
        lines.append("- 구성요소 **%d개** · 알려진 취약점 **%d건**" % (len(comps), len(vulns)))
    else:
        lines.append("- 구성요소 **%d개** (전월 %d개, %+d) · 취약점 **%d건** (전월 %d건, %+d)" % (
            len(comps), len(prev.get("components") or []), len(comps) - len(prev.get("components") or []),
            len(vulns), len(prev.get("vulns") or []), len(vulns) - len(prev.get("vulns") or [])))
    lines.append("")

    lines.append("## 2. 신규·해소 취약점")
    if first:
        lines.append("- 첫 리포트 — 전월 대비 없음.")
        new_v, res_v = [], []
    else:
        new_v = (d.get("vulnerabilities") or {}).get("new") or []
        res_v = (d.get("vulnerabilities") or {}).get("resolved") or []
        if new_v:
            lines += ["- 신규 **%d건**:" % len(new_v)] + ["  - %s (%s %s, %s)" % (v.get("id"), v.get("ecosystem"), v.get("package"), v.get("severity")) for v in new_v[:10]] + (["  - 외 %d건" % (len(new_v) - 10)] if len(new_v) > 10 else [])
        if res_v:
            lines += ["- 해소 **%d건**:" % len(res_v)] + ["  - %s (%s %s)" % (v.get("id"), v.get("ecosystem"), v.get("package")) for v in res_v[:10]] + (["  - 외 %d건" % (len(res_v) - 10)] if len(res_v) > 10 else [])
        if not new_v and not res_v:
            lines.append("- 변화 없음 (신규 0 · 해소 0)")
    lines.append("")

    lines.append("## 3. 정책 게이트")
    g = govgate.evaluate()
    lines.append("- 결과: pass %d / fail %d" % (sum(1 for x in g.get("gates", []) if x.get("ok")), sum(1 for x in g.get("gates", []) if not x.get("ok"))))
    for x in g.get("gates", []):
        lines.append("  - %s: %s" % (x.get("name"), "OK" if x.get("ok") else "FAIL — %s" % x.get("detail", "")))
    lines.append("")

    lines.append("## 4. 공급망 위험 상위 10")
    risks = _top_risks(rec)
    if risks:
        lines += ["| 순위 | 취약점 | 패키지 | 심각도 | 수정 버전 |", "|---|---|---|---|---|"]
        lines += ["| %d | %s | %s | %s | %s |" % (i + 1, r["id"], r["package"], r["severity"], r["fixed_version"] or "(미확보)") for i, r in enumerate(risks)]
    else:
        lines.append("- 측정된 취약점 없음")
    lines.append("")

    lines.append("## 5. 라이선스 분포 변화")
    cur_hist = _licence_hist(rec)
    if first:
        lines += ["- 첫 리포트 — 현재 분포: " + ", ".join("%s %d" % (k, v) for k, v in sorted(cur_hist.items()))]
    else:
        prev_hist = _licence_hist(prev)
        keys = sorted(set(cur_hist) | set(prev_hist))
        rows = [(k, prev_hist.get(k, 0), cur_hist.get(k, 0)) for k in keys if prev_hist.get(k, 0) != cur_hist.get(k, 0)]
        if rows:
            lines += ["| 범주 | 전월 | 금월 |", "|---|---|---|"] + ["| %s | %d | %d |" % r for r in rows]
        else:
            lines.append("- 변화 없음")
    lines.append("")

    lines.append("## 6. 다음 달 권고")
    lines += ["- " + a for a in (_advice(rec, d) if not first else ["다음 달부터 전월 대비 절이 활성화된다 — 이번 산출을 기준선으로 보관"])]
    lines += ["", "---", "모든 수치는 이 도구의 측정값이다. 미기재 항목은 자료 부재이며 통과가 아니다."]
    report = "\n".join(lines) + "\n"

    os.makedirs(out_dir, exist_ok=True)
    p_md = os.path.join(out_dir, "monthly_report.md")
    _write(p_md, report)
    data = {"project": project, "month": month, "first": first,
            "components": len(comps), "vulns": len(vulns),
            "new_vulns": len(new_v), "resolved_vulns": len(res_v),
            "risk_top": risks, "licence_history": cur_hist}
    p_js = os.path.join(out_dir, "monthly_report.json")
    _write(p_js, json.dumps(data, ensure_ascii=False, indent=1))
    return {"project": project, "month": month, "first": first, "out": out_dir,
            "artifacts": [p_md, p_js], "components": len(comps), "vulns": len(vulns)}


def run_subscription(projects: Optional[List[str]], evidence: str, out_root: str,
                     month: Optional[str] = None) -> Dict[str, Any]:
    """Walk the named projects (default: every analysed one) into ``월간/month_<MM>/<project>/`` and write the index."""
    from .cli import project_records
    now = datetime.datetime.now().astimezone()
    month = month or now.strftime("%Y-%m")
    all_recs = project_records(evidence)
    names = sorted(projects) if projects else sorted(all_recs)
    missing = [n for n in names if n not in all_recs]
    done: List[Dict[str, Any]] = []
    for n in names:
        if n not in all_recs:
            continue
        out = os.path.join(out_root, "월간", "month_%s" % month, n)
        done.append(monthly_report(n, evidence, out, month, now=now))
    idx = ["# 구독 인덱스 — %s (%d 프로젝트)" % (month, len(done)), "",
           "| 프로젝트 | 구성요소 | 취약점 | 신규 | 해소 | 첫 리포트 |", "|---|---|---|---|---|---|"]
    idx += ["| %s | %d | %d | %s | %s | %s |" % (r["project"], r["components"], r["vulns"],
             "" if r["first"] else r["new_vulns"], "" if r["first"] else r["resolved_vulns"],
             "예" if r["first"] else "아니오") for r in sorted(done, key=lambda x: (-x["vulns"], x["project"]))]
    if missing:
        idx += ["", "미발견(리포트 미생성): " + ", ".join(missing)]
    p = os.path.join(out_root, "월간", "index_%s.md" % month)
    _write(p, "\n".join(idx) + "\n")
    return {"month": month, "reports": done, "missing": missing, "index": p, "out_root": out_root}
