#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""SBOM lifecycle playbook loop driver (ops tool, not product code).

One invocation appends ONE iteration row for ONE scenario, reading the MEASURED numbers from the
evidence record of that iteration (never guessed), accumulating them in evidence/sbom_playbook.json,
and deterministically re-rendering docs/SBOM_LIFECYCLE_PLAYBOOK.md.

    python usertest/sbom_playbook_loop.py --scenario A --iteration 3 --project java-sec-code \
        --sector finance --note "..." [--prescription P-07:...] [--prescription P-08:...]

The lifecycle each iteration wraps (run with the bts-sbom-app CLI before invoking the driver):
scan -> detect (components/vulns/licenses) -> sector+conformance report -> patch plan -> HITL
approval -> isolated apply -> rescan -> no_fix redesign -> re-score. The playbook accumulates what
each loop learned so the NEXT iteration starts from the prescriptions, not from zero.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bts_sbom_app import cli  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLAYBOOK_JSON = os.path.join(ROOT, "evidence", "sbom_playbook.json")
PLAYBOOK_MD = os.path.join(ROOT, "docs", "SBOM_LIFECYCLE_PLAYBOOK.md")

SCENARIOS = {
    "A": {"title": "금융 Java (application + Maven OSS)", "sector": "finance"},
    "B": {"title": "자동차 임베디드 C/C++ (kernel-like, 빌드·CI 툴체인 포함)", "sector": "automotive"},
}


def load_playbook() -> dict:
    if os.path.exists(PLAYBOOK_JSON):
        with open(PLAYBOOK_JSON, encoding="utf-8") as f:
            return json.load(f)
    return {"scenarios": {}, "prescriptions": []}


def iter_row(scenario: str, iteration: int, project: str, sector: str, note: str, prescriptions: list,
             patch_status: str = "", patch_digest: str = "") -> dict:
    projs = cli.load_projects(os.path.join(ROOT, "evidence"))
    rec = projs.get(project)
    if rec is None:
        raise SystemExit("evidence record %r not found - run the scan first" % project)
    comps = rec.get("components") or []
    vulns = rec.get("vulns") or []
    sev = {}
    for v in vulns:
        sev[str(v.get("severity"))] = sev.get(str(v.get("severity")), 0) + 1
    lic = rec.get("license") or {}
    st = lic.get("stats") or {}
    sec = (rec.get("sectors") or {}).get(sector) or {}
    patch = rec.get("patch") or {}
    # the record may be a LATER rescan of the same project - the iteration's own patch outcome is
    # recorded explicitly by the caller (what the patch lane actually did), never re-guessed here
    return {
        "iteration": iteration,
        "project": project,
        "sector_verdict": sec.get("verdict"),
        "sector_summary": sec.get("summary") or {},
        "components": len(comps),
        "vulns": len(vulns),
        "severity": sev,
        "license_resolved": st.get("resolved"),
        "license_total": st.get("total"),
        "unmapped_raw_kinds": len(st.get("unmapped_raw") or {}),
        "patch_status": patch_status or patch.get("status"),
        "patch_digest": patch_digest or patch.get("digest"),
        "note": note,
        "prescriptions": prescriptions,
    }


def render(playbook: dict) -> str:
    out = ["# SBOM 공급망 대응 플레이북 (진화형)", "",
           "- 두 시나리오(금융 Java / 자동차 임베디드 C·C++)를 **루프로 반복 수행**하며, 각 이터레이션의 실측 수치와",
           "  그 루프가 배운 처방(prescription)을 이 문서에 누적한다. 모든 수치는 증거 레코드의 실측값 — 추정 금지.",
           "- 데이터 원본: `evidence/sbom_playbook.json` · 렌더러: `usertest/sbom_playbook_loop.py`",
           ""]
    out.append("## 처방 카탈로그 (루프가 누적한 것)")
    out.append("")
    out.append("| ID | 발견 | 처방 | 적용 | 효과(실측) |")
    out.append("|---|---|---|---|---|")
    for p in playbook.get("prescriptions", []):
        out.append("| %s | %s | %s | %s | %s |" % (p["id"], p.get("found", ""), p["action"], p.get("applied", "-"), p.get("effect", "-")))
    out.append("")
    for key in sorted(playbook.get("scenarios", {})):
        sc = playbook["scenarios"][key]
        out.append("## 시나리오 %s — %s" % (key, sc["title"]))
        out.append("")
        out.append("| Iter | 날짜 | 프로젝트 | 컴포넌트 | 취약점 | 심각도 | 라이선스 | 섹터 | 패치 | 비고 |")
        out.append("|---|---|---|---|---|---|---|---|---|---|")
        for r in sc["iterations"]:
            sev = "·".join("%s %d" % (k, v) for k, v in (r.get("severity") or {}).items()) or "-"
            out.append("| %d | %s | %s | %d | %d | %s | %s/%s | %s | %s | %s |" % (
                r["iteration"], r.get("date", ""), r["project"], r["components"], r["vulns"], sev,
                r.get("license_resolved"), r.get("license_total"),
                r.get("sector_verdict") or "-",
                ("%s(%s)" % (r.get("patch_status"), r.get("patch_digest"))) if r.get("patch_status") else "-",
                r.get("note", "")))
        out.append("")
        for r in sc["iterations"]:
            if r.get("detail"):
                out.append("**Iter %d 상세** — %s" % (r["iteration"], r["detail"]))
                out.append("")
    return "\n".join(out).rstrip() + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    ap.add_argument("--iteration", type=int, required=True)
    ap.add_argument("--project", required=True, help="evidence record name this iteration measured")
    ap.add_argument("--sector", default=None, choices=["finance", "automotive", "defense", "medical", "maritime", "cra", "robot"])
    ap.add_argument("--date", default=__import__("datetime").date.today().isoformat())
    ap.add_argument("--note", default="", help="one-line summary of what this iteration changed")
    ap.add_argument("--detail", default="", help="longer honest detail paragraph (plain text)")
    ap.add_argument("--prescription", action="append", default=[],
                    help="ID:found:action:applied:effect — a lesson this loop learned (repeatable)")
    ap.add_argument("--patch-status", default="", help="what THIS iteration's patch lane actually did (e.g. applied/not_requested/manual_pins)")
    ap.add_argument("--patch-digest", default="", help="the approval digest shown and typed for this iteration's patch, if any")
    a = ap.parse_args()

    pb = load_playbook()
    sc = pb["scenarios"].setdefault(a.scenario, {"title": SCENARIOS[a.scenario]["title"], "iterations": []})
    sector = a.sector or SCENARIOS[a.scenario]["sector"]
    row = iter_row(a.scenario, a.iteration, a.project, sector, a.note, a.prescription,
                   patch_status=a.patch_status, patch_digest=a.patch_digest)
    row["date"] = a.date
    if a.detail:
        row["detail"] = a.detail
    sc["iterations"] = [r for r in sc["iterations"] if r["iteration"] != a.iteration] + [row]
    sc["iterations"].sort(key=lambda r: r["iteration"])

    for spec in a.prescription:
        parts = spec.split(":", 4)
        if len(parts) == 5:
            pid, found, action, applied, effect = parts
            pb["prescriptions"] = [p for p in pb["prescriptions"] if p["id"] != pid]
            pb["prescriptions"].append({"id": pid, "found": found, "action": action, "applied": applied, "effect": effect})
    pb["prescriptions"].sort(key=lambda p: p["id"])

    with open(PLAYBOOK_JSON, "w", encoding="utf-8", newline="\n") as f:
        json.dump(pb, f, ensure_ascii=False, indent=1)
    with open(PLAYBOOK_MD, "w", encoding="utf-8", newline="\n") as f:
        f.write(render(pb))
    print("playbook updated: %s iter %d (%s) -> %d prescription(s)" % (
        a.scenario, a.iteration, a.project, len(pb["prescriptions"])))


if __name__ == "__main__":
    main()
