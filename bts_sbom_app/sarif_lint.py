"""SARIF structural lint (round 72 - GitHub Code Scanning's ingest pre-validation
convergence, clean-room, REPORT-ONLY and distinct from AC-1561's sarif-import which
ingests and classifies): a SARIF log is checked for the structural hygiene GitHub's
ingestion rejects - the most common real rejection is a result's ruleId naming a rule
that is not defined in tool.driver.rules, followed by a level outside note/warning/
error/none - plus a version other than 2.1.0 (reported as a finding here where AC-1561
refuses with an error exit), a log with no runs, a run whose tool.driver.name is missing,
duplicate rule ids inside driver.rules, a result without ruleId, a result without a
physicalLocation artifactLocation uri (GitHub needs one to display the alert), and
duplicate partialFingerprints values inside a run (a dedup-key collision). Every finding
carries its rule id, the run index and trimmed detail; a file that is missing, unreadable
or not a JSON object is one clean unmeasured error, not a clean bill. The lint validates
STRUCTURE only - it says nothing about the correctness of the findings themselves and
uploads stay the operator's action.
AC: BSA-AC-1591.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_VALID_LEVELS = {"note", "warning", "error", "none"}

_RULES = [
    ("SL-VERSION", "version is not 2.1.0"),
    ("SL-NO-RUNS", "no runs array / empty log"),
    ("SL-NO-DRIVER", "run without tool.driver.name"),
    ("SL-DUP-RULE", "duplicate rule ids in driver.rules"),
    ("SL-UNDEFINED-RULE", "result ruleId not defined in driver.rules"),
    ("SL-BAD-LEVEL", "level outside note/warning/error/none"),
    ("SL-NO-RULEID", "result without ruleId"),
    ("SL-NO-LOCATION", "result without artifactLocation uri"),
    ("SL-DUP-FINGERPRINT", "duplicate partialFingerprints value in a run"),
]


def lint(path: str) -> Dict[str, Any]:
    """Structural lint of a SARIF 2.1.0 log (report-only)."""
    if not os.path.isfile(path):
        return {"status": "not_present", "reason": "SARIF log %r does not exist" % path}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"status": "unmeasured", "reason": "SARIF log unreadable or not JSON"}
    if not isinstance(data, dict):
        return {"status": "unmeasured", "reason": "SARIF log is not a JSON object"}
    findings: List[Dict[str, Any]] = []

    def _add(rule: str, run_no: int, detail: str) -> None:
        findings.append({"rule": rule, "run": run_no, "detail": detail[:90]})

    version = str(data.get("version") or "")
    if version != "2.1.0":
        _add("SL-VERSION", 0, "version %r (expected 2.1.0)" % (version or "absent"))
    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        _add("SL-NO-RUNS", 0, "runs absent or empty")
        runs = []
    for rn, run in enumerate(runs, 1):
        if not isinstance(run, dict):
            _add("SL-NO-DRIVER", rn, "run is not an object")
            continue
        tool = run.get("tool") or {}
        driver = tool.get("driver") or {} if isinstance(tool, dict) else {}
        name = str((driver or {}).get("name") or "")
        if not name:
            _add("SL-NO-DRIVER", rn, "tool.driver.name missing")
        rule_ids: List[str] = []
        for r in (driver or {}).get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                rule_ids.append(str(r["id"]))
        seen: set = set()
        dups: set = set()
        for rid in rule_ids:
            if rid in seen:
                dups.add(rid)
            seen.add(rid)
        for rid in sorted(dups):
            _add("SL-DUP-RULE", rn, "rule id %r declared more than once" % rid)
        defined = set(rule_ids)
        fp_seen: set = set()
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rid = res.get("ruleId")
            if not rid:
                _add("SL-NO-RULEID", rn, "result without ruleId (ruleIndex=%s)"
                     % res.get("ruleIndex", "?"))
            elif str(rid) not in defined:
                # an empty or absent rules array is the classic missing-definitions rejection:
                # every ruleId is then undefined, which is exactly what GitHub rejects
                _add("SL-UNDEFINED-RULE", rn, "ruleId %r not in driver.rules" % rid)
            level = res.get("level")
            if level is not None and str(level) not in _VALID_LEVELS:
                _add("SL-BAD-LEVEL", rn, "level %r" % level)
            loc = (((res.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri"))
            if not loc:
                _add("SL-NO-LOCATION", rn, "result %r has no artifactLocation uri"
                     % (rid or res.get("ruleIndex", "?")))
            fps = res.get("partialFingerprints") or {}
            for v in (fps or {}).values():
                if v in fp_seen:
                    _add("SL-DUP-FINGERPRINT", rn, "fingerprint %r collides" % str(v)[:40])
                fp_seen.add(v)
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["rule"]] = counts.get(f["rule"], 0) + 1
    return {"status": "measured", "file": os.path.basename(path), "version": version,
            "runs": len(runs), "finding_count": len(findings), "findings": findings,
            "counts": counts,
            "note": "이 랜트는 구조 위생 검증이지 결과의 옳고 그름에 대한 판정이 아니다 - "
                    "업로드도 운영자의 행동이다. AC-1561(sarif-import)이 버전 불일치를 에러 종료로 "
                    "거부하고 행을 수용·분류하는 것과 달리 이 랜트는 report-only로 구조를 점검한다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# SARIF 구조 랜트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# SARIF 구조 랜트\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# SARIF 구조 랜트 [O]", ""]
    lines += ["- %s: 버전 %s · run %d개 → 발견 %d건" % (
        res["file"], res["version"] or "-", res["runs"], res["finding_count"])]
    if res["findings"]:
        lines += ["", "| 룰 | run | 상세 |", "|---|---|---|"]
        lines += ["| %s | %d | %s |" % (f["rule"], f["run"], f["detail"])
                  for f in res["findings"][:20]]
        if len(res["findings"]) > 20:
            lines.append("- 외 %d건" % (len(res["findings"]) - 20))
    else:
        lines.append("- 발견 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "sarif_lint.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "sarif_lint.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
