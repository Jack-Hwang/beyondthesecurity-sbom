"""SARIF ingestion (round 46 - the external-producer widening windshock's oh-my-secuaudit
methodology calls for; the existing lane only exports SARIF, this consumes it, clean-room):
a foreign SARIF 2.1.0 log's results are normalised into finding-shaped rows (ruleId, level,
message, file, line) and matched against a record's own data by FILE PATH - a result whose
file appears in a finding's files list is own_match, one whose file belongs to a component
attributes the signal to that component (component_match), and the rest are unmatched new
signals. The external level is kept as-is and shown beside our own severity vocabulary
rather than mapped, because translating another tool's levels into our bands would be
guessing. The ingestion is report-only: it never mutates the record, widens the producer
pool for human review. A log whose version is not 2.1.0 is refused with the version named;
an unreadable file is one clean error; an empty run is zero results stated as data.
AC: BSA-AC-1561.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_SARIF_VERSION = "2.1.0"


def normalise(log: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Finding-shaped rows from a SARIF 2.1.0 log's runs[].results."""
    rows: List[Dict[str, Any]] = []
    for run in log.get("runs") or []:
        tool = ((run.get("tool") or {}).get("driver") or {}).get("name") or "?"
        for r in run.get("results") or []:
            if not isinstance(r, dict):
                continue
            locs = ((r.get("locations") or [{}])[0] or {}).get("physicalLocation") or {}
            uri = ((locs.get("artifactLocation") or {}).get("uri")) or ""
            region = locs.get("region") or {}
            rows.append({"ruleId": str(r.get("ruleId") or ""),
                         "level": str(r.get("level") or "none"),
                         "message": str(((r.get("message") or {}).get("text")) or ""),
                         "file": str(uri or ""), "line": region.get("startLine"),
                         "tool": tool})
    return rows


def load_sarif(path: str) -> Optional[Dict[str, Any]]:
    """Read and version-check a SARIF log; None with a reason shape when refused."""
    try:
        with open(path, encoding="utf-8") as fh:
            log = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(log, dict) or str(log.get("version")) != _SARIF_VERSION:
        return None
    return log


def match(rows: List[Dict[str, Any]], rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Classify each normalised result by file-path overlap with the record's own data."""
    finding_files: Dict[str, str] = {}
    for v in rec.get("vulns") or []:
        for f in (v.get("files") or []):
            finding_files[str(f).replace(os.sep, "/")] = str(v.get("id") or "")
    component_files: Dict[str, str] = {}
    for c in rec.get("components") or []:
        for f in (c.get("files") or []):
            component_files[str(f).replace(os.sep, "/")] = str(c.get("name") or "")
    out: List[Dict[str, Any]] = []
    for r in rows:
        f = r["file"].replace("\\", "/").lstrip("/")
        cls = "unmatched"
        context = ""
        if f in finding_files or any(f.endswith(k) or k.endswith(f) for k in finding_files if k):
            cls = "own_match"
            context = finding_files.get(f, "")
        elif f in component_files or any(f.endswith(k) or k.endswith(f) for k in component_files if k):
            cls = "component_match"
            context = component_files.get(f, "")
        out.append({**r, "cls": cls, "context": context})
    return out


def ingest(sarif_path: str, record_path: Optional[str] = None) -> Dict[str, Any]:
    """Normalise a foreign SARIF log and, with a record, measure the overlap classes."""
    log = load_sarif(sarif_path)
    if log is None:
        return {"status": "refused",
                "reason": "file missing, unreadable, or version is not SARIF %s" % _SARIF_VERSION}
    rows = normalise(log)
    res: Dict[str, Any] = {"status": "measured", "file": os.path.basename(sarif_path),
                           "result_count": len(rows), "rows": rows,
                           "counts": {"own_match": 0, "component_match": 0, "unmatched": len(rows)},
                           "record": None,
                           "note": "외부 스캐너의 level은 우리 밴드로 환산하지 않고 그대로 보여준다 - "
                                   "타 도구의 심각도를 우리 언어로 번역하는 것은 추측이다. 이 수집은 "
                                   "보고 전용이며 기록을 바꾸지 않는다 - 생산자 풀을 넓혀 사람이 검토한다."}
    if record_path:
        try:
            with open(record_path, encoding="utf-8") as fh:
                rec = json.load(fh)
        except (OSError, ValueError) as e:
            res["record_error"] = "record unreadable: %s" % e
            return res
        res["rows"] = match(rows, rec)
        counts = {"own_match": 0, "component_match": 0, "unmatched": 0}
        for r in res["rows"]:
            counts[r["cls"]] += 1
        res["counts"] = counts
        res["record"] = str(rec.get("name") or os.path.basename(record_path))
    return res


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "refused":
        return "# SARIF 수집\n\n- 거부: %s\n" % res["reason"]
    lines = ["# SARIF 수집 [O]", ""]
    lines += ["- %s: 결과 %d건" % (res["file"], res["result_count"])]
    if res.get("record"):
        c = res["counts"]
        lines.append("- 기록 %s 대조 → 자체 일치 %d · 컴포넌트 귀속 %d · 신규 신호 %d" % (
            res["record"], c["own_match"], c["component_match"], c["unmatched"]))
    if res["rows"]:
        lines += ["", "| ruleId | tool | level | 파일 | 분류 | 컨텍스트 |", "|---|---|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s:%s | %s | %s |" % (
            r["ruleId"], r.get("tool", "?"), r["level"], r["file"], r.get("line") or "-",
            r.get("cls", "-"), r.get("context") or "-") for r in res["rows"][:20]]
        if len(res["rows"]) > 20:
            lines.append("- 외 %d건 (sarif_import.json)" % (len(res["rows"]) - 20))
    else:
        lines.append("- 결과 0건 [O] - 빈 실행도 데이터다")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "sarif_import.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "sarif_import.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
