"""SBOM component quality score (round 14): every component in a record is scored on 6
measured fields - name, version, purl, licence, supplier and hash - each worth points, so
the per-component completeness is visible alongside the per-record NTIA conformance the
tool already reports. A component with no purl loses those points but is never given a
fabricated identifier. The score is a measured average across components, stated as a
percentage with the field-level breakdown, and a record with 0 components reports 0
components rather than a fabricated 100% score.
AC: BSA-AC-1526.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

_FIELDS = ("name", "version", "purl", "licence", "supplier", "hashes")
_FIELD_LABELS = {"name": "이름", "version": "버전", "purl": "purl",
                 "licence": "라이선스", "supplier": "공급자", "hashes": "해시"}
_MAX = len(_FIELDS)


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def score(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Per-component SBOM completeness across 6 fields; measured, never guessed."""
    comps = rec.get("components") or []
    if not comps:
        return {"project": rec.get("name", ""), "components": 0,
                "avg_score_pct": 0, "field_coverage": {f: 0 for f in _FIELDS},
                "rows": [], "note": "구성요소 0건 — 채점 대상이 없다."}
    field_hits: Dict[str, int] = {f: 0 for f in _FIELDS}
    rows: List[Dict[str, Any]] = []
    for c in comps:
        present = []
        missing = []
        for f in _FIELDS:
            v = c.get(f)
            if f == "licence" and not v:
                v = c.get("license")                                 # components carry the US spelling
            filled = bool(v) and v not in ("", [], {}, "unknown", "NOASSERTION")
            if filled:
                field_hits[f] += 1
                present.append(f)
            else:
                missing.append(f)
        score = round(100 * len(present) / _MAX)
        rows.append({"name": c.get("name") or "?", "version": c.get("version") or "",
                     "score": score, "present": present, "missing": missing})
    total = len(comps)
    avg = round(100 * sum(r["score"] for r in rows) / total) if total else 0
    field_pct = {f: round(100 * field_hits[f] / total) if total else 0 for f in _FIELDS}
    return {"project": rec.get("name", ""), "components": total,
            "avg_score_pct": avg, "field_coverage_pct": field_pct,
            "field_coverage": field_hits, "rows": rows,
            "note": "점수는 6필드 관측 커버리지의 측정값이다 — NTIA 적합성 판정이 아니다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# SBOM 구성요소 품질 점수 — %s" % res["project"], "",
             "6필드(이름·버전·purl·라이선스·공급자·해시) 관측 커버리지 측정:", ""]
    fc = res.get("field_coverage_pct") or {}
    if fc:
        lines += ["| 필드 | 커버리지 % |", "|---|---|"]
        lines += ["| %s | %d%% |" % (f, fc[f]) for f in fc]
        lines.append("")
    lines += ["- 평균 점수: **%d%%** (%d 구성요소)" % (res["avg_score_pct"], res["components"]),
              "", "| 구성요소 | 점수 | 누락 필드 |", "|---|---|---|"]
    worst = sorted(res.get("rows") or [], key=lambda r: r["score"])[:15]
    lines += ["| %s@%s | %d%% | %s |" % (r["name"], r["version"], r["score"],
                                         ", ".join(r["missing"]) or "—") for r in worst]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "quality_score.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "quality_score.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
