"""Severity consistency check (round 29 - advisory data-quality: NVD/OSV labels are known
to lag their own score updates, clean-room on the existing cvss bands): every finding that
carries a numeric CVSS score has its severity label recomputed from the score through the
existing cvss.label() bands (0 NONE, <4 LOW, <7 MEDIUM, <9 HIGH, >=9 CRITICAL) after the
common commercial spellings are absorbed (MODERATE to MEDIUM and the like). Matches are
counted, mismatches are named with both sides - the label the advisory claims and the band
the score computes - and findings without a numeric score are counted as unscored and never
judged. The check flags data quality only; it never edits findings - the upstream advisory
belongs to whoever published it.
AC: BSA-AC-1544.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .cvss import label as cvss_label

_SPELLINGS = {"LOW": "LOW", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "HIGH": "HIGH",
              "CRITICAL": "CRITICAL", "NONE": "NONE", "": "UNKNOWN"}


def _score_of(v: Dict[str, Any]) -> Optional[float]:
    for k in ("cvss", "cvss_v3", "cvss_v4"):
        raw = v.get(k)
        if raw is None or isinstance(raw, dict):
            continue
        try:
            f = float(raw)
        except (TypeError, ValueError):
            continue
        if 0.0 <= f <= 10.0:
            return f
    return None


def check_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Compare every scored finding's severity label against the score's band."""
    rows: List[Dict[str, Any]] = []
    counts = {"match": 0, "mismatch": 0, "unscored": 0}
    for v in rec.get("vulns") or []:
        if not isinstance(v, dict):
            continue
        raw_label = str(v.get("severity") or "").upper()
        claimed = _SPELLINGS.get(raw_label, raw_label or "UNKNOWN")
        score = _score_of(v)
        if score is None:
            counts["unscored"] += 1
            continue
        band = cvss_label(score)
        if claimed == band:
            counts["match"] += 1
        else:
            counts["mismatch"] += 1
            rows.append({"id": str(v.get("id") or ""), "package": v.get("package"),
                         "claimed": claimed, "score": score, "band": band})
    return {"project": rec.get("name", ""), "checked": counts["match"] + counts["mismatch"],
            "counts": counts, "mismatches": rows,
            "note": "라벨은 상류 어드바이저리가 주장하고 밴드는 점수가 계산한다 - 불일치는 데이터 품질 "
                    "플래그지 수정이 아니다. 이 도구는 발견을 고치지 않고 사람이 상류를 확인한다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 심각도 정합성 [O]", ""]
    lines += ["- %s: 점수 있음 %d건 · 일치 %d · **불일치 %d** · 점수 없음 %d (판정 안 함)" % (
        res["project"] or "(project)", res["checked"], res["counts"]["match"],
        res["counts"]["mismatch"], res["counts"]["unscored"]), ""]
    if res["mismatches"]:
        lines += ["| id | 패키지 | 주장 | 점수 | 밴드 |", "|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %.1f | %s |" % (m["id"], m["package"], m["claimed"],
                                                    m["score"], m["band"])
                  for m in res["mismatches"][:20]]
        if len(res["mismatches"]) > 20:
            lines.append("- 외 %d건 (severity_consistency.json)" % (len(res["mismatches"]) - 20))
    else:
        lines.append("- 불일치 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "severity_consistency.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "severity_consistency.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
