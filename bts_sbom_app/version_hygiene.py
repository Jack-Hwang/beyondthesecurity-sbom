"""Version hygiene check (round 41 - the placeholder-version detection Dependency-Track
flags on imported projects, clean-room, a value-shape lens the per-component quality score
does not provide since it counts presence only): components whose version field is empty or
a placeholder shape - SNAPSHOT/BUILD-SNAPSHOT suffixes, the literal latest, a bare star,
0.0.0, or a version ending in .dev - are flagged with the pattern named, while everything
else counts concrete. Real ecosystems legitimately ship such strings (0.0.0 can be a genuine
first release, rolling-release packages pin "latest" on purpose) so the flag is a review
queue for humans, never a verdict, and the report says which pattern each finding matched.
Measured over any record or CycloneDX/SPDX document through the shared cross-format reader.
AC: BSA-AC-1556.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from .format_consistency import components_of

_PLACEHOLDERS: List[tuple] = [
    ("empty", re.compile(r"^$")),
    ("snapshot", re.compile(r"(?i)snapshot$")),
    ("latest", re.compile(r"(?i)^latest$")),
    ("star", re.compile(r"^\*+$")),
    ("zero", re.compile(r"^0(\.0)*$")),
    ("dev_suffix", re.compile(r"\.dev(\d+)?$")),
]


def classify_version(version: str) -> Optional[str]:
    """The matched placeholder pattern name, or None for a concrete version."""
    v = str(version or "").strip()
    for name, pat in _PLACEHOLDERS:
        if pat.search(v):
            return name
    return None


def measure(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Flag placeholder versions across a record or CycloneDX/SPDX document."""
    comps = components_of(doc)
    counts = {"empty": 0, "placeholder": 0, "concrete": 0}
    findings: List[Dict[str, Any]] = []
    for (name, version), c in comps.items():
        pattern = classify_version(version)
        if pattern is None:
            counts["concrete"] += 1
            continue
        counts["empty" if pattern == "empty" else "placeholder"] += 1
        findings.append({"component": name, "version": version or "(empty)",
                         "pattern": pattern})
    findings.sort(key=lambda f: (f["pattern"], f["component"]))
    return {"component_count": len(comps), "counts": counts, "findings": findings,
            "note": "일부 생태계는 정당히 그런 문자열을 쓴다 - 0.0.0은 진짜 첫 릴리스일 수 있고 "
                    "롤링 릴리스는 latest를 의도적으로 고정한다. 플래그는 사람의 검토 대기열이지 "
                    "판정이 아니다. 각 적중은 매칭된 패턴 이름을 함께 보여준다."}


def measure_file(path: str) -> Dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as e:
        return {"status": "access_failure", "reason": "document unreadable: %s" % e}
    res = measure(doc)
    res["status"] = "measured"
    res["file"] = os.path.basename(path)
    return res


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") == "access_failure":
        return "# 버전 위생\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 버전 위생 [O]", ""]
    lines += ["- %s: 컴포넌트 %d개 → concrete %d · placeholder %d · empty %d" % (
        res.get("file", "(document)"), res["component_count"],
        res["counts"]["concrete"], res["counts"]["placeholder"], res["counts"]["empty"])]
    if res["findings"]:
        lines += ["", "| 컴포넌트 | 버전 | 패턴 |", "|---|---|---|"]
        lines += ["| %s | %s | %s |" % (f["component"], f["version"], f["pattern"])
                  for f in res["findings"][:20]]
        if len(res["findings"]) > 20:
            lines.append("- 외 %d건 (version_hygiene.json)" % (len(res["findings"]) - 20))
    else:
        lines.append("- 플레이스홀더 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "version_hygiene.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "version_hygiene.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
