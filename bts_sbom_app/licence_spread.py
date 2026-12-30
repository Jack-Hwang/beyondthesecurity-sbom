"""Licence spread across records (round 39 - the consistency audit Black Duck and Mend
run over multi-project portfolios, clean-room): every analysed record under an evidence
tree contributes its components' licences; components sharing the same name and version
across projects are grouped and the distinct licence values compared. A component whose
records agree is consistent; one carrying 2 or more distinct licence values is drifted
with every value and its projects named - either the scanner resolved differently or a
supplier document diverged, and the report names the split without deciding which side is
right. UNKNOWN, NOASSERTION and absent licences are counted unknown and excluded from the
drift comparison - they are missing data, never a licence value. The rollup names the most
split component. This is a metadata-quality lens on our own records; it does not judge
which licence legally applies.
AC: BSA-AC-1554.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

_UNKNOWN = {"", "UNKNOWN", "NOASSERTION"}


def _licence_of(c: Dict[str, Any]) -> str:
    lic = c.get("license") or c.get("licence")
    if isinstance(lic, dict):
        lic = lic.get("id") or lic.get("name") or ""
    lic = str(lic or "").strip().upper()
    return "" if lic in _UNKNOWN else lic


def collect(root: str) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    """{(name, version): [{project, licence, file}]} across every record in the tree."""
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    if not os.path.isdir(root):
        return groups
    for dp, _dns, fns in os.walk(root):
        if os.path.basename(dp) in ("cache", "e2e_demo"):
            continue
        for fn in sorted(fns):
            if not fn.endswith(".json") or fn.endswith((".cdx.json", ".spdx.json", ".vex.json", ".prev.json")):
                continue
            path = os.path.join(dp, fn)
            try:
                with open(path, encoding="utf-8") as fh:
                    d = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(d, dict) or "components" not in d:
                continue
            project = str(d.get("name") or os.path.basename(fn).replace(".json", ""))
            for c in d.get("components") or []:
                if not isinstance(c, dict) or not c.get("name"):
                    continue
                key = (str(c["name"]), str(c.get("version") or ""))
                groups.setdefault(key, []).append({"project": project, "licence": _licence_of(c),
                                                   "file": fn})
    return groups


def analyse(root: str) -> Dict[str, Any]:
    """Compare licence values per (name, version) group; name drifts and unknowns."""
    groups = collect(root)
    consistent = 0
    unknown = 0
    drifted: List[Dict[str, Any]] = []
    for (name, version), obs in sorted(groups.items()):
        values = {o["licence"] for o in obs if o["licence"]}
        if not values:
            unknown += 1
            continue
        if len(values) == 1:
            consistent += 1
            continue
        by_lic: Dict[str, List[str]] = {}
        for o in obs:
            if o["licence"]:
                by_lic.setdefault(o["licence"], []).append(o["project"])
        drifted.append({"component": name, "version": version,
                        "licences": {k: sorted(set(v)) for k, v in sorted(by_lic.items())}})
    drifted.sort(key=lambda d: (-len(d["licences"]), d["component"]))
    most_split = max((len(d["licences"]) for d in drifted), default=0)
    return {"root": root, "records_scanned": len({o["file"] for obs in groups.values() for o in obs}),
            "component_groups": len(groups), "consistent": consistent,
            "unknown_licence": unknown, "drifted_count": len(drifted),
            "drifted": drifted, "most_split_licence_count": most_split,
            "note": "드리프트는 메타데이터 품질 플래그다 - 어느 쪽 라이선스가 옳은지 이 도구는 판단하지 "
                    "않고 나열만 한다. UNKNOWN·NOASSERTION·부재는 라이선스 값이 아니라 결측이며 비교에서 "
                    "제외하고 별도 집계한다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 라이선스 확산 [O]", ""]
    lines += ["- 기록 %d개 · (이름,버전) 그룹 %d개 → 일치 %d · **드리프트 %d** · 결측 %d" % (
        res["records_scanned"], res["component_groups"], res["consistent"],
        res["drifted_count"], res["unknown_licence"])]
    if res["drifted"]:
        lines.append("- 최다 분기: 라이선스 %d개" % res["most_split_licence_count"])
        lines += ["", "| 컴포넌트 | 버전 | 라이선스 → 프로젝트 |", "|---|---|---|"]
        for d in res["drifted"][:20]:
            cells = "; ".join("%s → %s" % (lic, ", ".join(projs))
                              for lic, projs in d["licences"].items())
            lines.append("| %s | %s | %s |" % (d["component"], d["version"], cells))
        if len(res["drifted"]) > 20:
            lines.append("- 외 %d건 (licence_spread.json)" % (len(res["drifted"]) - 20))
    else:
        lines.append("- 드리프트 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "licence_spread.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "licence_spread.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
