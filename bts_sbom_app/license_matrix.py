"""The licence compatibility matrix (round 13 - FOSSA's pairwise checker, rule-based
offline): every component licence in a record is judged against the PROJECT's own licence
for the chosen distribution (binary / internal / saas) with a measured rule table -
OK (combination permitted), REVIEW (conditions apply, named), CONFLICT (stated
incompatibility), UNKNOWN (licence not in the table - never guessed). Rules are data with
sources (FSF/Apache.org positions), the verdict is rule output not legal advice, and
``saas`` distribution adds the network-copyleft duties the tool's policy engine already
knows. The pairwise matrix over every distinct licence pair in the record is reported
alongside, so the whole licence surface is visible at once.
AC: BSA-AC-1522.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

_PERMISSIVE = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "Zlib",
               "BSL-1.0", "Unlicense", "CC0-1.0", "WTFPL", "Python-2.0"}
_GPL2_ONLY = {"GPL-2.0-only"}
_GPL2_LATER = {"GPL-2.0-or-later"}
_GPL3 = {"GPL-3.0-only", "GPL-3.0-or-later"}
_LGPL = {"LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later",
         "LGPL-3.0-only", "LGPL-3.0-or-later"}
_AGPL = {"AGPL-3.0-only", "AGPL-3.0-or-later"}
_MPL = {"MPL-2.0", "MPL-1.1"}
_EPL = {"EPL-1.0", "EPL-2.0"}
_CDDL = {"CDDL-1.0"}
_SSPL = {"SSPL-1.0"}

_RULE_SOURCES = "FSF licence list · apache.org/GPL-compatibility · GNU licence-compat (positions as data, not advice)"


def _norm(lic: Optional[str]) -> str:
    return str(lic or "").strip()


def _family(lic: str) -> str:
    l = lic.upper()
    if lic in _PERMISSIVE:
        return "permissive"
    if lic in _GPL2_ONLY:
        return "gpl2-only"
    if lic in _GPL2_LATER:
        return "gpl2-or-later"
    if lic in _GPL3:
        return "gpl3"
    if lic in _LGPL:
        return "lgpl"
    if lic in _AGPL:
        return "agpl"
    if lic in _MPL:
        return "mpl"
    if lic in _EPL:
        return "epl"
    if lic in _CDDL:
        return "cddl"
    if lic in _SSPL:
        return "sspl"
    if l in ("", "UNKNOWN", "NOASSERTION"):
        return "unknown"
    if "GPL" in l:
        return "gpl-family-unlisted"
    return "other-known"


def _component_into_project(comp_lic: str, project_lic: str, distribution: str) -> Tuple[str, str]:
    """(verdict, rule) for one component licence combined INTO a project licence."""
    cf, pf = _family(comp_lic), _family(project_lic)
    if cf in ("unknown", "other-known", "gpl-family-unlisted"):
        return "UNKNOWN", "licence not in the rule table - never guessed"
    if cf == "permissive":
        return "OK", "permissive licence may be embedded under any project licence (attribution kept)"
    if cf == "sspl":
        return "CONFLICT", "SSPL is not an OSI open-source licence - excluded by the rule table"
    if distribution == "saas" and cf == "agpl":
        return "OK", "AGPL network duty applies to the SERVICE provider (the operator) - kept as obligation, not a conflict"
    if pf == "gpl2-only":
        if cf in ("gpl2-only", "lgpl"):
            return "OK", "GPLv2-only accepts GPLv2-only and LGPL for that version"
        if cf in ("gpl3", "agpl"):
            return "CONFLICT", "Apache/ GPLv3 code is incompatible with GPLv2-only (patent + termination terms)"
        if cf == "gpl2-or-later":
            return "REVIEW", "or-later may be pinned to v2 - record the effective version"
        if cf in ("mpl", "epl", "cddl"):
            return "REVIEW", "file-level copyleft needs separation verification against GPLv2"
        return "REVIEW", "not in the GPLv2-only acceptance table"
    if pf in ("gpl3",):
        if cf in ("gpl3", "gpl2-or-later", "permissive", "lgpl", "mpl"):
            return "OK", "GPLv3 accepts or-later, permissive, LGPL and MPL-2.0"
        if cf == "gpl2-only":
            return "CONFLICT", "GPLv2-only cannot be upgraded into a GPLv3 project without owner consent"
        if cf in ("agpl",):
            return "REVIEW", "AGPL-3.0 is compatible with GPLv3; network duty shifts to the combined work"
        if cf in ("epl", "cddl"):
            return "REVIEW", "EPL/CDDL combination with GPLv3 needs the secondary-licence route"
        return "REVIEW", "not in the GPLv3 acceptance table"
    if pf in ("agpl",):
        if cf in ("agpl", "gpl3", "permissive"):
            return "OK", "AGPL-3.0 project accepts AGPL/GPLv3 and permissive parts"
        if cf == "gpl2-only":
            return "CONFLICT", "GPLv2-only cannot be combined into AGPL-3.0"
        return "REVIEW", "check the AGPL-3.0 combination section for %s" % cf
    if pf in ("mpl", "epl", "cddl"):
        if cf == "permissive":
            return "OK", "file-level copyleft accepts permissive parts"
        return "REVIEW", "%s project with %s part - verify file-level boundary" % (pf, cf)
    if pf in ("permissive",):
        if cf in ("gpl2-only", "gpl3", "gpl2-or-later", "agpl"):
            return "CONFLICT", "a permissively licensed PROJECT cannot carry strong-copyleft components"
        if cf in ("lgpl", "mpl"):
            return "REVIEW", "weak/file-level copyleft under a permissive project - record the duty"
        return "REVIEW", "permissive project with non-permissive part"
    if pf in ("gpl2-or-later",):
        if cf in ("gpl2-only", "gpl2-or-later", "permissive", "lgpl"):
            return "OK", "GPLv2-or-later project accepts GPLv2-side and permissive parts"
        if cf in ("gpl3", "agpl"):
            return "OK", "or-later may follow the project into GPLv3/AGPL where accepted"
        return "REVIEW", "or-later project with %s part" % cf
    return "REVIEW", "project family %s with %s part - not in the acceptance table" % (pf, cf)


def matrix(rec: Dict[str, Any], distribution: str = "binary") -> Dict[str, Any]:
    """Component→project verdicts for every component, plus the pairwise matrix over distinct licences."""
    from . import licenses as lic_mod
    project_lic = str((rec.get("license") or {}).get("project_license") or "") or "UNKNOWN"
    comps = rec.get("components") or []
    rows: List[Dict[str, Any]] = []
    for c in comps:
        lic = str(c.get("license") or "").strip()
        if not lic:
            rows.append({"component": c.get("name"), "version": c.get("version") or "",
                         "licence": "(none)", "project_licence": project_lic,
                         "verdict": "UNKNOWN", "rule": "no licence recorded on the component"})
            continue
        verdict, rule = _component_into_project(lic, project_lic, distribution)
        rows.append({"component": c.get("name"), "version": c.get("version") or "",
                     "licence": lic, "project_licence": project_lic,
                     "verdict": verdict, "rule": rule})
    distinct = sorted({_norm(c.get("license")) for c in comps if _norm(c.get("license"))})
    pair_rows: List[Dict[str, Any]] = []
    for a in distinct:
        for b in distinct:
            if a == b:
                continue
            v, rule = _component_into_project(a, b, distribution)
            pair_rows.append({"a": a, "b": b, "verdict": v, "rule": rule})
    counts: Dict[str, int] = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return {"project_licence": project_lic, "distribution": distribution,
            "rows": rows, "pairs": pair_rows, "counts": counts,
            "rule_sources": _RULE_SOURCES,
            "note": "규칙 테이블의 판정이지 법적 조언이 아니다. UNKNOWN은 테이블 밖 라이선스다 - 추정으로 채우지 않는다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 라이선스 호환성 행렬 — 프로젝트 %s (%s 배포)" % (res["project_licence"] or "미기록", res["distribution"]), "",
             "규칙 출처: %s" % res["rule_sources"], ""]
    lines += ["| 구성요소 | 라이선스 | 판정 | 규칙 |", "|---|---|---|---|"]
    lines += ["| %s@%s | %s | **%s** | %s |" % (r["component"], r["version"], r["licence"],
                                                r["verdict"], str(r["rule"])[:90]) for r in res["rows"][:25]]
    if len(res["rows"]) > 25:
        lines.append("- 외 %d건 (license_matrix.json)" % (len(res["rows"]) - 25))
    lines += ["", "판정 분포: " + ", ".join("%s %d" % (k, v) for k, v in sorted(res["counts"].items())),
              "", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "license_matrix.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "license_matrix.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
