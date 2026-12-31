"""OpenChain attribution report (round 62 - the artifact set OpenChain 3.4.1 requires the
program to create and deliver, clean-room, generated from this tool's own analysed records):
a record's components are grouped by licence family (via the existing licence-family table)
and an attribution NOTICE document is rendered - per family, every component with name,
version and licence; copyleft-family components additionally name the source/written-offer
obligation their family carries; copyright and homepage lines are shown ONLY when the record
actually carries them and omitted with a counted absence when not, because fabricating an
attribution line for a component whose copyright the record does not know would be exactly
the fabrication this tool refuses. The report states it is generated from the record's
metadata - it does not verify the licences against the actual source trees and legal review
stays with the operator. Unknown/absent licences are counted unlicensed-data and never
filled with a guess.
AC: BSA-AC-1580.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from .license_matrix import _family

_COPLYLEFT = {"gpl2-only", "gpl2-or-later", "gpl3", "agpl", "lgpl", "mpl", "epl", "cddl"}


def _licence_of(c: Dict[str, Any]) -> str:
    lic = c.get("license") or c.get("licence")
    if isinstance(lic, dict):
        lic = lic.get("id") or lic.get("name") or ""
    lic = str(lic or "").strip()
    return "" if lic.upper() in ("UNKNOWN", "NOASSERTION") else lic


def build(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Group a record's components by licence family and build the attribution NOTICE data."""
    families: Dict[str, List[Dict[str, Any]]] = {}
    unlicensed = 0
    components = 0
    for c in rec.get("components") or []:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        components += 1
        lic = _licence_of(c)
        if not lic:
            unlicensed += 1
            continue
        fam = _family(lic)
        families.setdefault(fam, []).append({
            "name": str(c["name"]), "version": str(c.get("version") or ""),
            "licence": lic,
            "copyright": str(c.get("copyright") or ""),
            "homepage": str(c.get("homepage") or ""),
        })
    copyleft_components = [c for fam, members in families.items() if fam in _COPLYLEFT
                           for c in members]
    return {"project": rec.get("name", ""), "component_count": components,
            "family_count": len(families),
            "families": {fam: sorted(members, key=lambda m: m["name"])
                         for fam, members in sorted(families.items())},
            "unlicensed": unlicensed,
            "copyleft_count": len(copyleft_components),
            "copyleft_names": sorted(c["name"] for c in copyleft_components),
            "note": "이 보고서는 레코드 메타데이터에서 생성된다 - 실제 소스 트리와 라이선스를 대조하지 "
                    "않고 법적 검토는 운영자에게 있다. copyright와 homepage는 레코드가 실제 가질 때만 "
                    "표기하며 부재는 부재로 집계한다 - 없는 귀속 문장을 만들지 않는다. unknown·absent "
                    "라이선스는 데이터로 집계되지 추정으로 채워지지 않는다."}


def render_notice(res: Dict[str, Any]) -> str:
    lines = ["# OPEN SOURCE ATTRIBUTION NOTICE", "",
             "Generated from the analysed record metadata for %s." % (res["project"] or "(project)"),
             ""]
    for fam, members in res["families"].items():
        lines += ["## %s (%d component(s))" % (fam, len(members)), ""]
        for m in members:
            line = "- %s %s — %s" % (m["name"], m["version"], m["licence"])
            extra = []
            if m["copyright"]:
                extra.append(m["copyright"])
            if m["homepage"]:
                extra.append(m["homepage"])
            if extra:
                line += " (" + "; ".join(extra) + ")"
            lines.append(line)
        if fam in _COPLYLEFT:
            lines += ["", "This family carries copyleft obligations: written offer for source "
                          "and licence text must accompany the distribution - legal review by "
                          "the operator."]
        lines.append("")
    if res["unlicensed"]:
        lines += ["%d component(s) carry no licence in the record - shown as data, never filled "
                  "with a guess." % res["unlicensed"], ""]
    lines += ["Legal review by the operator. Generated from record metadata; licences are not "
              "re-verified against the source trees."]
    return "\n".join(lines) + "\n"


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 오픈소스 귀속 보고서 [O]", ""]
    lines += ["- %s: 컴포넌트 %d개 · 라이선스 패밀리 %d개 · 카피레프트 %d · 라이선스 미기재 %d" % (
        res["project"] or "(project)", res["component_count"], res["family_count"],
        res["copyleft_count"], res["unlicensed"])]
    if res["copyleft_names"]:
        lines.append("- 카피레프트: %s" % ", ".join(res["copyleft_names"][:10]))
    lines += ["", "| 패밀리 | 컴포넌트 수 |", "|---|---|"]
    lines += ["| %s | %d |" % (fam, len(members)) for fam, members in res["families"].items()]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "attribution_NOTICE.txt")
    _w(p1, render_notice(res))
    p2 = os.path.join(out_dir, "attribution.md")
    _w(p2, render_md(res))
    p3 = os.path.join(out_dir, "attribution.json")
    _w(p3, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2, p3]
