"""SBOM document substance check (round 36 - the hollow-SBOM detection that Socket and
Dependency-Track's empty-project warnings express, clean-room, a DOCUMENT-level lens the
per-component quality score does not provide): any CycloneDX or SPDX document is measured
for substance - component count, the coverage shares of version, purl, licence and hash
fields across both vocabularies, and the single-component flag for a document whose only
content is its own metadata root. The verdict classes substantial, partial and hollow are
stated heuristics (thresholds named, data not a gate): a document with 1 component or less
than half its components carrying versions is hollow, one with at least 5 components and at
least 80 percent version and purl coverage is substantial, everything else partial. An
unreadable document is one clean error; an empty components list is hollow with 0 counts -
data, never padded. The check observes content; it does not judge the supplier.
AC: BSA-AC-1551.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .format_consistency import components_of


def _has_version(c: Dict[str, Any]) -> bool:
    return bool(c.get("version") or c.get("versionInfo"))


def _has_purl(c: Dict[str, Any]) -> bool:
    if c.get("purl"):
        return True
    for ref in c.get("externalRefs") or []:
        if isinstance(ref, dict) and ref.get("referenceType") == "purl":
            return True
    return False


def _has_licence(c: Dict[str, Any]) -> bool:
    if c.get("licenses") or c.get("license"):
        return True
    lc = c.get("licenseConcluded")
    return bool(lc) and str(lc).upper() not in ("NONE", "NOASSERTION")


def _has_hash(c: Dict[str, Any]) -> bool:
    return bool(c.get("hashes") or c.get("checksums"))


def measure(doc: Dict[str, Any]) -> Dict[str, Any]:
    comps = components_of(doc)
    n = len(comps)
    fields = {"version": _has_version, "purl": _has_purl,
              "licence": _has_licence, "hash": _has_hash}
    coverage: Dict[str, float] = {}
    for label, pred in fields.items():
        hits = sum(1 for c in comps.values() if pred(c))
        coverage[label] = round(100.0 * hits / n, 1) if n else 0.0
    single = n <= 1
    if single or coverage["version"] < 50.0:
        verdict = "hollow"
    elif n >= 5 and coverage["version"] >= 80.0 and coverage["purl"] >= 80.0:
        verdict = "substantial"
    else:
        verdict = "partial"
    return {"component_count": n, "coverage": coverage, "single_component": single,
            "verdict": verdict,
            "thresholds": {"hollow": "1 component or version coverage < 50%",
                           "substantial": "5+ components with version and purl coverage >= 80%"},
            "note": "판정 임계는 명시된 휴리스틱이다 - 데이터지 게이트가 아니다. hollow는 문서가 "
                    "실질 내용 없이 껍데기만일 때의 측정 라벨이고 공급자를 판단하지 않는다. "
                    "0컴포넌트도 데이터다 - 채우지 않는다."}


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
        return "# SBOM 실질성\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# SBOM 실질성 [O]", ""]
    lines += ["- %s: 컴포넌트 %d개 → **%s**%s" % (
        res.get("file", "(document)"), res["component_count"], res["verdict"],
        " (단일 컴포넌트 BOM)" if res["single_component"] else "")]
    lines += ["- 커버리지: version %.1f%% · purl %.1f%% · licence %.1f%% · hash %.1f%%" % (
        res["coverage"]["version"], res["coverage"]["purl"],
        res["coverage"]["licence"], res["coverage"]["hash"])]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "sbom_substance.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "sbom_substance.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
