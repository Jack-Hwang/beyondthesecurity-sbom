"""Cross-format SBOM consistency (round 24 - the multi-format drift that Syft/Trivy
emitters expose, clean-room): one project's emitted artifacts - the analysis record, the
CycloneDX document and the SPDX document - are compared pairwise on what they claim about
the same software: the component set as (name, version) pairs and the vulnerability id
set. Each pair reports components and vulnerabilities present only on one side, count
agreement and a consistent verdict; documents are produced by different serialisers so
differences are expected data that this report names, never silently normalises. A missing
or unparseable artifact reports that pair unmeasured - no clean bill is issued from
partial evidence.
AC: BSA-AC-1539.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple


def _load(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def components_of(doc: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """(name, version) -> side data, for record / CycloneDX / SPDX shapes alike."""
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    if doc.get("bomFormat") == "CycloneDX" or "components" in doc and "packages" not in doc:
        for c in doc.get("components") or []:
            if isinstance(c, dict) and c.get("name"):
                out[(str(c["name"]), str(c.get("version") or ""))] = c
    elif "packages" in doc:
        for p in doc.get("packages") or []:
            if isinstance(p, dict) and p.get("name") and p.get("name") != doc.get("name"):
                out[(str(p["name"]), str(p.get("versionInfo") or ""))] = p
    else:
        for c in doc.get("components") or []:
            if isinstance(c, dict) and c.get("name"):
                out[(str(c["name"]), str(c.get("version") or ""))] = c
    return out


def vuln_ids_of(doc: Dict[str, Any]) -> set:
    """Vulnerability ids from any shape: the record's `vulns` or CycloneDX/SPDX `vulnerabilities`."""
    ids = set()
    for v in doc.get("vulnerabilities") or doc.get("vulns") or []:
        if isinstance(v, dict):
            ids.add(str(v.get("id") or v.get("name") or ""))
    return {i for i in ids if i}


def compare_pair(label_a: str, a: Dict[str, Any], label_b: str, b: Dict[str, Any]) -> Dict[str, Any]:
    ca, cb = components_of(a), components_of(b)
    va, vb = vuln_ids_of(a), vuln_ids_of(b)
    only_a = sorted(f"{n}@{v}" for n, v in set(ca) - set(cb))
    only_b = sorted(f"{n}@{v}" for n, v in set(cb) - set(ca))
    vulns_only_a = sorted(va - vb)
    vulns_only_b = sorted(vb - va)
    consistent = not (only_a or only_b or vulns_only_a or vulns_only_b)
    return {"pair": "%s vs %s" % (label_a, label_b),
            "components_a": len(ca), "components_b": len(cb),
            "components_only_%s" % label_a: only_a,
            "components_only_%s" % label_b: only_b,
            "vulns_a": len(va), "vulns_b": len(vb),
            "vulns_only_%s" % label_a: vulns_only_a,
            "vulns_only_%s" % label_b: vulns_only_b,
            "consistent": consistent}


def compare_artifacts(record_path: str, cdx_path: str, spdx_path: str) -> Dict[str, Any]:
    """Pairwise-compare the 3 artifacts of one project; missing/unparseable sides are honest."""
    files = {"record": record_path, "cdx": cdx_path, "spdx": spdx_path}
    docs: Dict[str, Dict[str, Any]] = {}
    missing: List[str] = []
    for label, path in files.items():
        d = _load(path)
        if d is None:
            missing.append("%s (%s)" % (label, os.path.basename(path)))
        else:
            docs[label] = d
    pairs: List[Dict[str, Any]] = []
    order = [("record", "cdx"), ("cdx", "spdx")]
    for a, b in order:
        if a in docs and b in docs:
            pairs.append(compare_pair(a, docs[a], b, docs[b]))
        else:
            pairs.append({"pair": "%s vs %s" % (a, b), "status": "unmeasured",
                          "reason": "missing or unparseable: %s" % (missing[0] if missing else "")})
    consistent_count = sum(1 for p in pairs if p.get("consistent"))
    measured_pairs = [p for p in pairs if "status" not in p]
    return {"project": os.path.basename(record_path).rsplit(".", 1)[0],
            "files": files, "pairs": pairs, "missing": missing,
            "measured_pairs": len(measured_pairs), "consistent_pairs": consistent_count,
            "note": "3 산출물은 직렬라이저가 다르다 - 차이는 조용히 정규화하지 않고 이름을 붙여 보고하는 "
                    "예상 데이터다. 이 리포트는 게이트가 아니다. 일부만으로는 clean bill을 내지 않는다."}


def find_artifacts(project_dir: str) -> Optional[Tuple[str, str, str]]:
    """Locate <name>.json, <name>.cdx.json, <name>.spdx.json in a project evidence folder."""
    if not os.path.isdir(project_dir):
        return None
    for fn in sorted(os.listdir(project_dir)):
        if fn.endswith(".cdx.json"):
            base = fn[:-len(".cdx.json")]
            rec = os.path.join(project_dir, base + ".json")
            spdx = os.path.join(project_dir, base + ".spdx.json")
            if os.path.isfile(rec) and os.path.isfile(spdx):
                return rec, os.path.join(project_dir, fn), spdx
    return None


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 포맷 간 정합성 [O]", ""]
    lines += ["- %s: 측정 페어 %d개 · 일치 페어 %d개" % (
        res["project"], res["measured_pairs"], res["consistent_pairs"])]
    if res["missing"]:
        lines.append("- 누락/파싱실패: %s" % ", ".join(res["missing"]))
    lines.append("")
    for p in res["pairs"]:
        if p.get("status") == "unmeasured":
            lines.append("- %s: 측정 불가 (%s)" % (p["pair"], p["reason"]))
            continue
        lines.append("- %s: 컴포넌트 %d↔%d · 취약 %d↔%d → %s" % (
            p["pair"], p["components_a"], p["components_b"], p["vulns_a"], p["vulns_b"],
            "일치 [O]" if p["consistent"] else "불일치"))
        for key in ("components_only_record", "components_only_cdx", "components_only_spdx",
                    "vulns_only_record", "vulns_only_cdx", "vulns_only_spdx"):
            if p.get(key):
                lines.append("  - %s: %s%s" % (key, ", ".join(p[key][:8]),
                                               " …" if len(p[key]) > 8 else ""))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "format_consistency.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "format_consistency.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
