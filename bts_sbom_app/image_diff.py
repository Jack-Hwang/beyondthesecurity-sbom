"""The image diff (round 11 - zword's ``diff_binaries`` analog for containers): two image
analyses (docker-save tars or OCI layouts) are compared at the COMPONENT level - added,
removed and changed by purl (falling back to name+version when a purl is absent, with the
basis counted), and every changed component names the layer each side attributes it to, so
the diff reads as a build-step story rather than a bare list. Nothing here analyses the
images: both sides come from the existing ``imagescan`` analyzer, and an unreadable side is
an error, never an empty diff.
AC: BSA-AC-1519.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from . import imagescan


def _key(c: Dict[str, Any]) -> str:
    if c.get("purl"):
        return "purl:" + str(c["purl"])
    return "nv:%s@%s" % (c.get("name") or "", c.get("version") or "")


def _side(path: str) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
    inv = imagescan.inspect(path)
    comps: Dict[str, Dict[str, Any]] = {}
    for c in inv.get("components") or []:
        comps[_key(c)] = c
    return comps, inv


def diff(path_a: str, path_b: str) -> Dict[str, Any]:
    """Component-level added/removed/changed between two image analyses (a = old, b = new)."""
    ca, inv_a = _side(path_a)
    cb, inv_b = _side(path_b)
    added, removed, changed = [], [], []
    for k in sorted(set(ca) - set(cb)):
        c = ca[k]
        removed.append({"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl") or "",
                        "layer_a": c.get("layer"), "basis": k.split(":", 1)[0]})
    for k in sorted(set(cb) - set(ca)):
        c = cb[k]
        added.append({"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl") or "",
                      "layer_b": c.get("layer"), "found_in_b": c.get("found_in") or "",
                      "basis": k.split(":", 1)[0]})
    for k in sorted(set(ca) & set(cb)):
        a, b = ca[k], cb[k]
        diffs = {f: (a.get(f), b.get(f)) for f in ("version", "layer", "found_in")
                 if (a.get(f) or "") != (b.get(f) or "")}
        if diffs:
            changed.append({"name": a.get("name"), "key": k, "diffs": {f: list(v) for f, v in diffs.items()}})
    counts = {"a_components": len(ca), "b_components": len(cb),
              "added": len(added), "removed": len(removed), "changed": len(changed)}
    return {"path_a": path_a, "path_b": path_b, "counts": counts,
            "added": added, "removed": removed, "changed": changed,
            "os_a": inv_a.get("os") or "", "os_b": inv_b.get("os") or "",
            "note": "레이어 귀속은 스캐너 provenance(최종 보유 레이어, 제거 의미론 포함) 기준의 최선 값이다."}


def render_md(res: Dict[str, Any]) -> str:
    c = res["counts"]
    lines = ["# 이미지 diff — %s → %s" % (os.path.basename(res["path_a"]), os.path.basename(res["path_b"])), "",
             "OS: %s → %s · 구성요소 %d → %d · 추가 %d / 제거 %d / 변경 %d" % (
                 res["os_a"] or "?", res["os_b"] or "?", c["a_components"], c["b_components"],
                 c["added"], c["removed"], c["changed"]), ""]
    if c["added"]:
        lines += ["## 추가 (%d)" % c["added"], "", "| 패키지 | 버전 | 레이어(B) | 발견 위치 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (a["name"], a["version"], a.get("layer_b"), str(a.get("found_in_b"))[:50])
                  for a in res["added"][:20]]
        lines.append("")
    if c["removed"]:
        lines += ["## 제거 (%d)" % c["removed"], "", "| 패키지 | 버전 | 레이어(A) |", "|---|---|---|"]
        lines += ["| %s | %s | %s |" % (r["name"], r["version"], r.get("layer_a")) for r in res["removed"][:20]]
        lines.append("")
    if c["changed"]:
        lines += ["## 변경 (%d)" % c["changed"], "", "| 패키지 | 필드 | A → B |", "|---|---|---|"]
        for ch in res["changed"][:20]:
            for f, (va, vb) in ch["diffs"].items():
                lines.append("| %s | %s | %s → %s |" % (ch["name"], f, va, vb))
        lines.append("")
    if not (c["added"] or c["removed"] or c["changed"]):
        lines.append("- 두 이미지의 구성요소 집합이 동일하다 (측정된 차이 0건)")
    lines += ["", "변경 컴포넌트의 레이어 귀속은 스캐너 provenance 기준 최선값이다 — 빌드 단계 원인 수선은 image-blame과 함께 읽는다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "image_diff.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "image_diff.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
