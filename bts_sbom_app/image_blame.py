"""Layer blame (round 8 - Docker-Scout's most-quoted view): for one image analysis, every
component names the layer that introduced it (the provenance the image scanner already
records) and the best-effort Dockerfile command that created that layer (the config history,
whose Nth non-empty entry maps to layer N - the scanner itself marks that mapping best-effort,
and this report repeats the caveat). The result is the fix-at-the-source table: the layer
where a package was born tells the operator which build step to change, and the per-layer
summary shows how much of the attack surface each build instruction carries.
AC: BSA-AC-1456.
"""
from __future__ import annotations

import json
import os
from collections import Counter
from typing import Any, Dict, Optional

from . import imagescan


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def blame(inv: Dict[str, Any]) -> Dict[str, Any]:
    """Join components (layer, found_in) with the per-layer history commands the inventory
    already records (layers[{index, path, command}]) - measured join only."""
    layer_list = inv.get("layers") or []
    layer_map = {l.get("index"): str(l.get("command") or "") for l in layer_list}
    rows: List[Dict[str, Any]] = []
    for c in inv.get("components") or []:
        layer = c.get("layer")
        rows.append({"name": c.get("name"), "version": c.get("version"), "ecosystem": c.get("ecosystem"),
                     "layer": layer, "found_in": c.get("found_in") or "",
                     "introduced_by": layer_map.get(layer, "(not attested)")})
    per_layer = Counter(r["layer"] for r in rows)
    cmd_counter = Counter(r["introduced_by"] for r in rows)
    return {"kind": inv.get("kind"), "os": inv.get("os"), "layers": len(layer_list),
            "rows": sorted(rows, key=lambda r: (r["layer"] is None, r["layer"], str(r["name"]))),
            "per_layer": {str(k): v for k, v in sorted(per_layer.items(), key=lambda kv: (kv[0] is None, kv[0]))},
            "top_introducing_commands": [{"command": k[:120], "packages": v}
                                         for k, v in cmd_counter.most_common(5)],
            "not_attested": sum(1 for r in rows if r["introduced_by"] == "(not attested)")}


def render_md(b: Dict[str, Any]) -> str:
    lines = ["# 레이어 원인 추적 (layer blame) — %s (%s)" % (b.get("os") or "?", b.get("kind") or "?"), "",
             "구성요소가 기록된 도입 레이어와, config history의 N번째 non-empty 항목이 레이어 N에 대응한다는 "
             "**최선 추정** 조인(스캐너 자체 주석)을 함께 보고한다. 레이어에 history 항목이 없으면 not attested로 남는다.", "",
             "레이어별 구성요소: " + ", ".join("L%s %d개" % (k, v) for k, v in b["per_layer"].items()), ""]
    if b["top_introducing_commands"]:
        lines += ["공격면을 가장 많이 도입한 빌드 명령:"]
        lines += ["- (%d개) `%s`" % (t["packages"], t["command"]) for t in b["top_introducing_commands"]]
        lines.append("")
    lines += ["| 구성요소 | 버전 | 레이어 | 도입 명령 | 발견 위치 |", "|---|---|---|---|---|"]
    lines += ["| %s | %s | %s | `%s` | %s |" % (
        r["name"], r["version"], r["layer"] if r["layer"] is not None else "?",
        str(r["introduced_by"]).replace("|", "\\|")[:80], str(r["found_in"])[:60]) for r in b["rows"][:30]]
    if len(b["rows"]) > 30:
        lines.append("- 외 %d건 (image_blame.json)" % (len(b["rows"]) - 30))
    lines += ["", "도입 레이어가 곧 고칠 빌드 단계다 — 패키지를 지우는 것보다 그 RUN 명령을 고치는 것이 원인 수선이다."]
    return "\n".join(lines) + "\n"


def blame_path(image_path: str, out_dir: Optional[str] = None) -> Dict[str, Any]:
    """Inspect the image (docker-save or OCI layout) and produce the blame report."""
    inv = imagescan.inspect(image_path)
    dump = {k: (list(v) if k == "components" else v) for k, v in inv.items()}
    b = blame(inv)
    b["image_path"] = image_path
    b["inventory_summary"] = imagescan.summary(inv)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        _write(os.path.join(out_dir, "image_blame.md"), render_md(b))
        _write(os.path.join(out_dir, "image_blame.json"), json.dumps(b, ensure_ascii=False, indent=1))
    return b
