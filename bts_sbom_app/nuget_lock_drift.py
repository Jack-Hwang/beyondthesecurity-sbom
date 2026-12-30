"""NuGet manifest vs lockfile drift (round 52 - the .NET extension, clean-room): a .csproj's
PackageReference elements (stdlib xml.etree; Version attributes missing or containing a
property $(...) read as version_absent since central package management owns them) are
compared with packages.lock.json's declared dependencies united across all target frameworks
(the union counted with the framework count reported). Classes follow the family - matched,
drifted, manifest_only, lock_only, version_absent. A missing or unparseable side reports
unmeasured with one clean error; measurement only - dotnet restore stays the operator's
command.
AC: BSA-AC-1567.
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from .lock_drift import satisfies

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "version_absent")

_LOCK_KEY = re.compile(r"^([^/]+)/")


def _norm_version(v: str) -> Optional[str]:
    v = (v or "").strip()
    if not v or "$" in v or v.startswith(("[", "(")):
        return None                                     # property / range versions are managed
    return v.split("[")[0].strip() or None


def parse_csproj(path: str) -> Optional[Dict[str, Optional[str]]]:
    """{package: version-or-None} from PackageReference elements; None when unparseable."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return None
    out: Dict[str, Optional[str]] = {}
    for el in root.iter():
        if not el.tag.endswith("PackageReference"):
            continue
        name = el.get("Include") or el.get("Update")
        if not name:
            continue
        out[name.strip()] = _norm_version(el.get("Version") or "")
    return out or None


def parse_nuget_lock(path: str) -> Optional[Dict[str, str]]:
    """{package: version} from packages.lock.json, dependencies united across all frameworks
    (the union counted with the framework count reported); None when unparseable."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    deps = data.get("dependencies")
    if not isinstance(deps, dict) or not deps:
        return None
    out: Dict[str, str] = {}
    frameworks = 0
    for tfm, entries in deps.items():
        if not isinstance(entries, dict):
            continue
        frameworks += 1
        for key, val in entries.items():
            if not isinstance(val, dict) or not val.get("resolved"):
                continue                                    # unresolved entries are not pins
            m = _LOCK_KEY.match(key)
            if m and val.get("version"):
                out[m.group(1)] = str(val["version"])
    if not out:
        return None
    out["__frameworks__"] = str(frameworks)
    return out


def analyse(root: str) -> Dict[str, Any]:
    """Measure .csproj vs packages.lock.json drift for a project tree."""
    csproj_candidates = sorted(f for f in os.listdir(root) if f.endswith(".csproj")) \
        if os.path.isdir(root) else []
    lock_path = os.path.join(root, "packages.lock.json")
    has_lock = os.path.isfile(lock_path)
    csproj_path = os.path.join(root, csproj_candidates[0]) if csproj_candidates else None
    if not csproj_path and not has_lock:
        return {"status": "absent", "reason": "no .csproj or packages.lock.json in this tree"}
    declared = parse_csproj(csproj_path) if csproj_path else None
    locked = parse_nuget_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        missing = ".csproj" if declared is None else "packages.lock.json"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    frameworks = int(locked.pop("__frameworks__", "1"))
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(declared):
        v = declared[name]
        lv = locked.get(name)
        if v is None:
            counts["version_absent"] += 1
            rows.append({"name": name, "declared": "(managed)", "locked": lv or "", "cls": "version_absent"})
        elif lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": v, "locked": "", "cls": "manifest_only"})
        else:
            sat = satisfies(lv, v)
            cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
            counts[cls] += 1
            if cls != "matched":
                rows.append({"name": name, "declared": v, "locked": lv, "cls": cls})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name], "cls": "lock_only"})
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "frameworks": frameworks, "csproj": os.path.basename(csproj_path),
            "counts": counts, "rows": rows}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# NuGet 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# NuGet 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# NuGet 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- %s (%d TFM): 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · version_absent %d" % (
        res["csproj"], res["frameworks"], res["declared_count"], res["locked_count"],
        c["matched"], c["drifted"], c["manifest_only"], c["lock_only"], c["version_absent"])]
    bad = [r for r in res["rows"] if r["cls"] != "matched"]
    if bad:
        lines += ["", "| 패키지 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                  for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", "version_absent는 csproj가 Version을 선언하지 않거나 $(property)로 중앙 관리되는 "
              "경우다 - matched도 drifted도 아닌 별도 집계한다. 드리프트는 실측이지 강제가 아니다 - "
              "재생성(dotnet restore)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "nuget_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "nuget_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
