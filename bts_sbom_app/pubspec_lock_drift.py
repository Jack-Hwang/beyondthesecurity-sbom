"""Pubspec manifest vs lockfile drift (round 64 - the Dart/Flutter extension, clean-room):
pubspec.yaml's dependencies and dev_dependencies tables (a small YAML subset parsed by
indentation - package names at 2 with their constraint keys at 4, string specifiers inline)
are compared with pubspec.lock's packages table (package names at 2, version at 4 in quotes)
whose sdks/hosted source entries are the comparable pins - sdk, git, path and hosted-offline
shapes count unknown_req since they carry no comparable version. Classes follow the family -
matched through the shared clean-room semver subset, drifted, manifest_only, lock_only - and
one missing or unparseable side reports unmeasured with one clean error; measurement only -
pub get stays the operator's command.
AC: BSA-AC-1582.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from .lock_drift import satisfies

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "unknown_req")


def parse_pubspec(path: str) -> Optional[Dict[str, str]]:
    """{package: constraint} from pubspec.yaml dependencies sections; None when absent.
    sdk/hosted-map and plain-name entries read as unknown_req; unparseable is None."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, str] = {}
    section = None
    current: Optional[str] = None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if not line.strip() or line.strip().startswith("#"):
            continue
        if re.match(r"^\S", line):
            section = line.strip()[:-1].strip() if line.strip().endswith(":") else None
            current = None
            continue
        sm = re.match(r"^(\s{2})([^\s#][^:]*):\s*(.*)$", line)
        if sm and section in ("dependencies", "dev_dependencies"):
            current = sm.group(2).strip()
            rest = sm.group(3).strip()
            out[current] = rest if rest else "__map__"
            continue
        vm = re.match(r"^(\s{4})(version|sdk|path|ref):\s*(.*)$", line)
        if vm and section in ("dependencies", "dev_dependencies") and current:
            key, val = vm.group(2), vm.group(3).strip().strip('"')
            if key == "version":
                out[current] = val if val else "__map__"
            elif key in ("sdk", "path", "ref"):
                out[current] = "__special__"
    return out or None


def parse_pubspec_lock(path: str) -> Optional[Dict[str, str]]:
    """{package: version} from pubspec.lock packages entries; None when absent."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, str] = {}
    section = None
    current: Optional[str] = None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        if re.match(r"^\S", line):
            section = "packages" if line.strip() == "packages:" else None
            current = None
            continue
        if section != "packages":
            continue
        nm = re.match(r"^(\s{2})([^\s#][^:]*):\s*$", line)
        if nm:
            current = nm.group(2).strip()
            continue
        vm = re.match(r"^(\s{4})version:\s*\"?([^\"\s]+)", line)
        if vm and current:
            out[current] = vm.group(2)
    return out or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure pubspec.yaml vs pubspec.lock drift for a Dart project tree."""
    yaml_path = os.path.join(root, "pubspec.yaml")
    lock_path = os.path.join(root, "pubspec.lock")
    has_yaml, has_lock = os.path.isfile(yaml_path), os.path.isfile(lock_path)
    if not has_yaml and not has_lock:
        return {"status": "absent", "reason": "no pubspec.yaml or pubspec.lock in this tree"}
    declared = parse_pubspec(yaml_path) if has_yaml else None
    locked = parse_pubspec_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        missing = "pubspec.yaml" if declared is None else "pubspec.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(declared):
        req = declared[name]
        lv = locked.get(name)
        if req in ("__special__",) or req.startswith(("sdk:", "git:", "path:", "hosted:")):
            counts["unknown_req"] += 1
            rows.append({"name": name, "declared": req, "locked": lv or "", "cls": "unknown_req"})
            continue
        if name not in locked:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": req, "locked": "", "cls": "manifest_only"})
            continue
        ver = locked[name]
        sat = satisfies(ver, req)
        cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
        counts[cls] += 1
        if cls != "matched":
            rows.append({"name": name, "declared": req, "locked": ver, "cls": cls})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name], "cls": "lock_only"})
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Pubspec 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Pubspec 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Pubspec 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · unknown_req %d" % (
        res["declared_count"], res["locked_count"], c["matched"], c["drifted"],
        c["manifest_only"], c["lock_only"], c["unknown_req"])]
    bad = [r for r in res["rows"] if r["cls"] != "matched"]
    if bad:
        lines += ["", "| 패키지 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                  for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", "sdk/git/path 소스 요구는 비교 가능한 버전이 없어 unknown_req로 별도 집계한다. "
              "드리프트는 실측이지 강제가 아니다 - 재생성(pub get)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "pubspec_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "pubspec_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
