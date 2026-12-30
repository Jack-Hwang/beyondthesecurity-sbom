"""Yarn manifest vs lockfile drift (round 38 - the yarn extension of the npm-family drift,
clean-room): package.json's declared dependencies are compared with yarn.lock's resolved
versions. The yarn.lock text format is parsed line-by-line - quoted entry headers
"name@range" possibly comma-joined over several historical specifiers, each followed by an
indented version "x.y.z" line which is the resolved pin; the header specifiers are history
and the comparison runs by package name against the manifest constraint through the shared
clean-room semver subset. Classes follow the family - matched, drifted, manifest_only,
lock_only - plus unknown_req for workspace: and file: requirements that carry no comparable
version. A missing or unparseable side reports unmeasured with one clean error; measurement
only - yarn install stays the operator's command.
AC: BSA-AC-1553.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from .lock_drift import satisfies

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "unknown_req")

_HEADER = re.compile(r'^"?([^@\s]+)@')
_VERSION_LINE = re.compile(r'^\s{2}version\s+"([^"]+)"')


def parse_package_json(path: str) -> Optional[Dict[str, str]]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    out: Dict[str, str] = {}
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, constraint in (data.get(field) or {}).items():
            out[name] = str(constraint)
    return out or None


def parse_yarn_lock(path: str) -> Optional[Dict[str, str]]:
    """{name: resolved version} from yarn.lock; None when the file is absent.
    Entry headers may merge several historical specifiers - the version line is the pin."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, str] = {}
    current: List[str] = []
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        if line[:1] in (" ", "\t"):                          # content lines are indented
            m = _VERSION_LINE.match(line)
            if m:
                v = m.group(1)
                for name in current:
                    out.setdefault(name, v)                 # first resolution wins; later blocks are duplicates
                current = []
            continue
        header = line.strip()
        if header.endswith(":"):                             # headers (quoted or bare) are not indented
            names = []
            for spec in header[:-1].split(","):
                m = _HEADER.match(spec.strip())
                if m:
                    names.append(m.group(1))
            current = names
    return out or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure package.json vs yarn.lock drift for a project tree."""
    json_path, lock_path = os.path.join(root, "package.json"), os.path.join(root, "yarn.lock")
    has_json, has_lock = os.path.isfile(json_path), os.path.isfile(lock_path)
    if not has_json and not has_lock:
        return {"status": "absent", "reason": "no package.json or yarn.lock in this tree"}
    declared = parse_package_json(json_path) if has_json else None
    locked = parse_yarn_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        missing = "package.json" if declared is None else "yarn.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(declared):
        constraint = declared[name]
        lv = locked.get(name)
        if constraint.startswith(("workspace:", "file:", "link:")):
            counts["unknown_req"] += 1
            rows.append({"name": name, "declared": constraint, "locked": lv or "", "cls": "unknown_req"})
        elif lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": constraint, "locked": "", "cls": "manifest_only"})
        else:
            sat = satisfies(lv, constraint)
            cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
            counts[cls] += 1
            if cls != "matched":
                rows.append({"name": name, "declared": constraint, "locked": lv, "cls": cls})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name], "cls": "lock_only"})
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Yarn 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Yarn 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Yarn 매니페스트↔락 드리프트 [O]", ""]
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
    lines += ["", "yarn.lock 헤더의 다중 스페시파이어는 이력 데이터다 - 비교는 패키지명으로 매니페스트 "
              "제약과 해소 버전 사이에서 이뤄진다. workspace:/file:/link: 요구는 비교 가능한 버전이 "
              "없어 unknown_req로 별도 집계한다. 드리프트는 실측이지 강제가 아니다 - 재생성(yarn "
              "install)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "yarn_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "yarn_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
