"""Manifest vs lockfile drift analysis (round 23 - Snyk's out-of-sync manifest/lockfile
detection, clean-room): a project's npm package.json declared ranges are compared with the
top-level versions pinned by package-lock.json, and requirements.txt lines are measured
for missing == pins. 5 measured classes - matched (the locked version satisfies the
declared range), drifted (a lock entry exists but violates the declared range),
manifest_only (declared with no lock entry), lock_only (a top-level lock entry nothing
declares), unknown_range (a range this clean-room subset cannot parse, counted separately
rather than guessed into matched or drifted). A missing lockfile or manifest reports that
side unmeasured; regeneration stays a manual command - this tool only measures.
AC: BSA-AC-1538.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "unknown_range")


def _parse_ver(v: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", v.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def satisfies(version: str, rng: str) -> Optional[bool]:
    """Clean-room semver subset: exact, ^, ~, >=, *, unprefixed partials.
    None when the range cannot be parsed (never guessed)."""
    rng = rng.strip()
    if rng in ("*", "", "latest", "x"):
        return True
    if rng.startswith("^") or rng.startswith("~"):
        base = _parse_ver(rng[1:])
        ver = _parse_ver(version)
        if base is None or ver is None:
            return None
        if ver < base:
            return False
        if rng.startswith("^"):
            nxt = (base[0] + 1, 0, 0)
        else:
            nxt = (base[0], base[1] + 1, 0) if "." in rng[1:] else (base[0] + 1, 0, 0)
        return ver < nxt
    if rng.startswith(">="):
        base, ver = _parse_ver(rng[2:]), _parse_ver(version)
        return None if base is None or ver is None else ver >= base
    if rng.startswith(">") or rng.startswith("<"):
        op = rng[0]
        base, ver = _parse_ver(rng[1:]), _parse_ver(version)
        if base is None or ver is None:
            return None
        return ver > base if op == ">" else ver < base
    base, ver = _parse_ver(rng), _parse_ver(version)
    if base is None:
        return None                                        # workspace:, file:, ranges with || etc.
    return ver == base


def _lock_versions(lock: Dict[str, Any]) -> Dict[str, str]:
    """Top-level lock entries: packages["node_modules/<name>"]["version"] (npm 7+ layout)."""
    out: Dict[str, str] = {}
    for key, val in (lock.get("packages") or {}).items():
        if not isinstance(val, dict):
            continue
        m = re.match(r"^node_modules/([^/]+)$", key)
        if m and val.get("version"):
            out[m.group(1)] = str(val["version"])
    return out


def _declared(manifest: Dict[str, Any]) -> Dict[str, str]:
    deps: Dict[str, str] = {}
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        for k, v in (manifest.get(field) or {}).items():
            deps[k] = str(v)
    return deps


def analyse_npm(manifest: Dict[str, Any], lock: Dict[str, Any]) -> Dict[str, Any]:
    declared = _declared(manifest)
    locked = _lock_versions(lock)
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name, rng in sorted(declared.items()):
        if name not in locked:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": rng, "locked": "", "cls": "manifest_only"})
            continue
        sat = satisfies(locked[name], rng)
        cls = "unknown_range" if sat is None else ("matched" if sat else "drifted")
        counts[cls] += 1
        rows.append({"name": name, "declared": rng, "locked": locked[name], "cls": cls})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name], "cls": "lock_only"})
    return {"ecosystem": "npm", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows}


def analyse_requirements(path: str) -> Dict[str, Any]:
    """requirements.txt: every non-comment non-empty line either pinned (==) or unpinned."""
    pinned: List[str] = []
    unpinned: List[str] = []
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except OSError:
        return {"ecosystem": "pip", "status": "unmeasured",
                "reason": "requirements.txt missing - unpinned count cannot be measured"}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        name = re.split(r"[=<>!~\[; ]", line, 1)[0].strip()
        if "==" in line:
            pinned.append(name)
        else:
            unpinned.append(name)
    return {"ecosystem": "pip", "status": "measured", "pinned": len(pinned),
            "unpinned": len(unpinned), "unpinned_names": unpinned}


def analyse_project(root: str) -> Dict[str, Any]:
    """Measure drift for a project tree: npm pair plus requirements.txt, each honestly."""
    res: Dict[str, Any] = {"root": root, "ecosystems": []}
    mpath, lpath = os.path.join(root, "package.json"), os.path.join(root, "package-lock.json")
    has_m, has_l = os.path.isfile(mpath), os.path.isfile(lpath)
    if has_m and has_l:
        try:
            manifest = json.loads(open(mpath, encoding="utf-8").read())
            lock = json.loads(open(lpath, encoding="utf-8").read())
        except ValueError:
            res["ecosystems"].append({"ecosystem": "npm", "status": "unmeasured",
                                      "reason": "unparseable JSON - one clean error, no guessing"})
        else:
            npm = analyse_npm(manifest, lock)
            npm["status"] = "measured"
            res["ecosystems"].append(npm)
    else:
        res["ecosystems"].append({"ecosystem": "npm", "status": "unmeasured",
                                  "reason": "%s missing" % ("package.json" if not has_m else "package-lock.json")
                                  + (" - a clean bill is not issued" if not has_l else "")})
    rpath = os.path.join(root, "requirements.txt")
    if os.path.isfile(rpath):
        res["ecosystems"].append(analyse_requirements(rpath))
    else:
        res["ecosystems"].append({"ecosystem": "pip", "status": "unmeasured",
                                  "reason": "requirements.txt missing - unpinned count cannot be measured"})
    drift_total = sum(e.get("counts", {}).get("drifted", 0) for e in res["ecosystems"]) \
        + sum(e.get("unpinned", 0) for e in res["ecosystems"] if isinstance(e.get("unpinned"), int))
    res["drift_total"] = drift_total
    res["note"] = ("드리프트는 실측이지 강제가 아니다 - 재생성(npm install 등)은 운영자가 실행하는 수동 명령이며 "
                   "이 도구는 측정만 한다. unknown_range는 파싱 불가 범위를 matched/drifted로 위장하지 않게 "
                   "별도 집계한다.")
    return res


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 매니페스트↔락파일 드리프트 [O]", ""]
    for e in res["ecosystems"]:
        if e.get("status") == "unmeasured":
            lines.append("- %s: 측정 불가 (%s)" % (e["ecosystem"], e["reason"]))
        elif e["ecosystem"] == "npm":
            c = e["counts"]
            lines.append("- npm: 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · unknown_range %d" % (
                e["declared_count"], e["locked_count"], c["matched"], c["drifted"],
                c["manifest_only"], c["lock_only"], c["unknown_range"]))
            bad = [r for r in e["rows"] if r["cls"] in ("drifted", "manifest_only", "lock_only", "unknown_range")]
            if bad:
                lines += ["", "| 패키지 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
                lines += ["| %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                          for r in bad[:20]]
        else:
            lines.append("- pip: pinned %d · unpinned %d%s" % (
                e["pinned"], e["unpinned"],
                " (%s)" % ", ".join(e["unpinned_names"][:8]) if e["unpinned_names"] else ""))
    lines += ["", "드리프트 합계: %d건" % res["drift_total"], "", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
