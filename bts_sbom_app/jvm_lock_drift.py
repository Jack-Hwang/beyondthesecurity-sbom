"""JVM manifest vs lockfile drift (round 33 - the Maven and Gradle extension of the
lock-drift axis, clean-room): a pom.xml's declared dependencies are compared with a
maven-lockfile.json resolution (chains-project shape), and build.gradle declarations are
compared with a gradle.lockfile (G:A:V=configuration lines). The same measured classes as
the npm/pip lane - matched, drifted, manifest_only, lock_only - plus a JVM-specific
version_absent class for pom dependencies that declare no version (parent-BOM managed) and
are therefore never guessed matched or drifted. A missing or unparseable side reports that
ecosystem unmeasured with one clean error. Measurement only - regeneration stays the
operator's command.
AC: BSA-AC-1548.
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "version_absent")

_GRADLE_DECL = re.compile(
    r"(?:implementation|api|compile|runtimeOnly|compileOnly|testImplementation)\s+(?:[\"'])([^\"':]+):([^\"':]+):([^\"':$]+)[\"']")


def _key(g: str, a: str) -> Tuple[str, str]:
    return (g.strip(), a.strip())


def parse_pom(path: str) -> Optional[Dict[Tuple[str, str], Optional[str]]]:
    """{(g,a): version-or-None} from a pom.xml's direct dependencies; None when unparseable.
    A dependency whose version is a property (${x}) or absent reads as None - never guessed."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return None
    out: Dict[Tuple[str, str], Optional[str]] = {}
    for dep in root.iter("dependency"):
        g = dep.findtext("groupId")
        a = dep.findtext("artifactId")
        if not g or not a:
            continue
        v = dep.findtext("version")
        if v and "$" in v:
            v = None                                        # property version is externally managed
        out[_key(g, a)] = v.strip() if v else None
    return out


def parse_maven_lock(path: str) -> Optional[Dict[Tuple[str, str], str]]:
    """{(g,a): version} from a chains-project maven-lockfile.json; None when unparseable."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    out: Dict[Tuple[str, str], str] = {}
    for dep in (data.get("dependencies") or []) + (data.get("plugins") or []):
        if isinstance(dep, dict) and dep.get("groupId") and dep.get("artifactId") and dep.get("version"):
            out[_key(dep["groupId"], dep["artifactId"])] = str(dep["version"])
    if not out:
        return None
    return out


def analyse_maven(pom_path: str, lock_path: str) -> Dict[str, Any]:
    declared = parse_pom(pom_path)
    locked = parse_maven_lock(lock_path)
    if declared is None or locked is None:
        missing = "pom.xml" if declared is None else "maven-lockfile.json"
        return {"ecosystem": "maven", "status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for (g, a), v in sorted(declared.items()):
        lv = locked.get((g, a))
        if v is None:
            counts["version_absent"] += 1
            rows.append({"name": "%s:%s" % (g, a), "declared": "(managed)", "locked": lv or "", "cls": "version_absent"})
        elif lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": "%s:%s" % (g, a), "declared": v, "locked": "", "cls": "manifest_only"})
        elif lv == v:
            counts["matched"] += 1
        else:
            counts["drifted"] += 1
            rows.append({"name": "%s:%s" % (g, a), "declared": v, "locked": lv, "cls": "drifted"})
    for (g, a) in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": "%s:%s" % (g, a), "declared": "(none)", "locked": locked[(g, a)], "cls": "lock_only"})
    return {"ecosystem": "maven", "status": "measured", "declared_count": len(declared),
            "locked_count": len(locked), "counts": counts, "rows": rows}


def parse_gradle_declared(path: str) -> Optional[Dict[Tuple[str, str], str]]:
    """{(g,a): version} from build.gradle configuration lines; None when the file is absent."""
    if not os.path.isfile(path):
        return None
    out: Dict[Tuple[str, str], str] = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        m = _GRADLE_DECL.search(line)
        if m:
            out[_key(m.group(1), m.group(2))] = m.group(3).strip()
    return out


def parse_gradle_lock(path: str) -> Optional[Dict[Tuple[str, str], str]]:
    """{(g,a): version} from a gradle.lockfile (G:A:V=configuration lines); None when absent."""
    if not os.path.isfile(path):
        return None
    out: Dict[Tuple[str, str], str] = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        body = line.split("=", 1)[0]
        parts = body.split(":")
        if len(parts) >= 3:
            out[_key(parts[0], parts[1])] = parts[2]
    return out


def analyse_gradle(root: str) -> Dict[str, Any]:
    declared = parse_gradle_declared(os.path.join(root, "build.gradle"))
    locked = parse_gradle_lock(os.path.join(root, "gradle.lockfile"))
    if declared is None or locked is None:
        missing = "build.gradle" if declared is None else "gradle.lockfile"
        return {"ecosystem": "gradle", "status": "unmeasured",
                "reason": "%s missing - a clean bill is not issued" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES if c != "version_absent"} | {"version_absent": 0}
    for (g, a), v in sorted(declared.items()):
        lv = locked.get((g, a))
        if lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": "%s:%s" % (g, a), "declared": v, "locked": "", "cls": "manifest_only"})
        elif lv == v:
            counts["matched"] += 1
        else:
            counts["drifted"] += 1
            rows.append({"name": "%s:%s" % (g, a), "declared": v, "locked": lv, "cls": "drifted"})
    for (g, a) in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": "%s:%s" % (g, a), "declared": "(none)", "locked": locked[(g, a)], "cls": "lock_only"})
    return {"ecosystem": "gradle", "status": "measured", "declared_count": len(declared),
            "locked_count": len(locked), "counts": counts, "rows": rows}


def analyse_project(root: str) -> Dict[str, Any]:
    res: Dict[str, Any] = {"root": root, "ecosystems": []}
    pom, mlock = os.path.join(root, "pom.xml"), os.path.join(root, "maven-lockfile.json")
    if os.path.isfile(pom) or os.path.isfile(mlock):
        res["ecosystems"].append(analyse_maven(pom, mlock))
    else:
        res["ecosystems"].append({"ecosystem": "maven", "status": "absent",
                                  "reason": "no pom.xml or maven-lockfile.json in this tree"})
    if os.path.isfile(os.path.join(root, "build.gradle")) or os.path.isfile(os.path.join(root, "gradle.lockfile")):
        res["ecosystems"].append(analyse_gradle(root))
    else:
        res["ecosystems"].append({"ecosystem": "gradle", "status": "absent",
                                  "reason": "no build.gradle or gradle.lockfile in this tree"})
    res["drift_total"] = sum(
        sum(v for k, v in e.get("counts", {}).items() if k != "matched" and isinstance(v, int))
        for e in res["ecosystems"] if e.get("status") == "measured")
    res["note"] = ("version_absent는 pom이 버전을 선언하지 않아(부모 BOM·property 관리) matched도 drifted도 "
                   "아니게 별도 집계한다. 드리프트는 실측이지 강제가 아니다 - 재생성은 운영자의 수동 명령이다.")
    return res


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# JVM 매니페스트↔락 드리프트 [O]", ""]
    for e in res["ecosystems"]:
        if e["status"] in ("unmeasured", "absent"):
            lines.append("- %s: %s" % (e["ecosystem"], e["reason"]))
            continue
        c = e["counts"]
        lines.append("- %s: 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · version_absent %d" % (
            e["ecosystem"], e["declared_count"], e["locked_count"],
            c["matched"], c["drifted"], c["manifest_only"], c["lock_only"], c["version_absent"]))
        bad = [r for r in e["rows"] if r["cls"] != "matched"]
        if bad:
            lines += ["  | 좌표 | 선언 | 락 | 분류 |", "  |---|---|---|---|"]
            lines += ["  | %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                      for r in bad[:10]]
    lines += ["", "드리프트 합계: %d건" % res["drift_total"], "", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "jvm_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "jvm_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
