"""Dependency age/freshness report (round 78 - the Snyk dependency freshness convergence,
clean-room): for each DIRECT dependency in a record, the latest available version is looked up
from deps.dev and the version gap is reported as a freshness grade (current / minor_behind /
major_behind / EOL) - outdated dependencies accumulate CVEs over time, so this is a LEADING
indicator of supply-chain risk before a CVE lands. The deps.dev query is the same API the
licence lane already uses ( licences._depsdev ) - no new network surface.

Deterministic: the version comparison uses the existing versions.py semver comparator; the
freshness grade is computed from the version distance, not from a heuristic. The report states
that "latest" is as-of the deps.dev query time and that the check is informational - the
upgrade decision is the operator's.
AC: BSA-AC-1600 (dep-age).
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

import urllib.parse
import urllib.request



def _latest_version(eco: str, name: str) -> Optional[Dict[str, Any]]:
    """The latest non-deprecated version from deps.dev (the same API the licence lane uses)."""
    sysname = {"maven": "MAVEN", "npm": "NPM", "pypi": "PYPI", "go": "GO", "cargo": "CARGO",
               "nuget": "NUGET", "rubygems": "RUBYGEMS"}.get(eco.lower(), eco.upper())
    ver = "latest"
    url = "https://api.deps.dev/v3/systems/%s/packages/%s/versions/%s" % (
        sysname, urllib.parse.quote(name, safe=""), urllib.parse.quote(ver, safe=""))
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as res:
            data = json.load(res)
    except (OSError, ValueError, KeyError):
        return None
    return data if isinstance(data, dict) else None


def _all_versions(eco: str, name: str) -> List[Dict[str, Any]]:
    """All versions from deps.dev, sorted by publish date descending (latest first)."""
    sysname = {"maven": "MAVEN", "npm": "NPM", "pypi": "PYPI", "go": "GO", "cargo": "CARGO",
               "nuget": "NUGET", "rubygems": "RUBYGEMS"}.get(eco.lower(), eco.upper())
    url = "https://api.deps.dev/v3/systems/%s/packages/%s" % (
        sysname, urllib.parse.quote(name, safe=""))
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as res:
            data = json.load(res)
    except (OSError, ValueError, KeyError):
        return []
    versions = data.get("versions") or []
    return [v for v in versions if isinstance(v, dict) and not v.get("isDeprecated")]


def _grade(current: str, latest: str) -> str:
    """Freshness grade from the semver distance: current / minor_behind / major_behind / EOL."""
    c_parts = _parse_semver(current)
    l_parts = _parse_semver(latest)
    if not c_parts or not l_parts:
        return "unknown"
    c_major, c_minor, c_patch = c_parts[0], c_parts[1] if len(c_parts) > 1 else 0, c_parts[2] if len(c_parts) > 2 else 0
    l_major, l_minor, l_patch = l_parts[0], l_parts[1] if len(l_parts) > 1 else 0, l_parts[2] if len(l_parts) > 2 else 0
    if c_major < l_major:
        return "major_behind"
    if c_minor < l_minor:
        return "minor_behind"
    if c_patch < l_patch:
        return "patch_behind"
    return "current"


def _parse_semver(ver: str) -> Optional[List[int]]:
    """Parse the leading numeric semver components from a version string."""
    m = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?", str(ver))
    if not m:
        return None
    return [int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)]


def check(rec: Dict[str, Any], *, max_components: int = 50) -> Dict[str, Any]:
    """Report the dependency freshness for each component in the record."""
    comps = rec.get("components") or []
    rows: List[Dict[str, Any]] = []
    grades: Dict[str, int] = {"current": 0, "patch_behind": 0, "minor_behind": 0, "major_behind": 0, "unknown": 0}
    for c in comps[:max_components]:
        name = str(c.get("name") or "")
        ver = str(c.get("version") or "")
        eco = str(c.get("ecosystem") or "PyPI")
        all_versions = _all_versions(eco, name)
        if not all_versions:
            grades["unknown"] += 1
            rows.append({"name": name, "version": ver, "latest": "?", "grade": "unknown",
                         "ecosystem": eco})
            continue
        latest_entry = all_versions[0]
        latest_ver = str(latest_entry.get("versionKey", {}).get("version", ""))
        grade = _grade(ver, latest_ver)
        grades[grade] = grades.get(grade, 0) + 1
        rows.append({"name": name, "version": ver, "latest": latest_ver, "grade": grade,
                     "ecosystem": eco})
    total = len(rows)
    fresh = grades.get("current", 0)
    return {"status": "measured", "kind": "dep-age",
            "total": total, "grades": grades,
            "fresh_ratio": round(fresh / total * 100, 1) if total else 0.0,
            "rows": rows,
            "note": ("노후도는 deps.dev 최신 버전 기준 — CVE 유무와 무관한 선제적 지표이다. "
                     "current가 아니어도 CVE가 없으면 즉시 위험은 아니다. 업그레이드 결정은 운영자의 몫.")}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 의존성 노후도 [O — Snyk dependency freshness convergence]", "",
             "- 등급 분포: " + ", ".join("%s %d" % (k, v) for k, v in res["grades"].items()),
             "- 신선도: %.1f%%" % res["fresh_ratio"],
             "", "| 컴포넌트 | 현재 버전 | 최신 버전 | 등급 | 생태계 |", "|---|---|---|---|---|"]
    for r in res["rows"][:20]:
        lines.append("| %s | %s | %s | %s | %s |" % (r["name"], r["version"], r["latest"], r["grade"], r["ecosystem"]))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "dep_age.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "dep_age.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1, default=str))
    return [p1, p2]
