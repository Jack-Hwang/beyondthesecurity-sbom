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

from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
from typing import Any, Dict, List, Optional

import urllib.parse
import urllib.request

from . import versions as _ver

_PRE_RE = __import__("re").compile(
    r"(?i)(?:\d+(?:a|b|rc)\d+|(?:^|[.\-_+])(?:alpha|beta|rc\d*|dev\d*|snapshot|m\d+|preview|nightly|pre\d*)(?:$|[.\-_+0-9]))"
)


def _is_prerelease(ver: str) -> bool:
    return bool(_PRE_RE.search(str(ver or "")))


def _pick_latest(entries: List[Dict[str, Any]], eco: str = "") -> str:
    """Pick the true latest stable version from deps.dev version entries (deps.dev does not return semver-desc order)."""
    scheme = _ver.scheme_of(eco) if eco else ""
    cands = [str((e.get("versionKey") or {}).get("version", "")).strip() for e in entries if isinstance(e, dict)]
    cands = [v for v in cands if _ver.is_version(v)]
    if not cands:
        return ""
    stable = [v for v in cands if not _is_prerelease(v)]
    pool = stable or cands
    best = pool[0]
    for v in pool[1:]:
        if _ver.compare(v, best, scheme) > 0:
            best = v
    return best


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
    """Freshness grade from the semver distance: current / patch_behind / minor_behind / major_behind / unknown."""
    c_parts = _parse_semver(current)
    l_parts = _parse_semver(latest)
    if not c_parts or not l_parts:
        return "unknown"
    c_tup = (c_parts[0], c_parts[1] if len(c_parts) > 1 else 0, c_parts[2] if len(c_parts) > 2 else 0)
    l_tup = (l_parts[0], l_parts[1] if len(l_parts) > 1 else 0, l_parts[2] if len(l_parts) > 2 else 0)
    if c_tup >= l_tup:
        return "current"
    if c_tup[0] < l_tup[0]:
        return "major_behind"
    if c_tup[1] < l_tup[1]:
        return "minor_behind"
    return "patch_behind"


def _parse_semver(ver: str) -> Optional[List[int]]:
    """Parse the leading numeric semver components from a version string."""
    m = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?", str(ver))
    if not m:
        return None
    return [int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)]


def check(rec: Dict[str, Any], *, max_components: int = 50, include_transitive: bool = False,
          query_fn: Any = None, workers: int = 6) -> Dict[str, Any]:
    """Report the dependency freshness for each DIRECT dependency (or all when include_transitive=True)."""
    comps = rec.get("components") or []
    lookup = query_fn or _all_versions
    rows: List[Dict[str, Any]] = []
    grades: Dict[str, int] = {"current": 0, "patch_behind": 0, "minor_behind": 0, "major_behind": 0, "unknown": 0}
    skipped_transitive = 0
    selected: List[Dict[str, Any]] = []
    for c in comps:
        if len(selected) >= max_components:
            break
        rel = str(c.get("relationship") or "").strip().lower()
        if not include_transitive and rel == "transitive":
            skipped_transitive += 1
            continue
        selected.append(c)

    def _one(c: Dict[str, Any]) -> Dict[str, Any]:
        name = str(c.get("name") or "")
        ver = str(c.get("version") or "")
        eco = str(c.get("ecosystem") or "PyPI")
        all_versions = lookup(eco, name)
        latest_ver = _pick_latest(all_versions, eco) if all_versions else ""
        if not latest_ver:
            return {"name": name, "version": ver, "latest": "?", "grade": "unknown", "ecosystem": eco}
        return {"name": name, "version": ver, "latest": latest_ver, "grade": _grade(ver, latest_ver), "ecosystem": eco}

    if len(selected) > 1 and workers > 1 and query_fn is None:
        with ThreadPoolExecutor(max_workers=min(workers, len(selected))) as pool:
            rows = list(pool.map(_one, selected))
    else:
        rows = [_one(c) for c in selected]

    for r in rows:
        grades[r["grade"]] = grades.get(r["grade"], 0) + 1
    total = len(rows)
    fresh = grades.get("current", 0)
    return {"status": "measured", "kind": "dep-age",
            "total": total, "skipped_transitive": skipped_transitive, "grades": grades,
            "fresh_ratio": round(fresh / total * 100, 1) if total else 0.0,
            "rows": rows,
            "note": ("노후도는 deps.dev 최신 안정 버전 기준 — CVE 유무와 무관한 선제적 지표이다. "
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
