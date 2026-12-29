"""Vulnerability trend series (round 27 - Dependency-Track's portfolio trend / Snyk's
trend widgets convergence, clean-room): every analysed record found under an evidence
tree contributes one data point - project name, the record file's modification time as
the scan timestamp, the scanned commit from the lineage, and vulnerability counts by
severity. Points are grouped per project, sorted oldest first, and the direction of the
total count is measured across consecutive points. A series with fewer than 2 points is
reported as data, not a trend - never extrapolated. Machine-readable CSV accompanies the
markdown report.
AC: BSA-AC-1542.
"""
from __future__ import annotations

import csv
import datetime
import json
import os
from typing import Any, Dict, List, Optional, Tuple

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_SKIP_SUFFIX = (".cdx.json", ".spdx.json", ".vex.json")
_SKIP_NAMES = ("summary.json",)


def _sev_counts(vulns: Any) -> Dict[str, int]:
    counts = {s: 0 for s in _SEVERITIES}
    for v in vulns or []:
        if isinstance(v, dict):
            sev = str(v.get("severity") or "UNKNOWN").upper()
            counts[sev if sev in counts else "UNKNOWN"] += 1
    return counts


def collect_point(path: str) -> Optional[Dict[str, Any]]:
    """One (timestamp, commit, severity counts) point from a record file; None when not a record."""
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or "components" not in d or "vulns" not in d:
        return None
    mtime = os.path.getmtime(path)
    ts = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%dT%H:%M:%S")
    lineage = d.get("lineage") or {}
    name = str(d.get("name") or os.path.basename(path).replace(".prev.json", "").replace(".json", ""))
    counts = _sev_counts(d.get("vulns"))
    return {"project": name, "timestamp": ts, "epoch": mtime,
            "commit": str(lineage.get("commit") or "")[:12],
            "total": sum(counts.values()), "counts": counts, "file": os.path.basename(path)}


def collect(root: str) -> List[Dict[str, Any]]:
    """Find record files under an evidence tree (runs/<proj>/*.json and prev variants)."""
    points: List[Dict[str, Any]] = []
    if not os.path.isdir(root):
        return points
    for dp, _dns, fns in os.walk(root):
        if os.path.basename(dp) in ("cache", "e2e_demo"):
            continue
        for fn in sorted(fns):
            if not fn.endswith(".json") or fn.endswith(_SKIP_SUFFIX) or fn in _SKIP_NAMES:
                continue
            p = collect_point(os.path.join(dp, fn))
            if p:
                points.append(p)
    points.sort(key=lambda x: x["epoch"])
    return points


def series(root: str) -> Dict[str, Any]:
    """Group points per project and measure the direction of the total count."""
    points = collect(root)
    by_proj: Dict[str, List[Dict[str, Any]]] = {}
    for p in points:
        by_proj.setdefault(p["project"], []).append(p)
    projects: List[Dict[str, Any]] = []
    for name in sorted(by_proj):
        pts = by_proj[name]
        if len(pts) >= 2:
            first, last = pts[0], pts[-1]
            delta = last["total"] - first["total"]
            direction = "flat" if delta == 0 else ("increasing" if delta > 0 else "decreasing")
            sev_delta = {s: last["counts"][s] - first["counts"][s]
                         for s in _SEVERITIES if last["counts"][s] != first["counts"][s]}
            verdict = "%s over %d points (%+d total, earliest %s)" % (
                direction, len(pts), delta, first["timestamp"])
        else:
            direction = None
            sev_delta = {}
            verdict = "1 point - data, not a trend; no direction is claimed"
        projects.append({"project": name, "points": len(pts),
                         "latest": pts[-1], "earliest": pts[0],
                         "direction": direction, "total_delta": (pts[-1]["total"] - pts[0]["total"]) if len(pts) >= 2 else None,
                         "severity_delta": sev_delta, "verdict": verdict})
    return {"root": root, "records_scanned": len(points),
            "projects": projects,
            "project_count": len(projects),
            "trend_projects": sum(1 for p in projects if p["direction"]),
            "note": "2포인트 미만 시계열은 데이터지 트렌드가 아니다 - 방향을 주장하지 않는다. "
                    "타임스탬프는 기록 파일의 수정 시각(스캔 시각 실측)이며 방향은 파일 mtime의 정렬로만 측정한다."}


def write_csv(res: Dict[str, Any], out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "vuln_trend.csv")
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["project", "timestamp", "commit"] + list(_SEVERITIES) + ["total"])
        for proj in res["projects"]:
            pts = [proj["earliest"], proj["latest"]] if proj["points"] >= 2 else [proj["latest"]]
            for pt in pts:
                w.writerow([pt["project"], pt["timestamp"], pt["commit"]]
                           + [pt["counts"][s] for s in _SEVERITIES] + [pt["total"]])
    return path


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 취약점 트렌드 [O]", ""]
    lines += ["- 기록 %d개 · 프로젝트 %d개 · 트렌드 산출 프로젝트 %d개" % (
        res["records_scanned"], res["project_count"], res["trend_projects"]), ""]
    for p in res["projects"]:
        lines.append("- **%s**: %s" % (p["project"], p["verdict"]))
        if p["severity_delta"]:
            lines.append("  - 심각도 변화: %s" % ", ".join(
                "%s %+d" % (s, d) for s, d in sorted(p["severity_delta"].items())))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    arts = [os.path.join(out_dir, "vuln_trend.md"),
            os.path.join(out_dir, "vuln_trend.json"),
            write_csv(res, out_dir)]
    _w(arts[0], render_md(res))
    _w(arts[1], json.dumps(res, ensure_ascii=False, indent=1))
    return arts
