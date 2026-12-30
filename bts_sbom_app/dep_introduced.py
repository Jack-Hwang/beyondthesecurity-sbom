"""Dependency introduction commit tracking (round 43 - the introduced-in-commit question
Snyk answers for a vulnerable dependency, clean-room): the lockfile's git history is walked
through `git log -p` and added lines containing both the package name and the version
string are collected as introduction candidates, the oldest of which is the introduction
commit with its hash, ISO date, author and age in days. The match is a stated heuristic -
line formats differ across lockfile families, and some embed name and version on one line
(requirements.txt, pnpm keys) while others split them (package-lock, Cargo.lock) - so a
version currently in the file whose introduction no diff line matches is reported
not_found_history with the honesty that it predates the tracked history or its format is
not line-matched: unmeasured for that pair, never guessed. Only added lines count; the
tool mutates nothing and runs no network.
AC: BSA-AC-1558.
"""
from __future__ import annotations

import datetime
import json
import os
import subprocess
from typing import Any, Dict, List, Optional


def _git(args: List[str], cwd: str) -> Optional[str]:
    try:
        out = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True,
                             timeout=120)
        if out.returncode != 0:
            return None
        return out.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None


def _added_lines(history: str) -> List[Dict[str, str]]:
    """Commit metadata + added lines from a `git log -p` patch stream."""
    commits: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for line in history.splitlines():
        if line.startswith("commit "):
            cur = {"commit": line[7:].strip(), "added": []}
            commits.append(cur)
        elif cur is not None:
            if line.startswith("Author:"):
                cur["author"] = line[7:].strip().split(" <")[0]
            elif line.startswith("CommitDate:") or line.startswith("AuthorDate:"):
                cur["date_raw"] = line.split(":", 1)[1].strip()
            elif line.startswith("+") and not line.startswith("+++"):
                cur["added"].append(line[1:])
    return commits


def introduced(root: str, lockfile_rel: str, package: str, version: str) -> Dict[str, Any]:
    """Find the oldest commit that added a line containing both package and version."""
    abs_root = os.path.abspath(root)
    if os.path.isfile(lockfile_rel):
        abs_lock = os.path.abspath(lockfile_rel)          # given relative to the caller's CWD
    else:
        abs_lock = os.path.join(abs_root, lockfile_rel)   # or relative to the checkout itself
    if not abs_lock.lower().startswith(abs_root.lower() + os.sep):
        return {"verdict": "outside_repo",
                "reason": "the lockfile is not inside the checkout directory - git cannot track it from here",
                "package": package, "version": version}
    rel = os.path.relpath(abs_lock, abs_root).replace(os.sep, "/")
    history = _git(["log", "-p", "--format=commit %H%nAuthor: %an%nCommitDate: %aI", "--", rel], root)
    if history is None:
        return {"verdict": "no_git", "reason": "the lockfile's repository is not a git repository or the file is untracked"}
    commits = _added_lines(history)
    matches: List[Dict[str, str]] = []
    for c in commits:
        for line in c["added"]:
            if package in line and version in line:
                matches.append(c)
                break
    if not matches:
        return {"verdict": "not_found_history",
                "reason": ("no added line contains both the package and the version - the introduction "
                           "predates the tracked history or this lockfile's format does not put them on "
                           "one line (heuristic matching, stated)"),
                "package": package, "version": version, "lockfile": rel, "commits_scanned": len(commits)}
    first = matches[-1]                                     # git log is newest-first; oldest is last
    try:
        dt = datetime.datetime.fromisoformat(first.get("date_raw", "").replace("Z", "+00:00"))
        age_days = max(0, (datetime.datetime.now(datetime.timezone.utc) - dt).days)
    except ValueError:
        age_days = None
    return {"verdict": "introduced", "package": package, "version": version, "lockfile": rel,
            "commit": first["commit"], "author": first.get("author", "?"),
            "date": first.get("date_raw", ""), "age_days": age_days,
            "commits_scanned": len(commits),
            "reason": "the oldest commit whose added lines contain the package and the version (%d commit(s) scanned)" % len(commits),
            "note": "매칭은 이름과 버전이 같은 줄에 있는 + 라인을 보는 명시된 휴리스틱이다 - 락파일 "
                    "포맷에 따라 이름과 버전이 분리된 줄에 있으면 못 찾고 그때는 not_found_history로 "
                    "정직하게 보고한다. 이 도구는 이력을 읽을 뿐 아무것도 바꾸지 않는다."}


def report(root: str, lockfile: str, package: str, version: str) -> Dict[str, Any]:
    res = introduced(root, lockfile, package, version)
    if res["verdict"] != "introduced":
        res["note"] = "이력 추적은 관측이지 원한이 아니다 - 도입 커밋은 되돌릴 지점을 알려줄 뿐이다."
        return res
    res["note"] = ("도입 커밋은 되돌릴 지점을 알려준다 - 이력 추적은 관측이지 원한이 아니며 이 도구는 "
                   "아무것도 바꾸지 않는다. 매칭은 명시된 휴리스틱이다.")
    return res


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 의존성 도입 커밋 [O]", ""]
    lines.append("- 판정: **%s**" % res["verdict"])
    lines.append("- %s" % res["reason"])
    if res["verdict"] == "introduced":
        lines.append("- %s @ %s" % (res["package"], res["version"]))
        lines.append("- 도입: %s (%s, 경과 %s일)" % (
            res["commit"][:12], res.get("author"), res.get("age_days")))
        lines.append("- 커밋 스캔 %d개 · 락파일 %s" % (res["commits_scanned"], res["lockfile"]))
    lines += ["", res.get("note", "")]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "dep_introduced.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "dep_introduced.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
