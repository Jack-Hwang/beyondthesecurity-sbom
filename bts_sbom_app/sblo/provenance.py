"""SBLO provenance — the git lane.

Algorithm CONTRACT follows Understand's shipped ``und_lib/git_util.py`` (gitAuthors / gitHashes /
gitIsoDates / hasGit / daysSinceModifiedLineDict — REA R6): per-file author sets, commit counts,
last commit hash and ISO date, and the line-level "days since modified" age metric. Reimplemented
with stdlib subprocess calls to ``git log`` / ``git blame -p`` (no copied code). Every command is
bounded and every failure degrades to an absent field with the reason - a component outside a git
repo is stated, never invented."""
from __future__ import annotations

import os
import subprocess
import time
from typing import Any, Dict, List, Optional

from .. import workspace


def _git(args: List[str], cwd: str, timeout: float = 30.0) -> Optional[str]:
    try:
        safe = workspace.git_as_it_is(cwd)                             # the folder's own config runs nothing
        if safe is None:
            return None
        p = subprocess.run(safe[0] + args, cwd=cwd, capture_output=True, text=True, env=safe[1],
                           encoding="utf-8", errors="replace", timeout=timeout)
        if p.returncode != 0:
            return None
        return p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None


def has_git(path: str) -> bool:
    """True when ``path`` (a file OR a directory) lives inside a git work tree (Understand's hasGit
    contract). A directory checks from itself - dirname would look OUTSIDE the repo."""
    cwd = path if os.path.isdir(path) else (os.path.dirname(path) or ".")
    return _git(["rev-parse", "--is-inside-work-tree"], cwd) is not None


def file_provenance(root: str, rel_path: str, now_ts: Optional[float] = None) -> Dict[str, Any]:
    """One file's provenance: authors, commit count, last hash, last ISO date, days since last
    modification. Absent fields stay None (outside a repo / not committed yet / git missing)."""
    import datetime
    out: Dict[str, Any] = {"authors": [], "commit_count": 0, "last_hash": None,
                           "last_iso_date": None, "days_since_modified": None}
    log = _git(["log", "--follow", "--format=%an|%H|%aI", "--", rel_path.replace("/", os.sep)],
               cwd=root)
    if not log:
        return out
    lines = [ln for ln in log.splitlines() if ln.strip()]
    out["commit_count"] = len(lines)
    seen: List[str] = []
    for ln in lines:
        an, hh, iso = (ln.split("|", 2) + ["", "", ""])[:3]
        if an and an not in seen:
            seen.append(an)
        if not out["last_hash"] and hh:
            out["last_hash"] = hh
        if not out["last_iso_date"] and iso:
            out["last_iso_date"] = iso
            try:
                t = datetime.datetime.fromisoformat(iso)
                now = now_ts or time.time()
                out["days_since_modified"] = round(max(0.0, now - t.timestamp()) / 86400.0, 1)
            except ValueError:
                pass
    out["authors"] = seen
    return out


def line_age_days(root: str, rel_path: str, max_lines: int = 400) -> Dict[int, float]:
    """daysSinceModifiedLineDict contract (bounded to the first ``max_lines`` lines): for each 1-based
    line, the days since that line was last touched. ``git blame -p`` headers carry the commit hash
    and epoch seconds; ``\\t``-prefixed body lines follow in line order."""
    out: Dict[int, float] = {}
    blame = _git(["blame", "--no-textconv", "-p", "--", rel_path.replace("/", os.sep)], cwd=root, timeout=60.0)
    if not blame:
        return out
    now = time.time()
    commit_ts: Dict[str, float] = {}
    current: Optional[str] = None
    idx = 0
    for ln in blame.splitlines():
        if ln.startswith("\t"):                                  # the file content line (one per number)
            idx += 1
            if idx > max_lines:
                break
            if current and current in commit_ts:
                out[idx] = round(max(0.0, now - commit_ts[current]) / 86400.0, 1)
            continue
        if ln.startswith(("author-time ", "committer-time ")):
            if current:
                try:
                    commit_ts[current] = float(ln.split(" ")[1])
                except (ValueError, IndexError):
                    pass
            continue
        fields = ln.split(" ")
        if len(fields) >= 3 and len(fields[0]) == 40 and all(ch in "0123456789abcdef" for ch in fields[0]):
            current = fields[0]
    return out
