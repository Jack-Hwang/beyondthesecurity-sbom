"""SBOM freshness (round 28 - the is-this-SBOM-still-about-this-source check that CRA
refresh expectations and Docker Scout's "base image updated" nudges imply, clean-room):
a record's lineage commit is compared with a checkout's HEAD through git alone - exact
match, an ancestor N commits behind (rev-list count), a diverged commit present but not
an ancestor, or a commit unknown to the checkout where freshness cannot be measured and
is reported as such. The record file's age in days is measured alongside as data, and
nothing here gates - the operator decides whether the distance matters.
AC: BSA-AC-1543.
"""
from __future__ import annotations

import datetime
import json
import os
import subprocess
from typing import Any, Dict, Optional, Tuple


def _git(args: Tuple[str, ...], cwd: str) -> Optional[str]:
    try:
        out = subprocess.run(["git", "-C", cwd, *args], capture_output=True,
                             text=True, timeout=60)
        if out.returncode != 0:
            return None
        return out.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None


def head_commit(checkout: str) -> Optional[str]:
    return _git(("log", "-1", "--format=%H"), checkout)


def check(checkout: str, lineage_commit: str) -> Dict[str, Any]:
    """Classify the distance between a record's lineage commit and a checkout HEAD."""
    head = head_commit(checkout)
    if head is None:
        return {"verdict": "no_git", "reason": "checkout is not a git repository - freshness cannot be measured",
                "head": None, "lineage": lineage_commit, "commits_behind": None}
    if lineage_commit == head:
        return {"verdict": "exact_match", "head": head, "lineage": lineage_commit,
                "commits_behind": 0,
                "reason": "the record was scanned at the checkout's current HEAD"}
    known = _git(("cat-file", "-e", lineage_commit + "^{commit}"), checkout)
    if known is None:
        return {"verdict": "unknown_commit",
                "head": head, "lineage": lineage_commit, "commits_behind": None,
                "reason": "the lineage commit does not exist in this checkout (scanned from another clone?) - freshness cannot be measured"}
    ancestor = _git(("merge-base", "--is-ancestor", lineage_commit, "HEAD"), checkout)
    if ancestor is None:
        return {"verdict": "diverged", "head": head, "lineage": lineage_commit,
                "commits_behind": None,
                "reason": "the lineage commit exists but is not an ancestor of HEAD (history rewritten?) - freshness cannot be measured"}
    behind = _git(("rev-list", "--count", lineage_commit + "..HEAD"), checkout)
    behind_n = int(behind) if behind else 0
    return {"verdict": "behind", "head": head, "lineage": lineage_commit,
            "commits_behind": behind_n,
            "reason": "the record is %d commit(s) behind the checkout's HEAD" % behind_n}


def report(record_path: str, checkout: str) -> Dict[str, Any]:
    """Freshness of one record against one checkout, plus the record's file age as data."""
    try:
        with open(record_path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError) as e:
        return {"status": "access_failure", "reason": "record unreadable: %s" % e}
    lineage = rec.get("lineage") or {}
    commit = str(lineage.get("commit") or "")
    if not commit:
        return {"status": "no_lineage", "project": rec.get("name", ""),
                "reason": "the record carries no lineage commit - freshness cannot be measured",
                "note": "lineage 없는 기록은 측정 불가다 - 신선하다고 보고하지 않는다."}
    res = check(checkout, commit)
    res.update({"status": "measured", "project": rec.get("name", ""),
                "record": os.path.basename(record_path),
                "record_age_days": max(0, (datetime.datetime.now()
                                           - datetime.datetime.fromtimestamp(os.path.getmtime(record_path))).days)})
    res["note"] = ("거리는 실측 데이터다 - 신선도 임계 게이트가 아니며 운영자가 판단한다. "
                   "unknown_commit과 diverged는 측정 불가를 정직하게 보고한다.")
    return res


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") in ("access_failure", "no_lineage"):
        return "# SBOM 신선도\n\n- 측정 불가: %s\n\n%s\n" % (res["reason"], res.get("note", ""))
    lines = ["# SBOM 신선도 [O]", ""]
    lines += ["- %s (%s): **%s**" % (res.get("project") or "(project)", res.get("record"), res["verdict"])]
    lines.append("- %s" % res["reason"])
    lines.append("- 기록 경과 %d일 · HEAD %s · lineage %s" % (
        res.get("record_age_days", 0), (res.get("head") or "?")[:12], (res.get("lineage") or "?")[:12]))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> list:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "sbom_freshness.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "sbom_freshness.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
