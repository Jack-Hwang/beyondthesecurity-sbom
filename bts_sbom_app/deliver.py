"""Patch delivery. The patch is produced on a work copy; delivery decides where it lands.

  branch   (default) leave the fix branch + commit in the work copy and return the diff - nothing outside the copy changes
  folder   export changed files (relative paths kept) + fix.patch + PATCH_REPORT.md into a destination folder
  inplace  apply fix.patch to the ORIGIN local folder (git apply, checked first) - needs allow_origin_write=True
  github   push the fix branch to a remote repository you name (https/ssh/file URL) - needs allow_push=True; optionally
           open a pull request with the ``gh`` CLI (open_pr=True)
Outward-facing steps (inplace, github, PR) are never taken implicitly: each requires its own explicit flag, every other
target is reversible by deleting the work copy / destination folder.
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
from typing import Any, Dict, Optional, Tuple

from . import patch as patchmod
from . import workspace
from .util import run, tree_hash


def _cell(value: Any) -> str:
    """Text from the analysed project on one line of the report: it adds no row or column, and where it could mention an
    account or open markup (the report is also a pull-request body) it is shown as code."""
    text = " ".join(str(value).split()).replace("|", "/")
    return "`%s`" % text.replace("`", "'") if re.search(r"@|<[A-Za-z/!]|\]\(", text) else text      # "<4.0" is not markup


def _report_md(res: Dict[str, Any]) -> str:
    lines = ["# BTS-SBOM dependency security update", "", "- approval digest: `%s`" % res.get("digest"), "- status: %s" % res.get("status")]
    if res.get("note"):
        lines.append("- note: %s" % _cell(res["note"]))
    lines.append("")
    lines.append("| component | from | to | status | file / note |")
    lines.append("|---|---|---|---|---|")
    for r in res.get("results", []):
        if r["status"] == "applied":
            note = ", ".join(r.get("files") or []) or r.get("file") or ""
            if r.get("unchecked"):
                note += " (not checked: %s)" % r["unchecked"]
        else:                                                     # why it was not done, and in which file
            why, name = r.get("manual_command") or r.get("detail") or "", r.get("file") or ""
            note = "%s: %s" % (name, why) if name and name not in why else why
        lines.append("| %s | %s | %s | %s | %s |" % (_cell(r["component"]), _cell(r["from"]), _cell(r["to"]), r["status"], _cell(note)))
    if res.get("regenerate"):
        lines += ["", "Regenerate lockfiles (not edited by BTS-SBOM):", ""] + ["- `%s`" % " ".join(str(x).split()).replace("`", "'")
                                                                          for x in res["regenerate"]]
    return "\n".join(lines) + "\n"


def _apply_groups(origin: str, files: list) -> list:
    """[(files, git options)] for ``git apply`` in the origin.  A file that holds no CR there is applied with line-ending
    conversion off: with core.autocrlf=true (the Git for Windows default) git would write every line of it as CRLF."""
    lf, other = [], []
    for rel in files:
        try:
            with open(os.path.join(origin, rel), "rb") as fh:
                crlf = b"\r" in fh.read()
        except OSError:                                       # missing or unreadable: git says what is wrong
            crlf = True
        (other if crlf else lf).append(rel)
    keep = ["-c", "core.autocrlf=false", "-c", "core.eol=lf", "-c", "core.safecrlf=false"]
    return [group for group in ((lf, keep), (other, [])) if group[0]]


def _fix_alone(work: str, snapshot: str, branch: str) -> Tuple[str, str]:
    """The changes made on top of the ``snapshot`` commit, re-made on the source's own commit in a throw-away index (the work
    copy is not touched).  (commit, "") or ("", why it cannot be done)."""
    rc, parent, _ = workspace.git(work, "rev-parse", "--verify", "-q", snapshot + "^")
    if rc != 0:
        return "", "the source has no git history of its own, so a push would publish the whole folder"
    tmp = tempfile.mkdtemp(prefix="bts_fix_index_")
    env = {"GIT_INDEX_FILE": os.path.join(tmp, "index")}
    diff_file = os.path.join(tmp, "fix.diff")
    try:
        for step in (("diff", "--no-ext-diff", "--no-textconv", "--binary", "--src-prefix=a/", "--dst-prefix=b/",
                      "--output=" + diff_file, snapshot, branch),
                     ("read-tree", parent.strip()), ("apply", "--cached", "--whitespace=nowarn", diff_file)):
            rc, _, _ = workspace.git(work, *step, env_extra=env)
            if rc != 0:
                return "", "your uncommitted changes touch the same lines as the fix: commit them first"
        rc, tree, _ = workspace.git(work, "write-tree", env_extra=env)
        _, message, _ = workspace.git(work, "log", "-1", "--format=%B", branch)
        rc2, commit, _ = workspace.git(work, "commit-tree", tree.strip(), "-p", parent.strip(), "-m", message.strip())
        return (commit.strip(), "") if rc == 0 and rc2 == 0 else ("", "git could not make the fix commit")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def deliver(work: str, res: Dict[str, Any], *, target: str = "branch", dest: Optional[str] = None, origin: Optional[str] = None,
            allow_origin_write: bool = False, remote_url: Optional[str] = None, allow_push: bool = False,
            open_pr: bool = False, pr_base: str = "main", branch: Optional[str] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"target": target, "ok": False}
    if res.get("status") != "applied" or not res.get("base_commit"):
        out["error"] = "nothing to deliver (patch status %s)" % res.get("status")
        return out
    df = patchmod.diff(work, res["base_commit"])
    out["diff_stat"] = df["stat"]
    if target == "branch":
        out.update(ok=True, branch=res.get("branch"), commit=res.get("commit"), where=work)
        return out
    if target == "folder":
        if not dest:
            out["error"] = "dest is required for target=folder"
            return out
        os.makedirs(dest, exist_ok=True)
        held = os.path.join(dest, "files")
        ours = {os.path.normcase(os.path.normpath(rel)) for rel in res.get("changed_files", [])}
        stale = sorted(rel for rel in (os.path.relpath(os.path.join(folder, name), held) for folder, _, names in os.walk(held) for name in names)
                       if os.path.normcase(rel) not in ours)              # nothing is deleted: the folder is the operator's
        for rel in res.get("changed_files", []):
            dp = os.path.join(dest, "files", rel)
            os.makedirs(os.path.dirname(dp), exist_ok=True)
            shutil.copy2(os.path.join(work, rel), dp)
        if not patchmod.write_diff(work, res["base_commit"], os.path.join(dest, "fix.patch")):
            out["error"] = "git could not write the fix as a patch"
            return out
        with open(os.path.join(dest, "PATCH_REPORT.md"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(_report_md(res))
            if stale:
                fh.write("\nNot part of this fix, although in files/ (left there before it was delivered):\n\n"
                         + "".join("- %s\n" % _cell(rel.replace(os.sep, "/")) for rel in stale))
        out.update(ok=True, dest=dest, files=len(res.get("changed_files", [])))
        if stale:
            out["stale_files"] = [rel.replace(os.sep, "/") for rel in stale]
        return out
    if target == "inplace":
        if not allow_origin_write:
            out["error"] = "refused: inplace delivery modifies the origin folder and needs allow_origin_write=True"
            return out
        if not origin or not os.path.isdir(origin):
            out["error"] = "origin folder not found"
            return out
        safe = workspace.git_as_it_is(origin)                       # git apply runs the folder's clean filters
        if safe is None:
            out["error"] = "refused: this git is too old to switch off the folder's own filters (2.31 or later)"
            return out
        git_cmd, env = safe
        changed = patchmod.changed_between(work, res["base_commit"])
        tmp = tempfile.mkdtemp(prefix="bts_sbom_app_fix_")
        try:
            patches = []
            for i, (files, keep) in enumerate(_apply_groups(origin, changed or [])):
                path = os.path.join(tmp, "%d.patch" % i)
                if not patchmod.write_diff(work, res["base_commit"], path, files):
                    changed = None
                    break
                patches.append((path, git_cmd + keep))
            if not changed:
                out["error"] = "git could not write the fix as a patch"
                return out
            for path, cmd in patches:                                # every part is checked before any is applied
                rc, _, err = run(cmd + ["apply", "--check", "--unsafe-paths", "--directory=.", path], cwd=origin, env=env)
                if rc != 0:
                    out["error"] = "patch does not apply cleanly to the origin (it changed since the copy was taken): " + err.strip()[-200:]
                    return out
            before = tree_hash(origin)
            error = None
            for path, cmd in patches:
                rc, _, err = run(cmd + ["apply", "--unsafe-paths", path], cwd=origin, env=env)
                if rc != 0:
                    error = err.strip()[-200:]
                    break
            out.update(ok=error is None, origin=origin, origin_changed=before != tree_hash(origin), error=error)
            return out
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if target == "github":
        if not allow_push:
            out["error"] = "refused: pushing to a remote needs allow_push=True"
            return out
        if not remote_url or not re.match(r"^(https://|ssh://|git@|file://)", remote_url):
            out["error"] = "remote_url must be an https/ssh/file git URL"
            return out
        br = branch or res.get("branch") or "bts-sbom/auto-fix"
        push = br
        rc, snapshot, _ = workspace.git(work, "config", "--get", workspace.SNAPSHOT_KEY)
        if rc == 0 and snapshot.strip():                            # uncommitted work sits under the fix: send the fix alone
            push, why = _fix_alone(work, snapshot.strip(), br)
            if why:
                out["error"] = "refused: " + why
                return out
        rc, _, err = workspace.git(work, "push", "--", remote_url, "%s:refs/heads/%s" % (push, br), timeout=300)
        out.update(ok=rc == 0, pushed=rc == 0, remote=remote_url, branch=br, error=None if rc == 0 else err.strip()[-300:])
        if rc == 0 and open_pr:
            m = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?$", remote_url)
            if not m:
                out["pr_error"] = "pull requests are only opened for github.com remotes"
            else:
                rc2, so, er2 = run(["gh", "pr", "create", "--repo", m.group(1), "--head", br, "--base", pr_base,
                                    "--title", "BTS-SBOM: dependency security update",
                                    "--body", _report_md(res)], cwd=work, timeout=120)
                out["pr_url"] = so.strip().splitlines()[-1] if rc2 == 0 and so.strip() else None
                if rc2 != 0:
                    out["pr_error"] = er2.strip()[-300:]
        return out
    out["error"] = "unknown target %r (branch|folder|inplace|github)" % target
    return out
