"""Round 28: SBOM freshness (the record's lineage commit vs a checkout's HEAD, clean-room) -
exact_match / behind-N / diverged / unknown_commit / no_git, all through git alone,
measured not gated.
AC: BSA-AC-1543.
"""
from __future__ import annotations

import json
import subprocess

from bts_sbom_app.sbom_freshness import check, head_commit, report, write_report


def _git_init(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    def run(*args):
        subprocess.run(["git", "-C", str(root), "-c", "user.email=t@t", "-c", "user.name=t",
                        *args], check=True, capture_output=True)
    (root / "a.txt").write_text("one\n", encoding="utf-8")
    run("init", "-q")
    run("add", "-A")
    run("commit", "-qm", "c1")
    return root


def _record(tmp_path, commit):
    p = tmp_path / "rec.json"
    p.write_text(json.dumps({"name": "demo", "components": [], "vulns": [],
                             "lineage": {"commit": commit}}), encoding="utf-8")
    return str(p)


def test_exact_match(tmp_path):
    root = _git_init(tmp_path)
    head = head_commit(str(root))
    res = check(str(root), head)
    assert res["verdict"] == "exact_match" and res["commits_behind"] == 0


def test_behind_measured(tmp_path):
    root = _git_init(tmp_path)
    base = head_commit(str(root))
    (root / "a.txt").write_text("two\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-aqm", "c2"], check=True, capture_output=True)
    res = check(str(root), base)
    assert res["verdict"] == "behind" and res["commits_behind"] == 1


def test_unknown_commit_honest(tmp_path):
    root = _git_init(tmp_path)
    res = check(str(root), "f" * 40)
    assert res["verdict"] == "unknown_commit" and "cannot be measured" in res["reason"]


def test_diverged_honest(tmp_path):
    root = _git_init(tmp_path)
    orphan = tmp_path / "orphan"
    orphan.mkdir()
    subprocess.run(["git", "-C", str(orphan), "-c", "user.email=t@t", "-c", "user.name=t",
                    "init", "-q"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(orphan), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "--allow-empty", "-qm", "orphan"], check=True, capture_output=True)
    other_head = head_commit(str(orphan))
    assert other_head                                     # sanity: orphan repo has a commit
    # fetch the orphan commit object into root without making it an ancestor
    subprocess.run(["git", "-C", str(root), "fetch", "-q", str(orphan), "HEAD"], check=True, capture_output=True)
    fetched = subprocess.run(["git", "-C", str(root), "rev-parse", "FETCH_HEAD"],
                             capture_output=True, text=True).stdout.strip()
    res = check(str(root), fetched)
    assert res["verdict"] == "diverged" and res["commits_behind"] is None


def test_no_git_checkout_honest(tmp_path):
    res = check(str(tmp_path / "plain"), "a" * 40)      # not a git repo
    assert res["verdict"] == "no_git"


def test_report_full_path(tmp_path):
    root = _git_init(tmp_path)
    head = head_commit(str(root))
    rec = _record(tmp_path, head)
    res = report(rec, str(root))
    assert res["status"] == "measured" and res["verdict"] == "exact_match"
    assert "record_age_days" in res and res["record_age_days"] == 0
    arts = write_report(res, str(tmp_path / "out"))
    assert "exact_match" in open(arts[0], encoding="utf-8").read()
    assert json.load(open(arts[1], encoding="utf-8"))["verdict"] == "exact_match"


def test_record_without_lineage_honest(tmp_path):
    p = tmp_path / "bare.json"
    p.write_text(json.dumps({"name": "x", "components": [], "vulns": []}), encoding="utf-8")
    res = report(str(p), str(tmp_path))
    assert res["status"] == "no_lineage" and "cannot be measured" in res["reason"]
    arts = write_report(res, str(tmp_path / "out"))
    assert "측정 불가" in open(arts[0], encoding="utf-8").read()   # Korean honesty note rendered


def test_cli_sbom_freshness(tmp_path):
    from bts_sbom_app.cli import main
    root = _git_init(tmp_path)
    ev = tmp_path / "ev"
    ev.mkdir()
    rec = _record(ev, head_commit(str(root)))
    rc = main(["sbom-freshness", "--file", rec, "--checkout", str(root),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and (tmp_path / "out" / "sbom_freshness.json").is_file()


def test_broken_record_access_failure(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{broken", encoding="utf-8")
    res = report(str(p), str(tmp_path))
    assert res["status"] == "access_failure"
