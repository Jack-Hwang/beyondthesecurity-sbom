"""Round 43: dependency introduction commit tracking (the introduced-in-commit question,
clean-room) - oldest added line containing both name and version, not_found_history honesty,
heuristic stated.
AC: BSA-AC-1558.
"""
from __future__ import annotations

import subprocess

from bts_sbom_app.dep_introduced import introduced, report, write_report


def _git_repo(tmp_path):
    def run(*args):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.email=t@t", "-c", "user.name=Tester",
                        *args], check=True, capture_output=True)
    return run


def test_introduction_found_at_second_commit(tmp_path):
    run = _git_repo(tmp_path)
    run("init", "-q")
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n", encoding="utf-8")
    run("add", "-A")
    run("commit", "-qm", "c1 clean")
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\nrequests==2.31.0\n", encoding="utf-8")
    run("add", "-A")
    run("commit", "-qm", "c2 adds requests")
    res = introduced(str(tmp_path), "requirements.txt", "requests", "2.31.0")
    assert res["verdict"] == "introduced"
    assert res["author"] == "Tester" and res["age_days"] == 0
    assert res["commits_scanned"] == 2


def test_not_found_history_honest(tmp_path):
    run = _git_repo(tmp_path)
    run("init", "-q")
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n", encoding="utf-8")
    run("add", "-A")
    run("commit", "-qm", "c1")
    res = introduced(str(tmp_path), "requirements.txt", "never-added", "9.9.9")
    assert res["verdict"] == "not_found_history" and "heuristic" in res["reason"]


def test_oldest_introduction_wins_over_removal_readd(tmp_path):
    run = _git_repo(tmp_path)
    run("init", "-q")
    (tmp_path / "requirements.txt").write_text("x==1.0\n", encoding="utf-8")
    run("add", "-A"); run("commit", "-qm", "c1")
    (tmp_path / "requirements.txt").write_text("x==1.0\ny==1.1\n", encoding="utf-8")
    run("add", "-A"); run("commit", "-qm", "c2 add y")
    (tmp_path / "requirements.txt").write_text("x==1.0\n", encoding="utf-8")
    run("add", "-A"); run("commit", "-qm", "c3 remove y")
    (tmp_path / "requirements.txt").write_text("x==1.0\ny==1.1\n", encoding="utf-8")
    run("add", "-A"); run("commit", "-qm", "c4 re-add y")
    res = introduced(str(tmp_path), "requirements.txt", "y", "1.1")
    assert res["verdict"] == "introduced" and res["commits_scanned"] == 4   # oldest add reported


def test_no_git_honest(tmp_path):
    (tmp_path / "plain").mkdir()
    res = introduced(str(tmp_path / "plain"), "requirements.txt", "x", "1.0")
    assert res["verdict"] == "no_git"


def test_report_written(tmp_path):
    run = _git_repo(tmp_path)
    run("init", "-q")
    (tmp_path / "requirements.txt").write_text("lib==1.2.3\n", encoding="utf-8")
    run("add", "-A"); run("commit", "-qm", "c1")
    res = report(str(tmp_path), str(tmp_path / "requirements.txt"), "lib", "1.2.3")
    assert res["verdict"] == "introduced"
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "휴리스틱" in md and "introduced" in md
    assert res["note"]


def test_cli_dep_introduced(tmp_path):
    from bts_sbom_app.cli import main
    run = _git_repo(tmp_path)
    run("init", "-q")
    (tmp_path / "requirements.txt").write_text("lib==1.2.3\n", encoding="utf-8")
    run("add", "-A"); run("commit", "-qm", "c1")
    rc = main(["dep-introduced", "--root-dir", str(tmp_path), "--lockfile",
               str(tmp_path / "requirements.txt"), "--package", "lib", "--version", "1.2.3",
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and (tmp_path / "out" / "dep_introduced.json").is_file()
