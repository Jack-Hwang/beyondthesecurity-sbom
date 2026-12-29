"""Round 19: the repository security scorecard (OpenSSF convergence, clean-room) - 13
offline-measured checks plus 7 API-dependent checks reported unmeasured, never guessed.
AC: BSA-AC-1534.
"""
from __future__ import annotations

import json
import os
import subprocess

from bts_sbom_app.repo_scorecard import _WEIGHT, assess, render_md, write_report

GOOD_WF = """name: ci
on: [push]
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3
      - run: pytest -q
      - run: semgrep --config auto .
      - run: syft dir:. -o cyclonedx-json > sbom.cdx.json
"""

BAD_WF = """name: unsafe
on:
  pull_request_target:
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"""


def _repo(tmp_path, *, wf: str = GOOD_WF, extra=None, git: bool = False, binaries=None):
    root = tmp_path / "repo"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text(wf, encoding="utf-8")
    (root / ".github" / "dependabot.yml").write_text("version: 2\nupdates:\n", encoding="utf-8")
    (root / "SECURITY.md").write_text("# security policy\n", encoding="utf-8")
    (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (root / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    for rel, content in (extra or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    for rel in binaries or []:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"MZ\x90\x00fake")
    if git:
        subprocess.run(["git", "init", "-q"], cwd=str(root), check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"],
                       cwd=str(root), check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "init"], cwd=str(root), check=True)
    return str(root)


def test_full_house_repo_scores_high(tmp_path):
    res = assess(_repo(tmp_path, git=True))
    assert res["measured_count"] == 13 and len(res["unmeasured_names"]) == 7
    by = {c["name"]: c for c in res["checks"]}
    for n in ("token_permissions", "security_policy", "license", "dependency_update_tool",
              "sast", "ci_tests", "maintained", "packaging"):
        assert by[n]["status"] == "pass", (n, by[n])
    assert res["score_renormalised"] >= 8.0 and res["score_strict"] >= 4.0


def test_pinned_ratio_measured(tmp_path):
    res = assess(_repo(tmp_path))
    by = {c["name"]: c for c in res["checks"]}
    assert by["pinned_dependencies"]["status"] == "pass"
    assert "ratio 1.0" in by["pinned_dependencies"]["value"]


def test_unpinned_and_dangerous_flagged(tmp_path):
    res = assess(_repo(tmp_path, wf=GOOD_WF + "\n" + BAD_WF + "\n" +
                       "      - uses: actions/setup-node@v4\n"))
    by = {c["name"]: c for c in res["checks"]}
    assert by["pinned_dependencies"]["status"] == "fail"
    assert "ratio 0.33" in by["pinned_dependencies"]["value"]   # 1 pinned of 3 refs
    assert by["dangerous_workflow"]["status"] == "fail"


def test_write_all_permissions_flagged(tmp_path):
    res = assess(_repo(tmp_path, wf=GOOD_WF.replace("  contents: read", "write-all")))
    by = {c["name"]: c for c in res["checks"]}
    assert by["token_permissions"]["status"] == "fail"
    assert by["token_permissions"]["evidence"]


def test_binary_artifacts_flagged(tmp_path):
    res = assess(_repo(tmp_path, binaries=["tool.exe", "lib/inner.dll"]))
    by = {c["name"]: c for c in res["checks"]}
    assert by["binary_artifacts"]["status"] == "fail"
    assert by["binary_artifacts"]["value"].startswith("2")


def test_no_workflows_gives_unmeasured_not_pass(tmp_path):
    root = tmp_path / "bare"
    root.mkdir()
    (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
    res = assess(str(root))
    by = {c["name"]: c for c in res["checks"]}
    for n in ("token_permissions", "sast", "ci_tests", "fuzzing", "sbom", "pinned_dependencies"):
        assert by[n]["status"] == "unmeasured", (n, by[n])
    assert by["license"]["status"] == "pass"
    assert res["score_renormalised"] is not None                      # still computed over measurable


def test_maintained_unmeasured_without_git(tmp_path):
    res = assess(_repo(tmp_path))
    by = {c["name"]: c for c in res["checks"]}
    assert by["maintained"]["status"] == "unmeasured"


def test_api_checks_always_unmeasured(tmp_path):
    res = assess(_repo(tmp_path, git=True))
    for n in ("branch_protection", "code_review", "signed_releases", "vulnerabilities",
              "cii_best_practices", "contributors", "webhooks"):
        c = next(c for c in res["checks"] if c["name"] == n)
        assert c["status"] == "unmeasured"


def test_report_states_cleanroom_approximation(tmp_path):
    res = assess(_repo(tmp_path, git=True))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "클린룸 근사" in md and "공식 점수가 아니다" in md
    data = json.load(open(arts[1], encoding="utf-8"))
    assert data["measured_count"] == 13


def test_weights_follow_published_risk(tmp_path):
    assert _WEIGHT == {"critical": 10, "high": 8, "medium": 5, "low": 3}


def test_cli_repo_scorecard(tmp_path):
    from bts_sbom_app.cli import main
    root = _repo(tmp_path, git=True)
    rc = main(["repo-scorecard", "--root-dir", root, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "repo_scorecard.json")
