"""Round 74: the GitHub Actions pinning and token posture audit (GitHub's Well-Architected
Actions security guidance + Aug 2025 policy changelog convergence, clean-room, report-only,
the pinning/token axes distinct from AC-1471's untrusted-context lens) - full-SHA pinning
honoured, short SHA pinned-but-weak, mutable tag/branch findings, docker:// mutable tags,
no/broad permissions, checkout persist-credentials not false.
AC: BSA-AC-1593.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.actions_audit import audit, write_report

FULL_SHA = "a" * 40
SHORT_SHA = "b" * 8

BAD = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4
    - uses: some/vendor-action@main
    - uses: other/action@%s
      with:
        persist-credentials: true
    - uses: docker://alpine:latest
""" % SHORT_SHA

GOOD = """name: ci
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@%s
      with:
        persist-credentials: false
    - uses: ./local-action
""" % FULL_SHA


def _tree(tmp_path, wf_text, name="ci.yml"):
    d = tmp_path / ".github" / "workflows"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(wf_text, encoding="utf-8")
    return str(tmp_path)


def test_mutable_refs_found(tmp_path):
    res = audit(_tree(tmp_path, BAD))
    rules = [f["rule"] for f in res["findings"]]
    assert "GA-NOT-SHA-PINNED" in rules                       # @v4 and @main
    assert rules.count("GA-NOT-SHA-PINNED") == 2
    assert "GA-SHORT-SHA" in rules
    assert "GA-DOCKER-UNPINNED" in rules
    assert "GA-NO-PERMISSIONS" in rules
    assert "GA-PERSIST-CREDENTIALS" in rules
    assert res["counts"]["steps"] == 4


def test_full_sha_and_local_clean(tmp_path):
    res = audit(_tree(tmp_path, GOOD))
    rules = {f["rule"] for f in res["findings"]}
    assert "GA-NOT-SHA-PINNED" not in rules
    assert "GA-SHORT-SHA" not in rules
    assert "GA-PERSIST-CREDENTIALS" not in rules
    assert "GA-NO-PERMISSIONS" not in rules
    assert "GA-BROAD-PERMISSIONS" not in rules
    # the local action is data, not auditable - but persist-credentials absent on a
    # pinned checkout WOULD be a finding; GOOD's checkout is persist-credentials false
    assert res["finding_count"] == 0, res["findings"]


def test_checkout_default_persist(tmp_path):
    wf = """name: ci
on: push
permissions:
  contents: read
jobs:
  build:
    steps:
    - uses: actions/checkout@%s
""" % FULL_SHA
    res = audit(_tree(tmp_path, wf))
    assert "GA-PERSIST-CREDENTIALS" in [f["rule"] for f in res["findings"]]


def test_broad_permissions(tmp_path):
    wf = """name: ci
on: push
permissions:
  contents: write
jobs:
  build:
    steps:
    - uses: actions/checkout@%s
      with:
        persist-credentials: false
""" % FULL_SHA
    res = audit(_tree(tmp_path, wf))
    assert "GA-BROAD-PERMISSIONS" in [f["rule"] for f in res["findings"]]


def test_absent_unmeasured(tmp_path):
    assert audit(str(tmp_path / "nope"))["status"] == "not_present"
    (tmp_path / "void").mkdir()
    assert audit(str(tmp_path / "void"))["status"] == "unmeasured"


def test_non_workflow_counted(tmp_path):
    tree = _tree(tmp_path, BAD)
    wf = tmp_path / ".github" / "workflows" / "not-a-workflow.yml"
    wf.write_text("just: some yaml\n", encoding="utf-8")
    res = audit(tree)
    assert res["counts"]["non_workflow"] == 1


def test_report_written(tmp_path):
    res = audit(_tree(tmp_path, BAD))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "AC-1471" in md and "운영자" in md
    assert json.load(open(arts[1], encoding="utf-8"))["finding_count"] >= 5


def test_cli_actions_audit(tmp_path):
    from bts_sbom_app.cli import main
    root = _tree(tmp_path, BAD)
    rc = main(["actions-audit", "--root-dir", root, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "actions_audit.json")
