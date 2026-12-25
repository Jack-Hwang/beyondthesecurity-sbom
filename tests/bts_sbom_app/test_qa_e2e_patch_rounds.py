"""QA (E2E): a multi-round patch must keep the round that actually made the commit.

Found by driving the real console against a project with one advisory that has NO fixed version: round 1 applied every upgrade and
committed them, round 2 had nothing left to apply, and the record's branch/commit became None and delivery failed with
'nothing to deliver (patch status nothing_applied)' although the work copy held a correct, committed patch.
"""
from __future__ import annotations

import os

from bts_sbom_app import deliver, engine, patch, pipeline, remediate

from conftest import FakeScanner

REQ = "requests==2.19.1\nlegacylib==1.0\n"          # legacylib: GHSA-nof1-... has no fixed version -> a residual finding after round 1


def _rec(make_repo, world):
    repo = make_repo({"requirements.txt": REQ})
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    return repo, {"components": ana["components"], "vulns": ana["vulns"], "plans": plans}


def test_a_residual_finding_after_round_one_does_not_erase_the_commit_or_break_delivery(make_repo, world):
    repo, rec = _rec(make_repo, world)
    assert {p["component"]: p["status"] for p in rec["plans"]} == {"requests": "upgrade", "legacylib": "no_fix"}
    out = pipeline._patch_loop(rec, repo, approved=True, token=None, rounds=2, offline=True, scanner=FakeScanner(), verify_rounds=1, compat_mode="off")
    assert out["status"] == "applied" and [r["status"] for r in out["rounds"]] == ["applied", "nothing_applied"]
    assert out["branch"] == "bts-sbom/auto-fix" and out["commit"]                          # round 1's commit survives round 2
    assert out["last"]["status"] == "applied" and out["last"]["digest"] == patch.approval_digest(rec["plans"])   # the review/delivery see the APPROVED plan
    d = deliver.deliver(repo, out["last"], target="branch")
    assert d["ok"] is True and d["branch"] == "bts-sbom/auto-fix" and d["commit"] == out["commit"]
    assert "requests==2.31.0" in open(os.path.join(repo, "requirements.txt"), encoding="utf-8").read()


def test_a_second_round_that_applies_more_becomes_the_recorded_last_round(make_repo, world):
    """The fix must not freeze `last` on round 1: when round 2 applies again, its (later) commit is the one recorded."""
    repo = make_repo({"requirements.txt": "requests==2.19.1\nflask==0.12\npyyaml==3.12\n"})
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    rec = {"components": ana["components"], "vulns": ana["vulns"], "plans": plans}
    out = pipeline._patch_loop(rec, repo, approved=True, token=None, rounds=2, offline=True, scanner=FakeScanner(), verify_rounds=1, compat_mode="off")
    assert out["status"] == "applied" and out["last"]["status"] == "applied" and out["commit"] == out["last"]["commit"] and out["commit"]
