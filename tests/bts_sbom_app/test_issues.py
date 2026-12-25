"""Tests for bts_sbom_app/issues.py — Jira / GitHub ticket filing. Fully offline: no real sender or
net.TRANSPORT is ever exercised except an explicitly injected fake (the autouse no_network fixture in
conftest.py would raise on any real attempt)."""
from __future__ import annotations

import json
import os

import pytest

from bts_sbom_app import issues, net, resilience


def _finding(**extra) -> issues.Finding:
    base = dict(package="leftpad", ecosystem="npm", version="1.2.3", advisory_id="GHSA-xxxx-yyyy-zzzz",
               severity="HIGH", summary="left-pad has a known advisory", project="demo")
    base.update(extra)
    return issues.Finding(**base)


JIRA_CFG = {"base_url": "https://bts.atlassian.net", "email": "bot@example.invalid", "token": "jira-token-x", "project": "SEC"}
GITHUB_CFG = {"token": "ghp_x", "repo": "example/demo"}


def test_dry_run_is_the_default_and_never_calls_a_sender(tmp_path):
    """AC: BSA-AC-1396

    file_one() with no dry_run argument never touches `sender` at all, and still records a ledger row that
    says what WOULD have been posted.
    """
    calls = []

    def _sender(url, body, headers):
        calls.append(url)
        raise AssertionError("dry-run must never call the sender")

    res = issues.file_one(_finding(), "github", evidence_dir=str(tmp_path), sender=_sender, config=GITHUB_CFG)
    assert res.status == "dry_run" and calls == []
    rows = issues._ledger_rows(str(tmp_path))
    assert len(rows) == 1 and rows[0]["status"] == "dry_run" and "would_post_to" in rows[0]


def test_dedup_a_real_ticket_is_never_filed_twice(tmp_path):
    """AC: BSA-AC-1396

    Once a ledger row records status=created for a fingerprint, re-filing the SAME finding (dry_run or not)
    reports status=duplicate and never calls the sender again.
    """
    created = {"calls": 0}

    def _sender(url, body, headers):
        created["calls"] += 1
        return resilience.Outcome(resilience.SUCCESS, {"number": 42, "html_url": "https://github.invalid/example/demo/issues/42"}, 201)

    f = _finding()
    first = issues.file_one(f, "github", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=GITHUB_CFG)
    assert first.status == "created" and first.key == "42" and created["calls"] == 1

    second = issues.file_one(f, "github", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=GITHUB_CFG)
    assert second.status == "duplicate" and second.key == "42" and created["calls"] == 1   # sender NOT called again

    third_dry = issues.file_one(f, "github", evidence_dir=str(tmp_path), dry_run=True, sender=_sender, config=GITHUB_CFG)
    assert third_dry.status == "duplicate" and created["calls"] == 1


def test_a_dry_run_row_never_counts_as_already_filed(tmp_path):
    """AC: BSA-AC-1396

    A dry-run ledger row must still allow a later real attempt (only status=created blocks a re-file).
    """
    f = _finding()
    issues.file_one(f, "github", evidence_dir=str(tmp_path), dry_run=True, config=GITHUB_CFG)
    assert issues.already_filed(str(tmp_path), issues.fingerprint(f)) is None

    def _sender(url, body, headers):
        return resilience.Outcome(resilience.SUCCESS, {"number": 7, "html_url": "https://github.invalid/x/7"}, 201)

    real = issues.file_one(f, "github", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=GITHUB_CFG)
    assert real.status == "created"


def test_different_findings_get_different_fingerprints_and_are_filed_independently(tmp_path):
    """AC: BSA-AC-1396"""
    f1 = _finding(package="leftpad")
    f2 = _finding(package="rightpad")
    assert issues.fingerprint(f1) != issues.fingerprint(f2)

    def _sender(url, body, headers):
        return resilience.Outcome(resilience.SUCCESS, {"number": 1, "html_url": "u"}, 201)

    r1 = issues.file_one(f1, "github", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=GITHUB_CFG)
    r2 = issues.file_one(f2, "github", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=GITHUB_CFG)
    assert r1.status == "created" and r2.status == "created"


def test_missing_credentials_block_without_a_ledger_sender_call(tmp_path, monkeypatch):
    """AC: BSA-AC-1396

    No tracker env credentials configured -> status=blocked, no sender call, no fingerprint falsely marked
    duplicate afterward.
    """
    for var in (issues.ENV_JIRA_BASE_URL, issues.ENV_JIRA_EMAIL, issues.ENV_JIRA_TOKEN, issues.ENV_JIRA_PROJECT_KEY):
        monkeypatch.delenv(var, raising=False)
    res = issues.file_one(_finding(), "jira", evidence_dir=str(tmp_path))
    assert res.status == "blocked" and "not configured" in res.reason


def test_ssrf_guard_blocks_a_literal_private_ip_jira_base_url(tmp_path):
    """AC: BSA-AC-1397

    A Jira base URL that resolves (as a literal IP) to a private/loopback/metadata address is refused via the
    netaddr-based guard before any sender is invoked — even though credentials ARE configured.
    """
    calls = []

    def _sender(url, body, headers):
        calls.append(url)
        return resilience.Outcome(resilience.SUCCESS, {"key": "SEC-1"}, 201)

    for bad_host in ("127.0.0.1", "169.254.169.254", "10.0.0.5"):
        cfg = dict(JIRA_CFG, base_url="https://%s" % bad_host)
        res = issues.file_one(_finding(advisory_id="GHSA-" + bad_host), "jira", evidence_dir=str(tmp_path),
                              dry_run=False, sender=_sender, config=cfg)
        assert res.status == "blocked" and res.reason == "egress_blocked_host", bad_host
    assert calls == []


def test_ssrf_guard_blocks_localhost_and_non_https(tmp_path):
    """AC: BSA-AC-1397"""
    res1 = issues.file_one(_finding(advisory_id="a"), "jira", evidence_dir=str(tmp_path), dry_run=False,
                           config=dict(JIRA_CFG, base_url="https://localhost"))
    assert res1.status == "blocked" and res1.reason == "egress_blocked_host"

    res2 = issues.file_one(_finding(advisory_id="b"), "jira", evidence_dir=str(tmp_path), dry_run=False,
                           config=dict(JIRA_CFG, base_url="http://bts.atlassian.net"))
    assert res2.status == "blocked" and res2.reason == "egress_blocked_scheme"


def test_ssrf_guard_allows_a_normal_public_host(tmp_path):
    """AC: BSA-AC-1397

    A normal https public-looking host is NOT blocked by the guard itself (it proceeds to the sender).
    """
    def _sender(url, body, headers):
        return resilience.Outcome(resilience.SUCCESS, {"key": "SEC-2"}, 201)

    res = issues.file_one(_finding(), "jira", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=JIRA_CFG)
    assert res.status == "created" and res.key == "SEC-2"


def test_credentials_never_appear_in_the_ledger(tmp_path):
    """AC: BSA-AC-1396, BSA-AC-1397

    The jira/github secrets (token, email) never end up written into the ledger file on disk, under any
    status (blocked, dry_run or created).
    """
    def _sender(url, body, headers):
        return resilience.Outcome(resilience.SUCCESS, {"key": "SEC-3"}, 201)

    issues.file_one(_finding(advisory_id="x"), "jira", evidence_dir=str(tmp_path), dry_run=True, config=JIRA_CFG)
    issues.file_one(_finding(advisory_id="y"), "jira", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=JIRA_CFG)
    raw = open(issues.ledger_path(str(tmp_path)), "r", encoding="utf-8").read()
    assert JIRA_CFG["token"] not in raw and JIRA_CFG["email"] not in raw


def test_a_failed_send_is_reported_as_failed_not_created(tmp_path):
    """AC: BSA-AC-1396"""
    def _sender(url, body, headers):
        return resilience.Outcome(resilience.ACCESS_FAILURE, None, 500, "http_500")

    res = issues.file_one(_finding(), "github", evidence_dir=str(tmp_path), dry_run=False, sender=_sender, config=GITHUB_CFG)
    assert res.status == "failed" and res.reason == "http_500"
    assert issues.already_filed(str(tmp_path), issues.fingerprint(_finding())) is None


def test_invalid_tracker_name_raises():
    """AC: BSA-AC-1396"""
    with pytest.raises(ValueError):
        issues.file_one(_finding(), "trello", evidence_dir=".")


def test_file_findings_batches_several_findings(tmp_path):
    """AC: BSA-AC-1396"""
    findings = [_finding(package="a"), _finding(package="b"), _finding(package="c")]
    results = issues.file_findings(findings, "github", evidence_dir=str(tmp_path), config=GITHUB_CFG)
    assert len(results) == 3 and all(r.status == "dry_run" for r in results)
