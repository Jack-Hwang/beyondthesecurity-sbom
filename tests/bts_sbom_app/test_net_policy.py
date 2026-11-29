"""AC: BSA-AC-1284. The optional egress policy on net fetches (rules distilled from the course corpus's
ROA03 network-policy contract): BTS_SBOM_NET_POLICY=<json path> gates every outbound fetch; the allowlist
matches the exact host or a real subdomain only (dot boundary - the lookalike does not match); a non-empty
allowed_methods list restricts the verb; unmatched requests follow the policy's default; every judged
request appends one decision row (scheme/host/method/verdict/reason, never a query string) to
<policy>.decisions.jsonl; with no policy configured the behavior is byte-for-byte unchanged."""
from __future__ import annotations

import json

import pytest

from bts_sbom_app import net


@pytest.fixture()
def no_env(monkeypatch):
    monkeypatch.delenv("BTS_SBOM_NET_POLICY", raising=False)
    monkeypatch.delenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", raising=False)


def _deny_unknown(monkeypatch):
    def _boom(*a, **k):                                    # any real transport attempt fails loudly
        raise AssertionError("policy must gate before the transport")
    monkeypatch.setattr(net, "TRANSPORT", None)
    monkeypatch.setattr(net.urllib.request, "urlopen", _boom)


def _policy(tmp_path, body):
    p = tmp_path / "net_policy.json"
    p.write_text(json.dumps(body), encoding="utf-8")
    return p


def test_no_policy_keeps_behavior_unchanged(monkeypatch, tmp_path, no_env):
    calls = []
    monkeypatch.setattr(net, "TRANSPORT", lambda url, headers, body: calls.append(url) or (200, "ok"))
    out = net.fetch_text("https://example.com/x")
    assert out.state == "success" and out.data == "ok" and calls == ["https://example.com/x"]   # identical path, no gate, no ledger


def test_default_deny_blocks_and_records(monkeypatch, tmp_path, no_env):
    p = _policy(tmp_path, {"default": "deny", "allowed_domains": ["pypi.org"]})
    monkeypatch.setenv("BTS_SBOM_NET_POLICY", str(p))
    _deny_unknown(monkeypatch)
    out = net.fetch_text("https://files.pythonhosted.org/packages/x?q=1")
    assert out.state == "access_failure" and out.reason == "default_deny"
    rows = [json.loads(l) for l in (tmp_path / "net_policy.json.decisions.jsonl").read_text(encoding="utf-8").splitlines()]
    assert rows and rows[-1]["allowed"] is False and rows[-1]["reason"] == "default_deny"
    assert "q=1" not in json.dumps(rows)                   # the query string never reaches the ledger


def test_allowlist_matches_subdomain_but_not_lookalike(monkeypatch, tmp_path, no_env):
    p = _policy(tmp_path, {"default": "deny", "allowed_domains": ["pypi.org", "example.com"]})
    monkeypatch.setenv("BTS_SBOM_NET_POLICY", str(p))
    assert net.policy_check("https://pypi.org/simple/", "GET")["reason"] == "allowlist_match"
    assert net.policy_check("https://downloads.pypi.org/x", "GET")["allowed"] is True    # real subdomain
    assert net.policy_check("https://evilpypi.org/x", "GET")["allowed"] is False         # prefix lookalike
    assert net.policy_check("https://pypi.org.evil.com/x", "GET")["allowed"] is False    # suffix lookalike
    assert net.policy_check("https://EXAMPLE.com./x", "GET")["allowed"] is True          # case + trailing dot
    assert net.policy_check("ftp://example.com/x", "GET")["reason"] == "scheme_not_allowed"


def test_method_restriction(monkeypatch, tmp_path, no_env):
    p = _policy(tmp_path, {"default": "deny", "allowed_domains": ["api.osv.dev"], "allowed_methods": ["GET", "HEAD"]})
    monkeypatch.setenv("BTS_SBOM_NET_POLICY", str(p))
    verdict = net.policy_check("https://api.osv.dev/v1/querybatch", "POST")
    assert verdict["allowed"] is False and verdict["reason"] == "method_not_allowed"
    assert net.policy_check("https://api.osv.dev/v1/query", "GET")["allowed"] is True


def test_bad_policy_document_refuses(monkeypatch, tmp_path, no_env):
    p = tmp_path / "broken.json"
    p.write_text("[1,2,3]", encoding="utf-8")
    monkeypatch.setenv("BTS_SBOM_NET_POLICY", str(p))
    with pytest.raises(ValueError):
        net.policy_check("https://example.com/x", "GET")


def test_real_fetch_path_gated_too(monkeypatch, tmp_path, no_env):
    p = _policy(tmp_path, {"default": "deny", "allowed_domains": []})
    monkeypatch.setenv("BTS_SBOM_NET_POLICY", str(p))
    monkeypatch.setattr(net, "TRANSPORT", None)
    monkeypatch.setattr(net.urllib.request, "urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not open a socket")))
    out = net.fetch_text("https://deps.dev/x")
    assert out.state == "access_failure" and out.reason == "default_deny"   # the real-socket path is gated exactly the same
