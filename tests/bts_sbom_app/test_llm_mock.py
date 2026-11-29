"""AC: BSA-AC-1283. The offline echo LLM provider (rules distilled from the course corpus's ROA01
Responses mock + ROA04's stub marker): BTS_SBOM_LLM_MOCK=1 wins over every configured provider; the
answer echoes with the [mock] marker (or a deterministic JSON envelope in json_mode); one token is one
whitespace word and usage is recorded as such with cost None; an answer longer than max_tokens words
raises LLMTruncated exactly like a real finish_reason=length; nothing touches the network."""
from __future__ import annotations

import json

import pytest

import bts_sbom_app.llm as llm


def _mock_client(tmp_path, **kw):
    return llm.ChatClient.from_config("mock", "mock://local", "mock-echo",
                                      ledger=str(tmp_path / "ledger.json"), provider="mock", **kw)


def test_mock_knob_wins_over_configured_provider(monkeypatch, tmp_path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"azure_api_key": "real-key", "azure_base_url": "https://x.openai.azure.com",
                               "azure_deployment": "gpt-5-mini"}), encoding="utf-8")
    monkeypatch.setenv("BTS_SBOM_LLM_CONFIG", str(cfg))
    monkeypatch.setenv("BTS_SBOM_LLM_MOCK", "1")
    c = llm.ChatClient.from_env(ledger=str(tmp_path / "l.json"))
    assert c.provider == "mock" and c.model == "mock-echo"
    monkeypatch.delenv("BTS_SBOM_LLM_MOCK")
    c2 = llm.ChatClient.from_env(ledger=str(tmp_path / "l2.json"))
    assert c2.provider == "azure"                          # without the knob the real config still wins


def test_mock_echoes_with_marker_and_word_usage(tmp_path):
    c = _mock_client(tmp_path)
    assert c.available
    out = c.complete("you are a triage assistant", "summarize NodeGoat risks", max_tokens=64)
    assert out == "[mock] summarize NodeGoat risks"        # echo + marker
    day = c.ledger_today()
    assert day["calls"] >= 1 and day["prompt_tokens"] > 0 and day["completion_tokens"] > 0
    assert day["cost_usd"] is None                         # no real tokens - no invented cost


def test_mock_json_mode_is_deterministic_json(tmp_path):
    c = _mock_client(tmp_path)
    out = c.complete("sys", "list the top findings\nsecond line", max_tokens=64, json_mode=True)
    data = json.loads(out)
    assert data == {"mock": True, "echo": "list the top findings"}
    assert json.loads(out) == json.loads(c.complete("sys", "list the top findings\nsecond line",
                                                    max_tokens=64, json_mode=True))   # deterministic


def test_mock_truncation_raises_llm_truncated(tmp_path):
    c = _mock_client(tmp_path)
    long_user = " ".join("word%d" % i for i in range(40))
    with pytest.raises(llm.LLMTruncated) as ei:
        c.complete("sys", long_user, max_tokens=10)
    assert "max_tokens=10" in str(ei.value)
    # exactly-fitting answers complete (the corpus's B05 rule: exactly at the budget is not a truncation)
    out = c.complete("sys", "one two three", max_tokens=64)
    assert out == "[mock] one two three"


def test_mock_never_touches_the_network(monkeypatch, tmp_path):
    def _boom(*a, **k):                                    # any HTTP attempt fails the test loudly
        raise AssertionError("mock provider must not open a request")
    monkeypatch.setattr(llm.ChatClient, "_post", _boom)
    c = _mock_client(tmp_path)
    assert c.complete("s", "u", max_tokens=16).startswith("[mock]")
    d = c.describe()
    assert d["provider"] == "mock" and d["key_configured"] and d["daily_budget"] == 10 ** 9
