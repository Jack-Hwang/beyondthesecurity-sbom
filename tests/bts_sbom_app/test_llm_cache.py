"""AC: BSA-AC-1291. The LLM response cache (the course corpus's ROA03 cache contract, adopted 2026-11-29):
off unless BTS_SBOM_LLM_CACHE names a directory; a hit serves with neither the key nor the daily budget
(the whole point - the live app's 80-calls/day budget must not be re-spent on an identical prompt); the
fingerprint covers provider/model/version/system/user/json_mode/max_tokens/temperature so any input change
invalidates; entries expire after the TTL (12h default); the fingerprint is a digest so no prompt text or
secret is ever at rest; a truncated or failed answer is never cached."""
from __future__ import annotations

import json
import os

import pytest

import bts_sbom_app.llm as llm

CANNED = {"choices": [{"message": {"content": "canned answer"}, "finish_reason": "stop"}],
          "usage": {"prompt_tokens": 5, "completion_tokens": 3}}


@pytest.fixture()
def transport(monkeypatch):
    calls = []

    def _fake(url, headers, body):
        calls.append(json.dumps(body, sort_keys=True))
        return 200, json.dumps(CANNED)

    monkeypatch.setattr(llm, "TRANSPORT", _fake)
    return calls


def _client(tmp_path, cache_dir=None, model="test-model", key="k"):
    kw = {}
    if cache_dir:
        kw["ledger"] = str(tmp_path / "ledger.json")
    c = llm.ChatClient(key, "https://provider.example/v1", model,
                       ledger=str(tmp_path / "ledger.json"), provider="exaone")
    c.cache_dir = cache_dir
    return c


def test_cache_off_is_unchanged(tmp_path, transport):
    c = _client(tmp_path)
    assert c.complete("sys", "question one", max_tokens=64) == "canned answer"
    assert c.complete("sys", "question one", max_tokens=64) == "canned answer"
    assert len(transport) == 2                                     # both calls went out - old behavior
    assert c.describe()["cache"]["enabled"] is False


def test_hit_saves_the_budget_call(tmp_path, transport):
    d = str(tmp_path / "cache")
    c = _client(tmp_path, cache_dir=d)
    a1 = c.complete("sys", "same question", max_tokens=64)
    a2 = c.complete("sys", "same question", max_tokens=64)
    assert a1 == a2 == "canned answer" and len(transport) == 1     # the repeat cost NO provider call
    st = c.describe()["cache"]
    assert st["enabled"] and st["hits"] == 1 and st["writes"] == 1


def test_any_input_change_invalidates(tmp_path, transport):
    c = _client(tmp_path, cache_dir=str(tmp_path / "cache"))
    c.complete("sys", "q", max_tokens=64)
    assert len(transport) == 1
    c.complete("sys", "q DIFFERENT", max_tokens=64)                # user changed
    c.complete("sys", "q", max_tokens=32)                          # budget changed
    assert len(transport) == 3
    c2 = _client(tmp_path, cache_dir=str(tmp_path / "cache"), model="other-model")
    c2.complete("sys", "q", max_tokens=64)                         # model changed -> new fingerprint
    assert len(transport) == 4


def test_ttl_expiry_forces_a_fresh_call(tmp_path, transport):
    import time
    d = str(tmp_path / "cache")
    c = _client(tmp_path, cache_dir=d)
    c.complete("sys", "q", max_tokens=64)
    fp = os.listdir(d)[0]
    entry_path = os.path.join(d, fp)
    entry = json.load(open(entry_path, encoding="utf-8"))
    entry["ts"] = time.time() - 13 * 3600                          # older than the 12h window
    json.dump(entry, open(entry_path, "w", encoding="utf-8"))
    c.complete("sys", "q", max_tokens=64)
    assert len(transport) == 2                                     # expired -> honest fresh call


def test_no_prompt_text_at_rest(tmp_path, transport):
    d = str(tmp_path / "cache")
    secret = "sk-super-secret-value-12345"
    c = _client(tmp_path, cache_dir=d)
    c.complete("sys", "question about " + secret, max_tokens=64)
    blob = "".join(open(os.path.join(d, f), encoding="utf-8").read() for f in os.listdir(d))
    assert secret not in blob and "question about" not in blob    # digest identity only - nothing readable at rest


def test_truncated_answer_is_never_cached(tmp_path, transport, monkeypatch):
    d = str(tmp_path / "cache")
    c = _client(tmp_path, cache_dir=d)
    short = dict(CANNED)
    short["choices"] = [{"message": {"content": "partial"}, "finish_reason": "length"}]
    monkeypatch.setattr(llm, "TRANSPORT", lambda *a, **k: (200, json.dumps(short)))
    with pytest.raises(llm.LLMTruncated):
        c.complete("sys", "y", max_tokens=4)
    assert not os.path.isdir(d) or os.listdir(d) == []             # a cut-short answer is not cacheable (dir may never be created)


def test_cache_hit_needs_no_key(tmp_path, transport):
    d = str(tmp_path / "cache")
    warm = _client(tmp_path, cache_dir=d)
    warm.complete("sys", "q", max_tokens=64)
    cold = llm.ChatClient("", "https://provider.example/v1", "test-model",
                          ledger=str(tmp_path / "l2.json"), provider="exaone")
    cold.cache_dir = d
    assert cold.available is False                                 # no key at all...
    assert cold.complete("sys", "q", max_tokens=64) == "canned answer"  # ...yet the cache serves
    assert len(transport) == 1
