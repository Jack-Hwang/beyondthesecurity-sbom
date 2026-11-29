"""The Claude Messages API-compatible surface (Claude.zip corpus round, RCL01 contract measured from the
public-SDK clean-room render): the WIRE contract is the corpus's - auth pair, anthropic-version, request
validation with exact messages, error envelope, response shape, SSE event order - while the ANSWER is OUR
real chat engine, honestly identified by bts_engine/bts_answer_source. The tokenizer convention is the
corpus's declared one: ONE TOKEN = ONE whitespace word."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from typing import Any, Dict, List, Tuple

import pytest

from bts_sbom_app import messages_api, server

_TIMEOUT = 8.0
V = {"anthropic-version": "2023-06-01"}


@pytest.fixture
def api(tmp_path):
    st = server.State(str(tmp_path), str(tmp_path / "ev"), None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % httpd.server_address[1]
    yield base, st
    httpd.shutdown()


def _post(base: str, path: str, body: Any, headers: Dict[str, str] = None) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    req = urllib.request.Request(base + path, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers=dict({"Content-Type": "application/json"}, **(headers or {})))
    return _send(req)


def _get(base: str, path: str, headers: Dict[str, str] = None) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    return _send(urllib.request.Request(base + path, headers=dict(V, **(headers or {}))))


def _send(req: urllib.request.Request) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
            return r.status, json.loads(r.read()), dict(r.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read()), dict(exc.headers.items())


# ------------------------------------------------------------------ the wire contract
def test_the_surface_requires_the_version_header_and_the_error_envelope(api):
    """AC: BSA-AC-1290"""
    base, _st = api
    code, obj, hdr = _post(base, "/v1/messages", {"model": "bts-sbom-chat", "max_tokens": 16,
                                                  "messages": [{"role": "user", "content": "hi"}]},
                           headers={"Content-Type": "application/json"})                # NO anthropic-version
    assert code == 400 and obj["type"] == "error"
    assert obj["error"]["type"] == "invalid_request_error" and "anthropic-version" in obj["error"]["message"]
    assert "request-id" in hdr                                                          # every response carries the id
    code2, obj2, _h2 = _post(base, "/v1/nope", {}, headers=V)
    assert code2 == 404 and obj2["error"]["type"] == "not_found_error" and "Not Found: POST" in obj2["error"]["message"]


def test_the_validation_messages_match_the_measured_contract(api):
    """AC: BSA-AC-1290"""
    base, _st = api
    base_body = {"model": "bts-sbom-chat", "max_tokens": 8, "messages": [{"role": "user", "content": "q"}]}
    cases = [
        ({k: v for k, v in base_body.items() if k != "max_tokens"}, "max_tokens: Field required"),
        (dict(base_body, max_tokens="8"), "max_tokens: Input should be a valid integer"),
        (dict(base_body, max_tokens=0), "max_tokens: Input should be greater than or equal to 1"),
        (dict(base_body, messages=[]), "messages: Field required (a non-empty list)"),
        (dict(base_body, messages=[{"role": "system", "content": "x"}]), "each message needs role"),
        (dict(base_body, stop_sequences="x"), "stop_sequences: Input should be a list"),
        (dict(base_body, stream="yes"), "stream: Input should be a valid boolean"),
    ]
    for body, want in cases:
        code, obj, _h = _post(base, "/v1/messages", body, headers=V)
        assert code == 400 and want in obj["error"]["message"], (want, obj)


def test_the_answer_is_our_engine_in_the_wire_shape(api):
    """AC: BSA-AC-1290"""
    base, st = api
    code, msg, hdr = _post(base, "/v1/messages", {"model": "bts-sbom-chat", "max_tokens": 400,
                                                  "messages": [{"role": "user", "content": "요약해줘"}]}, headers=V)
    assert code == 200
    assert msg["type"] == "message" and msg["role"] == "assistant" and msg["model"] == "bts-sbom-chat"
    assert msg["content"][0]["type"] == "text" and msg["content"][0]["text"]
    assert msg["stop_reason"] in ("end_turn", "max_tokens", "stop_sequence")
    assert set(msg["usage"]) >= {"input_tokens", "output_tokens", "service_tier"}
    assert msg["bts_engine"] and msg["bts_answer_source"]                               # the honest identity fields
    assert "request-id" in hdr
    text = msg["content"][0]["text"]
    assert msg["usage"]["output_tokens"] == max(1, len([w for w in text.split(" ") if w]))   # the word convention


def test_max_tokens_and_stop_sequences_cap_the_answer(api):
    """AC: BSA-AC-1290"""
    base, _st = api
    code, msg, _h = _post(base, "/v1/messages", {"model": "bts-sbom-chat", "max_tokens": 3,
                                                 "messages": [{"role": "user", "content": "요약해줘"}]}, headers=V)
    words = msg["content"][0]["text"].split(" ")
    assert msg["stop_reason"] == "max_tokens" and len([w for w in words if w]) <= 3
    code2, msg2, _h2 = _post(base, "/v1/messages", {"model": "bts-sbom-chat", "max_tokens": 400,
                                                    "stop_sequences": ["-"],
                                                    "messages": [{"role": "user", "content": "요약해줘"}]}, headers=V)
    assert msg2["stop_reason"] in ("end_turn", "stop_sequence")                         # stop hit -> stop_sequence


def test_count_tokens_uses_the_word_convention(api):
    """AC: BSA-AC-1290"""
    base, _st = api
    body = {"model": "bts-sbom-chat", "system": "a b c",
            "messages": [{"role": "user", "content": "one two three four five"}]}
    code, obj, _h = _post(base, "/v1/messages/count_tokens", body, headers=V)
    assert code == 200 and obj == {"input_tokens": 8}                                  # 3 system + 5 message words


def test_models_list_and_get_and_the_x_api_key_gate(api, monkeypatch):
    """AC: BSA-AC-1290"""
    base, st = api
    code, models, _h = _get(base, "/v1/models")
    ids = [m["id"] for m in models["data"]]
    assert models["has_more"] is False and "bts-sbom-chat" in ids
    code2, one, _h2 = _get(base, "/v1/models/bts-sbom-chat")
    assert code2 == 200 and one["id"] == "bts-sbom-chat" and one["display_name"]
    code3, miss, _h3 = _get(base, "/v1/models/claude-3-5-sonnet")
    assert code3 == 404 and miss["error"]["type"] == "not_found_error"                 # the surface never claims Claude models
    # the x-api-key convention carries the SAME shared token when the gate is on (access.py extension)
    st.access_token = "tok-1234567890"
    code4, _o4, _h4 = _get(base, "/v1/models", headers={"x-api-key": "tok-1234567890"})
    assert code4 == 200
    code5, o5, _h5 = _send(urllib.request.Request(base + "/v1/models"))                # gate ON, no credential at all
    assert code5 == 401                                                                # auth precedes the version check (measured order)
    code6, _o6, _h6 = _send(urllib.request.Request(base + "/v1/models", headers=V))    # version header only, no credential
    assert code6 == 401                                                                # the gate still guards /v1
    code7, _o7, _h7 = _post(base, "/v1/messages", {"model": "bts-sbom-chat", "max_tokens": 4,
                                                   "messages": [{"role": "user", "content": "q"}]},
                            headers={"x-api-key": "tok-1234567890", "Content-Type": "application/json", **V})
    assert code7 == 200                                                                # the SDK auth header works on POST too


def test_streaming_emits_the_measured_event_order(api):
    """AC: BSA-AC-1290"""
    base, _st = api
    req = urllib.request.Request(base + "/v1/messages",
                                 data=json.dumps({"model": "bts-sbom-chat", "max_tokens": 200, "stream": True,
                                                  "messages": [{"role": "user", "content": "요약해줘"}]}).encode(),
                                 method="POST", headers=dict(V, **{"Content-Type": "application/json"}))
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
        assert r.status == 200
        ctype = r.headers.get("Content-Type")
        raw = r.read().decode("utf-8")
    assert "text/event-stream" in ctype
    events: List[Tuple[str, Dict[str, Any]]] = []
    for block in raw.split("\n\n"):
        if not block.strip():
            continue
        lines = block.splitlines()
        name = next(ln[7:] for ln in lines if ln.startswith("event: "))
        data = json.loads(next(ln[6:] for ln in lines if ln.startswith("data: ")))
        events.append((name, data))
    names = [n for n, _d in events]
    assert names[0] == "message_start" and names[-1] == "message_stop"
    assert "ping" in names and names.count("ping") == 1
    start = events[0][1]["message"]
    assert start["content"] == [] and start["stop_reason"] is None
    text = "".join(e["delta"]["text"] for n, e in events if n == "content_block_delta")
    assert text.strip()                                                                 # the deltas carry the answer
    last_delta = [e for n, e in events if n == "message_delta"][0]
    assert last_delta["delta"]["stop_reason"] in ("end_turn", "max_tokens", "stop_sequence")
    assert last_delta["usage"]["output_tokens"] >= 1


# ------------------------------------------------------------------ pure units
def test_apply_limits_orders_stop_first_then_the_word_budget():
    """AC: BSA-AC-1290"""
    text = "alpha beta gamma delta epsilon"
    t1, r1, s1 = messages_api.apply_limits(text, None, ["gamma"])
    assert r1 == "stop_sequence" and s1 == "gamma" and t1 == "alpha beta "
    t2, r2, s2 = messages_api.apply_limits(text, 2, [])
    assert r2 == "max_tokens" and t2 == "alpha beta"
    t3, r3, s3 = messages_api.apply_limits(text, None, [])
    assert r3 == "end_turn" and t3 == text


def test_the_models_surface_never_claude_ids():
    """AC: BSA-AC-1290"""
    assert all("claude" not in m["id"].lower() for m in messages_api.list_models()["data"])
    try:
        messages_api.get_model("claude-sonnet-4")
        raise AssertionError("should 404")
    except messages_api.ApiError as exc:
        assert exc.status == 404
