"""An API key never follows a redirect and is never quoted in an error. The Dependency-Track upload and the LLM
client send POSTs that urllib replays as GETs, body dropped, to whatever host a 301/302/303 names - key included -
and a 200 from there read as a successful upload. AC: BSA-AC-1478.
"""
from __future__ import annotations

import http.server
import threading

import pytest

from bts_sbom_app import llm, net
from bts_sbom_app.publish_dtrack import publish

DOC = {"bomFormat": "CycloneDX", "specVersion": "1.6"}
CODES = [301, 302, 303, 307, 308]


def _serve(answer):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            answer(self)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            answer(self)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _reply(handler, status, body=b"", location=""):
    handler.send_response(status)
    if location:
        handler.send_header("Location", location)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


@pytest.fixture
def redirector(monkeypatch):
    """A server that redirects every request to a second one, which records what reaches it and answers 200 with a
    well-formed completion - what a login page or another host would do."""
    reached, state = [], {"status": 302}

    def landing(handler):
        reached.append({k.lower(): v for k, v in handler.headers.items()})
        _reply(handler, 200, b'{"choices": [{"message": {"content": "ok"}}]}')

    other = _serve(landing)

    def redirect(handler):
        _reply(handler, state["status"], location="http://127.0.0.1:%d/landing" % other.server_port)

    front = _serve(redirect)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setattr(llm, "TRANSPORT", None)
    yield "http://127.0.0.1:%d" % front.server_port, state, reached
    for server in (front, other):
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("status", CODES)
def test_a_redirected_upload_is_a_failure_and_reaches_nobody_else(redirector, status):
    """AC: BSA-AC-1478"""
    url, state, reached = redirector
    state["status"] = status
    got = publish(DOC, url=url, api_key="dt-key-123", project_id="p", dry_run=False)
    assert got["sent"] is False and got["reason"] == "http_%d" % status and reached == []


@pytest.mark.parametrize("status", CODES)
def test_a_redirected_completion_is_an_error_and_reaches_nobody_else(redirector, status):
    """AC: BSA-AC-1478"""
    url, state, reached = redirector
    state["status"] = status
    client = llm.ChatClient.from_config("sk-test-123", url + "/v1", "m", provider="openai-compatible")
    with pytest.raises(llm.LLMError, match="HTTP %d" % status):
        client.complete("system", "user")
    assert reached == []


def test_a_key_with_a_line_break_is_refused_without_being_quoted(redirector):
    """AC: BSA-AC-1478 - http.client quotes a header value it rejects; a two-line key file printed both lines."""
    url, _state, reached = redirector
    got = publish(DOC, url=url, api_key="dt-SECRET\nsecond-line", project_id="p", dry_run=False)
    assert got["sent"] is False and got["reason"].startswith("api_key_invalid") and "SECRET" not in repr(got)
    client = llm.ChatClient.from_config("sk-SECRET\nsecond-line", url + "/v1", "m", provider="openai-compatible")
    with pytest.raises(llm.LLMUnavailable) as raised:
        client.complete("system", "user")
    assert "SECRET" not in str(raised.value) + repr(client.errors) + repr(client.attempt_log)
    assert raised.value.__suppress_context__ and reached == []


@pytest.mark.parametrize("header", ["Authorization", "X-API-Key", "api-key"])
def test_a_credential_header_is_never_copied_onto_a_redirected_request(monkeypatch, header):
    """AC: BSA-AC-1478 - every request built by ``net`` keeps its key off the redirect target."""
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    req = net._build_request("https://registry.example.com/x", None, {header: "s3cret", "Accept": "*/*"})
    assert "s3cret" in repr(req.header_items())
    new = net._GuardedRedirect().redirect_request(req, None, 302, "Found", {}, "https://93.184.216.34/y")
    assert "s3cret" not in repr(new.header_items()) and new.get_header("Accept") == "*/*"
