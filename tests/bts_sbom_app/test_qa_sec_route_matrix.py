"""QA/security adversarial probe - track sec, 2026-12-11 session (continuation).

Live route x {no auth, bad token, good token, wrong Host, wrong Origin, CSRF-style content-type, wrong
method} matrix, EXECUTED against real local instances (default / token-gated). This file does not repeat
what tests/bts_sbom_app/test_access_gate.py and test_redteam_fixes.py already execute (token-required-
everywhere-but-probes, per-caller throttle, slowloris, nested JSON, legacy-IPv4/file:///DNS-rebind SSRF,
X-Forwarded-For opt-in) - it adds the angles that were not yet executed: Host/Origin header spoofing
against the auth gate, a CSRF-shaped cross-origin "simple request" against /api/scan, the specific
GET /api/engine disclosure the lead measured, and the bare HTTP-method matrix.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from bts_sbom_app import evals
from bts_sbom_app import server as server_mod

TOKEN = "t0ken-route-matrix-" + "q" * 20


def _start(tmp_path, monkeypatch, token=TOKEN):
    if token is None:
        monkeypatch.delenv("BTS_SBOM_ACCESS_TOKEN", raising=False)
    else:
        monkeypatch.setenv("BTS_SBOM_ACCESS_TOKEN", token)
    st = server_mod.State(evals.repo_root(), str(tmp_path), None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_mod.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, "http://127.0.0.1:%d" % httpd.server_address[1]


def _call(base, path, body=None, headers=None, method=None, raw_body=None):
    data = raw_body if raw_body is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)


# ---------------------------------------------------------------- token gate covers GET /api/engine too
def test_api_engine_disclosure_is_covered_by_the_token_gate(tmp_path, monkeypatch):
    """The lead's own measurement: unauthenticated GET /api/engine discloses the absolute install path
    (core.path) and, when an LLM is configured, its base_url. Verified here: when a token IS configured,
    this route is NOT exempt (access.EXEMPT is only /healthz, /readyz) - no auth, bad token are both
    refused and the body never leaks core.path even in the 401 error body."""
    httpd, base = _start(tmp_path, monkeypatch)
    try:
        code, body, _ = _call(base, "/api/engine")
        assert code == 401 and "core" not in body and TOKEN not in body
        code, body, _ = _call(base, "/api/engine", headers={"Authorization": "Bearer wrong-token-value"})
        assert code == 401 and "core" not in body
        code, body, _ = _call(base, "/api/engine", headers={"Authorization": "Bearer " + TOKEN})
        assert code == 200 and '"core"' in body    # with the real token, the (now-authorised) disclosure is the documented contract
    finally:
        httpd.shutdown()


def test_api_engine_unauthenticated_disclosure_when_the_operator_sets_no_token(tmp_path, monkeypatch):
    """Executed confirmation of the documented default-mode trade-off (RUNBOOK: 'localhost, no auth' is the
    contract unless BTS_SBOM_ACCESS_TOKEN is set) - NOT a defect, a measured fact about the default."""
    httpd, base = _start(tmp_path, monkeypatch, token=None)
    try:
        code, body, _ = _call(base, "/api/engine")
        js = json.loads(body)
        assert code == 200 and isinstance(js["core"].get("path"), str) and js["core"]["path"]
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------- Host / Origin spoofing does not bypass auth
@pytest.mark.parametrize("extra_headers", [
    {"Host": "evil.example"},
    {"Host": "169.254.169.254"},
    {"Origin": "http://evil.example"},
    {"Origin": "http://evil.example", "Host": "evil.example"},
])
def test_host_and_origin_spoofing_does_not_bypass_the_token_gate(tmp_path, monkeypatch, extra_headers):
    httpd, base = _start(tmp_path, monkeypatch)
    try:
        code, body, _ = _call(base, "/api/engine", headers=extra_headers)
        assert code == 401
        bad = dict(extra_headers, Authorization="Bearer not-the-token")
        code, body, _ = _call(base, "/api/engine", headers=bad)
        assert code == 401
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------- CSRF-shaped cross-origin "simple request"
def test_csrf_shaped_simple_request_against_tokenless_instance_is_accepted(tmp_path, monkeypatch):
    """EXECUTED, no browser: a 'simple request' (Content-Type: text/plain, so no CORS preflight would ever
    fire from a real browser) carrying a JSON body, with a foreign Origin/Host, against a TOKEN-LESS
    instance. There is no Host/Origin/Referer check anywhere in server.py (grepped: zero hits), and
    _body() parses the raw bytes as JSON regardless of the declared Content-Type - so this is accepted.
    This matches the documented 'localhost, no auth' contract (not a new defect on its own), but is
    recorded here as an EXECUTED measurement rather than a code-reading inference: a page the user merely
    visits can drive /api/scan on their local instance today if no token is configured."""
    httpd, base = _start(tmp_path, monkeypatch, token=None)
    try:
        body = json.dumps({"source": "no/such-repo-but-the-point-is-whether-it-was-accepted"}).encode()
        code, resp, _ = _call(base, "/api/scan", raw_body=body,
                              headers={"Content-Type": "text/plain", "Origin": "http://evil.example",
                                       "Host": "evil.example"})
        assert code == 202, (code, resp)                       # job accepted despite foreign Origin/Host/Content-Type
    finally:
        httpd.shutdown()


def test_csrf_shaped_simple_request_against_token_gated_instance_is_refused(tmp_path, monkeypatch):
    """Same cross-origin/Content-Type trick, but against a TOKEN-GATED instance with no credential at
    all: the token gate is Content-Type/Origin/Host-agnostic, so this must still 401 - no bypass."""
    httpd, base = _start(tmp_path, monkeypatch)
    try:
        body = json.dumps({"source": "no/such-repo"}).encode()
        code, resp, _ = _call(base, "/api/scan", raw_body=body,
                              headers={"Content-Type": "text/plain", "Origin": "http://evil.example",
                                       "Host": "evil.example"})
        assert code == 401, (code, resp)
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------- wrong HTTP method
@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH"])
def test_unsupported_methods_are_refused_without_a_traceback_leak(tmp_path, monkeypatch, method):
    httpd, base = _start(tmp_path, monkeypatch, token=None)
    try:
        code, body, _ = _call(base, "/api/health", method=method)
        assert code in (501, 405)
        assert "Traceback" not in body and "site-packages" not in body and ".py\"" not in body
    finally:
        httpd.shutdown()
