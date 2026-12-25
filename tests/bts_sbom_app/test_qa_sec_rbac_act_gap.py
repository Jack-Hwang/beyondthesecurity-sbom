"""QA/security adversarial probe - track sec, 2026-12-11 session (continuation).

RBAC (BTS_SBOM_ROLES, AC-1296) models four capabilities: read, chat, act ("the write tools"), admin
(rbac.py module docstring + PERMISSIONS). But the server's own path->permission map,
``rbac.permission_for_path()`` (bts_sbom_app/rbac.py:277-280), only ever returns two values:

    if method == "GET" or path in ("/healthz", "/readyz"): return "read"
    return "chat"                                          # POSTs (chat, /v1/messages, api writes)

Every POST route - /api/scan (clone + optionally APPLY AN APPROVED PATCH), /api/reimpl, /api/triage
(record a VEX decision), /api/llm (change the LLM credentials the service uses), /api/escalations/*/resolve
- is gated on "chat" alone. "act" is never checked anywhere in server.py's ``_gate()``. BUILTIN_CAPABILITIES
gives "analyst" {read, chat} WITHOUT "act" - by the documented model an analyst should never reach a write
route - but because the live gate does not distinguish, an analyst credential sails through every POST.
This is reused from test_rbac.py's config shape/tokens (does not duplicate any of its test bodies - that
file only probes the read-permission route ``/v1/models``, never a write route, never this gap).
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from bts_sbom_app import rbac

ANALYST_CRED = "tok-analyst-no-act-9999"   # >= 8 chars (Workspace.from_config requirement)


def _cfg() -> dict:
    return {"users": {ANALYST_CRED: {"name": "analyst-no-act", "roles": ["analyst"], "seat": "actions"}}}


def _start(tmp_path, monkeypatch):
    cfg = tmp_path / "roles.json"
    cfg.write_text(json.dumps(_cfg()), encoding="utf-8")
    monkeypatch.setenv(rbac.ENV_ROLES, str(cfg))
    from bts_sbom_app import server
    st = server.State(str(tmp_path), str(tmp_path / "ev"), None)
    st.access_token = None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, "http://127.0.0.1:%d" % httpd.server_address[1]


def _post(base, path, body, tok):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(),
                                  headers={"Content-Type": "application/json", "x-api-key": tok})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


@pytest.mark.xfail(strict=True, reason="QA-SEC-04: rbac.permission_for_path() maps every POST route to "
                    "'chat', never 'act', so BUILTIN_CAPABILITIES['analyst'] (read+chat, no act) is not "
                    "enforced on any write route - an analyst credential can start a scan/patch job "
                    "(bts_sbom_app/rbac.py:277-280, server.py _gate()).")
def test_rbac_analyst_without_act_is_refused_on_scan_route(tmp_path, monkeypatch):
    httpd, base = _start(tmp_path, monkeypatch)
    try:
        code, body = _post(base, "/api/scan", {"source": "owner/repo-does-not-matter"}, ANALYST_CRED)
        # correct behaviour: a role without "act" is refused on a write/job-starting route
        assert code == 403, "analyst (no 'act') was allowed onto a write route: %r %r" % (code, body)
    finally:
        httpd.shutdown()


@pytest.mark.xfail(strict=True, reason="QA-SEC-04b: same gap, /api/llm lets an analyst (no 'act') change "
                    "the LLM credentials the whole service subsequently uses for every chat turn.")
def test_rbac_analyst_without_act_is_refused_on_llm_config_route(tmp_path, monkeypatch):
    httpd, base = _start(tmp_path, monkeypatch)
    try:
        code, body = _post(base, "/api/llm", {"base_url": "http://127.0.0.1:1/", "model": "x"}, ANALYST_CRED)
        assert code == 403, "analyst (no 'act') was allowed to change LLM config: %r %r" % (code, body)
    finally:
        httpd.shutdown()
