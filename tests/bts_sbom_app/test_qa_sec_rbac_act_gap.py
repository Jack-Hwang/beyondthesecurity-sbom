"""RBAC on the write side (QA-SEC-04, found 2026-12-11, closed 2026-12-27), driven through a real HTTP server.

The declared model has four permissions (read, chat, act, admin), but the path map returned only read or chat for the
older POST routes, so a member without ``act`` (an analyst) could start scans, record VEX decisions and change the AI
settings. In an actions session the chat was a second way in: it handed its write tools to whoever could ask.
AC: BSA-AC-1488, BSA-AC-1489, BSA-AC-1490, BSA-AC-1491, BSA-AC-1492
"""
from __future__ import annotations

import json
import os
import signal
import threading
import types
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer

import pytest

from bts_sbom_app import books, chat, evals, rbac, sso, workspace

ANALYST = "tok-analyst-no-act-9999"          # >= 8 chars (Workspace.from_config requirement)
OPERATOR = "tok-operator-act-7777"
CHAT_SEAT = "tok-operator-chatseat-55"       # an operator role on a chat seat never holds act
OWNER = "tok-owner-admin-33333"
VIEWER = "tok-viewer-read-222222"

_CFG = {"users": {
    VIEWER: {"name": "viewer", "roles": ["viewer"], "seat": "actions"},
    ANALYST: {"name": "analyst", "roles": ["analyst"], "seat": "actions"},
    OPERATOR: {"name": "operator", "roles": ["operator"], "seat": "actions"},
    CHAT_SEAT: {"name": "chat-seat", "roles": ["operator"], "seat": "chat"},
    OWNER: {"name": "owner", "roles": ["owner"], "seat": "actions"},
}}

#: a POST to each write lane, with a body it refuses early, so that the allowed member starts no job
WRITE_ROUTES = ["/api/scan", "/api/reimpl", "/api/triage", "/api/escalations/nope/resolve", "/api/upload",
                "/api/sbom-import", "/api/watch", "/api/cra14/nope", "/api/cra/nope/article14", "/api/oss/scan",
                "/api/arch/scan", "/api/books/ingest", "/api/incidents", "/api/oss/jobs/0123456789/cancel", "/api/a-route-added-later",
                # below a conversation path is not a conversation path: a route added there stays closed until it is listed
                "/v1/a-route-added-later", "/api/db/query/execute", "/api/chat/feedback/purge"]
ROLE_REFUSAL = "does not hold the act permission"
TOOL_RAN = "no previewed decision has the confirm code"       # what the confirm tool says when the chat does hold it
CONFIRM = "confirm 0123456789ab"


def _serve(tmp_path, monkeypatch, *, roles=True, chat_actions=False, token=None):
    from bts_sbom_app import server
    if roles:
        cfg = tmp_path / "roles.json"
        cfg.write_text(json.dumps(_CFG), encoding="utf-8")
        monkeypatch.setenv(rbac.ENV_ROLES, str(cfg))
    else:
        monkeypatch.delenv(rbac.ENV_ROLES, raising=False)
    st = server.State(str(tmp_path), str(tmp_path / "ev"), None, chat_actions)
    st.access_token = token
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, "http://127.0.0.1:%d" % httpd.server_address[1]


@pytest.fixture
def serve(tmp_path, monkeypatch):
    started = []

    def start(**kw):
        httpd, base = _serve(tmp_path, monkeypatch, **kw)
        started.append(httpd)
        return base

    yield start
    for httpd in started:
        httpd.shutdown()
        httpd.server_close()


def _post(base, path, body, tok=None, headers=None):
    h = {"Content-Type": "application/json", **(headers or {})}
    if tok:
        h["x-api-key"] = tok
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers=h)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def _chat(base, route, question, tok=None, headers=None):
    """The text of one turn on any of the three chat routes."""
    if route == "/v1/messages":
        body = {"model": "bts", "max_tokens": 400, "messages": [{"role": "user", "content": question}]}
        code, text = _post(base, route, body, tok, {"anthropic-version": "2023-06-01", **(headers or {})})
    else:
        code, text = _post(base, route, {"question": question}, tok, headers)
    assert code == 200, (route, code, text[:300])
    return text


@pytest.mark.parametrize("path", WRITE_ROUTES)
def test_every_write_route_needs_act(serve, path):
    """AC: BSA-AC-1488 - deny by default: a route nobody listed as a conversation route is closed to chat-only members."""
    base = serve()
    for tok in (ANALYST, CHAT_SEAT):
        code, text = _post(base, path, {}, tok)
        assert code == 403 and json.loads(text)["permission"] == "act", (path, tok, code, text)
    code, text = _post(base, path, {}, OPERATOR)
    assert "rbac denied" not in text, (path, code, text)


def test_the_two_ai_settings_routes_are_for_the_owner_only(serve):
    """AC: BSA-AC-1488 - whoever sets the model endpoint receives every member's questions."""
    base = serve()
    for tok in (ANALYST, OPERATOR, CHAT_SEAT):
        for path, body in (("/api/llm", {"base_url": "http://127.0.0.1:1/", "model": "x"}), ("/api/llm/clear", {})):
            code, text = _post(base, path, body, tok)
            assert code == 403 and json.loads(text)["permission"] == "admin", (path, tok, code, text)
    code, text = _post(base, "/api/llm/clear", {}, OWNER)
    assert code == 200, (code, text)


def test_conversation_routes_stay_open_to_a_chat_only_member(serve):
    """AC: BSA-AC-1488 - the 5 conversation routes."""
    base = serve()
    for route in ("/api/chat", "/api/chat/stream", "/v1/messages"):
        _chat(base, route, "what can you do?", ANALYST)
    for path, body in (("/api/chat/feedback", {}), ("/api/db/query", {"q": "how many advisories are there?"}),
                       ("/v1/messages/count_tokens", {"model": "bts", "messages": [{"role": "user", "content": "hi"}]})):
        code, text = _post(base, path, body, ANALYST, {"anthropic-version": "2023-06-01"})
        assert code != 403 and "rbac denied" not in text, (path, code, text)


@pytest.mark.parametrize("route", ["/api/chat", "/api/chat/stream", "/v1/messages"])
def test_chat_write_tools_only_for_a_caller_who_may_act(serve, route):
    """AC: BSA-AC-1489 - an actions session does not turn a chat-only member into an operator."""
    base = serve(chat_actions=True)
    for tok in (ANALYST, CHAT_SEAT):
        text = _chat(base, route, CONFIRM, tok)
        assert ROLE_REFUSAL in text and TOOL_RAN not in text, (tok, text[:600])
    text = _chat(base, route, CONFIRM, OPERATOR)
    assert TOOL_RAN in text and ROLE_REFUSAL not in text, text[:600]


def test_chat_analysis_request_by_an_analyst_records_nothing(serve, tmp_path):
    """AC: BSA-AC-1489 - the refusal comes before the source is read, and says why (not "restart with actions")."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    base = serve(chat_actions=True)
    text = _chat(base, "/api/chat", "analyze ./src please", ANALYST)
    assert ROLE_REFUSAL in text and "--chat-actions" not in text, text[:600]
    made = [n for n in os.listdir(tmp_path / "ev")] if (tmp_path / "ev").is_dir() else []
    assert not [n for n in made if os.path.isdir(os.path.join(str(tmp_path / "ev"), n))], made


@pytest.mark.parametrize("roles,expected", [(("analyst",), ROLE_REFUSAL), (("operator",), TOOL_RAN)])
def test_a_signed_in_sso_user_gets_write_tools_by_role(serve, monkeypatch, roles, expected):
    """AC: BSA-AC-1489 - the SSO door decides the same way (the token verification itself is test_sso's subject)."""
    claims = types.SimpleNamespace(roles=roles)
    monkeypatch.setattr(sso, "configured", lambda *a, **k: {"issuer": "https://idp.invalid"})
    monkeypatch.setattr(sso, "verify_bearer", lambda token, **k: types.SimpleNamespace(ok=True, claims=claims))
    base = serve(roles=False, chat_actions=True)
    text = _chat(base, "/api/chat", CONFIRM, headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert expected in text, text[:600]


@pytest.mark.parametrize("token", [None, "one-shared-token-1234"])
def test_without_roles_the_single_user_service_is_unchanged(serve, token):
    """AC: BSA-AC-1489 - no roles file: whoever reaches the service (or holds its one token) keeps the write tools."""
    base = serve(roles=False, chat_actions=True, token=token)
    text = _chat(base, "/api/chat", CONFIRM, headers={"X-BTS-Token": token} if token else None)
    assert TOOL_RAN in text, text[:600]


def test_refused_permissions_do_not_lock_the_member_out(serve, monkeypatch):
    """AC: BSA-AC-1490 - the lockout counts wrong credentials, not a member hitting a route their role does not open."""
    from bts_sbom_app import server
    monkeypatch.setattr(server, "AUTH_FAIL_LIMIT", 3)
    base = serve()
    for _ in range(6):
        code, _text = _post(base, "/api/scan", {}, ANALYST)
        assert code == 403
    _chat(base, "/api/chat", "what can you do?", ANALYST)
    codes = [_post(base, "/api/chat", {"question": "hi"}, "tok-nobody-0000000")[0] for _ in range(5)]
    assert codes == [403, 403, 403, 429, 429], codes


def _get(base, path, tok):
    req = urllib.request.Request(base + path, headers={"x-api-key": tok})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def test_the_get_that_reads_a_server_folder_needs_act(serve, tmp_path):
    """AC: BSA-AC-1488 - the OSS precheck walks a folder the caller names: a scan, not browsing a report, in every spelling."""
    base = serve()
    query = "?path=" + urllib.parse.quote(str(tmp_path))
    for path in ("/api/oss/precheck", "/api/oss/precheck/", "/api/oss//precheck"):
        for tok in (VIEWER, ANALYST, CHAT_SEAT):
            code, text = _get(base, path + query, tok)
            assert code == 403 and json.loads(text)["permission"] == "act", (path, tok, code, text)
        code, text = _get(base, path + query, OPERATOR)
        assert code == 200, (path, code, text[:200])
    code, text = _get(base, "/api/oss/history", VIEWER)
    assert code == 200, (code, text[:200])                                     # reports stay readable


def test_rendering_a_finished_report_stays_open_to_a_chat_member(serve):
    """AC: BSA-AC-1488 - the OSS notice renders a report that exists; a viewer could not post before either."""
    base = serve()
    code, text = _post(base, "/api/oss/notice", {"job": "0123456789"}, ANALYST)
    assert code == 404 and "unknown or unfinished scan" in text, (code, text)
    code, text = _post(base, "/api/oss/notice", {"job": "0123456789"}, VIEWER)
    assert code == 403 and json.loads(text)["permission"] == "chat", (code, text)


@pytest.mark.parametrize("tool", ["plan_patch", "export_vex", "apply_patch", "confirm_decision"])
def test_every_preview_and_refusal_names_the_role_not_the_session(tool):
    """AC: BSA-AC-1489 - a member of an actions session is not told that the session is read-only."""
    args = {"apply_patch": {"token": "0" * 16}, "confirm_decision": {"code": "0" * 12}}.get(tool, {})
    out = chat.run_tool(evals.synthetic_project(), tool, args, actions=None, readonly_note=chat.ROLE_READONLY)
    text = " ".join(line for part in out for line in part["lines"])
    assert ROLE_REFUSAL in text and "read-only" not in text and "bts-sbom-app" not in text, text
    plain = " ".join(line for part in chat.run_tool(evals.synthetic_project(), tool, args, actions=None) for line in part["lines"])
    assert "read-only" in plain and ROLE_REFUSAL not in plain, plain            # the session-level wording is unchanged


def test_the_folder_lanes_stay_inside_the_declared_roots(serve, tmp_path, monkeypatch):
    """AC: BSA-AC-1491 - OSS scan, OSS precheck and book ingest refuse a server path outside every declared root (AC-1106)."""
    inside, outside = tmp_path / "allowed", tmp_path / "elsewhere"
    inside.mkdir()
    outside.mkdir()
    (outside / "requirements.txt").write_text("private-lib==1.0.0\n", encoding="utf-8")
    monkeypatch.setenv(workspace.ROOTS_ENV, str(inside))
    base = serve(roles=False)
    for bad in (str(outside), str(inside / ".." / "elsewhere"), str(outside / "requirements.txt"), str(tmp_path / "not-there")):
        for code, text in (_post(base, "/api/oss/scan", {"target": bad}),
                           _get(base, "/api/oss/precheck?path=" + urllib.parse.quote(bad), "-"),
                           _post(base, "/api/books/ingest", {"src": bad})):
            assert code == 400 and "outside the declared roots" in text, (bad, code, text[:200])
    code, text = _get(base, "/api/oss/precheck?path=" + urllib.parse.quote(str(inside)), "-")
    assert code == 200, (code, text[:200])
    assert workspace.outside_roots("https://github.com/o/r.git") is False       # a remote URL is not a local read
    monkeypatch.delenv(workspace.ROOTS_ENV)
    assert workspace.outside_roots(str(outside)) is False                       # no roots declared: unchanged


def test_a_link_that_leaves_the_roots_is_not_indexed(tmp_path, monkeypatch):
    """AC: BSA-AC-1491 - a book file that is a link out of the roots is recorded as skipped, and none of its text is indexed."""
    inside, outside = tmp_path / "allowed", tmp_path / "elsewhere"
    inside.mkdir()
    outside.mkdir()
    with zipfile.ZipFile(outside / "vault.epub", "w") as z:
        z.writestr("mimetype", "application/epub+zip")
        z.writestr("OEBPS/ch1.xhtml", "<html><body><h1>Vault</h1><p>" + "The zebrafish passphrase is kumquat-1234. " * 12 + "</p></body></html>")
    try:
        os.symlink(str(outside / "vault.epub"), str(inside / "vault.epub"))
    except (OSError, NotImplementedError):
        pytest.skip("this machine cannot create symbolic links")
    monkeypatch.setenv(workspace.ROOTS_ENV, str(inside))
    reg = books.build(str(inside), str(tmp_path / "kb"))
    assert reg["totals"]["files"] == 1 and reg["totals"]["ok"] == 0, reg["totals"]
    assert "outside the declared roots" in reg["books"][0]["reason"]
    assert not [p for p in (tmp_path / "kb").rglob("*") if p.is_file() and "kumquat" in p.read_text("utf-8", "replace")]


@pytest.mark.parametrize("sso_on,roles,warned", [(True, False, 1), (False, False, 0), (True, True, 0)])
def test_startup_says_that_the_shared_token_passes_beside_sso(tmp_path, monkeypatch, capsys, sso_on, roles, warned):
    """AC: BSA-AC-1492 - with a roles file the token is not a member and opens nothing, so there is nothing to warn about."""
    from bts_sbom_app import server
    monkeypatch.setenv("BTS_SBOM_ACCESS_TOKEN", "one-shared-token-1234")
    if sso_on:
        monkeypatch.setenv(sso.ENV_ISSUER, "https://idp.invalid")
    else:
        monkeypatch.delenv(sso.ENV_ISSUER, raising=False)
    if roles:
        cfg = tmp_path / "roles.json"
        cfg.write_text(json.dumps(_CFG), encoding="utf-8")
        monkeypatch.setenv(rbac.ENV_ROLES, str(cfg))
    else:
        monkeypatch.delenv(rbac.ENV_ROLES, raising=False)
    monkeypatch.setattr(server.CappedServer, "serve_forever", lambda self, *a, **k: self.server_close())
    monkeypatch.setattr(signal, "signal", lambda *a: None)                     # serve() must not rebind the test runner's signals
    server.serve(str(tmp_path), "127.0.0.1", 0, str(tmp_path / "ev"))
    assert capsys.readouterr().out.count("that token has every permission") == warned
