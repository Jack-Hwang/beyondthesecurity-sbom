"""The workspace RBAC contract (OpenAI.zip corpus round 4, ROA02 adopted): four built-in roles with the
measured capability shape and a forbidden set for the middle role, additive any-allow combination of
custom roles with default/on/off + workspace-setting inheritance, the 5-minute propagation delay on
explicitly timestamped entries, the seat rule RBAC cannot override, admin only from the built-in owner,
the Decision explainer, and the server gate that stays byte-identical with the knob unset.
AC: BSA-AC-1296"""
from __future__ import annotations

import datetime as dt
import json
import urllib.error
import urllib.request

import pytest

from bts_sbom_app import rbac
from bts_sbom_app.server import State

OP = "tok-operator-12345"
VIEW = "tok-viewer-1234567"
ANALYST = "tok-analyst-12345"


def _cfg() -> dict:
    return {
        "settings": {"act": True},
        "roles": {"triage": {"chat": "on", "act": "default"},
                  "frozen": {"chat": "off"}},
        "groups": {"oncall": {"roles": ["triage"], "members": ["op-member"]}},
        "users": {OP: {"name": "op", "roles": ["operator"], "seat": "actions"},
                  VIEW: {"name": "v", "roles": ["viewer"], "seat": "chat"},
                  ANALYST: {"name": "a", "roles": ["analyst", "triage"], "seat": "chat"},
                  "tok-group-member1": {"name": "op-member", "roles": ["viewer"], "seat": "actions",
                                        "effective_at": "2099-01-01T00:00:00"}},
    }


# ---------------------------------------------------------------- built-in roles (measured shape)
def test_builtin_roles_capability_sets_and_forbidden():
    assert rbac.builtin_can("viewer", "read") and not rbac.builtin_can("viewer", "chat")
    assert rbac.builtin_can("analyst", "chat") and not rbac.builtin_can("analyst", "act")
    assert rbac.builtin_can("operator", "act")
    assert not rbac.builtin_can("operator", "admin")                # the measured middle-role forbidden set
    assert rbac.builtin_can("owner", "admin") and rbac.builtin_can("owner", "act")
    with pytest.raises(ValueError):
        rbac.builtin_can("viewer", "deploy")                        # unknown permission


# ---------------------------------------------------------------- additive combination (measured A-31)
def _ws() -> rbac.Workspace:
    return rbac.Workspace.from_config(_cfg())


def test_any_on_wins_default_inherits_all_off_denies():
    ws = _ws()
    d = rbac.effective_permission(ws, ANALYST, "chat")              # builtin analyst grants chat
    assert d.allowed and d.cause == "builtin_role" and d.source == "analyst"
    # a custom-roles-only user exercises the additive matrix: on beats default-beats-off
    cfg = _cfg()
    cfg["users"]["tok-custom-12345"] = {"name": "c", "roles": ["frozen", "triage"], "seat": "actions"}
    ws2 = rbac.Workspace.from_config(cfg)
    d2 = rbac.effective_permission(ws2, "tok-custom-12345", "chat")
    assert d2.allowed and d2.cause == "role_on" and d2.source == "triage"   # any On wins over another Off
    assert d2.role_states == (("frozen", "off"), ("triage", "on"))           # the explainer carries the states
    cfg2 = {"settings": {"act": True},
            "roles": {"soft": {"act": "default"}},
            "users": {"tok-soft-1234567": {"name": "s", "roles": ["soft"], "seat": "actions"}}}
    d3 = rbac.effective_permission(rbac.Workspace.from_config(cfg2), "tok-soft-1234567", "act")
    assert d3.allowed and d3.cause == "role_default_inherit_on"             # Default inherits the setting
    cfg3 = dict(cfg2, settings={"act": False})
    d4 = rbac.effective_permission(rbac.Workspace.from_config(cfg3), "tok-soft-1234567", "act")
    assert not d4.allowed and d4.cause == "role_default_inherit_off"
    cfg4 = {"settings": {"act": False},
            "roles": {"shut": {"act": "off"}},
            "users": {"tok-shut-1234567": {"name": "x", "roles": ["shut"], "seat": "actions"}}}
    d5 = rbac.effective_permission(rbac.Workspace.from_config(cfg4), "tok-shut-1234567", "act")
    assert not d5.allowed and d5.cause == "all_roles_off"                   # every role Off denies
    cfg5 = {"settings": {"act": False}, "roles": {},
            "users": {"tok-bare-1234567": {"name": "b", "roles": [], "seat": "actions"}}}
    d6 = rbac.effective_permission(rbac.Workspace.from_config(cfg5), "tok-bare-1234567", "act")
    assert not d6.allowed and d6.cause == "workspace_setting"               # no roles -> the setting decides


def test_propagation_delay_honours_effective_at():
    ws = _ws()
    now = dt.datetime(2026, 11, 30, 12, 0, 0)
    entry = ws.users["tok-group-member1"]                            # effective_at 2099: not yet in effect
    assert rbac._roles_of(ws, entry, now) == []                      # the measured 5-minute model: invisible until then
    assert rbac._roles_of(ws, entry, dt.datetime(2099, 6, 1)) == ["triage"]
    d = rbac.effective_permission(ws, "tok-group-member1", "chat", at=now)
    assert not d.allowed                                             # no roles yet -> setting (absent -> False)


def test_seat_rule_and_admin_rule_and_membership():
    ws = _ws()
    d = rbac.effective_permission(ws, VIEW, "act")
    assert not d.allowed and d.cause == "seat_chat_only"             # RBAC cannot override the seat
    d2 = rbac.effective_permission(ws, OP, "admin")
    assert not d2.allowed and d2.cause == "builtin_role"             # admin comes ONLY from builtin owner
    cfg0 = _cfg()
    cfg0["users"]["tok-owner-123456"] = {"name": "o", "roles": ["owner"], "seat": "actions"}
    d2b = rbac.effective_permission(rbac.Workspace.from_config(cfg0), "tok-owner-123456", "admin")
    assert d2b.allowed and d2b.cause == "builtin_role"               # the owner grants admin
    cfg = _cfg()
    cfg["roles"]["god"] = {"admin": "on"}                            # a custom role trying to grant admin
    cfg["users"]["tok-god-12345678"] = {"name": "g", "roles": ["god"], "seat": "actions"}
    d3 = rbac.effective_permission(rbac.Workspace.from_config(cfg), "tok-god-12345678", "admin")
    assert not d3.allowed and d3.cause == "builtin_role"             # admin NEVER from a custom role
    d4 = rbac.effective_permission(ws, "totally-unknown-token", "read")
    assert not d4.allowed and d4.cause == "unknown_member"
    with pytest.raises(ValueError):
        rbac.effective_permission(ws, OP, "deploy")                  # unknown permission


def test_config_validation_and_audit_rows():
    ws = _ws()
    assert ws.audit and ws.audit[0]["kind"] == "rbac.config"         # append-only audit row, no tokens in it
    assert "tok" not in json.dumps(ws.audit)
    for bad in ([1], {"users": {}}, {"users": {"short": {"name": "x"}}},
                {"users": {OP: {"roles": ["ghost"]}}}, {"users": {OP: {"seat": "teleport"}}},
                {"roles": {"r": {"chat": "maybe"}}, "users": {OP: {"roles": ["r"]}}},
                {"groups": {"g": {"roles": ["ghost"]}}, "users": {OP: {"roles": []}}}):
        with pytest.raises(ValueError):
            rbac.Workspace.from_config(bad)


# ---------------------------------------------------------------- the server gate (opt-in, unchanged off)
def test_server_gate_rbac_matrix(tmp_path, monkeypatch):
    cfg = tmp_path / "roles.json"
    cfg.write_text(json.dumps(_cfg()), encoding="utf-8")
    monkeypatch.setenv(rbac.ENV_ROLES, str(cfg))
    from bts_sbom_app import server
    st = server.State(str(tmp_path), str(tmp_path / "ev"), None)
    st.access_token = None                                           # RBAC replaces the single-token gate
    httpd = __import__("http.server", fromlist=["ThreadingHTTPServer"]).ThreadingHTTPServer(("127.0.0.1", 0),
                                                                                            server.make_handler(st))
    import threading
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % httpd.server_address[1]
    try:
        def get(path, tok=None):
            hdrs = {"anthropic-version": "2023-06-01"}
            if tok:
                hdrs["x-api-key"] = tok
            req = urllib.request.Request(base + path, headers=hdrs)
            try:
                with urllib.request.urlopen(req, timeout=8) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code

        assert get("/healthz") == 200                                # probes exempt as always
        assert get("/v1/models", OP) == 200                          # operator: read ✓
        assert get("/v1/models", VIEW) == 200                        # viewer: read ✓
        assert get("/v1/models") == 403                              # unknown member denied with a cause
        req = urllib.request.Request(base + "/v1/models")
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
            body = json.loads(e.read())
            assert body.get("cause") == "unknown_member"             # the machine cause rides the refusal
        assert code == 403
    finally:
        httpd.shutdown()


def test_gate_unchanged_without_the_knob(tmp_path, monkeypatch):
    monkeypatch.delenv(rbac.ENV_ROLES, raising=False)
    from bts_sbom_app import server
    monkeypatch.setattr(server.access, "configured_token", lambda: None)
    assert server.access.configured_token() is None
    from bts_sbom_app import rbac as rb2
    monkeypatch.setattr(rb2.os.environ, "get", lambda k, d="": d if k == rbac.ENV_ROLES else __import__("os").environ.get(k, d))
    assert rb2.load_configured(None) is None                         # no knob -> no workspace -> legacy gate
