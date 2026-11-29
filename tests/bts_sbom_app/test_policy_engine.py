"""The tool-permission policy engine (Claude.zip corpus round 2, RCL03 contract adopted): settings layering
with measured merge semantics, the rule grammar, the deny->ask->allow decision order with mode effects,
PreToolUse hooks, and the honest mapping that a policy ALLOW never widens the typed-token contract.
AC: BSA-AC-1293"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, Optional

import pytest

from bts_sbom_app import chat, policy_engine as pe


def _write(path: str, obj: Any) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    return path


def _layered(tmp_path, layers: Dict[str, Optional[Dict[str, Any]]]):
    """Write the layer files under tmp (NEVER the real home - the user layer rides an injected home) and
    return (env dict, home path)."""
    env: Dict[str, str] = {}
    ws = str(tmp_path / "ws")
    home = str(tmp_path / "home")
    os.makedirs(ws, exist_ok=True)
    paths = pe.settings_paths(ws, {}, home=home)
    if layers.get("managed") is not None:
        env[pe.ENV_MANAGED] = _write(str(tmp_path / "managed.json"), layers["managed"])
    if layers.get("cli") is not None:
        env[pe.ENV_POLICY] = _write(str(tmp_path / "cli.json"), layers["cli"])
    for name in ("local", "project", "user"):
        if layers.get(name) is not None:
            _write(paths[name], layers[name])
    return env, home


# ---------------------------------------------------------------- settings layering (measured E01-E03)
def test_scalar_precedence_managed_cli_local_project_user(tmp_path):
    """The measured precedence: managed > cli > local > project > user, the higher layer wins on scalars."""
    env, home = _layered(tmp_path, {
        "user": {"permissions": {"defaultMode": "dontAsk"}},
        "project": {"permissions": {"defaultMode": "plan"}},
        "local": {"permissions": {"defaultMode": "acceptEdits"}},
        "cli": {"permissions": {"defaultMode": "bypassPermissions"}},
        "managed": {"permissions": {"defaultMode": "default"}},
    })
    st = pe.load_settings(str(tmp_path / "ws"), env, home=home)
    assert st is not None and st.default_mode == "default"          # managed wins on all five layers present
    assert st.statuses == {k: "ok" for k in pe.PRECEDENCE}
    st2 = pe.load_settings(str(tmp_path / "ws"), {k: v for k, v in env.items() if k != pe.ENV_MANAGED}, home=home)
    assert st2 is not None and st2.default_mode == "bypassPermissions"   # cli beats local/project/user


def test_rule_lists_concatenate_dedup_in_order(tmp_path):
    """The measured E03: permission lists are CONCATENATED across layers, de-duplicated, order preserved."""
    env, home = _layered(tmp_path, {
        "user": {"permissions": {"allow": ["WebFetch", "scan"], "deny": ["apply_patch"]}},
        "cli": {"permissions": {"allow": ["scan", "book_search"]}},
    })
    st = pe.load_settings(str(tmp_path / "ws"), env, home=home)
    assert st is not None
    # the measured B03 view: layers high-first, each layer's rules in file order, duplicates KEPT (the
    # corpus measures 4 rules over 3 unique raws) - the values merge dedups, the rules view does not
    assert [r.raw for r in st.rules("allow")] == ["scan", "book_search", "WebFetch", "scan"]
    assert [r.source for r in st.rules("allow")] == ["cli", "cli", "user", "user"]
    assert st.rule_counts()["allow"] == 4 and len({r.raw for r in st.rules("allow")}) == 3
    assert st.values["permissions"]["allow"] == ["scan", "book_search", "WebFetch"]   # values: high first, dedup
    assert [r.raw for r in st.rules("deny")] == ["apply_patch"]


def test_absent_broken_and_managed_only_keys(tmp_path):
    """absent / error:<Type> statuses; managed-only keys are stripped OUTSIDE managed with a warning and
    kept inside managed."""
    ws = str(tmp_path / "ws")
    broken = str(tmp_path / "broken.json")
    with open(broken, "w", encoding="utf-8") as fh:
        fh.write("{not json")
    env = {pe.ENV_POLICY: broken}
    st = pe.load_settings(ws, env)
    assert st is None                                               # no usable layer at all -> engine absent
    data, status = pe.load_json_file(broken)
    assert data is None and status == "error:JSONDecodeError"
    _write(os.path.join(ws, ".bts_sbom", "settings.json"), {"disableBypassPermissionsMode": True,
                                                            "allowManagedPermissionRulesOnly": True,
                                                            "permissions": {"allow": ["scan"]}})
    env2 = {pe.ENV_POLICY: _write(str(tmp_path / "cli2.json"), {"permissions": {"allow": ["book_search"]}})}
    st2 = pe.load_settings(ws, env2)
    assert st2 is not None and st2.bypass_disabled is False         # the flag was stripped outside managed
    assert any("ignored outside managed settings" in w for w in st2.warnings)
    env3 = {pe.ENV_MANAGED: _write(str(tmp_path / "mgd.json"), {"disableBypassPermissionsMode": True})}
    st3 = pe.load_settings(ws, env3)
    assert st3 is not None and st3.bypass_disabled is True          # kept inside managed


# ---------------------------------------------------------------- rule grammar (measured E05)
def test_rule_grammar_forms_and_errors():
    assert pe.parse_rule("Bash").specifier is None
    assert pe.parse_rule("Bash(*)").specifier is None               # Tool(*) == Tool
    assert pe.parse_rule("WebFetch(domain:example.com)").specifier == "domain:example.com"
    assert pe.parse_rule("mcp__srv__tool").tool == "mcp__srv__tool"
    for bad in ("", "  ", "Tool()", "Bash(*", "not a rule!", 7):
        with pytest.raises(pe.RuleParseError):
            pe.parse_rule(bad)


# ---------------------------------------------------------------- pattern matching (measured E06 + MCP naming)
def test_bash_pattern_matrix():
    m = pe.bash_pattern_matches
    assert m("ls *", "ls") and m("ls *", "ls -la") and not m("ls *", "lsof")   # space-star word-bounded + bare prefix
    assert m("ls*", "lsof")                                          # star glued to the word
    assert m("git * main", "git push origin main") and not m("git * main", "git push origin dev")  # star anywhere
    assert m("git commit:*", "git commit -m x") and m("git commit *", "git commit -m x")   # trailing :* == " *"
    assert not m("git commit: *", "git commit -m x")                 # "x: *" is NOT "x *" - the colon is literal
    assert m("npm:*", "npm") and not m("npm:*", "npmx")              # the trailing form also matches the bare prefix
    assert not m("a:*b", "a b")                                      # ':*' special only at the end
    assert m("scan", "scan") and not m("scan", "scan_deep")          # no wildcard = exact


def test_mcp_rule_naming_matrix():
    assert pe.mcp_rule_matches("mcp__srv", "mcp__srv__tool", "allow")          # server-level prefix match
    assert pe.mcp_rule_matches("mcp__srv__*", "mcp__srv__other", "allow")      # the star form is the same
    assert not pe.mcp_rule_matches("mcp__srv", "mcp__other__tool", "allow")
    assert pe.mcp_rule_matches("mcp__srv__*", "mcp__srv__x", "deny")
    assert pe.mcp_rule_matches("mcp__s*", "mcp__srv__x", "deny")               # embedded glob in deny/ask
    assert not pe.mcp_rule_matches("mcp__s*", "mcp__srv__x", "allow")          # but NEVER in allow (measured)


# ---------------------------------------------------------------- decision order (measured E04-E14)
def _settings(env: Dict[str, str], tmp_path, home: Optional[str] = None) -> pe.Settings:
    st = pe.load_settings(str(tmp_path / "ws"), env, home=home)
    assert st is not None
    return st


def test_deny_anywhere_beats_allow_and_bypass(tmp_path):
    """A deny in the LOWEST layer still wins over an allow in managed and over bypassPermissions mode."""
    env, home = _layered(tmp_path, {
        "user": {"permissions": {"deny": ["apply_patch"]}},
        "managed": {"permissions": {"allow": ["apply_patch"]}},
    })
    st = _settings(env, tmp_path, home)
    d = pe.decide("apply_patch", {}, "bypassPermissions", st)
    assert d.behavior == "deny" and d.rule == "apply_patch" and d.kind == "rule"


def test_ask_beats_allow_and_fallback_order(tmp_path):
    env, home = _layered(tmp_path, {
        "user": {"permissions": {"ask": ["scan"], "allow": ["scan"]}},
    })
    st = _settings(env, tmp_path, home)
    assert pe.decide("scan", {}, None, st).behavior == "ask"
    env2, home2 = _layered(tmp_path, {"user": {"permissions": {"allow": ["scan"]}}})
    st2 = _settings(env2, tmp_path, home2)
    d = pe.decide("scan", {}, None, st2)
    assert d.behavior == "allow" and d.kind == "rule"
    d3 = pe.decide("book_search", {}, None, st2)                    # no rule -> read-only fallback allow
    assert d3.behavior == "allow" and d3.kind == "fallback"
    d4 = pe.decide("apply_patch", {}, None, st2)                    # a write tool with no rule -> ask
    assert d4.behavior == "ask" and d4.kind == "fallback"


def test_mode_effects_dontAsk_plan_bypass_disabled(tmp_path):
    env, home = _layered(tmp_path, {"user": {"permissions": {"ask": ["scan"]}}})
    st = _settings(env, tmp_path, home)
    assert pe.decide("scan", {}, "dontAsk", st).behavior == "deny"  # dontAsk turns would-be ask into deny
    env2, home2 = _layered(tmp_path, {"user": {"permissions": {"allow": ["apply_patch"]}}})
    st2 = _settings(env2, tmp_path, home2)
    d = pe.decide("apply_patch", {}, "plan", st2)
    assert d.behavior == "deny" and d.kind == "mode"                # plan blocks write tools even with an allow
    with pytest.raises(ValueError):
        pe.effective_mode("yolo", None)                             # unknown mode
    env3, _h3 = _layered(tmp_path, {"managed": {"disableBypassPermissionsMode": True}})
    st3 = _settings(env3, tmp_path, _h3)
    eff, note = pe.effective_mode("bypassPermissions", st3)
    assert eff == "default" and "disabled" in note                  # the managed demotion


# ---------------------------------------------------------------- hooks (measured E16-E22)
def test_hook_matcher_and_result_protocol():
    assert pe.matcher_matches(None, "scan") and pe.matcher_matches("*", "scan")
    assert pe.matcher_matches("scan, book_search", "book_search") and not pe.matcher_matches("scan", "sblo_list_bom")
    assert pe.matcher_matches("sblo_.*", "sblo_list_bom") and not pe.matcher_matches("sblo_[", "x")  # bad regex -> no
    out = pe.parse_hook_result(2, '{"decision":"allow"}', "no write tools on the sabbath")
    assert out.decision == "deny" and out.blocking and out.reason == "no write tools on the sabbath"  # exit 2 wins
    out0 = pe.parse_hook_result(0, json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                                      "permissionDecision": "ask",
                                                                      "permissionDecisionReason": "not sure"}}), "")
    assert out0.decision == "ask" and out0.reason == "not sure"
    legacy = pe.parse_hook_result(0, '{"decision": "block", "reason": "never"}', "")
    assert legacy.decision == "deny" and legacy.reason == "never"   # legacy approve/block map
    assert pe.parse_hook_result(0, "plain text", "").decision is None
    assert pe.parse_hook_result(1, "", "boom").error and pe.parse_hook_result(0, "", "").decision is None
    agg = pe.aggregate([pe.HookOutcome("allow", "fine"), pe.HookOutcome("ask", "hmm"),
                        pe.HookOutcome("defer", "later"), pe.HookOutcome("deny", "no")])
    assert agg.decision == "deny" and agg.reason == "no"            # deny > defer > ask > allow


def test_hooks_run_before_rules_and_allow_does_not_override(tmp_path):
    """A blocking hook denies WITHOUT consulting the rules; a hook allow still leaves a rule deny in force.
    The hooks speak the measured MODERN form: hookSpecificOutput.permissionDecision."""
    def hook_cmd(name: str, decision: str, reason: str) -> str:
        payload = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                     "permissionDecision": decision,
                                                     "permissionDecisionReason": reason}})
        p = tmp_path / ("hook_%s.py" % name)
        p.write_text("import sys\nprint(%r)\n" % payload, encoding="utf-8")
        return "%s %s" % (sys.executable, p)
    env, home = _layered(tmp_path, {"user": {"permissions": {"allow": ["scan"], "deny": ["book_search"]}},
                                    "cli": {"hooks": {"PreToolUse": [{"matcher": "scan|book_search",
                                                                      "hooks": [{"type": "command",
                                                                                 "command": hook_cmd("deny", "deny", "hook says no"),
                                                                                 "timeout": 30}]}]}}})
    st = _settings(env, tmp_path, home)
    behavior, reason, _d = pe.judge("scan", {}, st)
    assert behavior == "deny" and "hook says no" in reason          # hook deny beats the allow rule
    hook_allow = hook_cmd("allow", "allow", "hook ok")
    env2, home2 = _layered(tmp_path, {"user": {"permissions": {"deny": ["book_search"]}},
                                      "cli": {"hooks": {"PreToolUse": [{"matcher": "book_search",
                                                                        "hooks": [{"type": "command",
                                                                                   "command": hook_allow,
                                                                                   "timeout": 30}]}]}}})
    st2 = _settings(env2, tmp_path, home2)
    behavior2, reason2, _d2 = pe.judge("book_search", {}, st2)
    assert behavior2 == "deny" and "deny rule" in reason2           # hook allow does NOT override the rule deny


def test_command_hook_timeout_kills(tmp_path):
    """A hook that hangs past its timeout is killed and reported as a timeout error, never a hang."""
    sleeper = "python -c \"import time; time.sleep(30)\""
    out = pe.run_command_hook(sleeper, {"tool_name": "scan"}, timeout=2.0)
    assert out.error == "timeout" and out.decision is None


# ---------------------------------------------------------------- the chat gate wiring
def test_chat_run_tool_policy_denies_and_asks(tmp_path, monkeypatch):
    """deny -> a refusal passage; ask -> an explicit-approval refusal (a chat turn cannot prompt mid-turn);
    allow -> unchanged; and with NO policy configured the byte-for-byte unchanged behavior holds."""
    from bts_sbom_app import policy_engine as pe2
    env, _home = _layered(tmp_path, {"cli": {"permissions": {"deny": ["book_search"], "ask": ["scan"],
                                                             "allow": ["latest_arch"]}}})
    monkeypatch.setenv(pe.ENV_POLICY, env[pe.ENV_POLICY])
    monkeypatch.setattr(pe2, "_CONFIGURED", None)
    res = chat.run_tool(None, "book_search", {"q": "x"})
    assert res[0]["source"] == "policy:deny" and "tool policy" in res[0]["lines"][0]
    res2 = chat.run_tool(None, "scan", {"name": "x"})
    assert res2[0]["source"] == "policy:ask" and "explicit approval" in res2[0]["lines"][0]
    res3 = chat.run_tool(None, "latest_arch", {}, arch_dir=None)
    assert res3[0]["source"].startswith("archintel:")               # allowed tool ran unchanged
    monkeypatch.delenv(pe.ENV_POLICY, raising=False)
    monkeypatch.setattr(pe2, "_CONFIGURED", None)
    assert pe2.configured() is None                                 # engine absent -> unchanged behavior


def test_configured_without_any_layer_is_none_and_absent_status(tmp_path, monkeypatch):
    monkeypatch.delenv(pe.ENV_POLICY, raising=False)
    monkeypatch.delenv(pe.ENV_MANAGED, raising=False)
    monkeypatch.setattr(pe, "_CONFIGURED", None)
    monkeypatch.chdir(tmp_path)                                     # no .bts_sbom files anywhere
    assert pe.configured(str(tmp_path)) is None
    assert pe.settings_paths(str(tmp_path), {})["cli"] is None      # the cli layer rides the absent env knob
