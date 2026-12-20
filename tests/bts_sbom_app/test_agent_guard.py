"""The PICKLE agent-defense port for OUR agent surface (SDD §5.2 + §3.4 as code).

The capability registry must cover BOTH agent surfaces completely (the 19 MCP tools and the
chat TOOL_CATALOG); the ja.g slot gate normalizes a grade the context does not provide to the
corpus' ``unprovided`` failure; the monotonic ledger refuses a seq regression (AD5); the A5
input-context contract validates and lands a typed context as a first-class ledger field.
AC: BSA-AC-1333.
"""
from __future__ import annotations

import json
import os

import pytest

from bts_sbom_app import agent_guard
from bts_sbom_app import mcp_server


# ── the capability registry is complete over both surfaces ────────────────────
def test_grades_cover_every_surface_tool():
    mcp_names = [t["name"] for t in mcp_server.TOOL_DEFS]
    for n in mcp_names:
        assert agent_guard.grade_of(n) in agent_guard.GRADES, "ungraded MCP tool: %s" % n
    from bts_sbom_app import chat as chatmod
    for n in chatmod.TOOL_CATALOG:
        assert agent_guard.grade_of(n) in agent_guard.GRADES, "ungraded chat tool: %s" % n
    # the two chat tools that write project state are graded `mutating` (AD4 keeps them behind
    # the token chain regardless of slots)
    assert agent_guard.grade_of("apply_patch") == "mutating"
    assert agent_guard.grade_of("confirm_decision") == "mutating"
    assert agent_guard.grade_of("sblo_export") == "write"
    # external mcp__host__tool names are outside this gate's verdict; an unlisted snake_case
    # name falls back to the safe default `read` (a future chat tool is a reader until graded)
    assert agent_guard.grade_of("mcp__ext__thing") is None
    assert agent_guard.grade_of("no_such_registry_name_here") == "read"


def test_slot_gate_default_allows_and_env_restriction_provides_unprovided(monkeypatch):
    monkeypatch.delenv(agent_guard.SLOTS_ENV, raising=False)
    assert agent_guard.gate("sblo_export") is None              # default: all slots provided
    assert agent_guard.gate("sblo_list_bom") is None
    monkeypatch.setenv(agent_guard.SLOTS_ENV, "read")           # read-only context
    assert agent_guard.gate("sblo_list_bom") is None
    blocked = agent_guard.gate("sblo_export")
    assert blocked is not None and blocked["status"] == "unprovided"
    assert blocked["tool"] == "sblo_export" and blocked["grade"] == "write"
    assert "BTS_SBOM_AGENT_SLOTS" in blocked["reason"]
    monkeypatch.setenv(agent_guard.SLOTS_ENV, "read,write")     # mutating alone stays unprovided
    assert agent_guard.gate("sblo_export") is None
    assert agent_guard.gate("apply_patch")["grade"] == "mutating"
    monkeypatch.setenv(agent_guard.SLOTS_ENV, "bogus")          # an invalid list provides nothing
    assert agent_guard.gate("sblo_list_bom")["status"] == "unprovided"
    monkeypatch.delenv(agent_guard.SLOTS_ENV, raising=False)
    assert agent_guard.gate("mcp__ext__thing") is None          # unknown names pass through


def test_mcp_dispatch_normalizes_to_unprovided(tmp_path, monkeypatch):
    """AC-1333 via the MCP surface: with the slots restricted, a write tool answers the
    normalized unprovided result instead of executing - and the read tool still works."""
    import json as _json
    from bts_sbom_app import evals
    monkeypatch.setenv(agent_guard.SLOTS_ENV, "read")
    s = mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))

    def call(name, args):
        res = mcp_server._tool_result(s, name, args, None, None)
        content = res.get("content") or []
        return _json.loads(content[0]["text"]) if content else res

    blocked = call("sblo_export", {"db": "whatever", "out": "x.json"})
    assert blocked["status"] == "unprovided" and blocked["grade"] == "write"
    assert "db" not in blocked and "exported" not in blocked    # nothing executed
    help_doc = call("sblo_get_tool_help", {})                   # a read tool is untouched
    assert len(help_doc["tools"]) >= 13                         # the sblo family self-describes as before


# ── the monotonic ledger (AD5) ────────────────────────────────────────────────
def test_ledger_is_monotonic_and_refuses_regression(tmp_path):
    path = str(tmp_path / "ledger.jsonl")
    r1 = agent_guard.append_ledger(path, {"event": "a"})
    r2 = agent_guard.append_ledger(path, {"event": "b"})
    assert (r1["seq"], r2["seq"]) == (1, 2)
    with pytest.raises(ValueError, match="regression"):
        agent_guard.append_ledger(path, {"event": "c", "seq": 1})   # an explicit backwards seq is refused
    assert [r["event"] for r in agent_guard.read_ledger(path)] == ["a", "b"]


def test_ledger_survives_a_torn_line(tmp_path):
    path = tmp_path / "ledger.jsonl"
    path.write_text('{"event": "a", "seq": 1}\n{TORN\n{"event": "b", "seq": 2}\n', encoding="utf-8")
    rows = agent_guard.read_ledger(str(path))
    assert [r["event"] for r in rows] == ["a", "b"]
    nxt = agent_guard.append_ledger(str(path), {"event": "c"})   # continues after the last good seq
    assert nxt["seq"] == 3


# ── the A5 input-context contract ─────────────────────────────────────────────
def test_context_validation_and_ledger(tmp_path):
    assert agent_guard.normalize_context(None) is None
    assert agent_guard.normalize_context({}) is None
    ctx = {"origin": "dock_chip", "kind": "suggested_action", "option_id": "c2", "quote": "u-boot 감사"}
    assert agent_guard.normalize_context(ctx) == ctx
    with pytest.raises(ValueError, match="unknown input_context key"):
        agent_guard.normalize_context({"evil": "x"})
    with pytest.raises(ValueError, match="must be a string"):
        agent_guard.normalize_context({"origin": 7})
    with pytest.raises(ValueError, match="exceeds 200"):
        agent_guard.normalize_context({"quote": "x" * 201})
    row = agent_guard.record_input_context(str(tmp_path), "cid-1", ctx)
    assert row["seq"] == 1 and row["input_context"]["origin"] == "dock_chip"
    assert agent_guard.record_input_context(str(tmp_path), "cid-2", None) is None
    led = agent_guard.read_ledger(os.path.join(str(tmp_path), agent_guard.LEDGER_NAME))
    assert len(led) == 1 and led[0]["event"] == "chat_input_context"
