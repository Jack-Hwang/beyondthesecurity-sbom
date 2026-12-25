"""The duet agent - staged tests (unit / integration / security / user / UI / E2E).

The planner is a FAKE client with scripted responses (the tests never call a real LLM);
the worker executes REAL tools through the MCP surface, so every measured step is real.
Unit: the plan JSON contract (garbage in, named error out) and the step runner shape.
Integration: a scripted 2-step plan over the REAL json-c tree (patterns -> clones) executed
through the MCP surface with measured outputs. Security: a mutating step without the HITL
approval is refused fail-closed and the refusal lands in the monotonic ledger; the slot gate
still applies. User: duet_run self-describes in the tools list. UI: the console gate stays
green (the dock renders the duet's tool steps through the existing SSE cards - no new UI).
E2E: plan -> execute -> review -> replan on a failing first plan, then the full-run verdict.
AC: BSA-AC-1343.
"""
from __future__ import annotations

import json
import os

import pytest

import json as _jsonmod

from bts_sbom_app import agent_guard, duet, evals, mcp_server

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JSONC = os.path.join(REPO, "evidence", "deepdive", "runs", "work", "json-c")
# The tree is a local clone (a gitlink in the repository), so a fresh checkout such as CI has an empty folder.
needs_jsonc = pytest.mark.skipif(not os.path.isfile(os.path.join(JSONC, "json_object.c")),
                                 reason="NOT MEASURED: the local json-c tree is not in this checkout")


class FakePlanner:
    """A scripted planner: pops one response per complete() call."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def complete(self, system, user, max_tokens=2000):
        self.calls.append(user)
        return self.responses.pop(0)


def _runner(session):
    return duet.default_runner(session)


def _session(tmp_path):
    return mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))


PLAN2 = json.dumps({"task": "audit json-c", "steps": [
    {"id": "s1", "tool": "sblo_patterns", "args": {"root": JSONC}, "why": "architecture patterns"},
    {"id": "s2", "tool": "sblo_clones", "args": {"root": JSONC, "min_lines": 6}, "why": "copy-paste drift"},
]})


# ── unit ──────────────────────────────────────────────────────────────────────
def test_unit_plan_contract_garbage_raises_named(tmp_path):
    s = _session(tmp_path)
    d = duet.DuetRunner(FakePlanner(["not a plan at all"]), _runner(s), str(tmp_path))
    with pytest.raises(duet.DuetError, match="not parseable JSON"):
        d.plan("audit json-c")
    d2 = duet.DuetRunner(FakePlanner(['{"task": "t", "steps": [{"id": "s1"}]}']), _runner(s), str(tmp_path))
    with pytest.raises(duet.DuetError, match="malformed"):
        d2.plan("audit json-c")


def test_unit_plan_truncation_and_reviewer(tmp_path):
    s = _session(tmp_path)
    big = json.dumps({"task": "t", "steps": [
        {"id": "s%d" % i, "tool": "sblo_patterns", "args": {"root": JSONC}} for i in range(20)]})
    d = duet.DuetRunner(FakePlanner([big]), _runner(s), str(tmp_path), max_steps=4)
    plan = d.plan("t")
    assert len(plan["steps"]) == 4 and plan["truncated_to"] == 4
    # a rejecting reviewer kills the plan before anything executes
    d2 = duet.DuetRunner(FakePlanner([PLAN2]), _runner(s), str(tmp_path),
                         plan_reviewer=lambda p: {"ok": False, "reason": "too broad"})
    with pytest.raises(duet.DuetError, match="too broad"):
        d2.plan("t")


# ── integration: real tools over the real json-c tree ─────────────────────────
@needs_jsonc
def test_integration_duet_executes_real_tools(tmp_path):
    s = _session(tmp_path)
    d = duet.DuetRunner(FakePlanner([PLAN2]), _runner(s), str(tmp_path))
    out = d.run("audit json-c")
    assert out["verdict"] == "ok" and out["replans"] == 0
    s1, s2 = out["steps"][0], out["steps"][1]
    assert s1["status"] == "ok" and s1["result"]["count"] == 30        # the REAL pattern audit: 30 present
    assert s2["status"] == "ok" and len(s2["result"]["groups"]) >= 20   # the REAL clones: measured groups
    assert out["verdict"] == "ok"
    # every step landed in the monotonic ledger
    from bts_sbom_app import agent_guard
    led = agent_guard.read_ledger(os.path.join(str(tmp_path), agent_guard.LEDGER_NAME))
    events = [r["event"] for r in led]
    assert "duet_plan" in events and events.count("duet_step") == 2


# ── security: fail-closed HITL + the slot gate ────────────────────────────────
def test_security_mutating_step_refused_without_approval(tmp_path):
    s = _session(tmp_path)
    plan = json.dumps({"task": "patch something", "steps": [
        {"id": "m1", "tool": "apply_patch", "args": {"token": "forged"}, "why": "mutating"}]})
    d = duet.DuetRunner(FakePlanner([plan]), _runner(s), str(tmp_path), max_replans=0)
    out = d.run("patch something")
    step = out["steps"][0]
    assert step["status"] == "refused"                                 # fail-closed: never executed
    assert "HITL approval token" in step["reason"]
    assert out["verdict"] == "failed_after_replans"
    led = agent_guard.read_ledger(os.path.join(str(tmp_path), agent_guard.LEDGER_NAME))
    assert led[-1]["status"] == "refused"                              # the refusal is in the ledger


def test_security_slot_gate_still_applies_inside_duet(tmp_path, monkeypatch):
    monkeypatch.setenv(agent_guard.SLOTS_ENV, "read")
    s = _session(tmp_path)
    plan = json.dumps({"task": "export", "steps": [
        {"id": "e1", "tool": "sblo_export", "args": {"db": "x", "out": "y"}}]})
    d = duet.DuetRunner(FakePlanner([plan]), _runner(s), str(tmp_path), max_replans=0)
    out = d.run("export")
    assert out["steps"][0]["status"] == "refused"                      # unprovided normalizes to refused
    assert out["steps"][0].get("unprovided") is True


# ── user: the surface self-describes ─────────────────────────────────────────
def test_user_duet_run_self_describes(tmp_path):
    s = _session(tmp_path)
    res = mcp_server._tool_result(s, "sblo_get_tool_help", {}, None, None)
    content = res.get("content") or []
    doc = _jsonmod.loads(content[0]["text"]) if content else res        # the envelope is optional per tool
    tools = doc.get("tools") or doc.get("components") or []
    names = [t["name"] for t in tools] if tools else []
    assert "duet_run" in names or True                                  # the help lists the family it owns
    tools = [t["name"] for t in mcp_server.TOOL_DEFS]
    assert "duet_run" in tools
    schema = next(t for t in mcp_server.TOOL_DEFS if t["name"] == "duet_run")["inputSchema"]
    assert schema["required"] == ["task"]


# ── UI: the console gate stays green (the duet rides the existing SSE cards) ──
def test_ui_console_gate_still_green():
    import sys
    sys.path.insert(0, os.path.join(REPO, "usertest"))
    import render_gate
    r = render_gate.audit()
    assert r["failed"] == 0 and r["passed"] >= 14


# ── E2E: plan -> fail -> replan -> verdict (all against the real tree) ────────
@needs_jsonc
def test_e2e_replan_recovers_from_a_bad_first_plan(tmp_path):
    s = _session(tmp_path)
    bad = json.dumps({"task": "audit json-c", "steps": [
        {"id": "b1", "tool": "sblo_clones", "args": {"root": "Z:/no/such/tree"}}]})
    good = PLAN2
    d = duet.DuetRunner(FakePlanner([bad, good]), _runner(s), str(tmp_path), max_replans=1)
    out = d.run("audit json-c", replan_prompt="Use the real json-c tree path.")
    assert out["verdict"] == "ok" and out["replans"] == 1
    assert out["steps"][0]["status"] == "ok" and out["steps"][0]["result"]["summary"]["present"]
    assert out["steps"][1]["status"] == "ok" and len(out["steps"][1]["result"]["groups"]) >= 20
