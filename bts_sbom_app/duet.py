"""The duet agent - two cooperating LLM roles over our deterministic SBOM tools
(the Claude Code subagent duet pattern adopted: a PLANNER decomposes, a WORKER executes
each step through the tool surface, the planner reviews and may replan).

Everything hazardous stays behind the existing gates: every step goes through the ja.g
capability slot gate (``agent_guard.gate``), a mutating tool is refused without an explicit
approval token (HITL, fail-closed), and every step lands in the monotonic event ledger
(AD5 - the ledger never moves backwards). The planner output must be a plan JSON matching
DUET_PLAN_SCHEMA or the run fails with a named error - a hallucinated plan never executes.

Tests inject a fake client (scripted responses); the live path uses the same ChatClient the
chat uses, so BTS_SBOM_LLM_MOCK=1 and the real deployments both work.
AC: BSA-AC-1343.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Callable, Dict, List, Optional

from . import agent_guard

DUET_PLAN_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["task", "steps"],
    "properties": {
        "task": {"type": "string"},
        "steps": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "tool", "args"],
                "properties": {
                    "id": {"type": "string"},
                    "tool": {"type": "string"},
                    "args": {"type": "object"},
                    "why": {"type": "string"},
                },
            },
        },
    },
}

PLAN_SYSTEM = (
    "You are the PLANNER of a two-agent duet. Decompose the user's SBOM task into the smallest "
    "sequence of tool calls over the bts-sbom tool surface. Respond with ONLY valid JSON: "
    '{"task": "...", "steps": [{"id": "s1", "tool": "<tool name>", "args": {...}, "why": "..."}]}. '
    "Read-only tools first; never plan a mutating tool unless the task explicitly asks for a change."
)


class DuetError(ValueError):
    """A named duet failure: bad plan, budget exhausted, or a refused step."""


class DuetRunner:
    """planner + worker over the tool surface, with the ledger and the slot gate on every step."""

    def __init__(self, planner_client: Any, runner: Callable[[str, Dict[str, Any]], Dict[str, Any]],
                 evidence_dir: str, *, max_steps: int = 8, max_replans: int = 1,
                 approval: Optional[str] = None, plan_reviewer: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None):
        self.planner = planner_client
        self.runner = runner                                        # (tool, args) -> result dict
        self.evidence_dir = evidence_dir
        self.max_steps = max_steps
        self.max_replans = max_replans
        self.approval = approval                                    # the HITL token for mutating steps
        self.reviewer = plan_reviewer                               # optional second-opinion on the plan
        self.plan_id = "duet-%d" % int(time.time())

    # ── the planner role ────────────────────────────────────────────────────
    def plan(self, task: str) -> Dict[str, Any]:
        from .ai import _parse_json
        raw = self.planner.complete(PLAN_SYSTEM, task, max_tokens=2000)
        try:
            plan = _parse_json(raw)
        except ValueError as exc:
            raise DuetError("planner output was not parseable JSON: %s" % str(exc)[:120]) from exc
        if not isinstance(plan, dict) or not isinstance(plan.get("steps"), list) \
                or not plan.get("task") or not plan["steps"]:
            raise DuetError("planner produced no usable plan (want {task, steps:[{id,tool,args}]})")
        for i, s in enumerate(plan["steps"]):
            if not (isinstance(s, dict) and s.get("id") and s.get("tool") and isinstance(s.get("args"), dict)):
                raise DuetError("plan step %d malformed: %r" % (i, s))
        if len(plan["steps"]) > self.max_steps:
            plan["steps"] = plan["steps"][:self.max_steps]
            plan["truncated_to"] = self.max_steps
        if self.reviewer is not None:
            verdict = self.reviewer(plan)
            if verdict and not verdict.get("ok", True):
                raise DuetError("plan rejected by the reviewer: %s" % verdict.get("reason"))
        self._ledger({"event": "duet_plan", "task": plan["task"], "steps": len(plan["steps"])})
        return plan

    # ── the worker role: one step through the gates ─────────────────────────
    def run_step(self, step: Dict[str, Any]) -> Dict[str, Any]:
        tool, args = str(step["tool"]), dict(step["args"])
        grade = agent_guard.grade_of(tool)
        out: Dict[str, Any] = {"id": str(step["id"]), "tool": tool, "grade": grade}
        if grade == "mutating" and not self.approval:
            out.update(status="refused",
                       reason="a mutating step needs the HITL approval token (fail-closed); "
                              "re-plan with read tools or run with an explicit approval")
            self._ledger({"event": "duet_step", "step": out["id"], "tool": tool, "status": "refused"})
            return out
        try:
            result = self.runner(tool, args)
            if isinstance(result, dict) and result.get("status") == "unprovided":
                out.update(status="refused", reason=result.get("reason"), unprovided=True)
            else:
                out.update(status="ok", result=result)
        except Exception as exc:                                  # noqa: BLE001 - the step's failure is data
            out.update(status="error", error="%s: %s" % (type(exc).__name__, str(exc)[:200]))
        self._ledger({"event": "duet_step", "step": out["id"], "tool": tool, "status": out["status"]})
        return out

    # ── the duet: plan -> execute -> review -> (replan) ─────────────────────
    def run(self, task: str, *, replan_prompt: str = "") -> Dict[str, Any]:
        plan = self.plan(task)
        attempts = 0
        while True:
            steps = [self.run_step(s) for s in plan["steps"]]
            failed = [s for s in steps if s["status"] != "ok"]
            if not failed:
                return {"plan_id": self.plan_id, "task": plan["task"], "steps": steps, "verdict": "ok",
                        "replans": attempts}
            if attempts >= self.max_replans:
                return {"plan_id": self.plan_id, "task": plan["task"], "steps": steps,
                        "verdict": "failed_after_replans", "replans": attempts,
                        "failed": [s["id"] for s in failed]}
            attempts += 1
            replan = self.plan("%s\n\nThe previous plan failed at steps %s with: %s. %s"
                               % (task, [s["id"] for s in failed],
                                  [s.get("reason") or s.get("error") or "" for s in failed][:2],
                                  replan_prompt or "Produce a corrected plan."))
            plan = replan

    # ── the monotonic ledger (AD5) ──────────────────────────────────────────
    def _ledger(self, event: Dict[str, Any]) -> None:
        row = {"plan_id": self.plan_id}
        row.update(event)
        agent_guard.append_ledger(os.path.join(self.evidence_dir, agent_guard.LEDGER_NAME), row)


def default_runner(session: Any) -> Callable[[str, Dict[str, Any]], Dict[str, Any]]:
    """The worker bound to the real MCP tool surface - every step is a real tool call."""
    def run(tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
        from . import mcp_server
        res = mcp_server._tool_result(session, tool, args, None, None)
        content = res.get("content") or []
        return json.loads(content[0]["text"]) if content else res
    return run
