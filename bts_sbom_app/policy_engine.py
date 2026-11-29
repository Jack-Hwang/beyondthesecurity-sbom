"""Tool-permission policy engine (Claude.zip corpus round 2, RCL03 contract adopted 2026-11-29).

The corpus project RCL03 clean-room-rendered the PERMISSION POLICY CONTRACT from the public Claude Code
docs only (settings layering, rule grammar, deny->ask->allow decision order, PreToolUse hooks; verify.py
PASS 49/49). This module adopts that measured CONTRACT for OUR chat tools with declared honest mappings:

* OUR settings sources keep the measured precedence managed > cli > local > project > user, but the PATHS
  are ours: managed/cli come from BTS_SBOM_TOOL_POLICY_MANAGED / BTS_SBOM_TOOL_POLICY, user is
  ~/.bts_sbom/settings.json, project/local live under the server's workspace (.bts_sbom/settings.json and
  settings.local.json). Merge semantics are the measured ones: dicts recurse, LISTS CONCATENATE
  de-duplicated (allow/ask/deny names never overwrite each other), scalars: the higher layer wins.
* The measured rule grammar is adopted verbatim: ``Tool`` or ``Tool(specifier)``, empty parens / unclosed
  parens are parse errors, ``Tool(*)`` normalizes to the bare tool. Rules for tool names we do not offer
  parse fine and simply never match (the corpus's own out-of-scope handling).
* The decision order is the measured one: a deny rule ANYWHERE wins over allow and over every mode; then
  ask rules; then allow rules; then the mode fallback. ``dontAsk`` turns a would-be ask into a deny;
  ``plan`` blocks the write tools; ``disableBypassPermissionsMode`` (managed-only) demotes
  bypassPermissions to default. ``bypassPermissions`` does NOT weaken our typed-token contract: the
  human-typed token on apply_patch/confirm_decision IS the human approval and no mode bypasses it.
* Bash-pattern rules use the measured wildcard semantics: ``ls *`` matches ``ls`` and ``ls -la`` but not
  ``lsof`` (space-star is word-bounded), ``ls*`` matches ``lsof``, a trailing ``:*`` equals a trailing
  `` *``, no wildcard means exact. Compound-shell decomposition (&& ; | views) is OUT OF SCOPE and
  declared: our tools receive structured arguments, so a Bash rule matches the WHOLE command string.
* ``mcp__``-named rules follow the measured MCP naming contract: ``mcp__server`` and ``mcp__server__*``
  match every tool of that server; an embedded ``*`` glob matches in deny/ask lists and NEVER in allow
  (a caller cannot allow-list by wildcard-guessing).
* PreToolUse hooks run BEFORE the rules with the measured input JSON and result protocol: exit code 2 =
  blocking deny (stderr is the reason), a JSON stdout may carry hookSpecificOutput.permissionDecision
  (allow/deny/ask/defer) with updatedInput, legacy approve/block map to allow/deny; the aggregate is
  deny > defer > ask > allow. A hook ALLOW does not override the rules - a configured deny or ask rule
  still applies (the measured "검문자가 통과라고 해도 규정집의 금지·확인 명단은 여전히 적용").

With no settings found anywhere the engine is ABSENT and behavior is byte-for-byte unchanged - the knob
is operator-authored configuration, never a default.
"""
from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

ENV_POLICY = "BTS_SBOM_TOOL_POLICY"                # the "cli" layer (highest operator authority short of managed)
ENV_MANAGED = "BTS_SBOM_TOOL_POLICY_MANAGED"       # the "managed" layer

PRECEDENCE = ("managed", "cli", "local", "project", "user")   # high -> low (measured)
RULE_LISTS = ("allow", "ask", "deny")
MODES = ("default", "acceptEdits", "plan", "dontAsk", "bypassPermissions")
MANAGED_ONLY_KEYS = ("allowManagedPermissionRulesOnly", "disableBypassPermissionsMode")
DEFAULT_HOOK_TIMEOUT = 600.0                       # measured default for command hooks
HOOK_DECISIONS = ("allow", "deny", "ask", "defer")
_HOOK_PRECEDENCE = {"deny": 4, "defer": 3, "ask": 2, "allow": 1}
_HOOK_SIMPLE = re.compile(r"^[A-Za-z0-9_\- ,|]*$")
_HOOK_LEGACY = {"approve": "allow", "block": "deny"}
_MCP_PREFIX = "mcp__"


# ---------------------------------------------------------------- settings layering (measured merge)
def settings_paths(workspace: Optional[str] = None, env: Optional[Dict[str, str]] = None,
                   home: Optional[str] = None) -> Dict[str, Optional[str]]:
    """The five source paths, highest precedence first, OUR paths (declared in the module docstring).
    ``home`` is injectable so tests never touch the real user home."""
    env = env if env is not None else os.environ
    ws = workspace or os.getcwd()
    home = home or os.path.expanduser("~")
    return {
        "managed": env.get(ENV_MANAGED) or None,
        "cli": env.get(ENV_POLICY) or None,
        "local": os.path.join(ws, ".bts_sbom", "settings.local.json"),
        "project": os.path.join(ws, ".bts_sbom", "settings.json"),
        "user": os.path.join(home, ".bts_sbom", "settings.json"),
    }


def _key(v: Any) -> Any:
    return json.dumps(v, sort_keys=True, ensure_ascii=False) if isinstance(v, (dict, list)) else (type(v).__name__, v)


def concat_dedup(items: List[Any]) -> List[Any]:
    seen, out = set(), []
    for it in items:
        k = _key(it)
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


def deep_merge(high: Dict[str, Any], low: Dict[str, Any]) -> Dict[str, Any]:
    """Dicts recurse; lists concatenate de-duplicated; scalars: ``high`` wins (measured E03)."""
    out: Dict[str, Any] = {}
    for k in list(high.keys()) + [k for k in low.keys() if k not in high]:
        if k in high and k in low:
            h, l = high[k], low[k]
            if isinstance(h, dict) and isinstance(l, dict):
                out[k] = deep_merge(h, l)
            elif isinstance(h, list) and isinstance(l, list):
                out[k] = concat_dedup(list(h) + list(l))
            else:
                out[k] = json.loads(json.dumps(h))    # deep copy of plain JSON
        else:
            out[k] = json.loads(json.dumps(high[k] if k in high else low[k]))
    return out


def load_json_file(path: Optional[str]) -> Tuple[Optional[Dict[str, Any]], str]:
    """(data or None, status) with status ok | absent | error:<Type> (never the content)."""
    if not path or not os.path.isfile(path):
        return None, "absent"
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (ValueError, OSError) as exc:
        return None, "error:" + type(exc).__name__
    if not isinstance(data, dict):
        return None, "error:NotAnObject"
    return data, "ok"


@dataclass
class Settings:
    values: Dict[str, Any]
    statuses: Dict[str, str]
    default_mode: str = "default"
    bypass_disabled: bool = False
    warnings: List[str] = field(default_factory=list)
    parse_errors: List[str] = field(default_factory=list)
    rule_map: Dict[str, List["Rule"]] = field(default_factory=dict)

    def rules(self, list_name: str) -> List["Rule"]:
        """The layer rules in HIGH-layer-first order; a duplicated raw keeps one entry per source and the
        highest layer's entry is matched first (measured B03/B04 - the decision reports that source)."""
        return self.rule_map.get(list_name, [])

    def rule_counts(self) -> Dict[str, int]:
        return {k: len(v) for k, v in self.rule_map.items()}

    def hook_groups(self, event: str) -> List[Dict[str, Any]]:
        """The measured config shape: hooks: {"<EventName>": [ {matcher, hooks: [...]}, ... ]}."""
        hooks = self.values.get("hooks")
        if not isinstance(hooks, dict):
            return []
        groups = hooks.get(event) or []
        return [g for g in groups if isinstance(g, dict)]


def load_settings(workspace: Optional[str] = None, env: Optional[Dict[str, str]] = None,
                  home: Optional[str] = None) -> Optional[Settings]:
    """Load and merge every present layer. Returns None when NO layer exists at all (engine absent)."""
    paths = settings_paths(workspace, env, home)
    values: Dict[str, Any] = {}
    statuses: Dict[str, str] = {}
    warnings: List[str] = []
    per_layer: Dict[str, Dict[str, List[Rule]]] = {}            # layer -> list_name -> rules (file order kept)
    parse_errors: List[str] = []
    found = False
    for name in reversed(PRECEDENCE):                          # low -> high so the higher layer overwrites
        data, st = load_json_file(paths[name])
        statuses[name] = st
        if data is None:
            continue
        found = True
        if name != "managed":
            for k in MANAGED_ONLY_KEYS:
                if k in data:
                    del data[k]
                    warnings.append("%s: %s ignored outside managed settings" % (name, k))
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        per_layer.setdefault(name, {})
        for list_name in RULE_LISTS:
            for raw in perms.get(list_name) or []:
                try:
                    per_layer[name].setdefault(list_name, []).append(parse_rule(str(raw), source=name))
                except RuleParseError as exc:
                    parse_errors.append("%s(%s): %s" % (list_name, name, exc))
        values = deep_merge(data, values)
    if not found:
        return None
    # NOTE: the managed-only keys were already stripped per-layer above, so whatever survived the merge
    # came from the managed layer itself and stays (a managed demotion flag must survive its own layer).
    bypass_disabled = "disableBypassPermissionsMode" in values
    mode = values.get("permissions", {}).get("defaultMode") if isinstance(values.get("permissions"), dict) else None
    # the measured rule view: layers high-first, each layer's rules in file order, duplicates KEPT (the
    # measured count is 4 rules over 3 unique raws) - matching stops at the first (highest-layer) hit
    rule_map = {ln: [r for name in PRECEDENCE for r in per_layer.get(name, {}).get(ln, [])]
                for ln in RULE_LISTS}
    return Settings(values=values, statuses=statuses,
                    default_mode=str(mode) if mode in MODES else "default",
                    bypass_disabled=bypass_disabled, warnings=warnings, parse_errors=parse_errors,
                    rule_map=rule_map)


# ---------------------------------------------------------------- rule grammar (measured E05)
class RuleParseError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    raw: str
    tool: str
    specifier: Optional[str]
    source: Optional[str] = None


_RULE_RE = re.compile(r"^([A-Za-z0-9_\-.*]+)(?:\((.*)\))?$", re.S)


def parse_rule(text: str, source: Optional[str] = None) -> Rule:
    """``Tool`` / ``Tool(spec)``; ``Tool(*)`` normalizes to the bare tool; everything else is an error."""
    if not isinstance(text, str):
        raise RuleParseError("rule is not a string")
    s = text.strip()
    if not s:
        raise RuleParseError("empty rule")
    m = _RULE_RE.match(s)
    if not m:
        raise RuleParseError("malformed rule %r" % s)
    tool, spec = m.group(1), m.group(2)
    if spec is not None:
        spec = spec.strip()
        if spec == "":
            raise RuleParseError("empty specifier in %r" % s)
        if spec == "*":
            spec = None
    return Rule(raw=s, tool=tool, specifier=spec, source=source)


# ---------------------------------------------------------------- pattern matching (measured E06/B05/B06)
def _glob_match(pattern: str, text: str) -> bool:
    """The measured wildcard semantics: ``*`` anywhere, space-star word-bounded, no star = exact."""
    rx = "".join(".*" if c == "*" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, text) is not None


def bash_pattern_matches(pattern: str, command: str) -> bool:
    """Measured E06: ``ls *`` hits ``ls``/``ls -la`` not ``lsof`` (a trailing space-star also matches the
    bare prefix); ``ls*`` hits ``lsof``; ``x:*`` == ``x *``; no wildcard = exact."""
    if pattern.endswith(":*"):
        pattern = pattern[:-2] + " *"
    if pattern.endswith(" *"):
        return command == pattern[:-2] or _glob_match(pattern, command)
    return _glob_match(pattern, command)


def mcp_rule_matches(rule_tool: str, tool_name: str, list_name: str) -> bool:
    """Measured MCP naming: server-level forms prefix-match; an embedded ``*`` globs only in deny/ask."""
    if not tool_name.startswith(_MCP_PREFIX):
        return False
    if re.fullmatch(r"mcp__[^*]+?__\*", rule_tool):
        return tool_name.startswith(rule_tool[:-1])
    if "*" in rule_tool:
        return list_name != "allow" and _glob_match(rule_tool, tool_name)
    if len(rule_tool.split("__")) == 2:
        return tool_name.startswith(rule_tool + "__")
    return tool_name == rule_tool


def _first_match(list_name: str, rules: List[Rule], tool_name: str, tool_input: Dict[str, Any]) -> Optional[Rule]:
    for r in rules:
        if r.tool.startswith(_MCP_PREFIX):
            if mcp_rule_matches(r.tool, tool_name, list_name):
                return r
            continue
        if r.specifier is not None:
            if r.tool == "Bash" and bash_pattern_matches(r.specifier, str(tool_input.get("command", ""))):
                return r
            continue                                   # other specifier kinds never match our tools (declared)
        if r.tool == tool_name:
            return r
    return None


# ---------------------------------------------------------------- decision (measured E04-E14 order)
@dataclass
class Decision:
    behavior: str                                      # allow | ask | deny
    rule: Optional[str] = None
    source: Optional[str] = None
    reason: str = ""
    mode: str = "default"
    kind: str = "fallback"                             # rule | mode | fallback | hook


WRITE_TOOLS = ("analyze_project", "apply_patch", "confirm_decision")   # our typed-token contract tools


def effective_mode(mode: Optional[str], settings: Optional[Settings]) -> Tuple[str, str]:
    mode = mode or (settings.default_mode if settings else "default")
    if mode not in MODES:
        raise ValueError("unknown permission mode")
    if mode == "bypassPermissions" and settings is not None and settings.bypass_disabled:
        return "default", "bypassPermissions disabled by disableBypassPermissionsMode"
    return mode, ""


def decide(tool_name: str, tool_input: Dict[str, Any], mode: Optional[str], settings: Settings) -> Decision:
    """Measured order: deny rules -> plan-block -> ask rules -> allow rules -> mode fallback.
    A policy ALLOW never weakens the typed-token contract (declared): write tools still require the
    session gate and the human-typed token; this function only ever REFUSES or leaves things unchanged."""
    tool_input = tool_input or {}
    eff, note = effective_mode(mode, settings)

    def done(behavior: str, rule: Optional[Rule] = None, reason: str = "", kind: str = "rule") -> Decision:
        if behavior == "ask" and eff == "dontAsk":
            behavior, reason = "deny", (reason + "; " if reason else "") + "dontAsk: would prompt"
        reason = (note + "; " if note else "") + reason
        return Decision(behavior, rule.raw if rule else None, rule.source if rule else None, reason, eff, kind)

    deny = settings.rules("deny")
    ask = settings.rules("ask")
    allow = settings.rules("allow")
    if deny and (r := _first_match("deny", deny, tool_name, tool_input)):
        return done("deny", r, "matched deny rule")
    if eff == "plan" and tool_name in WRITE_TOOLS:
        return done("deny", None, "plan mode: no write tools", kind="mode")
    if ask and (r := _first_match("ask", ask, tool_name, tool_input)):
        return done("ask", r, "matched ask rule")
    if allow and (r := _first_match("allow", allow, tool_name, tool_input)):
        return done("allow", r, "matched allow rule")
    if tool_name not in WRITE_TOOLS:
        return done("allow", None, "read-only tool", kind="fallback")
    if eff == "bypassPermissions":
        return done("allow", None, "bypassPermissions (the typed-token contract still applies)", kind="fallback")
    return done("ask", None, "no rule matched", kind="fallback")


# ---------------------------------------------------------------- PreToolUse hooks (measured E16-E22)
@dataclass
class HookSpec:
    command: str
    timeout: float = DEFAULT_HOOK_TIMEOUT


@dataclass
class HookOutcome:
    decision: Optional[str] = None
    reason: str = ""
    updated_input: Optional[dict] = None
    blocking: bool = False
    error: Optional[str] = None
    exit_code: Optional[int] = None


def matcher_matches(matcher: Any, tool_name: str) -> bool:
    """``*``/empty/None -> all; plain names (letters digits _ - space , |) -> exact list; else regex search."""
    if matcher is None or matcher == "" or matcher == "*":
        return True
    if not isinstance(matcher, str):
        return False
    if _HOOK_SIMPLE.match(matcher):
        names = [x.strip() for x in re.split(r"[|,]", matcher) if x.strip()]
        return tool_name in names
    try:
        return re.search(matcher, tool_name) is not None
    except re.error:
        return False


def hooks_for(settings: Settings, event: str, tool_name: str) -> List[HookSpec]:
    out: List[HookSpec] = []
    for g in settings.hook_groups(event):
        if not matcher_matches(g.get("matcher"), tool_name):
            continue
        for h in g.get("hooks") or []:
            if isinstance(h, dict) and h.get("type", "command") == "command" and h.get("command"):
                out.append(HookSpec(h["command"], float(h.get("timeout", DEFAULT_HOOK_TIMEOUT))))
    return out


def build_pretooluse_input(tool_name: str, tool_input: Dict[str, Any], session_id: str = "",
                           cwd: str = "", permission_mode: str = "default") -> Dict[str, Any]:
    """The measured input JSON field set (hook_event_name/tool_name/tool_input/tool_use_id/session_id/...)."""
    return {"session_id": session_id, "transcript_path": "", "cwd": cwd,
            "permission_mode": permission_mode, "hook_event_name": "PreToolUse",
            "tool_name": tool_name, "tool_input": tool_input, "tool_use_id": "toolu_bts" + str(abs(hash(tool_name)) % 10 ** 12)}


def parse_hook_result(exit_code: int, stdout: str, stderr: str) -> HookOutcome:
    """Measured protocol: exit 2 = blocking deny with stderr as the reason; a JSON stdout may carry
    hookSpecificOutput.permissionDecision (+updatedInput); legacy approve/block map to allow/deny."""
    if exit_code == 2:
        return HookOutcome("deny", (stderr or "").strip(), None, True, None, 2)
    if exit_code != 0:
        return HookOutcome(error="non-blocking error (exit %d)" % exit_code, exit_code=exit_code)
    text = (stdout or "").strip()
    if not text:
        return HookOutcome(exit_code=0)
    try:
        data = json.loads(text)
    except ValueError:
        return HookOutcome(exit_code=0)
    if not isinstance(data, dict):
        return HookOutcome(exit_code=0)
    out = HookOutcome(exit_code=0)
    hso = data.get("hookSpecificOutput")
    if isinstance(hso, dict) and hso.get("hookEventName", "PreToolUse") == "PreToolUse":
        if hso.get("permissionDecision") in HOOK_DECISIONS:
            out.decision = hso["permissionDecision"]
            out.reason = str(hso.get("permissionDecisionReason", ""))
        if isinstance(hso.get("updatedInput"), dict):
            out.updated_input = hso["updatedInput"]
    if out.decision is None and data.get("decision") in _HOOK_LEGACY:
        out.decision = _HOOK_LEGACY[data["decision"]]
        out.reason = str(data.get("reason", ""))
    return out


def _kill_tree(p: "subprocess.Popen[Any]") -> None:
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
    else:
        p.kill()


def run_command_hook(command: str, payload: Dict[str, Any], timeout: float = DEFAULT_HOOK_TIMEOUT,
                     cwd: Optional[str] = None) -> HookOutcome:
    """One shell command hook: the payload JSON on stdin, the measured result protocol, tree-kill on timeout."""
    try:
        p = subprocess.Popen(command, shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, cwd=cwd if cwd and os.path.isdir(cwd) else None)
    except OSError as exc:
        return HookOutcome(error="spawn failed: %s" % type(exc).__name__)
    try:
        out, err = p.communicate(json.dumps(payload).encode("utf-8"), timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(p)
        try:
            p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return HookOutcome(error="timeout")
    return parse_hook_result(p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))


def run_hooks_parallel(specs: List[HookSpec], payload: Dict[str, Any], cwd: Optional[str] = None) -> List[HookOutcome]:
    if not specs:
        return []
    with ThreadPoolExecutor(max_workers=len(specs)) as ex:
        futures = [ex.submit(run_command_hook, s.command, payload, s.timeout, cwd) for s in specs]
        return [f.result() for f in futures]


@dataclass
class Aggregate:
    decision: Optional[str]
    reason: str
    updated_input: Optional[dict]
    blocking: bool


def aggregate(outcomes: List[HookOutcome]) -> Aggregate:
    """deny > defer > ask > allow; updatedInput comes from the first hook carrying the winning decision."""
    blocking = [o for o in outcomes if o.blocking]
    if blocking:
        return Aggregate("deny", blocking[0].reason, None, True)
    decided = [o for o in outcomes if o.decision]
    if not decided:
        return Aggregate(None, "", None, False)
    best = max(decided, key=lambda o: _HOOK_PRECEDENCE[o.decision])
    winners = [o for o in decided if o.decision == best.decision]
    upd = next((o.updated_input for o in winners if o.updated_input is not None), None)
    return Aggregate(best.decision, winners[0].reason or best.reason, upd, False)


# ---------------------------------------------------------------- the judge our chat gate calls
def judge(tool_name: str, tool_input: Dict[str, Any], settings: Settings, workspace: Optional[str] = None,
          mode: Optional[str] = None) -> Tuple[str, str, Decision]:
    """Hooks first (a blocking hook denies WITHOUT consulting the rules), then the rules; a hook allow does
    NOT override a rule deny/ask (measured). Returns (behavior, reason, Decision) - behavior in
    allow/ask/deny where allow means "proceed unchanged" (never a widening of the typed-token contract)."""
    specs = hooks_for(settings, "PreToolUse", tool_name)
    if specs:
        payload = build_pretooluse_input(tool_name, tool_input, cwd=workspace or os.getcwd(),
                                         permission_mode=mode or settings.default_mode)
        agg = aggregate(run_hooks_parallel(specs, payload, cwd=workspace or os.getcwd()))
        if agg.decision == "deny" or agg.blocking:
            return "deny", ("hook denied: " + agg.reason).strip(), Decision("deny", None, "hook", agg.reason, "default", "hook")
        if agg.decision == "defer":
            return "ask", ("hook deferred: " + agg.reason).strip(), Decision("ask", None, "hook", agg.reason, "default", "hook")
    d = decide(tool_name, tool_input, mode, settings)
    if d.behavior == "allow":
        return "allow", d.reason, d
    label = {"ask": "policy asks for explicit approval", "deny": "policy denies"}[d.behavior]
    bits = [b for b in (d.rule, d.source, d.reason) if b]
    if specs and agg.decision == "ask" and agg.reason:
        bits.append("hook: " + agg.reason)
    return d.behavior, "%s (%s)" % (label, "; ".join(bits)), d


_CONFIGURED: Optional[Tuple[str, Settings]] = None


def configured(workspace: Optional[str] = None) -> Optional[Settings]:
    """The loaded settings for this process, or None when no layer exists (unchanged behavior)."""
    global _CONFIGURED
    if _CONFIGURED is None or _CONFIGURED[0] != json.dumps(settings_paths(workspace), sort_keys=True):
        st = load_settings(workspace)
        _CONFIGURED = (json.dumps(settings_paths(workspace), sort_keys=True), st) if st else \
                      (json.dumps(settings_paths(workspace), sort_keys=True), None)
    return _CONFIGURED[1]
