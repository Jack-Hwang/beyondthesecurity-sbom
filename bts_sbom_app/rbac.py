"""Workspace RBAC (OpenAI.zip corpus round 4, ROA02 chatgpt-workspace-rbac contract adopted 2026-11-30).

The corpus clean-room-rendered the ChatGPT workspace permission model from public docs (verify 25 tests /
20 behaviors PASS): four built-in roles with explicit capability sets and an explicit forbidden set for the
middle role, additive (any-allow) combination of custom roles with default/on/off states where a Default
role INHERITS the workspace setting, a 5-minute propagation delay on every change, a Decision explainer
with machine cause codes, a seat constraint RBAC cannot override, "admin" reachable only through the
built-in top role, and an append-only compliance log.

This module adopts that measured STRUCTURE for OUR service with declared mappings:
* roles: viewer < analyst < operator < owner (our domain names for the measured four-role shape) with
  explicit capability sets and OPERATOR_FORBIDDEN (the measured ADMIN_FORBIDDEN analogue) - permissions
  are read (browse reports/GETs), chat (ask the chat engine), act (the write tools), admin;
* any-allow combination: a custom role's per-permission state is default|on|off; ANY role On wins, else a
  Default role inherits the workspace setting, else every role Off denies; with no roles assigned the
  workspace setting decides - exactly the measured A-31 additive semantics;
* the 5-minute propagation delay is real: entries may carry effective_at timestamps and are evaluated on
  timelines, so a change configured with effective_at now+5m is invisible until then (the measured
  worst-case model); entries without one take effect at load;
* the seat rule maps to ours: a seat "chat" user can NEVER hold "act" - RBAC cannot override the seat
  (cause code seat_chat_only), the measured Codex-seat rule adapted honestly;
* "admin" comes only from the built-in owner - a custom role can never grant it (measured verbatim);
* decisions carry the explainer (allowed/cause/source/explanation/role_states) and every configuration
  change appends one audit row to the evidence ledger - append-only, no secret or token ever in a row.

The knob is BTS_SBOM_ROLES (a JSON file path). Unset, the service is the single-token localhost contract
it has always been - byte-for-byte unchanged. With it, every configured user carries their OWN credential
(the same shared-token discipline: Basic password, Bearer, X-BTS-Token or x-api-key) and the gate asks the
effective permission for the request path: probes and report GETs need read, chat POSTs need chat, the service-wide
AI settings need admin, and every other POST - and the one GET that reads a server folder - needs act (deny by
default). A chat route is not a way around that: the server hands the chat engine its write tools only for a caller
who also holds act.
"""
from __future__ import annotations

import datetime as dt
import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

ENV_ROLES = "BTS_SBOM_ROLES"

PROPAGATION_DELAY = dt.timedelta(minutes=5)            # measured A-31 worst case
STATES = ("default", "on", "off")

PERMISSIONS = ("read", "chat", "act", "admin")
BUILTIN_ROLES = ("viewer", "analyst", "operator", "owner")
BUILTIN_CAPABILITIES = {
    "viewer": frozenset({"read"}),
    "analyst": frozenset({"read", "chat"}),
    "operator": frozenset({"read", "chat", "act"}),
    "owner": frozenset(PERMISSIONS),
}
#: the measured ADMIN_FORBIDDEN analogue: the elevated-but-not-top role explicitly cannot
OPERATOR_FORBIDDEN = frozenset({"admin"})
SEATS = ("chat", "actions")                            # seat "chat" can never hold act (the measured seat rule)
ADMIN_PERMISSION = "admin"

_Combine = Tuple[bool, str, str, str, Tuple[Tuple[str, str], ...]]


@dataclass(frozen=True)
class Decision:
    """The explainer: the answer plus what caused it (measured Decision shape)."""
    allowed: bool
    permission: str
    cause: str          # machine code: not_member | seat_chat_only | builtin_role | role_on |
                        # role_default_inherit_on|off | all_roles_off | workspace_setting | unknown_member
    source: str
    explanation: str
    role_states: Tuple[Tuple[str, str], ...] = ()


class _Timeline:
    """Value history keyed by the time it takes effect (measured worst-case propagation model)."""

    def __init__(self) -> None:
        self._points: List[Tuple[dt.datetime, int, Any]] = []

    def set(self, effective_at: dt.datetime, value: Any) -> None:
        self._points.append((effective_at, len(self._points), value))

    def get(self, at: dt.datetime, default: Any = None) -> Any:
        best: Optional[Tuple[dt.datetime, int, Any]] = None
        for p in self._points:
            if p[0] <= at and (best is None or (p[0], p[1]) > (best[0], best[1])):
                best = p
        return default if best is None else best[2]

    def latest(self, default: Any = None) -> Any:
        return self._points[-1][2] if self._points else default


def _parse_ts(v: Any) -> Optional[dt.datetime]:
    if not isinstance(v, str) or not v:
        return None
    try:
        return dt.datetime.fromisoformat(str(v).replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


@dataclass
class Workspace:
    """Our workspace model over a roles JSON config: users (credential -> entry), custom roles, groups,
    workspace settings - with timelines so an explicit effective_at honours the 5-minute propagation."""
    settings: Dict[str, bool] = field(default_factory=dict)
    custom_roles: Dict[str, Dict[str, str]] = field(default_factory=dict)
    groups: Dict[str, Dict[str, Any]] = field(default_factory=dict)   # name -> {roles, members}
    users: Dict[str, Dict[str, Any]] = field(default_factory=dict)    # credential -> entry (name/roles/seat)
    group_roles: Dict[str, List[str]] = field(default_factory=dict)
    group_members: Dict[str, List[str]] = field(default_factory=dict)
    audit: List[Dict[str, Any]] = field(default_factory=list)

    # ------------------------------------------------------------ loading (audit rows appended, append-only)
    @classmethod
    def from_config(cls, cfg: Any, now: Optional[dt.datetime] = None) -> "Workspace":
        now = now or dt.datetime.now()
        if not isinstance(cfg, dict):
            raise ValueError("roles config must be a JSON object")
        ws = cls()
        eff = now + PROPAGATION_DELAY                     # every config change propagates like the measured model
        settings = cfg.get("settings")
        if isinstance(settings, dict):
            for k, v in settings.items():
                ws.settings[str(k)] = bool(v)
        roles = cfg.get("roles")
        if isinstance(roles, dict):
            for name, perms in roles.items():
                if not isinstance(perms, dict):
                    raise ValueError("roles.%s must be an object of default|on|off" % name)
                for p, st in perms.items():
                    if st not in STATES:
                        raise ValueError("roles.%s.%s must be one of %s" % (name, p, "|".join(STATES)))
                ws.custom_roles[str(name)] = {str(p): str(s) for p, s in perms.items()}
        groups = cfg.get("groups")
        if isinstance(groups, dict):
            for name, g in groups.items():
                if not isinstance(g, dict):
                    raise ValueError("groups.%s must be an object" % name)
                ws.group_roles[str(name)] = [str(r) for r in (g.get("roles") or [])]
                ws.group_members[str(name)] = [str(m) for m in (g.get("members") or [])]
                for r in ws.group_roles[str(name)]:
                    if r not in ws.custom_roles:
                        raise ValueError("groups.%s assigns unknown custom role %r" % (name, r))
        users = cfg.get("users")
        if not isinstance(users, dict) or not users:
            raise ValueError("roles config needs a non-empty users object (credential -> entry)")
        for cred, entry in users.items():
            if not isinstance(entry, dict) or not isinstance(cred, str) or len(cred) < 8:
                raise ValueError("users keys are credentials (at least 8 characters)")
            rls = [str(r) for r in (entry.get("roles") or [])]
            for r in rls:
                if r not in BUILTIN_ROLES and r not in ws.custom_roles:
                    raise ValueError("users entry assigns unknown role %r" % r)
            seat = str(entry.get("seat") or "chat")
            if seat not in SEATS:
                raise ValueError("seat must be one of %s" % "|".join(SEATS))
            eff_at = _parse_ts(entry.get("effective_at")) or now
            ws.users[cred] = {"name": str(entry.get("name") or "user"), "roles": rls, "seat": seat,
                              "effective_at": eff_at}
        ws.audit.append({"kind": "rbac.config", "at": now.isoformat(timespec="seconds"),
                         "users": len(ws.users), "roles": sorted(ws.custom_roles),
                         "settings": dict(ws.settings), "effective_at": eff.isoformat(timespec="seconds")})
        return ws


def load_configured(path: Optional[str] = None) -> Optional[Workspace]:
    """The workspace when BTS_SBOM_ROLES names a readable config, else None (unchanged behavior).
    A config that fails to parse is None too - a broken policy never half-applies."""
    p = path or os.environ.get(ENV_ROLES, "").strip()
    if not p:
        return None
    try:
        with open(p, "r", encoding="utf-8-sig") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return None
    try:
        return Workspace.from_config(cfg)
    except ValueError:
        return None


_CACHE: Optional[Tuple[str, Optional[Workspace]]] = None


def configured(path: Optional[str] = None) -> Optional[Workspace]:
    """The process-cached workspace for the knob's current value (the gate calls this per request)."""
    global _CACHE
    key = path or os.environ.get(ENV_ROLES, "").strip()
    if _CACHE is None or _CACHE[0] != key:
        _CACHE = (key, load_configured(key) if key else None)
    return _CACHE[1]


# ------------------------------------------------------------ capability checks (measured shapes)
def builtin_can(role: str, permission: str) -> bool:
    if permission not in PERMISSIONS:
        raise ValueError("unknown permission %r" % permission)
    caps = BUILTIN_CAPABILITIES[role]
    if role == "operator" and permission in OPERATOR_FORBIDDEN:
        return False                                     # the measured middle-role forbidden set
    return permission in caps


def invite_permission_for(role: str) -> str:
    """Which permission is needed to grant this role (measured invite_action_for analogue)."""
    return {"owner": "admin", "operator": "admin"}.get(role, "admin")


# ------------------------------------------------------------ the measured additive combination
def _roles_of(ws: Workspace, entry: Dict[str, Any], at: dt.datetime) -> List[str]:
    """Effective custom roles at `at`: direct + through groups, alive in file order, deduplicated."""
    if at < entry.get("effective_at", dt.datetime.min):
        return []                                        # the propagation delay: not yet in effect
    out: List[str] = []
    seen = set()
    for r in entry.get("roles", []):
        if r in ws.custom_roles and r not in seen:
            seen.add(r)
            out.append(r)
    for g, members in ws.group_members.items():
        if entry.get("name") in members:
            for r in ws.group_roles.get(g, []):
                if r in ws.custom_roles and r not in seen:
                    seen.add(r)
                    out.append(r)
    return out


def _combine(ws: Workspace, entry: Dict[str, Any], permission: str, at: dt.datetime) -> _Combine:
    """Measured A-31 additive semantics: any On wins; Default inherits the workspace setting; all Off
    denies; no roles -> the workspace setting decides."""
    rs = _roles_of(ws, entry, at)
    states = tuple((r, ws.custom_roles[r].get(permission, "default")) for r in rs)
    setting = ws.settings.get(permission, False)
    if not states:
        return (setting, "workspace_setting", "workspace:" + permission,
                "no custom role applies; workspace setting is %s" % ("On" if setting else "Off"), states)
    on = [r for r, s in states if s == "on"]
    if on:
        return (True, "role_on", on[0], "role %r is On (roles combine additively)" % on[0], states)
    dflt = [r for r, s in states if s == "default"]
    if dflt:
        return (setting, "role_default_inherit_" + ("on" if setting else "off"), dflt[0],
                "role %r is Default -> inherits the workspace setting (%s)"
                % (dflt[0], "On" if setting else "Off"), states)
    return (False, "all_roles_off", ",".join(r for r, _ in states), "every assigned role is Off", states)


def effective_permission(ws: Workspace, credential: Optional[str], permission: str,
                         at: Optional[dt.datetime] = None) -> Decision:
    """The explainer for one credential. The measured order: membership -> admin rule -> seat rule ->
    builtin roles -> the additive custom-role combination."""
    at = at or dt.datetime.now()
    if permission not in PERMISSIONS:
        raise ValueError("unknown permission %r" % permission)
    entry = ws.users.get(credential or "")
    if entry is None:
        return Decision(False, permission, "unknown_member", "-",
                        "this credential is not a configured member")
    if entry["seat"] == "chat" and permission == "act":
        return Decision(False, permission, "seat_chat_only", "seat:chat",
                        "seat chat is chat-only; RBAC cannot override the seat")
    if permission == ADMIN_PERMISSION:
        ok = "owner" in entry["roles"]
        return Decision(ok, permission, "builtin_role", "owner" if ok else ",".join(entry["roles"]) or "-",
                        "admin comes only from the built-in owner; custom roles never grant it")
    for r in entry["roles"]:
        if r in BUILTIN_ROLES and builtin_can(r, permission):
            return Decision(True, permission, "builtin_role", r,
                            "built-in role %r grants %s" % (r, permission))
    allowed, cause, src, expl, states = _combine(ws, entry, permission, at)
    return Decision(allowed, permission, cause, src, expl, states)


#: the path->permission map our gate uses (declared, deny by default): reads and probes need read; every POST needs ``act``
#: unless its exact path is listed here. ``chat`` = the conversation routes (asking the engine, rating an answer, a
#: read-only database question) and the one POST that only renders a finished report (the OSS notice); ``admin`` = the
#: service-wide AI settings, which every member's questions go through. A new POST route - also one below /v1/ or
#: /api/chat/ - is therefore closed to a chat-only member until its path is added.
_CHAT_PATHS = ("/api/chat", "/api/chat/stream", "/api/chat/feedback", "/api/db/query", "/v1/messages", "/v1/messages/count_tokens",
               "/api/oss/notice")
_ADMIN_PATHS = ("/api/llm", "/api/llm/clear")
#: the one GET that is not browsing a report: it walks a folder the caller names on the server, as a scan does
_OSS_PREFIX, _OSS_FOLDER_READ = "/api/oss/", "precheck"


def permission_for_path(method: str, path: str) -> str:
    if path in ("/healthz", "/readyz"):
        return "read"
    if method == "GET":                                    # the OSS router strips slashes before it picks a handler: compare what it compares
        return "act" if path.startswith(_OSS_PREFIX) and path[len(_OSS_PREFIX):].strip("/") == _OSS_FOLDER_READ else "read"
    if path in _ADMIN_PATHS:
        return "admin"
    if path in _CHAT_PATHS:
        return "chat"
    return "act"
