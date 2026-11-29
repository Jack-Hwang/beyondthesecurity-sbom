"""MCPB (Desktop Extension) manifest contract (Claude.zip corpus round 3, RCL02's mcpb.py contract
adopted 2026-11-29 - the one piece of RCL02 our round 2 did not take).

The corpus measured the PUBLIC MCPB manifest format (github.com/modelcontextprotocol/mcpb MANIFEST.md):
required fields, server.type, mcp_config, platform_overrides, user_config, substitution variables and the
multiple-value spread. This module adopts that measured contract as OUR OWN stdlib implementation so an
MCPB manifest resolves into exactly the {command, args, env} entry our mcp_host.McpHost starts (manifest
-> resolve -> host: the loop closes with no Claude Desktop anywhere on the wire).

Contract facts measured from the corpus (verify.py PASS 32/32, behaviors B04-B11):
* a manifest must be a JSON object carrying manifest_version, name, version (semver), description,
  author (object with a non-empty name) and server - one error per violation, everything else still
  checked (the error list is complete, never first-fail);
* server.type is one of node|python|binary|uv, and 'uv' requires manifest_version >= 0.4; entry_point is
  a non-empty string; mcp_config is required for every type except uv, its command non-empty string,
  args an array of strings, env an object of strings - and platform_overrides entries are checked with
  the same grammar (command optional there);
* user_config options: type string|number|boolean|directory|file, multiple only for directory/file,
  sensitive only for string, min/max only for number (and numeric themselves), required boolean, and a
  default is checked against the option's JSON type (defaults MAY use ${HOME}-style variables);
* resolution order: validate -> user_config values (user value literal, default with variables expanded,
  required-without-value an error, a declared optional left empty substitutes as ''), type/min/max checks
  -> platform override (command and args replaced WHOLE, env merged key-by-key) -> substitution
  (${__dirname}, ${HOME}, ${DESKTOP}, ${DOCUMENTS}, ${DOWNLOADS}, ${pathSeparator}, ${/},
  ${user_config.KEY}; a multi-value ${user_config.X} must be the WHOLE argument and spreads to one
  argument per value, embedded elsewhere it is an error; an undefined user_config key or an unknown
  ${variable} is an error and ALL problems are collected before ManifestError raises) -> server.type
  binary on win32 appends '.exe' when the command does not already end with one (case-insensitive).

Declared honest notes: the corpus itself marks as INFERENCE the undefined-key/unknown-variable error
policy, the whole-replace platform merge, the literal (non-re-substituted) user values and the Windows
.exe rule details - we adopt those declared inferences with that attribution. A declared-but-unsupported
option shape degrades to the same complete error list, never a silent pass.
"""
from __future__ import annotations

import os
import re
import sys
from typing import Any, Dict, List, Optional

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
SERVER_TYPES = ("node", "python", "binary", "uv")
OPTION_TYPES = ("string", "number", "boolean", "directory", "file")
REQUIRED_TOP = ("manifest_version", "name", "version", "description", "author", "server")
VAR = re.compile(r"\$\{([^}]*)\}")
ENV_VARS = ("HOME", "DESKTOP", "DOCUMENTS", "DOWNLOADS", "__dirname", "pathSeparator", "/")


class ManifestError(ValueError):
    """Raised by resolve_mcp_config; ``errors`` holds every problem found, never just the first."""

    def __init__(self, errors: List[str]):
        super().__init__("; ".join(errors))
        self.errors = list(errors)


def _ver_tuple(v: Any) -> Optional[tuple]:
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return None


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def default_dirs(home: Optional[str] = None) -> Dict[str, str]:
    home = home or os.path.expanduser("~")
    return {"HOME": home, "DESKTOP": os.path.join(home, "Desktop"),
            "DOCUMENTS": os.path.join(home, "Documents"), "DOWNLOADS": os.path.join(home, "Downloads")}


def _fmt(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


# ---------------------------------------------------------------- validation (measured B04-B06)
def _check_launch(mc: Dict[str, Any], where: str, need_command: bool) -> List[str]:
    errs: List[str] = []
    if need_command or "command" in mc:
        if not isinstance(mc.get("command"), str) or not mc.get("command"):
            errs.append("%s.command must be a non-empty string" % where)
    if "args" in mc and not (isinstance(mc["args"], list) and all(isinstance(a, str) for a in mc["args"])):
        errs.append("%s.args must be an array of strings" % where)
    if "env" in mc and not (isinstance(mc["env"], dict) and all(isinstance(v, str) for v in mc["env"].values())):
        errs.append("%s.env must be an object of strings" % where)
    return errs


def _type_error(opt: Dict[str, Any], v: Any, allow_vars: bool = False) -> Optional[str]:
    t = opt.get("type")
    if t == "number":
        if not _is_num(v):
            return "must be a number"
        if "min" in opt and _is_num(opt["min"]) and v < opt["min"]:
            return "must be >= %s" % opt["min"]
        if "max" in opt and _is_num(opt["max"]) and v > opt["max"]:
            return "must be <= %s" % opt["max"]
        return None
    if t == "boolean":
        return None if isinstance(v, bool) else "must be boolean"
    if t in ("directory", "file") and opt.get("multiple"):
        if isinstance(v, list) and all(isinstance(x, str) for x in v):
            return None
        return "must be an array of strings (multiple)"
    return None if isinstance(v, str) else "must be a string"


def _check_option(key: str, opt: Any) -> List[str]:
    w = "user_config.%s" % key
    if not isinstance(opt, dict):
        return ["%s must be an object" % w]
    errs: List[str] = []
    t = opt.get("type")
    if t not in OPTION_TYPES:
        errs.append("%s.type must be one of %s" % (w, "|".join(OPTION_TYPES)))
    for k in ("title", "description"):
        if k in opt and not isinstance(opt[k], str):
            errs.append("%s.%s must be a string" % (w, k))
    if "required" in opt and not isinstance(opt["required"], bool):
        errs.append("%s.required must be boolean" % w)
    if "multiple" in opt and t not in ("directory", "file"):
        errs.append("%s.multiple is only allowed for directory/file" % w)
    if "sensitive" in opt and t != "string":
        errs.append("%s.sensitive is only allowed for string" % w)
    for k in ("min", "max"):
        if k in opt:
            if t != "number":
                errs.append("%s.%s is only allowed for number" % (w, k))
            elif not _is_num(opt[k]):
                errs.append("%s.%s must be a number" % (w, k))
    if "default" in opt and t in OPTION_TYPES:
        e = _type_error(opt, opt["default"], allow_vars=True)   # defaults may use ${HOME} etc.
        if e:
            errs.append("%s.default %s" % (w, e))
    return errs


def validate_manifest(m: Any) -> List[str]:
    """Every problem found, one error per violation - an empty list means valid."""
    errs: List[str] = []
    if not isinstance(m, dict):
        return ["manifest must be a JSON object"]
    for key in REQUIRED_TOP:
        if key not in m:
            errs.append("missing required field '%s'" % key)
    for key in ("manifest_version", "name", "description"):
        if key in m and (not isinstance(m[key], str) or not m[key]):
            errs.append("'%s' must be a non-empty string" % key)
    if "version" in m and not (isinstance(m["version"], str) and SEMVER.match(m["version"])):
        errs.append("'version' must be semver (e.g. 1.0.0)")
    if "author" in m:
        a = m["author"]
        if not isinstance(a, dict) or not isinstance(a.get("name"), str) or not a.get("name"):
            errs.append("'author' must be an object with a non-empty 'name'")
    srv = m.get("server")
    if "server" in m and not isinstance(srv, dict):
        errs.append("'server' must be an object")
        srv = None
    if isinstance(srv, dict):
        stype = srv.get("type")
        if stype not in SERVER_TYPES:
            errs.append("server.type must be one of %s" % "|".join(SERVER_TYPES))
        elif stype == "uv":
            mv = _ver_tuple(m.get("manifest_version"))
            if mv is None or mv < (0, 4):
                errs.append("server.type 'uv' requires manifest_version >= 0.4")
        if not isinstance(srv.get("entry_point"), str) or not srv.get("entry_point"):
            errs.append("server.entry_point must be a non-empty string")
        mc = srv.get("mcp_config")
        if mc is None:
            if stype != "uv":
                errs.append("server.mcp_config is required for type '%s'" % stype)
        elif not isinstance(mc, dict):
            errs.append("server.mcp_config must be an object")
        else:
            errs.extend(_check_launch(mc, "server.mcp_config", need_command=True))
            po = mc.get("platform_overrides", {})
            if not isinstance(po, dict):
                errs.append("server.mcp_config.platform_overrides must be an object")
            else:
                for plat, ov in po.items():
                    if not isinstance(ov, dict):
                        errs.append("platform_overrides.%s must be an object" % plat)
                    else:
                        errs.extend(_check_launch(ov, "platform_overrides.%s" % plat, need_command=False))
    uc = m.get("user_config", {})
    if not isinstance(uc, dict):
        errs.append("'user_config' must be an object")
    else:
        for key, opt in uc.items():
            errs.extend(_check_option(key, opt))
    return errs


# ---------------------------------------------------------------- resolution (measured B07-B11)
def resolve_mcp_config(manifest: Dict[str, Any], ext_dir: str, user_values: Optional[Dict[str, Any]] = None,
                       platform: Optional[str] = None, dirs: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """{command, args, env} ready to spawn - or ManifestError carrying EVERY problem.
    Order: validate -> user_config values -> platform override -> substitution (with multiple-value
    spread) -> binary .exe on win32."""
    platform = platform or sys.platform
    user_values = dict(user_values or {})
    errs = validate_manifest(manifest)
    if errs:
        raise ManifestError(errs)
    srv = manifest["server"]
    if srv.get("mcp_config") is None:
        raise ManifestError(["server.mcp_config absent: launch command cannot be resolved"])
    sep = "\\" if platform == "win32" else "/"

    variables: Dict[str, Any] = dict(dirs or default_dirs())
    variables.update({"__dirname": ext_dir, "pathSeparator": sep, "/": sep})

    def expand_default(v: Any) -> Any:
        # Defaults may use ${HOME} etc.; user-entered values are used literally (a declared inference).
        f = lambda t: VAR.sub(lambda mo: str(variables.get(mo.group(1), mo.group(0))), t)
        if isinstance(v, str):
            return f(v)
        if isinstance(v, list):
            return [f(x) if isinstance(x, str) else x for x in v]
        return v

    values: Dict[str, Any] = {}
    for key, opt in manifest.get("user_config", {}).items():
        if key in user_values:
            v = user_values[key]
        elif "default" in opt:
            v = expand_default(opt["default"])
        elif opt.get("required", False):
            errs.append("user_config.%s is required but no value was given" % key)
            continue
        else:
            continue
        e = _type_error(opt, v)
        if e:
            errs.append("user_config.%s %s" % (key, e))
        else:
            values[key] = v
    if errs:
        raise ManifestError(errs)

    base = srv["mcp_config"]
    command = base["command"]
    args = list(base.get("args", []))
    env = dict(base.get("env", {}))
    ov = base.get("platform_overrides", {}).get(platform)
    if ov:
        command = ov.get("command", command)               # the override replaces command/args WHOLE
        if "args" in ov:
            args = list(ov["args"])
        env.update(ov.get("env", {}))                      # and merges env key-by-key

    def lookup(name: str, where: str) -> Any:
        if name.startswith("user_config."):
            k = name[len("user_config."):]
            if k in values:
                return values[k]
            if k in manifest.get("user_config", {}):
                return ""                                  # declared optional left empty (a declared inference)
            errs.append("%s: undefined user_config key '%s'" % (where, k))
            return ""
        if name in variables:
            return variables[name]
        errs.append("%s: unknown variable '${%s}'" % (where, name))
        return ""

    def sub(text: str, where: str) -> str:
        def rep(mo: "re.Match[str]") -> str:
            v = lookup(mo.group(1), where)
            if isinstance(v, list):
                errs.append("%s: multi-value '${%s}' must be the whole argument" % (where, mo.group(1)))
                return ""
            return _fmt(v)
        return VAR.sub(rep, text)

    out_args: List[str] = []
    for i, a in enumerate(args):
        whole = VAR.fullmatch(a)
        if whole:
            v = lookup(whole.group(1), "args[%d]" % i)
            if isinstance(v, list):
                out_args.extend(_fmt(x) for x in v)        # multiple:true -> one argument per value
                continue
            out_args.append(_fmt(v))
        else:
            out_args.append(sub(a, "args[%d]" % i))
    command = sub(command, "command")
    env = {k: sub(v, "env.%s" % k) for k, v in env.items()}
    if errs:
        raise ManifestError(errs)
    if srv["type"] == "binary" and platform == "win32" and not command.lower().endswith(".exe"):
        command += ".exe"
    return {"command": command, "args": out_args, "env": env}
