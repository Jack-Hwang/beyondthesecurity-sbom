"""MCP host: attach EXTERNAL tool servers to this service (Claude.zip corpus round 2, RCL02 contract
adopted 2026-11-29).

The corpus project RCL02 clean-room-rendered the MCP HOST contract from the public MCP spec and config
docs (verify.py PASS, 32 tests): the claude_desktop_config.json format and its per-violation validation,
the stdio JSON-RPC client lifecycle, and the multi-server host. This module adopts that measured
CONTRACT so OUR service can mount external tool servers - declared honest identity: our host client
names itself bts-sbom-mcp-host, never Claude Desktop, and every external tool surfaces under the
measured qualified name ``mcp__<server>__<tool>`` (characters outside [A-Za-z0-9_-] become '_').

Measured contract facts adopted here:
* config: top-level must be an object; ``mcpServers`` must be an object keyed by server name; each entry
  needs a non-empty string ``command``, ``args`` as an array of strings, ``env`` as an object of string
  values - ONE error per violation, an undocumented key is ONE warning, and only fully valid entries
  become startable servers; a broken JSON file is one line-numbered error.
* secrets never print: the summary masks every env value as ``ab***`` (values of four characters or
  fewer become ``***``) and shows only the command's base name and the argument COUNT.
* lifecycle: initialize (clientInfo + protocolVersion) -> the server's answer version must be one of the
  supported ones or the client DISCONNECTS -> notifications/initialized -> tools/list (paginated via
  nextCursor, page cap) -> tools/call (result defaults isError=False/content=[]); requests are
  newline-delimited JSON-RPC 2.0 with incrementing ids and a per-request timeout; non-protocol stdout
  lines are skipped and counted, never fatal; a server->client ``ping`` is answered, any other
  server->client request gets code -32601.
* shutdown is the measured order: close stdin -> wait -> terminate -> wait -> kill -> wait, and the
  steps are recorded; stderr goes to ``mcp-server-<name>.log`` with the name sanitized.
* host: every configured server starts in parallel; ONE failing server is isolated as an error row and
  never stops the others; tool calls route by qualified name; an unknown qualified tool is a -32602
  McpError, never an empty answer.

The knob is ``BTS_SBOM_MCP_HOST_CONFIG`` (a config file path): unset, mcp_server behaves byte-for-byte
as before (the same opt-in discipline as our other env gates).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
from typing import Any, Dict, List, Optional, Tuple

ENV_HOST_CONFIG = "BTS_SBOM_MCP_HOST_CONFIG"
LATEST_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_TIMEOUT = 30.0
CLIENT_INFO = {"name": "bts-sbom-mcp-host", "title": "BTS-SBOM MCP host", "version": "1.0"}
MAX_LIST_PAGES = 100
CONFIG_FILENAME = "claude_desktop_config.json"          # the measured file name this format is known by


class McpError(Exception):
    """A JSON-RPC error response (code/message/data) or a transport failure (code None)."""

    def __init__(self, message: str, code: Optional[int] = None, data: Any = None):
        super().__init__(message if code is None else "%s (code %s)" % (message, code))
        self.code, self.data, self.rpc_message = code, data, message


class McpTimeout(McpError):
    pass


class McpStateError(McpError):
    pass


class UnsupportedVersion(McpError):
    pass


# ---------------------------------------------------------------- config (measured E05 / RCL02-B01..B03)
def validate_config(data: Any) -> Tuple[Dict[str, Dict[str, Any]], List[str], List[str]]:
    """(startable servers, errors, warnings): one error per violation, one warning per undocumented key,
    only fully valid entries start."""
    errors: List[str] = []
    warnings: List[str] = []
    servers: Dict[str, Dict[str, Any]] = {}
    if not isinstance(data, dict):
        return servers, ["top-level value must be a JSON object"], warnings
    if "mcpServers" not in data:
        warnings.append("no 'mcpServers' key (0 servers)")
        return servers, errors, warnings
    block = data["mcpServers"]
    if not isinstance(block, dict):
        return servers, ["'mcpServers' must be an object keyed by server name"], warnings
    for name, entry in block.items():
        where = "mcpServers.%s" % name
        before = len(errors)
        if not str(name).strip():
            errors.append("server name must be non-empty")
        if not isinstance(entry, dict):
            errors.append("%s must be an object" % where)
            continue
        cmd = entry.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            errors.append("%s.command must be a non-empty string" % where)
        args = entry.get("args", [])
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            errors.append("%s.args must be an array of strings" % where)
        env = entry.get("env", {})
        if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
            errors.append("%s.env must be an object of string values" % where)
        for key in entry:
            if key not in ("command", "args", "env"):
                warnings.append("%s has an undocumented key '%s'" % (where, key))
        if len(errors) == before:
            servers[name] = {"command": cmd, "args": list(args), "env": dict(env)}
    return servers, errors, warnings


def load_config(path: str) -> Tuple[Dict[str, Dict[str, Any]], List[str], List[str]]:
    """Read a config file read-only; broken JSON is one line-numbered error."""
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        return {}, ["invalid JSON at line %d" % exc.lineno], []
    except OSError as exc:
        return {}, ["cannot read %s (%s)" % (path, type(exc).__name__)], []
    return validate_config(data)


def mask_value(value: Any) -> str:
    """``ab***`` for long values, ``***`` for four characters or fewer (secrets never print)."""
    s = str(value)
    return (s[:2] + "***") if len(s) > 4 else "***"


def masked_summary(servers: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Safe-to-print rows: command base name, arg COUNT, env keys with masked values."""
    out = []
    for name, s in servers.items():
        base = str(s["command"]).replace("\\", "/").rsplit("/", 1)[-1]
        out.append({"name": name, "command": base, "args_count": len(s["args"]),
                    "env": {k: mask_value(v) for k, v in s["env"].items()}})
    return out


# ---------------------------------------------------------------- stdio JSON-RPC client (measured E01/E02/E03)
def encode_message(obj: Dict[str, Any]) -> bytes:
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if b"\n" in data or b"\r" in data:
        raise ValueError("message contains an embedded newline")
    return data + b"\n"


def safe_log_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name) or "_"


def graceful_stop(proc: "subprocess.Popen[Any]", grace: float = 2.0, term_grace: float = 2.0) -> List[str]:
    """Measured E01 shutdown order: close stdin -> wait -> terminate -> wait -> kill -> wait; steps recorded."""
    steps = ["close_stdin"]
    try:
        if proc.stdin:
            proc.stdin.close()
    except OSError:
        pass
    for action, wait in (("terminate", term_grace), ("kill", None)):
        try:
            proc.wait(timeout=grace)
            steps.append("exited")
            return steps
        except subprocess.TimeoutExpired:
            steps.append(action)
            getattr(proc, action)()
            grace = wait if wait is not None else 5.0
    proc.wait(timeout=grace)
    steps.append("exited")
    return steps


_NAME_OK = re.compile(r"[^A-Za-z0-9_-]")


def qualified_tool_name(server: str, tool: str) -> str:
    """``mcp__<server>__<tool>``; characters outside [A-Za-z0-9_-] become '_'."""
    return "mcp__%s__%s" % (_NAME_OK.sub("_", server), _NAME_OK.sub("_", tool))


class StdioClient:
    """One MCP server as a subprocess, newline-delimited JSON-RPC on its stdin/stdout."""

    def __init__(self, name: str, command: str, args: Optional[List[str]] = None, env: Optional[Dict[str, str]] = None,
                 log_dir: Optional[str] = None, timeout: float = DEFAULT_TIMEOUT, cwd: Optional[str] = None):
        self.name, self.command, self.args = name, command, list(args or [])
        self.env, self.log_dir, self.timeout, self.cwd = dict(env or {}), log_dir, timeout, cwd
        self.proc: Optional[subprocess.Popen[Any]] = None
        self.log_path: Optional[str] = None
        self._log = None
        self._next_id = 0
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending: Dict[int, Dict[str, Any]] = {}
        self._reader: Optional[threading.Thread] = None
        self.closed = False
        self.initialized = False
        self.protocol_version: Optional[str] = None
        self.server_info: Dict[str, Any] = {}
        self.server_capabilities: Dict[str, Any] = {}
        self.instructions: Optional[str] = None
        self.non_protocol_lines = 0
        self.shutdown_steps: List[str] = []

    def start(self) -> "StdioClient":
        env = dict(os.environ)
        env.update(self.env)                               # config env rides on top of the inherited environment
        exe = shutil.which(self.command, path=env.get("PATH")) or self.command
        stderr: Any = subprocess.DEVNULL
        if self.log_dir:
            os.makedirs(self.log_dir, exist_ok=True)
            self.log_path = os.path.join(self.log_dir, "mcp-server-%s.log" % safe_log_name(self.name))
            self._log = open(self.log_path, "ab")
            stderr = self._log
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen([exe] + self.args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=stderr, env=env, cwd=self.cwd, creationflags=flags)
        self._reader = threading.Thread(target=self._read_loop, name="mcp-%s" % self.name, daemon=True)
        self._reader.start()
        return self

    def _read_loop(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        for raw in iter(self.proc.stdout.readline, b""):
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8"))
                if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                    raise ValueError
            except ValueError:
                self.non_protocol_lines += 1               # skip and count, never fatal
                continue
            self._dispatch(msg)
        self.closed = True
        with self._lock:
            pending, self._pending = self._pending, {}
        for slot in pending.values():
            slot["error"] = McpError("connection closed by server '%s'" % self.name)
            slot["event"].set()

    def _dispatch(self, msg: Dict[str, Any]) -> None:
        if "method" in msg:
            if "id" in msg:                                # server -> client request
                if msg["method"] == "ping":
                    self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
                else:
                    self._send({"jsonrpc": "2.0", "id": msg["id"],
                                "error": {"code": -32601, "message": "Method not found"}})
            return                                         # a notification is recorded nowhere (out of scope)
        with self._lock:
            slot = self._pending.pop(msg.get("id"), None)
        if slot is None:
            return
        if "error" in msg:
            e = msg["error"] or {}
            slot["error"] = McpError(e.get("message", "error"), e.get("code"), e.get("data"))
        else:
            slot["result"] = msg.get("result")
        slot["event"].set()

    def _send(self, obj: Dict[str, Any]) -> None:
        data = encode_message(obj)
        assert self.proc is not None and self.proc.stdin is not None
        with self._write_lock:
            try:
                self.proc.stdin.write(data)
                self.proc.stdin.flush()
            except (OSError, ValueError) as exc:
                raise McpError("cannot write to server '%s': %s" % (self.name, exc))

    def request(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Any:
        if self.closed or self.proc is None:
            raise McpStateError("server '%s' is not connected" % self.name)
        if not self.initialized and method not in ("initialize", "ping"):
            raise McpStateError("'%s' sent before initialization finished (only ping allowed)" % method)
        with self._lock:
            self._next_id += 1
            rid = self._next_id
            slot: Dict[str, Any] = {"event": threading.Event()}
            self._pending[rid] = slot
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        t = self.timeout if timeout is None else timeout
        if not slot["event"].wait(t):
            with self._lock:
                self._pending.pop(rid, None)
            raise McpTimeout("request '%s' (id %d) timed out after %.1fs" % (method, rid, t))
        if "error" in slot:
            raise slot["error"]
        return slot["result"]

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def ping(self, timeout: Optional[float] = None) -> Any:
        return self.request("ping", timeout=timeout)

    def initialize(self) -> Dict[str, Any]:
        res = self.request("initialize", {"protocolVersion": LATEST_VERSION, "capabilities": {},
                                          "clientInfo": CLIENT_INFO})
        version = res.get("protocolVersion")
        if version not in SUPPORTED_VERSIONS:
            self.close()                                   # measured E01: the client disconnects
            raise UnsupportedVersion("server '%s' answered unsupported protocolVersion %r" % (self.name, version))
        self.protocol_version = version
        self.server_capabilities = res.get("capabilities") or {}
        self.server_info = res.get("serverInfo") or {}
        self.instructions = res.get("instructions")
        self.notify("notifications/initialized")
        self.initialized = True
        return res

    def has_tools(self) -> bool:
        return "tools" in self.server_capabilities

    def list_tools(self, max_pages: int = MAX_LIST_PAGES) -> List[Dict[str, Any]]:
        tools: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        for _ in range(max_pages):
            res = self.request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            if not cursor:
                return tools
        raise McpError("tools/list from '%s' exceeded %d pages" % (self.name, max_pages))

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None,
                  timeout: Optional[float] = None) -> Dict[str, Any]:
        res = self.request("tools/call", {"name": name, "arguments": arguments or {}}, timeout=timeout)
        res.setdefault("isError", False)
        res.setdefault("content", [])
        return res

    def close(self, grace: float = 2.0, term_grace: float = 2.0) -> List[str]:
        if self.proc is None or self.shutdown_steps:
            return self.shutdown_steps
        self.shutdown_steps = graceful_stop(self.proc, grace, term_grace)
        self.closed = True
        if self._reader:
            self._reader.join(timeout=2)
        try:
            if self.proc.stdout:
                self.proc.stdout.close()
        except OSError:
            pass
        if self._log:
            self._log.close()
        return self.shutdown_steps


# ---------------------------------------------------------------- the host (measured RCL02 host behaviors)
class McpHost:
    """Start every configured server, aggregate tools as mcp__<server>__<tool>, route calls; one failing
    server is an isolated error row and never stops the others."""

    def __init__(self, config: Dict[str, Any], log_dir: Optional[str] = None, timeout: float = DEFAULT_TIMEOUT,
                 cwd: Optional[str] = None):
        self.servers, self.config_errors, self.config_warnings = validate_config(config)
        self.log_dir, self.timeout, self.cwd = log_dir, timeout, cwd
        self.clients: Dict[str, StdioClient] = {}
        self.errors: Dict[str, str] = {}
        self._tools: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._started = False

    def start_all(self) -> "McpHost":
        if self._started:
            return self
        self._started = True
        threads = [threading.Thread(target=self._start_one, args=(n, s), daemon=True)
                   for n, s in self.servers.items()]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return self

    def _start_one(self, name: str, spec: Dict[str, Any]) -> None:
        c = StdioClient(name, spec["command"], spec["args"], spec["env"], log_dir=self.log_dir,
                        timeout=self.timeout, cwd=self.cwd)
        try:
            c.start()
            c.initialize()
            tools = c.list_tools() if c.has_tools() else []
        except (McpError, OSError) as exc:
            with self._lock:
                self.errors[name] = "%s: %s" % (type(exc).__name__, exc)
            c.close(grace=0.5, term_grace=0.5)
            return
        with self._lock:
            self.clients[name] = c
            for t in tools:
                q = qualified_tool_name(name, str(t.get("name") or ""))
                self._tools[q] = {"name": q, "server": name, "tool": t.get("name"),
                                  "description": t.get("description", ""),
                                  "inputSchema": t.get("inputSchema", {}),
                                  "annotations_trusted": False}   # external tools are untrusted by default

    def tools(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [self._tools[k] for k in sorted(self._tools)]

    def call_tool(self, qualified: str, arguments: Optional[Dict[str, Any]] = None,
                  timeout: Optional[float] = None) -> Dict[str, Any]:
        t = self._tools.get(qualified)
        if t is None:
            raise McpError("unknown tool '%s'" % qualified, -32602)
        return self.clients[t["server"]].call_tool(str(t["tool"]), arguments, timeout=timeout)

    def shutdown_all(self) -> Dict[str, List[str]]:
        steps: Dict[str, List[str]] = {}
        for name, c in list(self.clients.items()):
            steps[name] = c.close()
        self.clients.clear()
        with self._lock:
            self._tools.clear()
        return steps


_HOST: Optional[McpHost] = None
_HOST_LOCK = threading.Lock()


def configured_host(log_dir: Optional[str] = None, cwd: Optional[str] = None) -> Optional[McpHost]:
    """The process-wide host when BTS_SBOM_MCP_HOST_CONFIG names a readable config, else None.
    A config whose servers all fail still yields a host (with errors recorded) - the isolation contract."""
    global _HOST
    path = os.environ.get(ENV_HOST_CONFIG, "").strip()
    if not path:
        return None
    with _HOST_LOCK:
        if _HOST is None:
            servers, errors, _warn = load_config(path)
            host = McpHost({"mcpServers": servers})
            host.config_errors = list(errors)
            host.start_all()
            _HOST = host
        return _HOST
