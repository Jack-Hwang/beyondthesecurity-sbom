"""The MCP host (Claude.zip corpus round 2, RCL02 contract adopted): config validation with per-violation
errors and masked summaries, the stdio JSON-RPC lifecycle against OUR OWN echo server, failure isolation,
qualified tool names, and the mcp_server catalog merge that stays byte-identical with the knob unset.
AC: BSA-AC-1294"""
from __future__ import annotations

import json
import os
import sys
import textwrap
from typing import Any, Dict, List

import pytest

from bts_sbom_app import mcp_host as mh
from bts_sbom_app import mcp_server

# ---------------------------------------------------------------- the echo server (ours, stdlib, no network)
ECHO_SERVER = textwrap.dedent("""
    import json, sys
    ping_first = "--ping" in sys.argv
    garbage = "--garbage" in sys.argv
    if garbage:
        sys.stdout.write("this is not json at all\\n"); sys.stdout.flush()
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except ValueError:
            continue
        if msg.get("method") == "initialize":
            json.dump({"jsonrpc": "2.0", "id": msg["id"],
                       "result": {"protocolVersion": "1999-01-01" if "--badver" in sys.argv else "2025-06-18",
                                  "capabilities": {"tools": {}},
                                  "serverInfo": {"name": "echo", "version": "1.0"}}}, sys.stdout)
            sys.stdout.write("\\n"); sys.stdout.flush()
        elif msg.get("method") == "notifications/initialized":
            pass
        elif msg.get("method") == "ping":
            json.dump({"jsonrpc": "2.0", "id": msg["id"], "result": {}}, sys.stdout)
            sys.stdout.write("\\n"); sys.stdout.flush()
        elif msg.get("method") == "tools/list":
            if ping_first:
                json.dump({"jsonrpc": "2.0", "id": 99, "method": "ping"}, sys.stdout)
                sys.stdout.write("\\n"); sys.stdout.flush()
                pong = json.loads(sys.stdin.readline())          # the client must answer our ping request
                assert pong.get("id") == 99 and pong.get("result") == {}, pong
            json.dump({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [
                {"name": "echo", "description": "Echo the message back",
                 "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}}}]}}, sys.stdout)
            sys.stdout.write("\\n"); sys.stdout.flush()
        elif msg.get("method") == "tools/call":
            a = (msg.get("params") or {}).get("arguments") or {}
            json.dump({"jsonrpc": "2.0", "id": msg["id"], "result": {"content": [
                {"type": "text", "text": "echo:" + str(a.get("msg", ""))}], "isError": False}}, sys.stdout)
            sys.stdout.write("\\n"); sys.stdout.flush()
        elif "id" in msg:
            json.dump({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "nope"}},
                      sys.stdout)
            sys.stdout.write("\\n"); sys.stdout.flush()
""")


def _echo_cmd(tmp_path, *flags) -> List[str]:
    """The ARGUMENT TAIL only: the caller composes [sys.executable, "-X", "utf8"] + _echo_cmd(...)."""
    script = tmp_path / ("echo_srv_%s.py" % ("_".join(flags) or "plain"))
    script.write_text(ECHO_SERVER, encoding="utf-8")
    return [str(script)] + list(flags)


def _cfg(tmp_path, servers: Dict[str, Any]) -> str:
    p = tmp_path / "host_config.json"
    p.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return str(p)


def _good(tmp_path) -> Dict[str, Any]:
    return {"command": sys.executable, "args": ["-X", "utf8"] + _echo_cmd(tmp_path), "env": {}}


# ---------------------------------------------------------------- config contract (measured E05 / B01-B03)
def test_validate_config_one_error_per_violation():
    servers, errors, warnings = mh.validate_config({
        "mcpServers": {"good": {"command": "py", "args": ["-x"], "env": {"K": "v"}, "extra": 1},
                       "empty_cmd": {"command": "  "},
                       "bad_args": {"command": "py", "args": "nope"},
                       "bad_env": {"command": "py", "env": {"K": 1}},
                       "": {"command": "py"},
                       "not_obj": "hello"}})
    assert "good" in servers and len(servers) == 1                  # only fully valid entries are startable
    assert any("undocumented key 'extra'" in w for w in warnings)
    joined = "\n".join(errors)
    for want in ("mcpServers.empty_cmd.command must be a non-empty string",
                 "mcpServers.bad_args.args must be an array of strings",
                 "mcpServers.bad_env.env must be an object of string values",
                 "server name must be non-empty",
                 "mcpServers.not_obj must be an object"):
        assert want in joined
    s2, e2, w2 = mh.validate_config({"hello": 1})
    assert "no 'mcpServers' key (0 servers)" in w2 and not e2
    s3, e3, _w3 = mh.validate_config({"mcpServers": []})
    assert "'mcpServers' must be an object keyed by server name" in e3
    s4, e4, _w4 = mh.validate_config([1])
    assert "top-level value must be a JSON object" in e4


def test_load_config_broken_json_and_missing(tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text('{\n  "mcpServers": {', encoding="utf-8")
    _s, errors, _w = mh.load_config(str(broken))
    assert errors == ["invalid JSON at line 2"]                     # line-numbered, one error
    _s2, e2, _w2 = mh.load_config(str(tmp_path / "nope.json"))
    assert "cannot read" in e2[0]


def test_masked_summary_never_prints_secrets():
    s = {"db": {"command": "C:\\tools\\python.exe", "args": ["-x", "-y", "-z"], "env": {"TOKEN": "abc12345", "PIN": "1234"}}}
    rows = mh.masked_summary(s)
    assert rows == [{"name": "db", "command": "python.exe", "args_count": 3,
                     "env": {"TOKEN": "ab***", "PIN": "***"}}]      # base name + count + masked values


# ---------------------------------------------------------------- stdio client lifecycle (measured E01/E02/E03)
def test_full_lifecycle_against_our_echo_server(tmp_path):
    c = mh.StdioClient("echo", sys.executable, ["-X", "utf8"] + _echo_cmd(tmp_path),
                       log_dir=str(tmp_path / "logs"), timeout=15)
    try:
        c.start()
        init = c.initialize()
        assert init["serverInfo"]["name"] == "echo" and c.protocol_version == "2025-06-18"
        assert c.initialized and c.has_tools()
        tools = c.list_tools()
        assert [t["name"] for t in tools] == ["echo"]
        res = c.call_tool("echo", {"msg": "hello"})
        assert res["isError"] is False and res["content"][0]["text"] == "echo:hello"   # defaults applied
        c.ping()
    finally:
        steps = c.close()
        assert steps[0] == "close_stdin" and steps[-1] == "exited"  # the measured shutdown order
    assert c.log_path and os.path.isfile(c.log_path)                # stderr went to mcp-server-<name>.log
    assert c.log_path.endswith("mcp-server-echo.log")


def test_ping_request_from_server_is_answered(tmp_path):
    c = mh.StdioClient("echo", sys.executable, ["-X", "utf8"] + _echo_cmd(tmp_path, "--ping"), timeout=15)
    try:
        c.start()
        c.initialize()
        assert c.list_tools()                                       # the server pinged us mid-list; we answered
    finally:
        c.close()


def test_non_protocol_lines_are_skipped_and_counted(tmp_path):
    c = mh.StdioClient("echo", sys.executable, ["-X", "utf8"] + _echo_cmd(tmp_path, "--garbage"), timeout=15)
    try:
        c.start()
        c.initialize()
        assert c.list_tools()
        assert c.non_protocol_lines >= 1                            # skipped, never fatal
    finally:
        c.close()


def test_unsupported_version_disconnects(tmp_path):
    c = mh.StdioClient("echo", sys.executable, ["-X", "utf8"] + _echo_cmd(tmp_path, "--badver"), timeout=15)
    c.start()
    with pytest.raises(mh.UnsupportedVersion):
        c.initialize()
    assert c.closed                                                 # the measured E01: the client disconnects
    c.close()


def test_requests_before_initialize_are_state_errors(tmp_path):
    c = mh.StdioClient("echo", sys.executable, ["-X", "utf8"] + _echo_cmd(tmp_path), timeout=15)
    with pytest.raises(mh.McpStateError):
        c.request("tools/list")                                     # not connected
    c.start()
    with pytest.raises(mh.McpStateError):
        c.list_tools()                                              # connected but not initialized
    c.close()


# ---------------------------------------------------------------- the host (measured RCL02 host behaviors)
def test_host_isolates_a_failing_server_and_qualified_names(tmp_path):
    cfg = {"mcpServers": {"good": _good(tmp_path),
                          "bad": {"command": "definitely_not_a_real_cmd_54321", "args": [], "env": {}}}}
    host = mh.McpHost(cfg)
    host.start_all()
    try:
        assert host.errors and "bad" in host.errors                 # isolated, recorded
        assert "good" in host.clients                               # the good one still runs
        tools = host.tools()
        assert [t["name"] for t in tools] == ["mcp__good__echo"]    # measured qualified naming
        res = host.call_tool("mcp__good__echo", {"msg": "x"})
        assert res["content"][0]["text"] == "echo:x"
        with pytest.raises(mh.McpError) as ei:
            host.call_tool("mcp__good__nope", {})
        assert ei.value.code == -32602                              # unknown tool is a NAMED error
    finally:
        host.shutdown_all()


def test_host_config_errors_are_reported(tmp_path):
    host = mh.McpHost({"mcpServers": {"bad": {"command": "", "args": [], "env": {}}}})
    assert any("command must be a non-empty string" in e for e in host.config_errors)


# ---------------------------------------------------------------- the mcp_server catalog merge (opt-in)
def test_mcp_server_merge_is_opt_in_and_routes(tmp_path, monkeypatch):
    assert mcp_server._tools_list() == mcp_server.TOOL_DEFS         # knob unset: byte-identical
    cfg = _cfg(tmp_path, {"good": _good(tmp_path)})
    monkeypatch.setenv(mh.ENV_HOST_CONFIG, cfg)
    monkeypatch.setattr(mh, "_HOST", None)                          # fresh host for this test
    try:
        s = mcp_server.Session(str(tmp_path), str(tmp_path / "ev"))
        names = [t["name"] for t in mcp_server._tools_list()]
        assert names[:len(mcp_server.TOOL_DEFS)] == [t["name"] for t in mcp_server.TOOL_DEFS]
        assert "mcp__good__echo" in names and names.count("mcp__good__echo") == 1
        resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert any(t["name"] == "mcp__good__echo" for t in resp["result"]["tools"])
        call = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                     "params": {"name": "mcp__good__echo", "arguments": {"msg": "hi"}}})
        body = json.loads(call["result"]["content"][0]["text"])
        assert body["content"][0]["text"] == "echo:hi" and call["result"]["isError"] is False
        bad = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                    "params": {"name": "mcp__good__nope", "arguments": {}}})
        assert bad["result"]["isError"] is True and "external tool failed" in bad["result"]["content"][0]["text"]
        unknown = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                        "params": {"name": "totally_unknown", "arguments": {}}})
        assert unknown["error"]["code"] == -32602
    finally:
        monkeypatch.delenv(mh.ENV_HOST_CONFIG, raising=False)
        if mh._HOST is not None:
            mh._HOST.shutdown_all()
        monkeypatch.setattr(mh, "_HOST", None)
    assert mcp_server._tools_list() == mcp_server.TOOL_DEFS         # and the knob off again restores it
