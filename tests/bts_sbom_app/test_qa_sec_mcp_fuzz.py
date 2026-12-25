"""QA/security adversarial probe - track sec, 2026-12-11 session (continuation).

MCP stdio server (python -m bts_sbom_app mcp) malformed-input fuzz, EXECUTED directly against
``mcp_server.handle()`` (the exact function ``serve_stdio`` calls per line) and the line-delimited loop
itself. tests/bts_sbom_app/test_mcp_server.py covers the happy-path protocol shapes; none of its cases are
malformed input, so none of this is a duplicate.
"""
from __future__ import annotations

import io
import json

from bts_sbom_app import evals, mcp_server


def _s(tmp_path):
    return mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))


def _ok_envelope(resp):
    return isinstance(resp, dict) and resp.get("jsonrpc") == "2.0" and ("result" in resp or "error" in resp)


def test_huge_id_is_echoed_back_without_crashing(tmp_path):
    s = _s(tmp_path)
    huge = 10 ** 400     # far beyond int64/float range
    resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": huge, "method": "ping"})
    assert _ok_envelope(resp) and resp["id"] == huge
    # round-trips through json.dumps/loads too (serve_stdio's actual wire path)
    assert json.loads(json.dumps(resp))["id"] == huge


def test_batch_array_top_level_is_rejected_not_crashed(tmp_path):
    """JSON-RPC 2.0 batch arrays are not special-cased; handle() must refuse gracefully, not raise
    (a bare list has no .get method - AttributeError would be a crash, not a protocol error)."""
    s = _s(tmp_path)
    resp = mcp_server.handle(s, [{"jsonrpc": "2.0", "id": 1, "method": "ping"}])
    assert _ok_envelope(resp) and resp["error"]["code"] == -32600


def test_missing_method_field(tmp_path):
    s = _s(tmp_path)
    resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 1})
    assert _ok_envelope(resp) and resp["error"]["code"] == -32601


def test_missing_jsonrpc_field(tmp_path):
    s = _s(tmp_path)
    resp = mcp_server.handle(s, {"id": 1, "method": "ping"})
    assert _ok_envelope(resp) and resp["error"]["code"] == -32600


def test_params_as_a_list_instead_of_object(tmp_path):
    s = _s(tmp_path)
    resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": [1, 2, 3]})
    assert _ok_envelope(resp) and resp["error"]["code"] == -32602


def test_tools_call_unknown_tool_name(tmp_path):
    s = _s(tmp_path)
    resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "definitely_not_a_real_tool", "arguments": {}}})
    assert _ok_envelope(resp) and resp["error"]["code"] == -32602


def test_tools_call_forged_args_wrong_types_never_crashes(tmp_path):
    """A real tool name with arguments of the wrong shape (ints/lists where strings are expected) must come
    back as a tool failure/crash envelope, never an unhandled exception out of handle()."""
    s = _s(tmp_path)
    real_tool = mcp_server._tools_list()[0]["name"]
    for bad_args in ({"path": 12345}, {"path": ["a", "b"]}, {"path": {"nested": "dict"}}, None, "a string, not an object"):
        params = {"name": real_tool, "arguments": bad_args} if bad_args is not None else {"name": real_tool}
        if isinstance(bad_args, str):
            params = {"name": real_tool, "arguments": bad_args}
        resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        assert _ok_envelope(resp), (bad_args, resp)


def test_tools_call_with_a_huge_id_and_null_arguments(tmp_path):
    s = _s(tmp_path)
    real_tool = mcp_server._tools_list()[0]["name"]
    resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 10 ** 20, "method": "tools/call",
                                 "params": {"name": real_tool, "arguments": None}})
    assert _ok_envelope(resp)


def test_prompts_get_with_non_object_arguments(tmp_path):
    s = _s(tmp_path)
    cat = dict(mcp_server._prompt_catalog())
    pname = next(iter(cat))
    resp = mcp_server.handle(s, {"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
                                 "params": {"name": pname, "arguments": [1, 2]}})
    assert _ok_envelope(resp) and resp["error"]["code"] == -32602


# ------------------------------------------------------------------ the line-delimited stdio loop itself
def test_serve_stdio_malformed_json_line_gets_parse_error_and_the_loop_continues(tmp_path):
    s = _s(tmp_path)
    reader = io.StringIO('not json at all\n{"jsonrpc": "2.0", "id": 2, "method": "ping"}\n')
    writer = io.StringIO()
    mcp_server.serve_stdio(s, reader, writer)
    lines = [json.loads(ln) for ln in writer.getvalue().splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["error"]["code"] == -32700                 # parse error for the garbage line
    assert lines[1]["result"] == {} and lines[1]["id"] == 2    # the loop kept going for the next valid line


def test_serve_stdio_null_byte_and_oversized_line_do_not_crash_the_loop(tmp_path):
    s = _s(tmp_path)
    huge_garbage = "x" * 2_000_000                             # 2 MB single line, not valid JSON
    reader = io.StringIO("\x00\n" + huge_garbage + "\n" + '{"jsonrpc": "2.0", "id": 3, "method": "ping"}\n')
    writer = io.StringIO()
    mcp_server.serve_stdio(s, reader, writer)
    lines = [json.loads(ln) for ln in writer.getvalue().splitlines() if ln.strip()]
    assert lines[-1]["result"] == {} and lines[-1]["id"] == 3
