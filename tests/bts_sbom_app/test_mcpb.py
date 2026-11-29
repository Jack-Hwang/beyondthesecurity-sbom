"""The MCPB manifest contract (Claude.zip corpus round 3, RCL02 mcpb behaviors B04-B11 adopted):
complete per-violation validation, the option grammar, substitution with the multiple-value spread,
platform overrides, and the Windows .exe attach for binary servers.
AC: BSA-AC-1295"""
from __future__ import annotations

import pytest

from bts_sbom_app import mcpb


def _manifest(**over):
    m = {
        "manifest_version": "0.3", "name": "demo", "version": "1.0.0", "description": "a demo extension",
        "author": {"name": "someone"},
        "server": {"type": "node", "entry_point": "dist/index.js",
                   "mcp_config": {"command": "node", "args": ["${__dirname}/dist/index.js"], "env": {}}},
    }
    m.update(over)
    return m


# ---------------------------------------------------------------- validation (measured B04-B06)
def test_minimal_valid_and_missing_required_one_error_each():
    assert mcpb.validate_manifest(_manifest()) == []
    errs = mcpb.validate_manifest({"manifest_version": "0.3"})
    for key in ("name", "version", "description", "author", "server"):
        assert "missing required field '%s'" % key in errs          # every violation reported, not first-fail
    assert "manifest must be a JSON object" in mcpb.validate_manifest([1])


def test_field_grammar_semver_and_author():
    errs = mcpb.validate_manifest(_manifest(name="", version="1.0", author={"nick": "x"}))
    assert "'name' must be a non-empty string" in errs
    assert "'version' must be semver (e.g. 1.0.0)" in errs
    assert "'author' must be an object with a non-empty 'name'" in errs
    for good in ("1.0.0", "0.4.2-beta.1+meta", "10.20.30"):
        assert mcpb.validate_manifest(_manifest(version=good)) == []


def test_server_type_grammar_and_uv_floor():
    errs = mcpb.validate_manifest(_manifest(server={"type": "deno", "entry_point": "x",
                                                    "mcp_config": {"command": "deno"}}))
    assert "server.type must be one of node|python|binary|uv" in errs
    errs2 = mcpb.validate_manifest(_manifest(server={"type": "uv", "entry_point": "x"}))
    assert "server.type 'uv' requires manifest_version >= 0.4" in errs2   # 0.3 < 0.4
    assert mcpb.validate_manifest(_manifest(manifest_version="0.4",
                                            server={"type": "uv", "entry_point": "x"})) == []  # uv needs no mcp_config
    errs3 = mcpb.validate_manifest(_manifest(server={"type": "node", "entry_point": "x"}))
    assert "server.mcp_config is required for type 'node'" in errs3
    errs4 = mcpb.validate_manifest(_manifest(server={"type": "node", "entry_point": "x",
                                                     "mcp_config": {"command": "node",
                                                                                    "platform_overrides": {"linux": {"args": "no"}}}}))
    assert "platform_overrides.linux.args must be an array of strings" in errs4


def test_user_config_option_grammar():
    uc = {"good": {"type": "string", "title": "T"},
          "bad_multiple": {"type": "string", "multiple": True},
          "bad_sensitive": {"type": "number", "sensitive": True},
          "bad_min": {"type": "string", "min": 1},
          "bad_minval": {"type": "number", "min": "low"},
          "bad_default": {"type": "number", "default": "high"},
          "not_obj": "x"}
    errs = mcpb.validate_manifest(_manifest(user_config=uc))
    joined = "\n".join(errs)
    assert "user_config.bad_multiple.multiple is only allowed for directory/file" in joined
    assert "user_config.bad_sensitive.sensitive is only allowed for string" in joined
    assert "user_config.bad_min.min is only allowed for number" in joined
    assert "user_config.bad_minval.min must be a number" in joined
    assert "user_config.bad_default.default must be a number" in joined
    assert "user_config.not_obj must be an object" in joined
    assert not any("user_config.good" in e for e in errs)


# ---------------------------------------------------------------- resolution (measured B07-B11)
def test_substitution_variables_and_user_config():
    m = _manifest(server={"type": "node", "entry_point": "x",
                          "mcp_config": {"command": "node",
                                         "args": ["${__dirname}/run.js", "--home", "${HOME}",
                                                  "--sep", "${pathSeparator}", "--who", "${user_config.who}"],
                                         "env": {"ROOT": "${/}"}}},
                   user_config={"who": {"type": "string", "default": "nobody"}})
    dirs = mcpb.default_dirs(home="C:/Users/t")
    r = mcpb.resolve_mcp_config(m, "C:/exts/demo", {"who": "bts"}, platform="linux", dirs=dirs)
    assert r["args"] == ["C:/exts/demo/run.js", "--home", "C:/Users/t", "--sep", "/", "--who", "bts"]
    assert r["env"] == {"ROOT": "/"}                               # ${/} is the platform separator
    r2 = mcpb.resolve_mcp_config(m, "C:/exts/demo", platform="linux", dirs=dirs)
    assert r2["args"][-1] == "nobody"                              # the default used
    assert r2["env"]["ROOT"] == "/"                                # ${/} follows the platform separator


def test_default_vars_expand_but_user_values_stay_literal():
    m = _manifest(server={"type": "node", "entry_point": "x",
                          "mcp_config": {"command": "node", "args": ["--in", "${user_config.dir}"]}},
                   user_config={"dir": {"type": "directory", "default": "${HOME}/docs"}})
    dirs = mcpb.default_dirs(home="H")
    r = mcpb.resolve_mcp_config(m, "E", platform="linux", dirs=dirs)
    assert r["args"] == ["--in", "H/docs"]                         # the default's ${HOME} expanded
    r2 = mcpb.resolve_mcp_config(m, "E", {"dir": "${HOME}/mine"}, platform="linux", dirs=dirs)
    assert r2["args"] == ["--in", "${HOME}/mine"]                  # a user-entered value is used literally


def test_required_missing_optional_empty_and_complete_errors():
    # scenario A: a required option with no value stops before the substitution stage (measured flow)
    m_req = _manifest(server={"type": "node", "entry_point": "x",
                              "mcp_config": {"command": "node", "args": ["--a", "${user_config.req}"]}},
                      user_config={"req": {"type": "string", "required": True}})
    with pytest.raises(mcpb.ManifestError) as ei:
        mcpb.resolve_mcp_config(m_req, "E", platform="linux", dirs={"HOME": "H"})
    assert ei.value.errors == ["user_config.req is required but no value was given"]
    # scenario B: an undefined user_config key AND an unknown variable are BOTH reported in one raise
    m_bad = _manifest(server={"type": "node", "entry_point": "x",
                              "mcp_config": {"command": "node",
                                             "args": ["--c", "${user_config.undeclared}", "--d", "${mystery}"]}})
    with pytest.raises(mcpb.ManifestError) as ei2:
        mcpb.resolve_mcp_config(m_bad, "E", platform="linux", dirs={"HOME": "H"})
    assert any("undefined user_config key 'undeclared'" in e for e in ei2.value.errors)
    assert any("unknown variable '${mystery}'" in e for e in ei2.value.errors)
    assert len(ei2.value.errors) == 2                              # ALL problems collected before raising
    # scenario C: a declared optional left empty substitutes as '' - no error
    m_opt = _manifest(server={"type": "node", "entry_point": "x",
                              "mcp_config": {"command": "node", "args": ["--b", "${user_config.opt}"]}},
                      user_config={"opt": {"type": "string"}})
    r = mcpb.resolve_mcp_config(m_opt, "E", platform="linux", dirs={"HOME": "H"})
    assert r["args"] == ["--b", ""]


def test_type_and_range_checks_on_values():
    m = _manifest(server={"type": "node", "entry_point": "x",
                          "mcp_config": {"command": "node", "args": ["${user_config.n}"]}},
                   user_config={"n": {"type": "number", "min": 1, "max": 5}})
    with pytest.raises(mcpb.ManifestError) as ei:
        mcpb.resolve_mcp_config(m, "E", {"n": 9}, platform="linux", dirs={"HOME": "H"})
    assert "user_config.n must be <= 5" in ei.value.errors


def test_platform_override_whole_replace_and_env_merge():
    m = _manifest(server={"type": "node", "entry_point": "x",
                          "mcp_config": {"command": "node", "args": ["base.js"],
                                         "env": {"A": "1", "B": "2"},
                                         "platform_overrides": {"win32": {"command": "node.exe",
                                                                          "args": ["win.js"],
                                                                          "env": {"B": "over"}}}}})
    r = mcpb.resolve_mcp_config(m, "E", platform="win32", dirs={"HOME": "H"})
    assert r["command"] == "node.exe" and r["args"] == ["win.js"]  # command/args replaced WHOLE
    assert r["env"] == {"A": "1", "B": "over"}                     # env merged key-by-key
    r2 = mcpb.resolve_mcp_config(m, "E", platform="linux", dirs={"HOME": "H"})
    assert r2["command"] == "node" and r2["args"] == ["base.js"] and r2["env"] == {"A": "1", "B": "2"}


def test_multiple_spreads_to_one_arg_per_value_and_embedded_is_error():
    m = _manifest(server={"type": "node", "entry_point": "x",
                          "mcp_config": {"command": "node", "args": ["${user_config.roots}"]}},
                   user_config={"roots": {"type": "directory", "multiple": True,
                                          "default": ["C:/a", "C:/b", "C:/c"]}})
    r = mcpb.resolve_mcp_config(m, "E", platform="linux", dirs={"HOME": "H"})
    assert r["args"] == ["C:/a", "C:/b", "C:/c"]                   # N values -> N arguments
    m_embedded = _manifest(server={"type": "node", "entry_point": "x",
                                   "mcp_config": {"command": "node",
                                                  "args": ["--tail", "${user_config.roots}/x"]}},
                           user_config={"roots": {"type": "directory", "multiple": True,
                                                  "default": ["C:/a", "C:/b", "C:/c"]}})
    with pytest.raises(mcpb.ManifestError) as ei:
        mcpb.resolve_mcp_config(m_embedded, "E", platform="linux", dirs={"HOME": "H"})
    assert any("must be the whole argument" in e for e in ei.value.errors)   # embedded multi-value: always an error


def test_binary_windows_exe_attach():
    m = _manifest(server={"type": "binary", "entry_point": "x",
                          "mcp_config": {"command": "${__dirname}/srv", "args": []}})
    r = mcpb.resolve_mcp_config(m, "C:/e", platform="win32", dirs={"HOME": "H"})
    assert r["command"] == "C:/e/srv.exe"                          # .exe appended on win32
    r2 = mcpb.resolve_mcp_config(m, "C:/e", platform="linux", dirs={"HOME": "H"})
    assert r2["command"] == "C:/e/srv"                             # not on other platforms
    m2 = _manifest(server={"type": "binary", "entry_point": "x",
                           "mcp_config": {"command": "${__dirname}/SRV.EXE", "args": []}})
    r3 = mcpb.resolve_mcp_config(m2, "C:/e", platform="win32", dirs={"HOME": "H"})
    assert r3["command"] == "C:/e/SRV.EXE"                         # case-insensitive: no double attach
    node_m = _manifest()                                           # type node: never appended
    r4 = mcpb.resolve_mcp_config(node_m, "C:/e", platform="win32", dirs={"HOME": "H"})
    assert r4["command"] == "node"


def test_resolved_manifest_feeds_the_host_config_shape():
    """The loop closes: an MCPB manifest resolves into exactly the entry McpHost starts."""
    m = _manifest(server={"type": "node", "entry_point": "x",
                          "mcp_config": {"command": "node", "args": ["${__dirname}/srv.js"]}})
    r = mcpb.resolve_mcp_config(m, "C:/e", platform="linux", dirs={"HOME": "H"})
    assert set(r) == {"command", "args", "env"}                    # the mcpServers entry shape
    from bts_sbom_app import mcp_host
    servers, errors, _w = mcp_host.validate_config({"mcpServers": {"demo": r}})
    assert servers == {"demo": r} and not errors
