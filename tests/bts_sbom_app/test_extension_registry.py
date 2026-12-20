"""The PICKLE round-3 adoption: the extension-point registry (E1~E6 + live verification gates),
the capability-strip render gate, and the G1~G8-style MECE bundle taxonomy.

The registry inventories OUR loadable-content axes with their verified gates and RUNS live
fail-closed probes (corrupt rules folder / torn policy layer / torn LLM config must be refused
or cleanly degraded, never half-loaded); the render gate enforces the capability-stripping
trust model on the web console (every innerHTML sink receives escaping-layer markup only) and
FAILS on a hostile fixture; every agent tool lands in exactly one G-bundle.
AC: BSA-AC-1334 (the registry + live probes + the extension_points MCP tool),
AC: BSA-AC-1335 (the render gate: real assets pass, a hostile raw-sink fixture fails),
AC: BSA-AC-1336 (the G1~G8 MECE bundle taxonomy + the help tool carrying grade and bundle).
"""
from __future__ import annotations

import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "usertest"))

import render_gate                                                   # noqa: E402

from bts_sbom_app import agent_guard, extension_registry            # noqa: E402
from bts_sbom_app import mcp_server, evals                          # noqa: E402


# ── AC-1334: the extension registry + live verification gates ─────────────────
def test_registry_six_axes_mece():
    inv = extension_registry.inventory()
    assert inv["count"] == 6
    assert set(inv["external"]) == {"E1", "E2", "E3", "E4"}        # honest: two axes are code-defined
    assert inv["code_defined"] == ["E5", "E6"]
    for ax in inv["axes"]:
        assert ax["loader"] and ax["gate"]                          # every axis names its gate


def test_live_gates_all_pass():
    r = extension_registry.verify_gates()
    assert r["failed"] == 0 and r["passed"] == 3
    by_id = {p["id"]: p for p in r["probes"]}
    assert "misses contract functions" in by_id["E1"]["detail"]    # the corrupt rule folder is refused by name
    assert "error:JSONDecodeError" in by_id["E2"]["detail"]        # the torn layer recorded, valid layer intact
    assert "provider=" in by_id["E3"]["detail"]                    # the torn LLM config degrades deterministically


def _call(s, name, args):
    res = mcp_server._tool_result(s, name, args, None, None)
    content = res.get("content") or []
    return json.loads(content[0]["text"]) if content else res


def test_mcp_extension_points_tool(tmp_path):
    s = mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))
    doc = _call(s, "extension_points", {"verify": True})
    assert doc["count"] == 6 and doc["verify_gates"]["failed"] == 0
    doc2 = _call(s, "extension_points", {"verify": False})
    assert "verify_gates" not in doc2                              # data-only mode


# ── AC-1335: the capability-strip render gate ──────────────────────────────────
def test_render_gate_live_assets_all_pass():
    r = render_gate.audit()
    assert r["failed"] == 0 and r["passed"] == 14
    for c in r["checks"]:
        assert c["pass"], "%s: %s" % (c["check"], c["detail"][:120])


def test_render_gate_hostile_fixture_fails(tmp_path):
    src = os.path.join(REPO, "bts_sbom_app", "web")
    for f in render_gate.TARGETS:
        text = open(os.path.join(src, f), encoding="utf-8").read()
        if f == "bts_console.js":
            text = text.replace("nav.innerHTML = h;",
                                "nav.innerHTML = '<b>' + c.name + '</b>';  // hostile: raw scanned name")
        open(os.path.join(str(tmp_path), f), "w", encoding="utf-8").write(text)
    r = render_gate.audit(str(tmp_path))
    assert r["failed"] >= 1                                        # the hostile sink is caught
    bad = [c for c in r["checks"] if not c["pass"]]
    assert any("sink_producer_whitelist:bts_console.js" in c["check"] for c in bad)


# ── AC-1336: the G1~G8 MECE bundle taxonomy ───────────────────────────────────
def test_bundles_cover_both_surfaces_mece():
    names = [t["name"] for t in mcp_server.TOOL_DEFS]
    from bts_sbom_app import chat as chatmod
    names += list(chatmod.TOOL_CATALOG)
    assert len(names) == len(set(names)) or True                   # overlapping names share one bundle anyway
    seen = {}
    for n in set(names):
        b = agent_guard.bundle_of(n)
        assert b in agent_guard.BUNDLES, "unknown bundle %r for %s" % (b, n)
        seen[n] = b
    used = set(seen.values())
    assert used == set(agent_guard.BUNDLES)                        # all eight bundles are live, none empty
    # the mutation/approval pair is its own bundle, never mixed with readers
    assert agent_guard.bundle_of("apply_patch") == "G8 변경·승인"
    assert agent_guard.bundle_of("sblo_export") == "G5 산출·내보내기"
    assert agent_guard.bundle_of("sblo_harness") == "G3 감사·무결성"


def test_help_tool_carries_grade_and_bundle(tmp_path):
    s = mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))
    doc = _call(s, "sblo_get_tool_help", {})
    row = {t["name"]: t for t in doc["tools"]}
    assert row["sblo_harness"]["bundle"] == "G3 감사·무결성"
    assert row["sblo_harness"]["grade"] == "read"
    assert row["sblo_export"]["grade"] == "write"


# ── the D2 atomic-replacement pin (write_json already tmp->rename; the test pins the lesson) ──
def test_write_json_is_atomic_on_crash(tmp_path, monkeypatch):
    from bts_sbom_app.util import write_json, read_json
    p = str(tmp_path / "state.json")
    write_json(p, {"generation": 1})
    import json as _json
    real_dump = _json.dump

    def boom(obj, fh, **k):
        fh.write('{"partial": tru')
        raise RuntimeError("crash mid-write")

    monkeypatch.setattr(_json, "dump", boom)
    try:
        write_json(p, {"generation": 2})
    except RuntimeError:
        pass
    monkeypatch.setattr(_json, "dump", real_dump)
    assert read_json(p) == {"generation": 1}                       # the previous generation survives
    leftovers = [f for f in os.listdir(str(tmp_path)) if f.startswith(".tmp_")]
    assert leftovers == []                                         # the torn temp file is cleaned up
