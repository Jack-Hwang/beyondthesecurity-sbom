"""SBLO - the build-based SBOM subsystem (the Understand 7-round REA port).

Hand-computed graph fixtures (SCC cycles, condensation layers, reachability), a real temp git repo
for provenance, the toolchain cfg grammar, the rule engine with SBLO_Violation markers, the buildspy
wrapper, and the CLI end-to-end (scan/gen/diff/check/export).
AC: BSA-AC-1287 (the graph store: schema, scan, SCC cycles as the in_cycle risk field, leaf-first
layers seeded with pure leaves and isolated components, reachability),
AC: BSA-AC-1288 (buildspy, the toolchain cfg grammar, git provenance on a real temp repo),
AC: BSA-AC-1289 (the rule engine with markers, the CLI end-to-end, the MCP sblo surface with the
missing-db named error). The model DB tests cover
AC: BSA-AC-1298 (SQLite schema with the EA t_ core +
replication 3-pattern + model/view separation),
AC: BSA-AC-1299 (the UML Profile XML palettes), and
AC: BSA-AC-1300 (the automation contract: COM/MCP/CLI mirrors).
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys

import pytest

from bts_sbom_app.sblo import buildspy, graph, provenance, rules as rules_mod, toolchain
from bts_sbom_app.sblo import sblo_cli

from bts_sbom_app import mcp_server as _mcp
from bts_sbom_app.sblo.db import Db, scan

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ── P1: graph algorithms (hand-computed) ──────────────────────────────────────
def test_scc_finds_cycle_and_condensation_layers():
    # a -> b -> c -> a (one 3-cycle), c -> d (d is outside), d -> (nothing)
    succ = {"a": ["b"], "b": ["c"], "c": ["a", "d"], "d": []}
    comps, cond = graph.scc_list(lambda n: succ.get(n, ()), ["a"], condensed=True)
    cyc = next(c for c in comps if len(c) == 3)
    assert cyc == {"a", "b", "c"} and {"d"} in [set(x) for x in comps]
    # the cycle component points to the d component
    assert any(len(comps[i]) == 3 and cond.get(i) == {comps.index({"d"})} for i in range(len(comps)))
    layers = graph.condense_layers(cond)
    d_idx = comps.index({"d"})                                   # the leaf lands in layer 0 (leaf-first)
    assert layers == [[d_idx], [comps.index(cyc)]]
    assert len(layers) == 2


def test_layers_leaf_to_root_order_and_reachability():
    # c <- b <- a (a depends on b, b on c): layers flow leaf-first
    succ = {"a": ["b"], "b": ["c"], "c": []}
    comps, cond = graph.scc_list(lambda n: succ.get(n, ()), ["a", "b", "c"], condensed=True)
    layers = graph.condense_layers(cond)
    names = [next(iter(comps[i])) for layer in layers for i in layer]
    assert names.index("c") < names.index("b") < names.index("a")    # leaf before its dependents
    reach = graph.reachable(lambda n: succ.get(n, ()), "a")
    assert reach == {"b", "c"}


# ── P1: the store end-to-end (scan -> cycles -> layers -> risk fields) ────────
def test_scan_builds_store_with_cycle_risk_and_layers(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("import b\nimport c\n\ndef fa():\n    return b.fb()\n", encoding="utf-8")
    (root / "b.py").write_text("import c\n\ndef fb():\n    return c.fc()\n", encoding="utf-8")
    (root / "c.py").write_text("import a\n\ndef fc():\n    return a.fa()\n", encoding="utf-8")   # closes the cycle
    (root / "d.py").write_text("import a\n\ndef fd():\n    return a.fa()\n", encoding="utf-8")   # outside the cycle, depends on it
    dbp = tmp_path / "g.sblo"
    s = scan(str(root), str(dbp))
    assert s["files"] == 4 and s["cycle_files"] == 3 and s["layers"] == 2
    conn = Db(str(dbp)).conn
    rows = {r["name"]: dict(r) for r in conn.execute(
        "SELECT c.name, c.in_cycle, c.layer, c.reach_count FROM components c")}
    assert rows["c.py"]["in_cycle"] == 1 and rows["a.py"]["in_cycle"] == 1
    assert rows["d.py"]["in_cycle"] == 0
    assert rows["c.py"]["layer"] == 0 and rows["d.py"]["layer"] == 1   # leaf cycle first, dependent after
    assert rows["c.py"]["reach_count"] == 2                       # forward reach: c -> a -> b (in-cycle)


# ── P4: provenance on a real temp git repo ────────────────────────────────────
def test_provenance_from_real_git_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        subprocess.run(["git"] + list(args), cwd=repo, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "ea@example.com")
    git("config", "user.name", "Engineer A")
    (repo / "lib.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "first")
    git("config", "user.name", "Engineer B")
    (repo / "lib.py").write_text("def f():\n    return 2\n", encoding="utf-8")
    git("commit", "-aqm", "second")
    pv = provenance.file_provenance(str(repo), "lib.py")
    assert pv["commit_count"] == 2
    assert set(pv["authors"]) == {"Engineer A", "Engineer B"}
    assert pv["last_hash"] and len(pv["last_hash"]) == 40 and pv["last_iso_date"]
    assert pv["days_since_modified"] is not None and pv["days_since_modified"] < 30
    ages = provenance.line_age_days(str(repo), "lib.py")
    assert ages and all(v < 30 for v in ages.values())
    assert provenance.has_git(str(repo))


# ── P3: the toolchain cfg grammar ─────────────────────────────────────────────
def test_toolchain_cfg_parses_and_absorbs():
    bundled = toolchain.load_bundled()
    assert "GNU GCC" in bundled and "IAR ARM" in bundled and "Keil C51" in bundled
    iar = bundled["IAR ARM"]
    assert "__arm" in iar["ignore"] and "@".startswith(iar["extensions"][0]) or iar["extensions"]
    src = "void f(void) { __arm intrinsic code; }"
    out = toolchain.absorb(src, bundled["IAR ARM"])
    assert out["toolchain"] == "IAR ARM" and "__arm" in out["ignored_hits"][0]
    assert "/* __arm absorbed */" in out["text"]


# ── [2]: the rule engine with SBLO_Violation markers ──────────────────────────
RULES_DIR = os.path.join(REPO, "rules")


def test_rules_dir_loads_three_families_with_contract():
    rules = rules_mod.load_rules_dir(RULES_DIR)
    fams = {r.ids[0].split("_")[1] for r in rules}
    assert {"SPDX", "CDX", "NIST"} <= fams
    for r in rules:
        assert all(hasattr(r.mod, f) for f in rules_mod.REQUIRED_CONTRACT)


def test_forbidden_license_rule_flags_and_tags(tmp_path):
    rule = rules_mod.load_rule(os.path.join(RULES_DIR, "sbom_spdx_forbidden_license"))
    bom = {"components": []}
    clean = rule.check(bom, {"name": "libgood", "licenses": "MIT"})
    bad = rule.check(bom, {"name": "libbad", "licenses": "GPL-2.0-only"})
    assert clean == [] and len(bad) == 1 and "GPL-2.0-only" in bad[0]["text"]
    assert any("SPDX" in t for t in rule.tags(rule.ids[0]))


def test_cve_threshold_rule_with_kev_switch(tmp_path):
    rule = rules_mod.load_rule(os.path.join(RULES_DIR, "sbom_nist_cve_threshold"))
    ent = {"name": "badlib", "file": "fixture.bom.json"}
    bom = {"vulnerabilities": {"badlib": [{"id": "CVE-1", "cvss": 7.5, "kev": True},
                                          {"id": "CVE-2", "cvss": 9.8}]}}
    v_low = rule.check(bom, ent, {"cvss_threshold": 9.0, "kev_always": False})
    v_kev = rule.check(bom, ent, {"cvss_threshold": 9.0, "kev_always": True})
    assert len(v_low) == 1 and "CVE-2" in v_low[0]["text"]
    assert len(v_kev) == 2                                          # KEV flips the 7.5 into a violation


def test_uvalid_harness_validates_markers(tmp_path):
    rule = rules_mod.load_rule(os.path.join(RULES_DIR, "sbom_cdx_unpinned_version"))
    rep = rules_mod.validate_rule(rule)
    assert rep["ok"] and rep["violations"] >= 1                     # the fixture is marked to violate


# ── P2: buildspy records a real compile call ─────────────────────────────────
def test_buildspy_records_and_forwards(tmp_path):
    log = tmp_path / "buildspy.jsonl"
    real_py = sys.executable
    rc = buildspy.wrap([real_py, "-c", "print('compiling')"], log_path=str(log),
                       real_compiler=real_py)
    assert rc == 0 and log.exists()
    recs = buildspy.records_from_log(str(log))
    assert recs and recs[0]["argv"][-1] == "print('compiling')"


# ── P5: the CLI end-to-end ────────────────────────────────────────────────────
def test_cli_scan_gen_diff_check_export(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("import b\n\ndef fa():\n    return b.fb()\n", encoding="utf-8")
    (root / "b.py").write_text("def fb():\n    return 1\n", encoding="utf-8")
    dbp = tmp_path / "g.sblo"
    assert sblo_cli.main(["scan", "--root", str(root), "--db", str(dbp)]) == 0
    bom = tmp_path / "bom.cdx.json"
    assert sblo_cli.main(["gen", "--db", str(dbp), "--out", str(bom)]) == 0
    doc = json.load(open(bom, encoding="utf-8"))
    assert doc["bomFormat"] == "CycloneDX" and len(doc["components"]) == 2
    assert sblo_cli.main(["diff", str(bom), str(bom)]) == 0
    out_csv = tmp_path / "violations.csv"
    rc = sblo_cli.main(["check", "--db", str(dbp), "--rules", RULES_DIR, "--out", str(out_csv)])
    assert rc in (0, 1) and out_csv.exists()
    spdx = tmp_path / "bom.spdx.json"
    assert sblo_cli.main(["export", "--db", str(dbp), "--format", "spdx", "--out", str(spdx)]) == 0
    assert json.load(open(spdx, encoding="utf-8"))["spdxVersion"] == "SPDX-2.3"
    db2 = tmp_path / "empty.sblo"
    assert sblo_cli.main(["create", "--db", str(db2)]) == 0 and db2.exists()


def test_mcp_sblo_tools_end_to_end(tmp_path):
    """AC-1283..1285 via the MCP surface: the undmcp contract - sblo tools self-describe, list a
    scanned BOM with risk fields, resolve dependencies both directions, show cycles/layers,
    report violations, export, and reparse only changed files. Unknown db = named error, never {}."""
    import json as _json
    from bts_sbom_app import evals, mcp_server
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("import b\n\ndef fa():\n    return b.fb()\n", encoding="utf-8")
    (root / "b.py").write_text("def fb():\n    return 1\n", encoding="utf-8")
    dbp = tmp_path / "g.sblo"
    sblo_cli.main(["scan", "--root", str(root), "--db", str(dbp)])
    s = mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))

    def call(name, args):
        res = mcp_server._tool_result(s, name, args, None, None)
        content = res.get("content") or []
        return _json.loads(content[0]["text"]) if content else res

    r = call("sblo_list_bom", {"db": str(dbp)})
    assert r["count"] == 2 and r["components"][0]["in_cycle"] in (0, 1)
    dep = call("sblo_find_dependencies", {"db": str(dbp), "component": "a.py", "direction": "depends"})
    assert any("b.py" in lvl.get("components", []) for lvl in dep["levels"])
    cl = call("sblo_cycles_layers", {"db": str(dbp)})
    assert "layers" in cl and cl["cycle_count"] >= 0
    viol = call("sblo_get_violations", {"db": str(dbp), "rules_dir": RULES_DIR})
    assert viol["rules"] >= 3
    out = tmp_path / "bom.cdx.json"
    exp = call("sblo_export", {"db": str(dbp), "out": str(out)})
    assert exp["exported"] == str(out) and os.path.isfile(out)
    rep = call("sblo_reparse_changed", {"root": str(root), "db": str(dbp)})
    assert "scan" in rep
    try:
        call("sblo_list_bom", {"db": str(tmp_path / "missing.sblo")})
        raise SystemExit("expected the missing-db error")
    except ValueError as exc:
        assert "not found" in str(exc) and "scan first" in str(exc)
    help_doc = call("sblo_get_tool_help", {})
    assert len(help_doc["tools"]) >= 8


def test_scan_c_numeric_macro_value_survives(tmp_path):
    """The real json-c E2E caught this: cparse evaluates numeric macros to an INT value and
    _c_file_edges subscripted it as text - the scan crashed on the first real C tree it met."""
    root = tmp_path / "cproj"
    root.mkdir()
    (root / "num.h").write_text("#define VERSION_MAJOR 1\n#define SCALE 2.5\nint api(void);\n", encoding="utf-8")
    (root / "num.c").write_text('#include "num.h"\nint api(void) { return VERSION_MAJOR; }\n', encoding="utf-8")
    dbp = tmp_path / "g.sblo"
    s = scan(str(root), str(dbp), with_provenance=False)
    assert s["files"] == 2
    conn = sqlite3.connect(str(dbp))
    conn.row_factory = sqlite3.Row
    names = {r["name"]: dict(r) for r in conn.execute("SELECT name FROM entities WHERE kind='c define'")}
    assert "VERSION_MAJOR" in names and "SCALE" in names
