"""The Understand R7 re-observation port: the und_lib duplicates.py clone algorithm, the 1270
lambda-entity parity, and the kit-SBOM release convention.

The clone detector finds a planted 7-line duplication across two C files through DIFFERENT
comment styles and whitespace, respects the min_lines threshold, and reports real line
numbers per location; every Python lambda becomes an entity (Understand 1270's language-model
change); the release kit carries a CycloneDX SBOM of itself.
AC: BSA-AC-1340.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys

from bts_sbom_app.sblo import clones, sblo_cli
from bts_sbom_app.sblo.db import scan

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _plant(tmp_path):
    block = ("int compute(int a, int b) {\n"
             "    int total = a * 2;\n"
             "    if (total > b) {\n"
             "        total = total - b;\n"
             "    }\n"
             "    return total;\n"
             "}\n")
    root = tmp_path / "proj"
    root.mkdir(parents=True)
    (root / "a.c").write_text("// header comment\n" + block + "\n\n// extra\nint other(void) { return 1; }\n",
                              encoding="utf-8")
    (root / "b.c").write_text("/* block\n   comment */\n" + block + "\nint yetanother(int q) { return q; }\n",
                              encoding="utf-8")
    (root / "unique.py").write_text("def only_here(x):\n    return x * 3 - 1\n", encoding="utf-8")
    return str(root)


def test_clones_find_planted_duplication_across_comment_styles(tmp_path):
    root = _plant(tmp_path)
    r = clones.find_clones(root, min_lines=5)
    assert r["files_read"] == 3 and r["truncated"] is False
    assert len(r["groups"]) == 1                                 # exactly the planted run
    g = r["groups"][0]
    assert g["length"] == 7                                      # grown past min_lines to the whole block
    assert g["weight"] == 2                                      # one location per file
    locs = {l["file"]: l["line"] for l in g["locations"]}
    assert set(locs) == {"a.c", "b.c"}
    assert locs["a.c"] == 2 and locs["b.c"] == 3                 # real line numbers per file's comment offset


def test_clones_threshold_and_normalization(tmp_path):
    root = _plant(tmp_path)
    r = clones.find_clones(root, min_lines=12)                   # above the block length: nothing matches
    assert r["groups"] == []
    # normalization: the same code with different indentation+comments still matches
    root2 = tmp_path / "p2"
    root2.mkdir()
    (root2 / "x.py").write_text("def f():\n    # a comment\n    total = 1\n    return total\n", encoding="utf-8")
    (root2 / "y.py").write_text("def g():      \n    total = 1   \n    return total      # trailing\n", encoding="utf-8")
    r2 = clones.find_clones(str(root2), min_lines=2)
    assert len(r2["groups"]) >= 1                                # comment/whitespace-insensitive
    assert all(l["file"] in ("x.py", "y.py") for g in r2["groups"] for l in g["locations"])


def test_cli_clones_verb(tmp_path):
    root = _plant(tmp_path)
    out = tmp_path / "clones.json"
    assert sblo_cli.main(["clones", "--root", root, "--min-lines", "5", "--out", str(out)]) == 0
    doc = json.load(open(out, encoding="utf-8"))
    assert doc["files_read"] == 3 and len(doc["groups"]) == 1 and doc["groups"][0]["length"] == 7


def test_mcp_sblo_clones(tmp_path):
    import json as _json
    from bts_sbom_app import evals, mcp_server
    root = _plant(tmp_path)
    s = mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))
    res = mcp_server._tool_result(s, "sblo_clones", {"root": root, "min_lines": 5}, None, None)
    content = res.get("content") or []
    doc = _json.loads(content[0]["text"]) if content else res
    assert doc["groups"] and doc["groups"][0]["weight"] == 2
    # a missing root is a named error
    try:
        mcp_server._tool_result(s, "sblo_clones", {"root": str(tmp_path / "missing")}, None, None)
        raise SystemExit("expected the missing-root error")
    except ValueError as exc:
        assert "not found" in str(exc)


def test_lambda_entities_1270_parity(tmp_path):
    """Understand 1270: 'Python lambdas are now Lambda Function entities'. Our scan mirrors
    that - every lambda nests an entity even inside expressions the structured walk skips."""
    root = tmp_path / "proj"
    root.mkdir(parents=True)
    (root / "m.py").write_text(
        "f = lambda x: x + 1\n"
        "g = sorted(items, key=lambda it: it.size)\n"
        "def real():\n"
        "    return map(lambda v: v * 2, range(3))\n", encoding="utf-8")
    dbp = tmp_path / "g.sblo"
    s = scan(str(root), str(dbp))
    conn = sqlite3.connect(str(dbp))
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT name, kind, line FROM entities WHERE kind='py lambda'")]
    assert len(rows) == 3                                        # one entity per lambda, all three shapes
    assert all(r["name"] == "lambda" for r in rows)
    assert sorted(r["line"] for r in rows) == [1, 2, 4]


def test_release_kit_sbom_exists_and_valid():
    """The 1270 kit-SBOM convention (transplant item 38): the release artifact carries a
    CycloneDX SBOM of itself, generated by our own selfsbom."""
    path = os.path.join(REPO, "release", "bts-sbom-0.7.1.cdx.json")
    assert os.path.isfile(path), "the kit SBOM is missing - regenerate with selfsbom"
    doc = json.load(open(path, encoding="utf-8"))
    assert doc["bomFormat"] == "CycloneDX" and doc["metadata"]["component"]["version"] == "0.7.1"
    assert doc["metadata"]["component"]["name"] == "bts-sbom"
