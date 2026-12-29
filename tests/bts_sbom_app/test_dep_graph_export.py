"""Round 18: dependency graph export in GraphML and DOT formats from the sblo
graph store - importable into Gephi, Graphviz and yEd for visualisation.
AC: BSA-AC-1533.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.dep_graph_export import export_all, export_dot, export_graphml
from bts_sbom_app.sblo.db import Db, scan


def _make_db(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text(
        "import helper\n\n"
        "def main():\n    return helper.process(1)\n\n"
        "def other():\n    return main()\n", encoding="utf-8")
    (root / "helper.py").write_text(
        "def process(x):\n    return x * 2\n", encoding="utf-8")
    db_path = str(tmp_path / "graph.db")
    scan(str(root), db_path)
    return db_path


def test_graphml_has_nodes_and_edges(tmp_path):
    db_path = _make_db(tmp_path)
    out = str(tmp_path / "graph.graphml")
    stats = export_graphml(db_path, out)
    assert stats["nodes"] >= 3 and stats["edges"] >= 1
    content = open(out, encoding="utf-8").read()
    assert "<graphml" in content and "<node " in content and "<edge " in content


def test_dot_has_nodes_and_edges(tmp_path):
    db_path = _make_db(tmp_path)
    out = str(tmp_path / "graph.dot")
    stats = export_dot(db_path, out)
    assert stats["edges"] >= 1
    content = open(out, encoding="utf-8").read()
    assert "digraph G" in content and "->" in content


def test_export_all_writes_both_formats(tmp_path):
    db_path = _make_db(tmp_path)
    out_dir = str(tmp_path / "out")
    os.makedirs(out_dir, exist_ok=True)
    stats = export_all(db_path, out_dir)
    assert "graphml" in stats and "dot" in stats
    assert os.path.isfile(os.path.join(out_dir, "graph.graphml"))
    assert os.path.isfile(os.path.join(out_dir, "graph.dot"))
