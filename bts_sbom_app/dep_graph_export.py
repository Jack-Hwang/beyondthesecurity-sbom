"""Dependency graph export (round 18 - zword/Docker Scout's graph visualisation): the sblo
graph store's dependency edges and component metadata are exported in GraphML and DOT
formats importable into Gephi, Graphviz and yEd for visualisation. The export reads the
existing graph store only - no new analysis, no network. A record with no dependency edges
produces an empty graph rather than a fabricated one.
AC: BSA-AC-1533.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .sblo.db import Db, open_db
from .util import read_json


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def export_graphml(db_path: str, out_path: str) -> Dict[str, Any]:
    """Export the sblo graph store to GraphML format."""
    db = Db(db_path)
    try:
        ents = [dict(e) for e in db.ents()]
        refs = []
        for r in db.conn.execute("SELECT from_id, kind, to_id, to_name FROM refs WHERE to_id IS NOT NULL"):
            refs.append(dict(r))
        node_lines = []
        edge_lines = []
        node_ids = set()
        for e in ents:
            nid = str(e["id"])
            label = e.get("longname") or e.get("name") or ""
            kind = e.get("kind") or ""
            node_ids.add(e["id"])
            node_lines.append(
                '<node id="%s"><data key="d0">%s</data>'
                '<data key="d1">%s</data></node>' % (nid, _esc(label), _esc(kind)))
        for r in refs:
            if r["from_id"] in node_ids and r["to_id"] in node_ids:
                kind = r.get("kind") or "edge"
                edge_lines.append(
                    '<edge source="%s" target="%s">'
                    '<data key="d2">%s</data></edge>' % (r["from_id"], r["to_id"], _esc(kind)))
        graphml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">\n'
            '<key id="d0" for="node" attr.name="label" attr.type="string"/>\n'
            '<key id="d1" for="node" attr.name="kind" attr.type="string"/>\n'
            '<key id="d2" for="edge" attr.name="kind" attr.type="string"/>\n'
            '<graph id="G" edgedefault="directed">\n'
            + "\n".join(node_lines) + "\n"
            + "\n".join(edge_lines) + "\n"
            "</graph>\n</graphml>")
        _write(out_path, graphml)
        return {"nodes": len(node_lines), "edges": len(edge_lines), "format": "graphml"}
    finally:
        db.close()


def export_dot(db_path: str, out_path: str) -> Dict[str, Any]:
    """Export the sblo graph store to DOT (Graphviz) format."""
    db = Db(db_path)
    try:
        ents = db.ents()
        lines = ["digraph G {", '  rankdir="LR";', '  node [shape=box];']
        eid_map = {e["id"]: e for e in ents}
        edge_count = 0
        for r in db.conn.execute("SELECT from_id, kind, to_id, to_name FROM refs WHERE to_id IS NOT NULL"):
            rd = dict(r)
            frm = eid_map.get(rd["from_id"])
            to = eid_map.get(rd["to_id"])
            if frm and to:
                label = rd.get("kind") or ""
                lines.append('  "%s" -> "%s" [label="%s"];' % (
                    _esc(frm["longname"] or frm["name"]),
                    _esc(to["longname"] or to["name"]),
                    _esc(label)))
                edge_count += 1
        lines.append("}")
        _write(out_path, "\n".join(lines) + "\n")
        return {"nodes": len(ents), "edges": edge_count, "format": "dot"}
    finally:
        db.close()


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def export_all(db_path: str, out_dir: str) -> Dict[str, Any]:
    """Export both GraphML and DOT formats."""
    os.makedirs(out_dir, exist_ok=True)
    g = export_graphml(db_path, os.path.join(out_dir, "graph.graphml"))
    d = export_dot(db_path, os.path.join(out_dir, "graph.dot"))
    stats = {"graphml": g, "dot": d, "db_path": db_path}
    _write(os.path.join(out_dir, "graph_stats.json"), json.dumps(stats, ensure_ascii=False, indent=1))
    return stats
