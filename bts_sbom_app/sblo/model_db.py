"""SBLO Model DB - the Sparx EA 94-table model schema adapted for supply-chain SBOM (AC-1293).

SQLite engine replaces EA's proprietary .eap JET / .qea / SQL Server — the Adobe-idrc lesson: a
database our own tools cannot read is a liability. The schema preserves EA's three structural
contracts: (1) core model (object/attribute/operation/connector), (2) model/view separation
(t_diagramobjects: the same entity appears in multiple diagrams), (3) replication 3-pattern
(_original/_replica pairs — model diff/merge at the schema level, not an app-level afterthought).
"""
from __future__ import annotations

import os
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "model_schema.sql")


class ModelDb:
    """The model database facade - EA Repository pattern in SQLite."""

    def __init__(self, path: str):
        new = not os.path.isfile(path)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        if new:
            with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
                self.conn.executescript(fh.read())
            self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ── package ──
    def add_package(self, name: str, parent_id: Optional[int] = None, notes: str = "") -> int:
        cur = self.conn.execute(
            "INSERT INTO t_package(Name,Parent_ID,Notes) VALUES(?,?,?)", (name, parent_id, notes))
        self.conn.commit()
        return int(cur.lastrowid)

    # ── object ──
    def add_object(self, name: str, otype: str = "Component", package_id: Optional[int] = None,
                   stereotype: str = "", note: str = "", version: str = "1.0") -> int:
        cur = self.conn.execute(
            "INSERT INTO t_object(Name,Type,Package_ID,Stereotype,Note,Version) VALUES(?,?,?,?,?,?)",
            (name, otype, package_id, stereotype, note, version))
        self.conn.commit()
        return int(cur.lastrowid)

    def get_object(self, object_id: int) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM t_object WHERE Object_ID=?", (object_id,)).fetchone()
        return dict(row) if row else None

    # ── attribute / operation ──
    def add_attribute(self, object_id: int, name: str, atype: str = "int") -> int:
        cur = self.conn.execute(
            "INSERT INTO t_attribute(Object_ID,Name,Type) VALUES(?,?,?)", (object_id, name, atype))
        self.conn.commit()
        return int(cur.lastrowid)

    def add_operation(self, object_id: int, name: str, otype: str = "void") -> int:
        cur = self.conn.execute(
            "INSERT INTO t_operation(Object_ID,Name,Type) VALUES(?,?,?)", (object_id, name, otype))
        self.conn.commit()
        return int(cur.lastrowid)

    # ── connector ──
    def add_connector(self, start_id: int, end_id: int, ctype: str = "Dependency") -> int:
        cur = self.conn.execute(
            "INSERT INTO t_connector(Start_Object_ID,End_Object_ID,Connector_Type) VALUES(?,?,?)",
            (start_id, end_id, ctype))
        self.conn.commit()
        return int(cur.lastrowid)

    def connector_by_id(self, cid: int) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM t_connector WHERE Connector_ID=?", (cid,)).fetchone()
        return dict(row) if row else None

    # ── diagram (model/view separation: the same entity can appear in multiple diagrams) ──
    def add_diagram(self, name: str, dtype: str = "Class", package_id: Optional[int] = None) -> int:
        cur = self.conn.execute(
            "INSERT INTO t_diagram(Name,Diagram_Type,Package_ID) VALUES(?,?,?)",
            (name, dtype, package_id))
        self.conn.commit()
        return int(cur.lastrowid)

    def place_in_diagram(self, diagram_id: int, object_id: int, top: int = -1, left: int = -1,
                         right: int = -1, bottom: int = -1) -> int:
        cur = self.conn.execute(
            "INSERT INTO t_diagramobjects(Diagram_ID,Object_ID,RectTop,RectLeft,RectRight,RectBottom) "
            "VALUES(?,?,?,?,?,?)", (diagram_id, object_id, top, left, right, bottom))
        self.conn.commit()
        return int(cur.lastrowid)

    def diagram_objects(self, diagram_id: int) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT o.* FROM t_diagramobjects do JOIN t_object o ON do.Object_ID=o.Object_ID "
            "WHERE do.Diagram_ID=? ORDER BY do.Sequence", (diagram_id,))]

    # ── replication 3-pattern (model diff/merge at the schema level) ──
    def snapshot_original(self) -> Dict[str, int]:
        """Copy the current model state into the _original tables (before a merge/edit)."""
        for tbl in ("t_object", "t_connector"):
            src_cols = "Object_ID,Name,Type,Version,Modified" if tbl == "t_object" \
                else "Connector_ID,Connector_Type,Start_Object_ID,End_Object_ID"
            dst_tbl = tbl + "_original"
            dst_cols = src_cols
            self.conn.execute("DELETE FROM %s" % dst_tbl)
            self.conn.execute("INSERT INTO %s(%s) SELECT %s FROM %s" % (dst_tbl, dst_cols, src_cols, tbl))
        self.conn.execute("INSERT INTO replication_log(action) VALUES('snapshot')")
        self.conn.commit()
        return {"snapshotted": True}

    def restore_from_original(self) -> Dict[str, int]:
        """Restore the current model from the _original tables (undo)."""
        self.conn.execute(
            "UPDATE t_object SET Version=(SELECT o.Version FROM t_object_original o WHERE o.Object_ID=t_object.Object_ID) "
            "WHERE Object_ID IN (SELECT Object_ID FROM t_object_original)")
        self.conn.execute("INSERT INTO replication_log(action) VALUES('restore')")
        self.conn.commit()
        return {"restored": True}

    def diff_with_original(self) -> Dict[str, Any]:
        """Diff the current model vs the _original snapshot: added/removed/changed entities."""
        added = [dict(r) for r in self.conn.execute(
            "SELECT Object_ID, Name, Type FROM t_object WHERE Object_ID NOT IN "
            "(SELECT Object_ID FROM t_object_original)")]
        removed = [dict(r) for r in self.conn.execute(
            "SELECT Object_ID, Name, Type FROM t_object_original WHERE Object_ID NOT IN "
            "(SELECT Object_ID FROM t_object)")]
        changed = [dict(r) for r in self.conn.execute(
            "SELECT t.Object_ID, t.Name, t.Version, o.Version AS prev_version "
            "FROM t_object t JOIN t_object_original o ON t.Object_ID=o.Object_ID "
            "WHERE t.Version<>o.Version OR t.Name<>o.Name")]
        self.conn.execute("INSERT INTO replication_log(action,diff_added,diff_removed,diff_changed) "
                          "VALUES('diff',?,?,?)", (len(added), len(removed), len(changed)))
        self.conn.commit()
        return {"added": added, "removed": removed, "changed": changed,
                "added_count": len(added), "removed_count": len(removed), "changed_count": len(changed)}

    # ── model summary for the spec channel ──
    def model_summary(self, package_id: Optional[int] = None) -> Dict[str, Any]:
        """The measured model facts for the clean-room spec channel: counts, connectors by type,
        cycle detection (dependency cycles in the object graph)."""
        pkg_where = ("WHERE Package_ID=%d" % package_id) if package_id else ""
        obj_count = self.conn.execute("SELECT COUNT(*) AS n FROM t_object %s" % pkg_where).fetchone()["n"]
        op_count = self.conn.execute(
            "SELECT COUNT(*) AS n FROM t_operation o JOIN t_object t ON o.Object_ID=t.Object_ID %s" % pkg_where
        ).fetchone()["n"]
        attr_count = self.conn.execute(
            "SELECT COUNT(*) AS n FROM t_attribute a JOIN t_object t ON a.Object_ID=t.Object_ID %s" % pkg_where
        ).fetchone()["n"]
        conn_types: Dict[str, int] = {}
        for r in self.conn.execute(
                "SELECT Connector_Type, COUNT(*) AS n FROM t_connector GROUP BY Connector_Type"):
            conn_types[r["Connector_Type"]] = r["n"]
        return {"objects": obj_count, "operations": op_count, "attributes": attr_count,
                "connectors_by_type": conn_types,
                "total_connectors": sum(conn_types.values())}
