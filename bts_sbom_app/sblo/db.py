"""SBLO store - the SQLite dependency-graph database with Understand's API naming.

The .und database is proprietary; SBLO deliberately uses SQLite so the store stays readable by our
own tools (the Adobe-idrc lesson recorded in the REA findings). The API names MIRROR Understand's
Python surface (open/files/ents/lookup/metrics/depends/dependsby) so scripts written against the
mental model of Understand port directly. Scan walks a source tree: Python files are parsed with ast
(entities + call/import refs), C/C++ files contribute include-level edges only (the honest bound of
this lane; full C parsing is undcwork's 94MB job). After ingest the graph engine runs: SCC cycles,
condensation layers and reachability become the SBOM risk fields (in_cycle/layer/reach_count), and
provenance/toolchain/build records attach where available."""
from __future__ import annotations

import ast
import hashlib
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional, Set

from . import provenance
from .graph import condense_layers, reachable, scc_list

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")
LANG_BY_EXT = {".py": "py", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
               ".hpp": "cpp", ".md": "web", ".json": "web"}
PY_SKIP_DIRS = {".git", ".hg", "__pycache__", ".venv", "venv", "node_modules", "_attic", ".claude"}


def open_db(path: str) -> sqlite3.Connection:
    """Understand's ``understand.open(db)`` equivalent: open (creating the schema when new)."""
    new = not os.path.isfile(path)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    if new:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
            conn.executescript(fh.read())
        conn.commit()
    return conn


class Db:
    """The graph store facade (Understand-named methods)."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        self.conn = open_db(self.path)

    # -- ingest ----------------------------------------------------------------
    def add_file(self, rel: str, lang: str, root: str) -> int:
        full = os.path.join(root, rel)
        sha = None
        mtime = None
        try:
            data = open(full, "rb").read()
            sha = hashlib.sha256(data).hexdigest()[:16]
            mtime = os.path.getmtime(full)
        except OSError:
            pass
        cur = self.conn.execute(
            "INSERT INTO files(path,lang,sha,mtime) VALUES(?,?,?,?) "
            "ON CONFLICT(path) DO UPDATE SET lang=excluded.lang, sha=excluded.sha, mtime=excluded.mtime",
            (rel.replace("\\", "/"), lang, sha, mtime))
        self.conn.commit()
        return int(cur.lastrowid)

    def add_entity(self, name: str, longname: str, kind: str, lang: str,
                   file_id: Optional[int], line: Optional[int] = None,
                   typetext: Optional[str] = None, value: Optional[str] = None) -> int:
        cur = self.conn.execute(
            "INSERT INTO entities(name,longname,kind,lang,file_id,line,typetext,value) VALUES(?,?,?,?,?,?,?,?)",
            (name, longname, kind, lang, file_id, line, typetext, value))
        self.conn.commit()
        return int(cur.lastrowid)

    def add_ref(self, from_id: int, kind: str, to_id: Optional[int], to_name: Optional[str] = None,
                file_id: Optional[int] = None, line: Optional[int] = None) -> int:
        cur = self.conn.execute(
            "INSERT INTO refs(from_id,kind,to_id,to_name,file_id,line) VALUES(?,?,?,?,?,?)",
            (from_id, kind, to_id, to_name, file_id, line))
        self.conn.commit()
        return int(cur.lastrowid)

    def set_metric(self, ent_id: int, name: str, value: float) -> None:
        self.conn.execute("INSERT INTO metrics(ent_id,name,value) VALUES(?,?,?)", (ent_id, name, value))

    def add_build_record(self, rec: Dict[str, Any], build_id: str) -> None:
        self.conn.execute(
            "INSERT INTO build_records(build_id,ts,toolchain,source,output,flags,command) VALUES(?,?,?,?,?,?,?)",
            (build_id, rec.get("ts"), rec.get("toolchain"),
             ";".join(rec.get("sources") or []), rec.get("output"),
             " ".join(rec.get("flags") or []), " ".join(rec.get("argv") or [])))
        self.conn.commit()

    # -- Understand-named queries ------------------------------------------------
    def files(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM files ORDER BY path")]

    def ents(self, kind: Optional[str] = None) -> List[Dict[str, Any]]:
        """All entities, optionally filtered by an Understand kind-grammar prefix
        (``py function``, ``c file`` ... - ``~`` exclusions are honoured for the tail token)."""
        if not kind:
            rows = self.conn.execute("SELECT * FROM entities ORDER BY longname")
        else:
            rows = self.conn.execute("SELECT * FROM entities WHERE kind LIKE ? ORDER BY longname",
                                     (kind.split(",")[0].strip().replace("~", "%!") + "%",))
        return [dict(r) for r in rows]

    def lookup(self, longname: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM entities WHERE longname=? OR name=? ORDER BY id LIMIT 1",
                                (longname, longname)).fetchone()
        return dict(row) if row else None

    def depends(self, file_path: str) -> List[str]:
        return [r["path"] for r in self.conn.execute(
            "SELECT DISTINCT f2.path AS path FROM refs r "
            "JOIN entities e1 ON r.from_id=e1.id JOIN files f1 ON e1.file_id=f1.id "
            "JOIN entities e2 ON r.to_id=e2.id JOIN files f2 ON e2.file_id=f2.id "
            "WHERE f1.path=? AND f2.path<>f1.path", (file_path,))]

    def dependsby(self, file_path: str) -> List[str]:
        return [r["path"] for r in self.conn.execute(
            "SELECT DISTINCT f1.path AS path FROM refs r "
            "JOIN entities e1 ON r.from_id=e1.id JOIN files f1 ON e1.file_id=f1.id "
            "JOIN entities e2 ON r.to_id=e2.id JOIN files f2 ON e2.file_id=f2.id "
            "WHERE f2.path=? AND f1.path<>f2.path", (file_path,))]

    def metrics(self, ent_id: int) -> Dict[str, float]:
        return {r["name"]: r["value"] for r in self.conn.execute(
            "SELECT name,value FROM metrics WHERE ent_id=?", (ent_id,))}

    def close(self) -> None:
        self.conn.close()


# -- the scan walker ---------------------------------------------------------------

def _py_file_entities(rel: str, full: str, file_id: int, db: Db) -> Tuple[int, int]:
    """Python parse: module entity + top-level functions/classes as entities, imports and calls as
    refs. Returns (entities_added, refs_added). Unresolved callees keep their NAME - never guessed."""
    with open(full, "r", encoding="utf-8", errors="replace") as fh:
        src = fh.read()
    lines = src.splitlines()
    tree = ast.parse(src)
    mod_ent = db.add_entity(os.path.basename(rel), rel, "py file", "py", file_id)
    ent_id = mod_ent
    ea = ra = 0
    name_ids: Dict[str, int] = {}

    def walk(node: ast.AST, prefix: str = "") -> None:
        nonlocal ea, ra
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                longname = prefix + child.name
                eid = db.add_entity(child.name, longname, "py function", "py", file_id,
                                    getattr(child, "lineno", None))
                name_ids.setdefault(child.name, eid)
                ea += 1
                for c in ast.walk(child):
                    if isinstance(c, ast.Call) and isinstance(c.func, ast.Name):
                        db.add_ref(eid, "call", None, c.func.id, file_id, getattr(c, "lineno", None))
                        ra += 1
                walk(child, longname + ".")
            elif isinstance(child, ast.ClassDef):
                longname = prefix + child.name
                eid = db.add_entity(child.name, longname, "py class", "py", file_id,
                                    getattr(child, "lineno", None))
                name_ids.setdefault(child.name, eid)
                ea += 1
                walk(child, longname + ".")

    for node in tree.body:                                   # module-level imports = file dependency refs
        if isinstance(node, ast.Import):
            for a in node.names:
                db.add_ref(mod_ent, "import", None, a.name.split(".")[0], file_id, getattr(node, "lineno", None))
                ra += 1
        elif isinstance(node, ast.ImportFrom):
            db.add_ref(mod_ent, "import", None, (node.module or "").split(".")[0], file_id,
                       getattr(node, "lineno", None))
            ra += 1
    walk(tree)
    # resolve name refs to project entities (same-store first, else keep the name)
    for row in db.conn.execute("SELECT id,to_name FROM refs WHERE to_id IS NULL AND to_name IS NOT NULL"):
        tgt = name_ids.get(row["to_name"])
        if tgt:
            db.conn.execute("UPDATE refs SET to_id=?, to_name=NULL WHERE id=?", (tgt, row["id"]))
    db.conn.execute("INSERT OR REPLACE INTO metrics(ent_id,name,value) VALUES(?,?,?)",
                    (mod_ent, "CountLine", float(len(lines))))
    db.conn.commit()
    return ea, ra


def _c_file_edges(rel: str, full: str, file_id: int, db: Db) -> int:
    """C/C++ include-level edges only (honest bound: full C parsing is the undcwork job this lane
    does not ship). Each #include "local" becomes a dependency ref to the sibling/header file name."""
    mod_ent = db.add_entity(os.path.basename(rel), rel, "c file", "c", file_id)
    edges = 0
    with open(full, "r", encoding="utf-8", errors="replace") as fh:
        for i, ln in enumerate(fh):
            s = ln.strip()
            if s.startswith("#include") and '"' in s:
                inc = s.split('"', 2)[1] if s.count('"') >= 2 else ""
                if inc:
                    db.add_ref(mod_ent, "include", None, inc, file_id, i + 1)
                    edges += 1
    return edges


def scan(root: str, db_path: str, *, max_files: int = 4000, with_provenance: bool = True,
         build_log: Optional[str] = None, progress: Optional[Any] = None) -> Dict[str, Any]:
    """Walk ``root``, ingest entities/refs/imports into a fresh-or-existing sblo DB, then run the
    graph engine: SCC cycles -> in_cycle risk field; condensation -> supply-chain LAYERS; reachability
    -> reach_count. Provenance and build records attach when available. Returns the scan summary."""
    if progress:
        progress({"event": "scan_start", "root": root})
    db = Db(db_path)
    walked = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in PY_SKIP_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            if walked >= max_files:
                break
            lang = LANG_BY_EXT.get(os.path.splitext(fn)[1].lower())
            if not lang:
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            file_id = db.add_file(rel, lang, root)
            walked += 1
            try:
                if lang == "py":
                    _py_file_entities(rel, full, file_id, db)
                else:
                    _c_file_edges(rel, full, file_id, db)
            except (OSError, SyntaxError, ValueError):
                continue
        if walked >= max_files:
            break
    if progress:
        progress({"event": "scan_files", "files": walked})
    if with_provenance and provenance.has_git(root):
        for row in db.files():
            pv = provenance.file_provenance(root, row["path"])
            db.conn.execute(
                "INSERT INTO provenance(file_id,authors,commit_count,last_hash,last_iso_date,days_since_modified)"
                " VALUES(?,?,?,?,?,?) ON CONFLICT(file_id) DO UPDATE SET authors=excluded.authors,"
                " commit_count=excluded.commit_count, last_hash=excluded.last_hash,"
                " last_iso_date=excluded.last_iso_date, days_since_modified=excluded.days_since_modified",
                (row["id"], ",".join(pv["authors"]), pv["commit_count"], pv["last_hash"],
                 pv["last_iso_date"], pv["days_since_modified"]))
        db.conn.commit()

    # resolve import refs to the target file's module entity (the file-level dependency contract:
    # depends/dependsby read resolved to_id joins, so an unresolved name would be invisible to them)
    file_mod: Dict[str, int] = {}
    for row in db.conn.execute("SELECT id, longname FROM entities WHERE kind='py file'"):
        file_mod[os.path.splitext(os.path.basename(row["longname"]))[0]] = row["id"]
    for row in db.conn.execute("SELECT id, to_name FROM refs WHERE kind='import' AND to_id IS NULL"):
        tgt = file_mod.get((row["to_name"] or "").split(".")[0])
        if tgt:
            db.conn.execute("UPDATE refs SET to_id=?, to_name=NULL WHERE id=?", (tgt, row["id"]))
    db.conn.commit()

    # file dependency graph (include + import resolved to sibling files)
    stem_map: Dict[str, int] = {}
    for row in db.files():
        stem_map.setdefault(os.path.splitext(os.path.basename(row["path"]))[0], row["id"])
    edges: Dict[int, Set[int]] = {}
    for row in db.conn.execute(
            "SELECT e.file_id AS from_file, r.to_name, e2.file_id AS to_file FROM refs r "
            "JOIN entities e ON r.from_id=e.id LEFT JOIN entities e2 ON r.to_id=e2.id "
            "WHERE r.kind IN ('import','include') AND (r.to_id IS NOT NULL OR r.to_name IS NOT NULL)"):
        src_file = row["from_file"]
        tgt = row["to_file"] or stem_map.get((row["to_name"] or "").split(".")[0])
        if tgt and src_file and tgt != src_file:
            edges.setdefault(src_file, set()).add(tgt)
    succ = {fid: sorted(edges.get(fid, ())) for fid in stem_map.values()}
    all_files = [row["id"] for row in db.files()]
    components, cond = scc_list(lambda n: succ.get(n, ()), all_files, condensed=True)
    comp_of: Dict[int, int] = {}
    for i, comp in enumerate(components):
        for fid in comp:
            comp_of[fid] = i
    layers = condense_layers(cond, all_indices=set(all_files))
    layer_of: Dict[int, int] = {}
    for li, layer in enumerate(layers):
        for ci in layer:
            layer_of[ci] = li
    cycle_files = 0
    for fid in all_files:
        ci = comp_of.get(fid)
        in_cycle = 1 if (ci is not None and len(components[ci]) > 1) or fid in succ.get(fid, set()) else 0
        cycle_files += in_cycle
        reach = reachable(lambda n, s=succ: s.get(n, ()), fid) - {fid}
        db.conn.execute(
            "INSERT INTO components(file_id,name,version,in_cycle,layer,reach_count) "
            "SELECT id, path, 'unknown', ?, ?, ? FROM files WHERE id=? "
            "ON CONFLICT(file_id) DO UPDATE SET in_cycle=excluded.in_cycle, layer=excluded.layer,"
            " reach_count=excluded.reach_count",
            (in_cycle, layer_of.get(ci, None), len(reach), fid))
    db.conn.commit()
    for src, dsts in edges.items():
        for dst in dsts:
            db.conn.execute(
                "INSERT OR IGNORE INTO bom_dependencies(bom_id,dep_id) "
                "SELECT c1.id, c2.id FROM components c1, components c2 "
                "WHERE c1.file_id=? AND c2.file_id=? AND c1.id<>c2.id", (src, dst))
    db.conn.commit()
    if build_log:
        from .buildspy import records_from_log
        build_id = os.path.basename(build_log) + ":" + time.strftime("%Y%m%d%H%M%S", time.gmtime())
        for rec in records_from_log(build_log):
            db.add_build_record(rec, build_id)
    if progress:
        progress({"event": "scan_done", "files": walked, "cycles": cycle_files, "layers": len(layers)})
    return {"files": walked, "cycle_files": cycle_files, "layers": len(layers),
            "components": len(all_files), "db": db_path}
