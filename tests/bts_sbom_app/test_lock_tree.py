"""Round 56: the lockfile resolved tree (the npm ls surface, clean-room) - depth-first print
from direct roots, (dup) on repeats, [cycle] on re-entry, (missing) for unresolved names.
AC: BSA-AC-1571.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.lock_tree import analyse, parse_lock, tree_lines, write_report

LOCK = {
    "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"lodash": "^4.17.0"}},
        "node_modules/lodash": {"version": "4.17.21", "dependencies": {}},
        "node_modules/express": {"version": "4.18.2", "dependencies": {"lodash": "^4.17.0"}},
        "node_modules/cyc-a": {"version": "1.0.0", "dependencies": {"cyc-b": "^1.0.0"}},
        "node_modules/cyc-b": {"version": "1.0.0", "dependencies": {"cyc-a": "^1.0.0"}},
        "node_modules/ghosted": {"version": "2.0.0", "dependencies": {"phantom": "^1.0.0"}},
    }
}


def _project(tmp_path, lock=LOCK):
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return str(tmp_path)


def test_parse_lock_nodes(tmp_path):
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps(LOCK), encoding="utf-8")
    lock = parse_lock(str(p))
    assert lock["lodash"]["version"] == "4.17.21"
    assert "cyc-b" in lock["cyc-a"]["deps"]
    assert lock["express"]["paths"] == 1


def test_tree_from_explicit_roots(tmp_path):
    res = analyse(_project(tmp_path), roots=["express", "lodash", "ghosted"])
    assert res["status"] == "measured"
    assert any(l.startswith("express") for l in res["lines"])
    assert any("(dup)" in l for l in res["lines"])           # lodash printed under express, again as root
    assert any("(missing)" in l and "phantom" in l for l in res["lines"])   # ghosted -> unresolved


def test_cycle_marked_and_stops(tmp_path):
    res = analyse(_project(tmp_path), roots=["cyc-a"])
    cycle_lines = [l for l in res["lines"] if "[cycle]" in l]
    assert len(cycle_lines) == 1                             # re-entry marked, descent stopped
    assert "cyc-b" in cycle_lines[0] or "cyc-a" in cycle_lines[0]


def test_missing_marked(tmp_path):
    res = analyse(_project(tmp_path), roots=["ghosted"])
    assert any("(missing)" in l and "phantom" in l for l in res["lines"])


def test_absent_unmeasured(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "package-lock.json").write_text("{bad", encoding="utf-8")
    assert analyse(str(tmp_path / "bad"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "순환은 오류가 아니라" in md and "```" in md
    assert json.load(open(arts[1], encoding="utf-8"))["nodes"] == 5   # the '' root entry is not a node


def test_cli_lock_tree(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["lock-tree", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "lock_tree.json")
