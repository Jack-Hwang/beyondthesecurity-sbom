"""Round 5: entry-point reachability under the reach grade (AC-1448) and the last feasible
pattern recognizers - iterator, prototype, chain of responsibility (AC-1449).
AC: BSA-AC-1448, BSA-AC-1449.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.entry_reach import analyze, apply_grades
from bts_sbom_app.priority import rank
from bts_sbom_app.sblo.patterns import detect_path

# ---- entry reach -----------------------------------------------------------------

TREE = {
    "app.py": '''
import vendorlib

def handle_request():
    return vendorlib.process(1)

handle_request()
''',
    "island.py": '''
import vendorlib

def deep_helper():
    return vendorlib.process(2)
''',
    "other.py": '''
def unrelated():
    return 0
''',
}


def _tree(tmp_path):
    for name, src in TREE.items():
        (tmp_path / name).write_text(src, encoding="utf-8")
    return str(tmp_path)


def test_entry_grade_splits_reachable_from_island(tmp_path):
    res = analyze(_tree(tmp_path), ["vendorlib"])
    assert res["grades"]["vendorlib"] == "entry-reachable"        # app.py's usage has a root path
    assert res["roots"] >= 1 and res["functions"] >= 3


def test_unmapped_when_component_absent(tmp_path):
    res = analyze(_tree(tmp_path), ["never-imported"])
    assert res["grades"]["never-imported"] == "unmapped"


def test_priority_entry_bonus_reorders(tmp_path):
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo",
           "components": [{"name": "vendorlib", "version": "1.0", "ecosystem": "pypi",
                           "license": "MIT", "purl": "pkg:pypi/vendorlib@1.0"}],
           "vulns": [{"id": "CVE-1", "package": "vendorlib", "ecosystem": "pypi", "severity": "MEDIUM",
                      "purl": "pkg:pypi/vendorlib@1.0"}]}
    res = rank(rec, entry={"grades": {"vendorlib": "entry-reachable"}})
    assert res["rows"][0]["entry_grade"] == "entry-reachable"
    base = rank(rec)["rows"][0]["priority_score"]
    assert res["rows"][0]["priority_score"] == base + 18
    md = res and None
    from bts_sbom_app.priority import render_md
    assert "entry-reachable" in render_md(res)


def test_cli_priority_with_root(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo",
           "components": [{"name": "vendorlib", "version": "1.0", "ecosystem": "pypi", "license": "MIT"}],
           "vulns": [{"id": "CVE-1", "package": "vendorlib", "ecosystem": "pypi", "severity": "LOW"}]}
    (runs / "Demo.json").write_text(json.dumps(rec), encoding="utf-8")
    rc = main(["priority", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--root", _tree(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "priority.md")


# ---- last feasible pattern recognizers --------------------------------------------

FIXTURE = {
    "iter.py": '''
class Bag:
    def __init__(self):
        self.items = []
    def __iter__(self):
        return self
    def __next__(self):
        if not self.items:
            raise StopIteration
        return self.items.pop()
''',
    "proto.py": '''
class Doc:
    def clone(self):
        import copy
        return copy.deepcopy(self)
''',
    "chain.py": '''
class Handler:
    def set_next(self, h):
        self.next_handler = h
    def handle(self, req):
        if self.next_handler:
            return self.next_handler.handle(req)
        return None
''',
    "plain.py": '''
class Utils:
    def add(self, a, b):
        return a + b
''',
}


def _detect(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    for name, src in FIXTURE.items():
        (root / name).write_text(src, encoding="utf-8")
    return detect_path(str(root), str(tmp_path / "db.sqlite"))


def test_iterator_needs_iter_self_and_next(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["iterator"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Bag")


def test_prototype_needs_self_replication(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["prototype"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Doc")


def test_chain_needs_setter_receiver_and_forward(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["chain_of_responsibility"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Handler")


def test_plain_yields_no_round5_claim(tmp_path):
    res = _detect(tmp_path)
    for p, cands in res["patterns"].items():
        assert not any(c["class"].endswith("Utils") for c in cands)
