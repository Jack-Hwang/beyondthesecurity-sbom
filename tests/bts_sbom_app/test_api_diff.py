"""Round 16 (AC-1529): the API breaking change detector - two source trees compared via
stdlib ast, breaking changes classified as major, additive as minor, no change as patch.
AC: BSA-AC-1529.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.api_diff import diff, render_md, write_report


def _tree(tmp_path, name, files):
    root = tmp_path / name
    root.mkdir()
    for fn, src in files.items():
        p = root / fn
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    return str(root)


OLD = {"lib.py": '''
def public_fn(a, b):
    return a + b

def another_fn(x):
    return x

class PublicClass:
    def method(self):
        return 1
'''}

NEW_BREAKING = {"lib.py": '''
def public_fn(a):
    return a

class NewClass:
    pass
'''}

NEW_ADDITIVE = {"lib.py": '''
def public_fn(a, b):
    return a + b

def another_fn(x):
    return x

class PublicClass:
    def method(self):
        return 1

def new_fn(z):
    return z

class NewClass:
    pass
'''}


def test_removed_function_is_breaking(tmp_path):
    res = diff(_tree(tmp_path, "old", OLD), _tree(tmp_path, "new", NEW_BREAKING))
    assert res["verdict"] == "major"
    assert any("another_fn" in b["symbol"] for b in res["breaking"])
    assert any("PublicClass" in b["symbol"] for b in res["breaking"])
    assert any(b["type"] == "signature-changed" for b in res["breaking"])


def test_additive_only_is_minor(tmp_path):
    res = diff(_tree(tmp_path, "old", OLD), _tree(tmp_path, "new", NEW_ADDITIVE))
    assert res["verdict"] == "minor" and res["breaking_count"] == 0
    assert res["additive_count"] >= 1


def test_same_tree_is_patch(tmp_path):
    res = diff(_tree(tmp_path, "old", OLD), _tree(tmp_path, "old2", OLD))
    assert res["verdict"] == "patch" and res["breaking_count"] == 0


def test_private_change_is_not_breaking(tmp_path):
    old = _tree(tmp_path, "old", {"lib.py": "def _private_fn(a):\n    return a\n"})
    new = _tree(tmp_path, "new", {"lib.py": "def _private_fn(b):\n    return b\n"})
    res = diff(old, new)
    assert res["breaking_count"] == 0


def test_md_and_report(tmp_path):
    res = diff(_tree(tmp_path, "old", OLD), _tree(tmp_path, "new", NEW_BREAKING))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "MAJOR" in md and "Breaking" in md and "private" in md.lower() or "private" in md.lower()
    assert os.path.isfile(arts[1])


def test_cli_api_diff(tmp_path):
    from bts_sbom_app.cli import main
    old = _tree(tmp_path, "old", OLD)
    new = _tree(tmp_path, "new", NEW_BREAKING)
    rc = main(["api-diff", old, new, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "api_diff.json")
