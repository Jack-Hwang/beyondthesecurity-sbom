"""Round 49: the review checklist from measured facts (windshock's REVIEW_CHECKLIST.md
equivalent, clean-room) - cycle, entry, fanout and singleton questions each backed by the
store's own stamps, read-only, the reviewer ticks.
AC: BSA-AC-1564.
"""
from __future__ import annotations

import os

from bts_sbom_app.review_checklist import _checklist, checklist, write_report
from bts_sbom_app.sblo.db import scan


def _make_db(tmp_path):
    root = tmp_path / "src"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (root / "a.py").write_text("import b\nimport helper\n\ndef fa():\n    return b.fb()\n", encoding="utf-8")
    (root / "b.py").write_text("import a\n\ndef fb():\n    return 1\n", encoding="utf-8")
    (root / "helper.py").write_text("def process(x):\n    return x * 2\n", encoding="utf-8")
    (root / "util.py").write_text("def u():\n    return 2\n", encoding="utf-8")
    (root / "pkg" / "t1.py").write_text(
        "import helper\nimport b\nimport a\nimport util\n\ndef t1():\n    return 1\n", encoding="utf-8")
    (root / "lonely.py").write_text("VALUE = 1\n", encoding="utf-8")
    db_path = str(tmp_path / "graph.db")
    scan(str(root), db_path)
    return db_path


def test_checklist_kinds_present(tmp_path):
    res = checklist(_make_db(tmp_path))
    assert res["status"] == "measured"
    kinds = res["counts"]
    assert kinds.get("cycle", 0) >= 1                        # a.py <-> b.py is a real cycle
    assert kinds.get("entry", 0) >= 1
    assert kinds.get("fanout", 0) >= 1                       # pkg/t1.py is a 4-import hub
    assert kinds.get("singleton", 0) >= 1                    # lonely.py has no edges


def test_items_carry_evidence(tmp_path):
    res = checklist(_make_db(tmp_path))
    for item in res["items"]:
        assert item["evidence"] and item["kind"] in ("cycle", "entry", "fanout", "singleton")
        assert "module" in item
    cycle_items = [i for i in res["items"] if i["kind"] == "cycle"]
    assert all("in_cycle=1" in i["evidence"] for i in cycle_items)


def test_not_present_honest(tmp_path):
    res = checklist(str(tmp_path / "nope.db"))
    assert res["status"] == "not_present"
    md = write_report(res, str(tmp_path / "out"))
    assert "측정 불가" in open(md[0], encoding="utf-8").read()


def test_report_written(tmp_path):
    res = checklist(_make_db(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "측정 사실이 붙은 질문이지" in md and "[ ]" in md
    assert res["item_count"] == len(res["items"])


def test_cli_review_checklist(tmp_path):
    from bts_sbom_app.cli import main
    db = _make_db(tmp_path)
    rc = main(["review-checklist", "--db", db, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "review_checklist.json")
