"""Round 48: the module clustering report (windshock's sec-cluster over the sblo graph
store's real import data, clean-room) - union-find import connectivity, per-cluster counts,
stated-heuristic review hints.
AC: BSA-AC-1563.
"""
from __future__ import annotations

import os

from bts_sbom_app.cluster_report import _clusters, _hint, cluster, write_report
from bts_sbom_app.sblo.db import scan


def _make_db(tmp_path):
    root = tmp_path / "src"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (root / "app.py").write_text(
        "import helper\nfrom pkg import thing\n\ndef main():\n    return helper.process(1)\n",
        encoding="utf-8")
    (root / "helper.py").write_text("def process(x):\n    return x * 2\n", encoding="utf-8")
    (root / "pkg" / "thing.py").write_text("import helper\n\ndef thing():\n    return helper.process(7)\n", encoding="utf-8")
    (root / "lonely.py").write_text("VALUE = 1\n", encoding="utf-8")
    db_path = str(tmp_path / "graph.db")
    scan(str(root), db_path)
    return db_path


def test_union_find_groups_connected():
    clusters = _clusters(
        [{"name": n} for n in ("a", "b", "c", "d")],
        [("a", "b"), ("b", "c")])
    by_size = sorted(clusters, key=lambda c: -c["module_count"])
    assert by_size[0]["members"] == ["a", "b", "c"] and by_size[0]["internal_edges"] == 2
    assert by_size[1]["members"] == ["d"] and by_size[1]["internal_edges"] == 0


def test_hint_heuristics():
    assert "architecture" in _hint({"module_count": 10, "external_edges": 0})
    assert "architecture" in _hint({"module_count": 2, "external_edges": 7})
    assert "spot check" in _hint({"module_count": 1, "external_edges": 0})
    assert "standard" in _hint({"module_count": 3, "external_edges": 2})


def test_cluster_on_real_sblo_store(tmp_path):
    res = cluster(_make_db(tmp_path))
    assert res["status"] == "measured"
    assert res["module_count"] >= 5 and res["import_edges"] >= 2
    # app, helper, pkg/thing share import connectivity; lonely is isolated
    assert res["isolated_singletons"] >= 1 and res["multi_module_clusters"] >= 1
    assert all("hint" in c for c in res["clusters"])


def test_not_present_honest(tmp_path):
    res = cluster(str(tmp_path / "nope.db"))
    assert res["status"] == "not_present"
    md = write_report(res, str(tmp_path / "out"))
    assert "측정 불가" in open(md[0], encoding="utf-8").read()


def test_report_written(tmp_path):
    res = cluster(_make_db(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "검토자가 판단한다" in md and "클러스터" in md
    assert res["cluster_count"] >= 2


def test_cli_cluster_report(tmp_path):
    from bts_sbom_app.cli import main
    db = _make_db(tmp_path)
    rc = main(["cluster-report", "--db", db, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "cluster_report.json")
