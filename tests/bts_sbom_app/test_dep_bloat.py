"""Round 69: the dependency bloat scoring (per-direct-dependency supply-chain-surface
aggregation, clean-room) - transitive closure per direct dependency, unique-to-one packages,
shared counted once per direct, removal semantics stated.
AC: BSA-AC-1587.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.dep_bloat import analyse, parse_lock, write_report

LOCK = {
    "packages": {
        "": {"name": "app", "dependencies": {"express": "^4.0", "lodash": "^4.0"}},
        "node_modules/express": {"version": "4.18.2", "dependencies": {"lodash": "^4.0", "express-only": "^1.0"}},
        "node_modules/lodash": {"version": "4.17.21"},
        "node_modules/express-only": {"version": "1.0.0", "dependencies": {}},
        "node_modules/lodash-only": {"version": "1.0.0"},
    }
}


def _project(tmp_path, lock=LOCK):
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return str(tmp_path)


def test_parse_lock(tmp_path):
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps(LOCK), encoding="utf-8")
    lock = parse_lock(str(p))
    assert lock["express"]["deps"] == ["lodash", "express-only"]
    assert lock["__direct__"]["deps"] == ["express", "lodash"]


def test_closure_sizes(tmp_path):
    res = analyse(_project(tmp_path))
    by_name = {e["name"]: e for e in res["per_direct"]}
    # express closure: express-only + lodash = 2
    assert by_name["express"]["closure_size"] == 2
    # lodash closure: {} (lodash-only unreachable) = 0
    assert by_name["lodash"]["closure_size"] == 0


def test_unique_semantics(tmp_path):
    res = analyse(_project(tmp_path))
    by_name = {e["name"]: e for e in res["per_direct"]}
    # express-only only reachable through express → unique
    assert by_name["express"]["unique_count"] == 1
    # lodash: no unique transitives (lodash-only unreachable)
    assert by_name["lodash"]["unique_count"] == 0
    assert res["unique_only_count"] >= 1                     # express-only is unique


def test_shared_package_counted_once_for_removal(tmp_path):
    res = analyse(_project(tmp_path))
    # lodash is reachable through both express (transitive) and lodash (direct)
    # removing lodash removes lodash-only (unique to lodash) but NOT lodash itself (shared)
    # so the unique_only set must NOT contain "lodash" (shared)
    assert "lodash" not in res["unique_only"]


def test_absent_unmeasured(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "package-lock.json").write_text("{bad", encoding="utf-8")
    assert analyse(str(tmp_path / "bad"))["status"] == "unmeasured"


def test_no_direct_deps(tmp_path):
    lock = {"packages": {"": {"name": "app"}, "node_modules/a": {"version": "1.0.0"}}}
    res = analyse(_project(tmp_path, lock=lock))
    assert res["status"] == "measured" and res["root_deps"] == []
    assert res["note"] is not None


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "고유(제거 시 사라짐)" in md and "공유" in md
    assert json.load(open(arts[1], encoding="utf-8"))["total_packages"] >= 0


def json_load(p):
    return json.load(open(p, encoding="utf-8"))


def test_cli_dep_bloat(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["dep-bloat", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "dep_bloat.json")
