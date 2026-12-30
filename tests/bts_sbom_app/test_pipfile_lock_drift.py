"""Round 51: Pipfile manifest vs lockfile drift (the Python-family extension, clean-room) -
tomllib Pipfile vs JSON Pipfile.lock with == prefix stripping, the lock-drift family classes,
file/path requirements as unknown_req.
AC: BSA-AC-1566.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.pipfile_lock_drift import (analyse, parse_pipfile, parse_pipfile_lock,
                                             write_report)

PIPFILE = """[packages]
requests = ">=2.28"
flask = {version = "==2.3.0"}
local-tool = {path = "./tools"}

[dev-packages]
pytest = "*"
"""

PIPFILE_LOCK = {
    "default": {
        "requests": {"version": "==2.31.0", "hashes": ["sha256:x"]},
        "flask": {"version": "==3.0.0", "hashes": ["sha256:y"]},
        "orphan": {"version": "==1.0.0", "hashes": ["sha256:z"]},
    },
    "develop": {
        "pytest": {"version": "==7.4.0", "hashes": ["sha256:w"]},
    },
}


def _project(tmp_path, toml=PIPFILE, lock=PIPFILE_LOCK):
    (tmp_path / "Pipfile").write_text(toml, encoding="utf-8")
    (tmp_path / "Pipfile.lock").write_text(json.dumps(lock), encoding="utf-8")
    return str(tmp_path)


def test_parse_pipfile_shapes(tmp_path):
    p = tmp_path / "Pipfile"
    p.write_text(PIPFILE, encoding="utf-8")
    deps = parse_pipfile(str(p))
    assert deps["requests"] == ">=2.28" and deps["flask"] == "2.3.0"   # == prefix stripped
    assert deps["local-tool"] is None                       # path requirement -> unknown_req
    assert deps["pytest"] == "*"


def test_parse_lock_strips_eq(tmp_path):
    p = tmp_path / "Pipfile.lock"
    p.write_text(json.dumps(PIPFILE_LOCK), encoding="utf-8")
    lock = parse_pipfile_lock(str(p))
    assert lock["requests"] == "2.31.0" and lock["orphan"] == "1.0.0"


def test_class_matrix(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"] == {"matched": 2, "drifted": 1, "manifest_only": 0,
                             "lock_only": 1, "unknown_req": 1}
    # requests >=2.28 matched 2.31.0; pytest * matched 7.4.0; flask ==2.3.0 drifted 3.0.0;
    # local-tool unknown_req (path); orphan lock_only
    drifted = next(r for r in res["rows"] if r["cls"] == "drifted")
    assert drifted["name"] == "flask" and drifted["locked"] == "3.0.0"


def test_absent_unmeasured_broken(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "tonly").mkdir()
    (tmp_path / "tonly" / "Pipfile").write_text(PIPFILE, encoding="utf-8")
    assert analyse(str(tmp_path / "tonly"))["status"] == "unmeasured"
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "Pipfile").write_text("[packages\nbroken", encoding="utf-8")
    (tmp_path / "broken" / "Pipfile.lock").write_text("{bad", encoding="utf-8")
    assert analyse(str(tmp_path / "broken"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "== 접두" in md and "수동 명령" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["drifted"] == 1


def test_cli_pipfile_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["pipfile-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "pipfile_lock_drift.json")
