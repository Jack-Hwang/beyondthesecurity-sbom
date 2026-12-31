"""Round 65: Conan manifest vs lockfile drift (the C/C++ package manager extension, clean-room)
- conanfile.txt [requires] and conanfile.py requires regex vs conan.lock requires list,
name/version normalisation stripping channel and revision, the lock-drift family classes.
AC: BSA-AC-1583.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.conan_lock_drift import (analyse, normalise_ref, parse_conanfile_py,
                                           parse_conanfile_txt, parse_conan_lock,
                                           write_report)

CONANFILE_TXT = """[requires]
zlib/1.2.11
openssl/1.1.1k@acme/stable
missing/2.0.0

[generators]
cmake
"""

CONANFILE_PY = '''from conans import ConanFile

class App(ConanFile):
    requires = "fmt/9.1.0"
    requires = "boost/1.82.0"
'''

CONAN_LOCK = {
    "version": "0.5",
    "requires": [
        "zlib/1.2.11",
        "openssl/1.1.1k#acme/stable#r2",
        "fmt/9.1.0",
        "extra/3.0.0",
    ],
}


def _txt(tmp_path, content=CONANFILE_TXT):
    (tmp_path / "conanfile.txt").write_text(content, encoding="utf-8")
    return str(tmp_path)


def _project(tmp_path, content=CONANFILE_TXT, lock=CONAN_LOCK):
    (tmp_path / "conanfile.txt").write_text(content, encoding="utf-8")
    (tmp_path / "conan.lock").write_text(json.dumps(lock), encoding="utf-8")
    return str(tmp_path)


def test_normalise_strips_channel_and_revision():
    assert normalise_ref("zlib/1.2.11") == ("zlib", "1.2.11")
    assert normalise_ref("openssl/1.1.1k@acme/stable") == ("openssl", "1.1.1k")
    assert normalise_ref("fmt/9.1.0#r2") == ("fmt", "9.1.0")
    assert normalise_ref("noversion") == ("noversion", "")


def test_parse_txt_sections(tmp_path):
    p = tmp_path / "conanfile.txt"
    p.write_text(CONANFILE_TXT, encoding="utf-8")
    refs = parse_conanfile_txt(str(p))
    assert refs == ["zlib/1.2.11", "openssl/1.1.1k@acme/stable", "missing/2.0.0"]


def test_parse_py_requires(tmp_path):
    p = tmp_path / "conanfile.py"
    p.write_text(CONANFILE_PY, encoding="utf-8")
    assert parse_conanfile_py(str(p)) == ["fmt/9.1.0", "boost/1.82.0"]


def test_parse_lock(tmp_path):
    p = tmp_path / "conan.lock"
    p.write_text(json.dumps(CONAN_LOCK), encoding="utf-8")
    refs = parse_conan_lock(str(p))
    assert len(refs) == 4 and refs[1] == "openssl/1.1.1k#acme/stable#r2"


def test_class_matrix(tmp_path):
    res = analyse(_project(tmp_path))
    # zlib matched; openssl matched (channel+revision normalised away);
    # missing manifest_only; fmt + extra lock_only (fmt only lives in the lock)
    assert res["counts"] == {"matched": 2, "drifted": 0, "manifest_only": 1,
                             "lock_only": 2, "unparsed": 0}


def test_drifted_named(tmp_path):
    lock = json.loads(json.dumps(CONAN_LOCK))
    for i, r in enumerate(lock["requires"]):
        if r.startswith("zlib/"):
            lock["requires"][i] = "zlib/1.3.0"
    res = analyse(_project(tmp_path, lock=lock))
    drifted = next(r for r in res["rows"] if r["cls"] == "drifted")
    assert drifted["ref"].startswith("zlib/1.2.11") and drifted["locked"] == "1.3.0"


def test_absent_unmeasured(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "lonly").mkdir()
    (tmp_path / "lonly" / "conan.lock").write_text(json.dumps(CONAN_LOCK), encoding="utf-8")
    assert analyse(str(tmp_path / "lonly"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "수동 명령" in md and "정규화" in md
    assert res["status"] == "measured"


def test_cli_conan_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["conan-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "conan_lock_drift.json")


import json  # noqa: E402
