"""Round 64: Pubspec manifest vs lockfile drift (the Dart/Flutter extension, clean-room) -
indent YAML subset parsing of both sides, the lock-drift family classes, sdk/path specials
as unknown_req.
AC: BSA-AC-1582.
"""
from __future__ import annotations

import os

from bts_sbom_app.pubspec_lock_drift import (analyse, parse_pubspec, parse_pubspec_lock,
                                             write_report)

PUBSPEC = """name: myapp
environment:
  sdk: ">=3.0.0 <4.0.0"

dependencies:
  provider: ^6.0.0
  flutter:
    sdk: flutter
  local_pkg:
    path: ../local

dev_dependencies:
  test: ^1.24.0
"""

PUBSPEC_LOCK = """packages:
  provider:
    dependency: "direct main"
    description:
      name: provider
      sha256: abc123
      url: "https://pub.dev"
    source: hosted
    version: "6.1.0"
  test:
    dependency: "direct dev"
    description:
      name: test
      sha256: def456
    source: hosted
    version: "1.24.5"
  flutter:
    dependency: "direct main"
    source: sdk
    version: "0.0.0"
  orphan:
    dependency: transitive
    description:
      name: orphan
    source: hosted
    version: "2.0.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
"""


def _project(tmp_path, yaml=PUBSPEC, lock=PUBSPEC_LOCK):
    (tmp_path / "pubspec.yaml").write_text(yaml, encoding="utf-8")
    (tmp_path / "pubspec.lock").write_text(lock, encoding="utf-8")
    return str(tmp_path)


def test_parse_yaml_sections(tmp_path):
    p = tmp_path / "pubspec.yaml"
    p.write_text(PUBSPEC, encoding="utf-8")
    deps = parse_pubspec(str(p))
    assert deps["provider"] == "^6.0.0"
    assert deps["flutter"] == "__special__"              # sdk: flutter
    assert deps["local_pkg"] == "__special__"            # path
    assert deps["test"] == "^1.24.0"


def test_parse_lock_versions(tmp_path):
    p = tmp_path / "pubspec.lock"
    p.write_text(PUBSPEC_LOCK, encoding="utf-8")
    lock = parse_pubspec_lock(str(p))
    assert lock["provider"] == "6.1.0" and lock["orphan"] == "2.0.0"
    assert "sdks" not in lock                            # non-packages section skipped


def test_class_matrix(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"] == {"matched": 2, "drifted": 0, "manifest_only": 0,
                             "lock_only": 1, "unknown_req": 2}
    # provider ^6.0.0 matched 6.1.0; test ^1.24.0 matched 1.24.5; flutter unknown_req;
    # local_pkg manifest_only (not in lock); orphan lock_only


def test_absent_unmeasured_broken(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "yonly").mkdir()
    (tmp_path / "yonly" / "pubspec.yaml").write_text(PUBSPEC, encoding="utf-8")
    assert analyse(str(tmp_path / "yonly"))["status"] == "unmeasured"
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "pubspec.lock").write_text("", encoding="utf-8")
    assert analyse(str(tmp_path / "broken"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "수동 명령" in md and "unknown_req" in md
    assert res["status"] == "measured"


def test_cli_pubspec_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["pubspec-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "pubspec_lock_drift.json")
