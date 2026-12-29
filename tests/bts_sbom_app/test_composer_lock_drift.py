"""Round 37: Composer manifest vs lockfile drift (the PHP extension completing the
lock-drift family, clean-room) - v-prefix stripping, platform requirements separated,
shared semver subset, unmeasured when a side is missing.
AC: BSA-AC-1552.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.composer_lock_drift import (analyse, parse_composer_json,
                                              parse_composer_lock, write_report)

COMPOSER_JSON = {
    "require": {
        "php": ">=8.1",
        "ext-json": "*",
        "vendor/core": "^2.0",
        "vendor/helpers": "~1.2",
        "vendor/missing": "^3.0",
    },
    "require-dev": {"phpunit/phpunit": "^10.0"},
}

COMPOSER_LOCK = {
    "packages": [
        {"name": "vendor/core", "version": "v2.1.0"},
        {"name": "vendor/helpers", "version": "v1.5.2"},
        {"name": "vendor/orphan", "version": "v0.9.0"},
    ],
    "packages-dev": [
        {"name": "phpunit/phpunit", "version": "v10.2.0"},
    ],
}


def _project(tmp_path, json_data=COMPOSER_JSON, lock_data=COMPOSER_LOCK):
    (tmp_path / "composer.json").write_text(json.dumps(json_data), encoding="utf-8")
    (tmp_path / "composer.lock").write_text(json.dumps(lock_data), encoding="utf-8")
    return str(tmp_path)


def test_parse_json_platforms_included(tmp_path):
    p = tmp_path / "composer.json"
    p.write_text(json.dumps(COMPOSER_JSON), encoding="utf-8")
    deps = parse_composer_json(str(p))
    assert deps["php"] == ">=8.1" and deps["phpunit/phpunit"] == "^10.0"
    assert len(deps) == 6


def test_parse_lock_strips_v_prefix(tmp_path):
    p = tmp_path / "composer.lock"
    p.write_text(json.dumps(COMPOSER_LOCK), encoding="utf-8")
    lock = parse_composer_lock(str(p))
    assert lock["vendor/core"] == "2.1.0" and lock["phpunit/phpunit"] == "10.2.0"


def test_class_matrix_with_platform(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"] == {"matched": 3, "drifted": 0, "manifest_only": 1,
                             "lock_only": 1, "platform_req": 2}
    # vendor/core ^2.0 ↔ 2.1.0 matched; vendor/helpers ~1.2 ↔ 1.5.2 matched;
    # phpunit ^10.0 ↔ 10.2.0 matched; vendor/missing manifest_only; vendor/orphan lock_only
    assert res["drift_total"] == 2


def test_drifted_named(tmp_path):
    lock = json.loads(json.dumps(COMPOSER_LOCK))
    for pkg in lock["packages"]:
        if pkg["name"] == "vendor/helpers":
            pkg["version"] = "v2.0.0"                             # ~1.2 vs 2.0.0 -> drifted
    res = analyse(_project(tmp_path, lock_data=lock))
    assert res["counts"]["drifted"] == 1
    drifted = next(r for r in res["rows"] if r["cls"] == "drifted")
    assert drifted["name"] == "vendor/helpers" and drifted["locked"] == "2.0.0"


def test_absent_unmeasured_and_broken(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "jonly").mkdir()
    (tmp_path / "jonly" / "composer.json").write_text(json.dumps(COMPOSER_JSON), encoding="utf-8")
    res = analyse(str(tmp_path / "jonly"))
    assert res["status"] == "unmeasured" and "composer.lock" in res["reason"]
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "composer.json").write_text("{bad", encoding="utf-8")
    (tmp_path / "broken" / "composer.lock").write_text("{bad", encoding="utf-8")
    assert analyse(str(tmp_path / "broken"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "platform_req" in md and "수동 명령" in md and "v 접두사" in md
    assert json.load(open(arts[1], encoding="utf-8"))["drift_total"] == 2


def test_cli_composer_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["composer-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "composer_lock_drift.json")
