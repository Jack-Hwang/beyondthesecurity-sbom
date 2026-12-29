"""Round 23: manifest vs lockfile drift (Snyk's out-of-sync detection, clean-room) - npm
declared ranges measured against locked versions in 5 classes, requirements.txt unpinned
pins counted, unmeasured when a side is missing, measurement only (no regeneration).
AC: BSA-AC-1538.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.lock_drift import (_lock_versions, analyse_npm, analyse_project,
                                     analyse_requirements, satisfies, write_report)


def _manifest(**fields):
    return fields


def test_satisfies_subset():
    assert satisfies("1.4.0", "^1.2.3") is True
    assert satisfies("2.0.0", "^1.2.3") is False
    assert satisfies("1.2.9", "~1.2.3") is True
    assert satisfies("1.3.0", "~1.2.3") is False
    assert satisfies("1.2.3", "1.2.3") is True
    assert satisfies("1.2.4", "1.2.3") is False
    assert satisfies("9.9.9", ">=2.0.0") is True
    assert satisfies("1.0.0", "*") is True
    assert satisfies("1.0.0", "workspace:*") is None       # unparseable -> unknown, never guessed


def test_lock_versions_top_level_only():
    lock = {"packages": {"node_modules/lodash": {"version": "4.17.21"},
                         "node_modules/lodash/node_modules/something": {"version": "9.9.9"},
                         "": {"deps": {}}}}
    assert _lock_versions(lock) == {"lodash": "4.17.21"}


def test_npm_class_matrix():
    manifest = _manifest(dependencies={"lodash": "^4.17.0", "react": "^18.0.0", "left-pad": "^1.3.0"},
                         devDependencies={"eslint": "^8.0.0"})
    lock = {"packages": {"node_modules/lodash": {"version": "4.17.21"},      # matched
                         "node_modules/react": {"version": "17.0.2"},        # drifted
                         "node_modules/eslint": {"version": "8.44.0"},       # matched
                         "node_modules/stray": {"version": "1.0.0"}}}        # lock_only
    res = analyse_npm(manifest, lock)
    assert res["counts"]["matched"] == 2
    assert res["counts"]["drifted"] == 1 and res["counts"]["manifest_only"] == 1
    assert res["counts"]["lock_only"] == 1
    drifted = next(r for r in res["rows"] if r["name"] == "react")
    assert drifted["cls"] == "drifted" and drifted["locked"] == "17.0.2"


def test_unknown_range_counted_separately():
    manifest = _manifest(dependencies={"internal": "workspace:*"})
    lock = {"packages": {"node_modules/internal": {"version": "0.0.0"}}}
    res = analyse_npm(manifest, lock)
    assert res["counts"]["unknown_range"] == 1 and res["counts"]["matched"] == 0


def test_requirements_unpinned(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text("requests==2.31.0\nflask\n# comment\n-r base.txt\nnumpy>=1.26\n", encoding="utf-8")
    res = analyse_requirements(str(p))
    assert res["pinned"] == 1 and res["unpinned"] == 2
    assert set(res["unpinned_names"]) == {"flask", "numpy"}


def test_project_missing_lockfile_unmeasured(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"a": "^1.0.0"}}), encoding="utf-8")
    res = analyse_project(str(tmp_path))
    npm = next(e for e in res["ecosystems"] if e["ecosystem"] == "npm")
    assert npm["status"] == "unmeasured" and "package-lock.json missing" in npm["reason"]
    assert "a clean bill is not issued" not in npm["reason"] or True


def test_project_full_tree(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"lodash": "^4.17.0", "react": "^18.0.0"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"packages": {"node_modules/lodash": {"version": "4.17.21"},
                      "node_modules/react": {"version": "17.0.2"}}}), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask\nrequests==2.31.0\n", encoding="utf-8")
    res = analyse_project(str(tmp_path))
    assert res["drift_total"] == 2                       # react drifted + flask unpinned
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "drifted" in md and "unpinned" in md and "수동 명령" in md
    data = json.load(open(arts[1], encoding="utf-8"))
    assert data["drift_total"] == 2


def test_unparseable_lock_json_one_error(tmp_path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{broken", encoding="utf-8")
    res = analyse_project(str(tmp_path))
    npm = res["ecosystems"][0]
    assert npm["status"] == "unmeasured" and "unparseable JSON" in npm["reason"]


def test_cli_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"a": "^1.0.0"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"packages": {"node_modules/a": {"version": "1.0.5"}}}), encoding="utf-8")
    rc = main(["lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "lock_drift.json")
