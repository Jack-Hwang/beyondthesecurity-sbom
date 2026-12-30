"""Round 44: the polyglot drift summary (real repositories are polyglot, clean-room) - all
six lock-drift lanes consumed unchanged into one table, absent ecosystems named, no new
verdicts.
AC: BSA-AC-1559.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.drift_summary import summarise, write_report

COMPOSER = {"require": {"vendor/core": "^2.0"}}
COMPOSER_LOCK = {"packages": [{"name": "vendor/core", "version": "v2.1.0"}]}


def test_polyglot_tree_tabulated(tmp_path):
    # npm matched, pip unpinned, cargo absent, composer drifted, others absent
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"lodash": "^4.17.0"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"packages": {"node_modules/lodash": {"version": "4.17.21"}}}), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (tmp_path / "composer.json").write_text(json.dumps(COMPOSER), encoding="utf-8")
    (tmp_path / "composer.lock").write_text(json.dumps(
        {"packages": [{"name": "vendor/core", "version": "v9.9.9"}]}), encoding="utf-8")
    res = summarise(str(tmp_path))
    by_eco = {e["ecosystem"]: e for e in res["ecosystems"]}
    assert by_eco["npm"]["status"] == "measured" and by_eco["npm"]["matched"] == 1
    assert by_eco["pip"]["status"] == "measured" and by_eco["pip"]["other"] == 1   # 1 unpinned
    assert by_eco["composer"]["status"] == "measured" and by_eco["composer"]["drifted"] == 1
    assert by_eco["cargo"]["status"] == "absent"                    # named, not skipped
    assert by_eco["maven"]["status"] == "absent"
    assert res["drift_total"] == 2                                  # pip unpinned 1 + composer drifted 1


def test_counts_absent_named_everywhere(tmp_path):
    (tmp_path / "empty").mkdir()
    res = summarise(str(tmp_path / "empty"))
    assert res["measured_count"] == 0
    assert all(e["status"] == "absent" for e in res["ecosystems"])
    assert len(res["ecosystems"]) >= 8                              # all lanes named


def test_graceful_with_yarn_only(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"a": "^1.0.0"}}), encoding="utf-8")
    (tmp_path / "yarn.lock").write_text('"a@^1.0.0":\n  version "1.0.5"\n', encoding="utf-8")
    res = summarise(str(tmp_path))
    by_eco = {e["ecosystem"]: e for e in res["ecosystems"]}
    assert by_eco["yarn"]["status"] == "measured" and by_eco["yarn"]["matched"] == 1
    assert by_eco["npm"]["status"] == "unmeasured"                  # package-lock missing, named
    assert "yarn.lock" in by_eco["npm"]["reason"] or "package-lock" in by_eco["npm"]["reason"]


def test_report_written(tmp_path):
    res = summarise(str(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "폴리글랏" in md and "새 판정이 없다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["drift_total"] == 0


def test_cli_drift_summary(tmp_path):
    from bts_sbom_app.cli import main
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"a": "^1.0.0"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"packages": {"node_modules/a": {"version": "1.0.5"}}}), encoding="utf-8")
    rc = main(["drift-summary", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "drift_summary.json")
