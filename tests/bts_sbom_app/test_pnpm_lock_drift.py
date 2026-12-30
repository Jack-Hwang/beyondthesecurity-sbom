"""Round 42: pnpm lockfile self-consistency drift (completing the npm lock family,
clean-room) - specifier vs version measured inside pnpm-lock.yaml itself by indentation
rules, unparsed lines counted as data.
AC: BSA-AC-1557.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.pnpm_lock_drift import analyse, parse_pnpm_lock, write_report

LOCK = """lockfileVersion: '6.0'

dependencies:
  lodash:
    specifier: ^4.17.0
    version: 4.17.21
  express:
    specifier: ^4.18.0
    version: 3.21.2
  '@scope/internal':
    specifier: workspace:*
    version: link:../internal

devDependencies:
  jest:
    specifier: ^29.0.0
    version: 29.7.0
"""


def _project(tmp_path, content=LOCK):
    (tmp_path / "pnpm-lock.yaml").write_text(content, encoding="utf-8")
    return str(tmp_path)


def test_parse_sections_names_keys(tmp_path):
    p = tmp_path / "pnpm-lock.yaml"
    p.write_text(LOCK, encoding="utf-8")
    lock = parse_pnpm_lock(str(p))
    assert lock["lodash"] == {"specifier": "^4.17.0", "version": "4.17.21"}
    assert lock["jest"]["version"] == "29.7.0"
    assert "__unparsed__" not in lock                       # clean layout parses fully


def test_self_drift_detected(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"]["matched"] == 2                    # lodash, jest
    assert res["counts"]["drifted"] == 1                    # express ^4.18 vs 3.21.2
    assert res["counts"]["unknown_req"] == 1                # workspace:*
    drifted = next(r for r in res["rows"] if r["cls"] == "drifted")
    assert drifted["name"] == "express" and drifted["version"] == "3.21.2"


def test_unparsed_lines_counted(tmp_path):
    messy = LOCK.replace("lockfileVersion: '6.0'\n\n",
                         "lockfileVersion: '6.0'\nsomeLegacyBlock:\n  weird\n\n")
    res = analyse(_project(tmp_path, messy))
    assert res["unparsed_lines"] >= 1                       # counted as data, not guessed


def test_absent_and_empty(tmp_path):
    assert analyse(str(tmp_path))["status"] == "absent"
    (tmp_path / "empty").mkdir()
    (tmp_path / "empty" / "pnpm-lock.yaml").write_text("", encoding="utf-8")
    assert analyse(str(tmp_path / "empty"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "자기일치" in md and "수동 명령" in md
    assert json_load_counts(arts[1])["drifted"] == 1


def json_load_counts(p):
    import json
    return json.load(open(p, encoding="utf-8"))["counts"]


def test_cli_pnpm_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["pnpm-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "pnpm_lock_drift.json")
