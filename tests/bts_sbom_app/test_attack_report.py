"""The S4 supply-chain attack detection report (AC-1435): offline detector candidates,
clone groups from a measured tree, the not-measured honesty, and the integrity checklist.
AC: BSA-AC-1435.
"""
from __future__ import annotations

import os

from bts_sbom_app.attack_report import attack_report

CLONE_SNIPPET = "def shared_helper(a, b):\n    total = a + b\n    if total > 10:\n        return total * 2\n    return total - 1\n"


def _tree(tmp_path):
    src = tmp_path / "src"
    (src / "pkg_a").mkdir(parents=True)
    (src / "pkg_b").mkdir(parents=True)
    body = CLONE_SNIPPET * 2                                           # >= 5 normalized lines
    (src / "pkg_a" / "mod1.py").write_text(body + "\n", encoding="utf-8")
    (src / "pkg_b" / "mod2.py").write_text("# a comment\n\n" + body, encoding="utf-8")
    return str(src)


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [
                {"name": "reqests", "version": "2.0.0", "ecosystem": "pypi",
                 "purl": "pkg:pypi/reqests@2.0.0", "license": "MIT"},
                {"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
                 "purl": "pkg:pypi/requests@2.31.0", "license": "Apache-2.0"},
            ],
            "vulns": [{"id": "CVE-2024-35195", "package": "requests", "ecosystem": "pypi",
                       "severity": "MEDIUM", "fixed_version": "2.32.0"},
                      {"id": "CVE-2023-32681", "package": "requests", "ecosystem": "pypi", "severity": "HIGH"}]}


def test_typosquat_fixture_is_detected(tmp_path):
    res = attack_report(_rec(), root=None)
    assert res["typosquat"] >= 1                                       # 'reqests' vs popular 'requests'
    assert "reqests" in " ".join(f["name"] for f in res["data"]["findings"])


def test_clone_section_measured_from_the_tree(tmp_path):
    root = _tree(tmp_path)
    res = attack_report(_rec(), root=root)
    assert res["clone_groups"] is not None and res["clone_groups"] >= 1
    assert "복제 코드" in res["report"] and "[O]" in res["report"]


def test_no_root_means_not_measured_never_zero(tmp_path):
    res = attack_report(_rec(), root=None)
    assert res["clone_groups"] is None
    assert "측정하지 않았다" in res["report"] and "0건이 아니라 미측정" in res["report"]


def test_integrity_checklist_is_measured(tmp_path):
    res = attack_report(_rec(), root=None)
    assert "purl" in res["report"] and "2/2" in res["report"]          # measured coverage from the record
    assert "의심" in res["report"]                                     # the candidates carry the suspect grade


def test_report_written_with_artifacts(tmp_path):
    out = tmp_path / "out"
    res = attack_report(_rec(), root=_tree(tmp_path), out_dir=str(out))
    assert os.path.isfile(out / "attack_report.md") and os.path.isfile(out / "attack_report.json")
    assert os.path.basename(res["artifacts"][0]) == "attack_report.md"


def test_cli_attack_report(tmp_path):
    from bts_sbom_app.cli import main
    import json
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["attack-report", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--root", _tree(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "attack_report.md")
