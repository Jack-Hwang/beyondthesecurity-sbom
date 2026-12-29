"""Round 13 (AC-1522): the FOSSA-style pairwise licence compatibility matrix - rule-table
verdicts against the project licence for the distribution, unknown licences never guessed,
sources carried, not legal advice.
AC: BSA-AC-1522.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.license_matrix import matrix, render_md, write_report


def _rec(project="Apache-2.0"):
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "license": {"project_license": project},
            "components": [
                {"name": "mit-lib", "version": "1.0", "ecosystem": "pypi", "license": "MIT"},
                {"name": "gpl2-lib", "version": "2.0", "ecosystem": "pypi", "license": "GPL-2.0-only"},
                {"name": "apache-lib", "version": "3.0", "ecosystem": "pypi", "license": "Apache-2.0"},
                {"name": "mystery", "version": "0.1", "ecosystem": "pypi", "license": "Custom-Proprietary-9"},
            ]}


def test_permissive_into_permissive_is_ok():
    res = matrix(_rec(), "binary")
    by_name = {r["component"]: r for r in res["rows"]}
    assert by_name["mit-lib"]["verdict"] == "OK"


def test_gpl2_only_into_apache_project_is_conflict():
    res = matrix(_rec(), "binary")
    by_name = {r["component"]: r for r in res["rows"]}
    assert by_name["gpl2-lib"]["verdict"] == "CONFLICT"


def test_unknown_licence_is_never_guessed():
    res = matrix(_rec(), "binary")
    by_name = {r["component"]: r for r in res["rows"]}
    assert by_name["mystery"]["verdict"] == "UNKNOWN"


def test_saas_distribution_adds_network_duty_handling():
    rec = _rec("AGPL-3.0-only")
    rec["components"].append({"name": "agpl-lib", "version": "1", "ecosystem": "pypi",
                              "license": "AGPL-3.0-only"})
    res = matrix(rec, "saas")
    agpl = next(r for r in res["rows"] if r["licence"] == "AGPL-3.0-only" and r["component"] == "agpl-lib")
    assert agpl["verdict"] == "OK"


def test_pairwise_matrix_covers_distinct_licences():
    res = matrix(_rec(), "binary")
    assert len(res["pairs"]) >= 4                                        # ordered distinct pairs
    assert res["rule_sources"].startswith("FSF")


def test_gpl3_project_accepts_apache_part():
    res = matrix(_rec("GPL-3.0-only"), "binary")
    apache = next(r for r in res["rows"] if r["licence"] == "Apache-2.0")
    assert apache["verdict"] == "OK"


def test_report_and_counts(tmp_path):
    res = matrix(_rec(), "binary")
    arts = write_report(res, str(tmp_path / "out"))
    assert os.path.isfile(arts[0]) and os.path.isfile(arts[1])
    md = render_md(res)
    assert "법적 조언" in md and "규칙 출처" in md
    data = json.load(open(tmp_path / "out" / "license_matrix.json", encoding="utf-8"))
    assert data["counts"]["CONFLICT"] >= 1


def test_cli_license_matrix(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["license-matrix", "--project", "Demo", "--evidence", str(runs),
               "--distribution", "binary", "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "license_matrix.md")
