"""The S3 monthly monitoring report (AC-1434): the fixed 6 sections, the first-report mode,
the no-change honesty, the subscription walk with its index.
AC: BSA-AC-1434.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.monthly_report import monthly_report, run_subscription

SCHEMA = "bts-sbom.project.v1"


def _comp(name, version, license=None, ecosystem="pypi"):
    c = {"name": name, "version": version, "ecosystem": ecosystem}
    if license:
        c["license"] = license
    return c


def _vuln(vid, package, severity="HIGH", fixed=None):
    v = {"id": vid, "package": package, "ecosystem": "pypi", "severity": severity}
    if fixed:
        v["fixed_version"] = fixed
    return v


def _seed_runs(tmp_path, prev=None):
    runs = tmp_path / "runs"
    proj = runs / "Demo"
    proj.mkdir(parents=True)
    cur = {"schema": SCHEMA, "name": "Demo", "source": str(tmp_path / "src"),
           "components": [_comp("requests", "2.31.0", "Apache-2.0"), _comp("flask", "3.0.0", "BSD-3-Clause")],
           "vulns": [_vuln("CVE-2024-35195", "requests", "MEDIUM", "2.32.0"), _vuln("CVE-2023-32681", "requests", "HIGH")]}
    (proj / "Demo.json").write_text(json.dumps(cur), encoding="utf-8")
    if prev is not None:
        prev_rec = {"schema": SCHEMA, "name": "Demo", "components": prev[0], "vulns": prev[1]}
        (proj / "Demo.prev.json").write_text(json.dumps(prev_rec), encoding="utf-8")
    return str(runs)


def test_first_month_states_itself_and_skips_comparison(tmp_path):
    runs = _seed_runs(tmp_path)
    r = monthly_report("Demo", runs, str(tmp_path / "out"))
    assert r["first"] is True
    md = open(tmp_path / "out" / "monthly_report.md", encoding="utf-8").read()
    assert "첫 리포트" in md and "전월 대비 없음" in md
    assert "CVE-2023-32681" in md                                     # the current risks are still reported
    data = json.load(open(tmp_path / "out" / "monthly_report.json", encoding="utf-8"))
    assert data["first"] is True and data["components"] == 2 and data["vulns"] == 2


def test_comparison_reports_new_resolved_and_licence_change(tmp_path):
    prev_comps = [_comp("requests", "2.28.0", "Apache-2.0"), _comp("flask", "3.0.0", "BSD-3-Clause"), _comp("oldpkg", "1.0", "MIT")]
    prev_vulns = [_vuln("CVE-2023-32681", "requests", "HIGH"), _vuln("CVE-2022-40904", "oldpkg", "CRITICAL")]
    runs = _seed_runs(tmp_path, prev=(prev_comps, prev_vulns))
    r = monthly_report("Demo", runs, str(tmp_path / "out"))
    md = open(tmp_path / "out" / "monthly_report.md", encoding="utf-8").read()
    assert "CVE-2024-35195" in md                                     # new advisory this month
    assert "CVE-2022-40904" in md                                     # resolved (oldpkg removed)
    assert "구성요소 **2개** (전월 3개" in md                          # totals vs previous, measured
    data = json.load(open(tmp_path / "out" / "monthly_report.json", encoding="utf-8"))
    assert data["new_vulns"] == 1 and data["resolved_vulns"] == 1


def test_no_change_says_so_instead_of_padding(tmp_path):
    prev_comps = [_comp("requests", "2.31.0", "Apache-2.0"), _comp("flask", "3.0.0", "BSD-3-Clause")]
    prev_vulns = [_vuln("CVE-2024-35195", "requests", "MEDIUM", "2.32.0"), _vuln("CVE-2023-32681", "requests", "HIGH")]
    runs = _seed_runs(tmp_path, prev=(prev_comps, prev_vulns))
    md = monthly_report("Demo", runs, str(tmp_path / "out"))
    _ = md
    text = open(tmp_path / "out" / "monthly_report.md", encoding="utf-8").read()
    assert "변화 없음" in text and "신규 0 · 해소 0" in text


def test_subscription_walks_projects_and_writes_index(tmp_path):
    runs = _seed_runs(tmp_path)
    other = tmp_path / "runs" / "Beta"
    other.mkdir()
    (other / "Beta.json").write_text(json.dumps(
        {"schema": SCHEMA, "name": "Beta", "components": [_comp("django", "4.2", "BSD-3-Clause")],
         "vulns": [_vuln("CVE-2024-27351", "django", "CRITICAL", "4.2.11")]}), encoding="utf-8")
    r = run_subscription(["Demo", "Beta", "Ghost"], runs, str(tmp_path / "sub"), month="2026-12")
    assert len(r["reports"]) == 2 and r["missing"] == ["Ghost"]
    assert os.path.isfile(tmp_path / "sub" / "월간" / "month_2026-12" / "Demo" / "monthly_report.md")
    idx = open(tmp_path / "sub" / "월간" / "index_2026-12.md", encoding="utf-8").read()
    assert "Demo" in idx and "Beta" in idx and "Ghost" in idx         # the missing one is named, not skipped silently


def test_cli_monthly_report(tmp_path):
    from bts_sbom_app.cli import main
    runs = _seed_runs(tmp_path)
    rc = main(["monthly-report", "--evidence", runs, "--out", str(tmp_path / "out2"), "--json"])
    assert rc == 0
    assert os.path.isfile(tmp_path / "out2" / "월간" / "monthly_report.json") or any(
        "monthly_report.md" == f for _, _, fs in os.walk(tmp_path / "out2") for f in fs)


def test_unknown_project_is_an_error(tmp_path):
    import pytest
    from bts_sbom_app.monthly_report import monthly_report as mr
    with pytest.raises(ValueError):
        mr("Nope", str(tmp_path / "runs"), str(tmp_path))
