"""The fix-PR pack (AC-1444) and the CI regression gate (AC-1445): the ready-to-use PR body
per upgrade plan with the HITL statement, and the measured-limit CI gate with exit codes.
AC: BSA-AC-1444, BSA-AC-1445.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.ci_gate import evaluate, render_md
from bts_sbom_app.fixpr_pack import pr_body, pr_pack

SCHEMA = "bts-sbom.project.v1"


def _rec(with_prev_vuln=False):
    rec = {"schema": SCHEMA, "name": "Demo",
           "engine": {"data_status": "complete"},
           "components": [
               {"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0",
                "purl": "pkg:pypi/requests@2.31.0", "files": ["requirements.txt"]},
               {"name": "flask", "version": "3.0.0", "ecosystem": "pypi", "license": "BSD-3-Clause"},
           ],
           "supply_chain": [],
           "vulns": [{"id": "CVE-2024-35195", "package": "requests", "ecosystem": "pypi", "severity": "HIGH",
                      "fixed_version": "2.32.0", "purl": "pkg:pypi/requests@2.31.0"}],
           "plans": [{"component": "requests", "ecosystem": "pypi", "current_version": "2.31.0",
                      "safe_version": "2.32.0", "status": "upgrade", "clears": ["CVE-2024-35195"],
                      "uncleared": [], "cve_count": 1, "major_bump": False, "breaking_risk": "low",
                      "files": ["requirements.txt"], "max_severity": "HIGH", "max_cvss": 7.5,
                      "verification": {"clean": True, "method": "rescan", "rounds": 1, "residual": []}},
                     {"component": "oldpkg", "ecosystem": "pypi", "current_version": "1.0",
                      "safe_version": "", "status": "no_fix", "clears": [], "uncleared": ["CVE-2020-1"],
                      "cve_count": 1, "major_bump": False, "breaking_risk": "low", "files": [],
                      "max_severity": "MEDIUM", "max_cvss": None,
                      "verification": {"clean": None, "method": "not_run", "rounds": 0, "residual": []}}],
           "license": {"project_license": "MIT"},
           "__prev__": {"schema": SCHEMA, "name": "Demo", "components": [
               {"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0",
                "purl": "pkg:pypi/requests@2.31.0"}],
               "vulns": [{"id": "CVE-2023-32681", "package": "requests", "ecosystem": "pypi",
                          "severity": "HIGH"}]}}
    return rec


def test_pr_body_carries_why_what_verification_and_hitl():
    e = pr_body(_rec(), _rec()["plans"][0])
    assert e["title"].startswith("fix(deps): upgrade requests 2.31.0 → 2.32.0")
    assert "CVE-2024-35195" in e["body"] and "requirements.txt" in e["body"]
    assert "clean=True" in e["body"] and "발사(브랜치·커밋·PR 생성)는 사람 몫이다" in e["body"]
    assert "Rollback" in e["body"]


def test_remaining_advisories_are_stated_not_hidden():
    p = dict(_rec()["plans"][0], uncleared=["CVE-2099-1"])
    e = pr_body(_rec(), p)
    assert "CVE-2099-1" in e["body"] and "해소되지 않는 1건" in e["body"]


def test_pr_pack_writes_rollup_and_lists_no_fix(tmp_path):
    res = pr_pack(_rec(), str(tmp_path / "out"))
    assert res["prs"] == 1 and res["no_fix"] == 1
    rollup = open(tmp_path / "out" / "rollup.md", encoding="utf-8").read()
    assert "requests" in rollup and "no_fix" in rollup and "사람이 실행" in rollup
    assert os.path.isfile(tmp_path / "out" / "requests" / "PR_BODY.md")
    data = json.load(open(tmp_path / "out" / "fixpr.json", encoding="utf-8"))
    assert data["prs"][0]["resolved"] == 1


def test_cli_fixpr(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["fixpr", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "fixpr.json")


def test_each_ecosystem_edit_is_filled_and_runnable():
    """AC: BSA-AC-1474 - the target-file and change lines were swapped (placeholders shipped), Maven ran versions:set on the
    PROJECT version, and a Go target without the v prefix is read by go get as a branch name."""
    def body(eco, name, cur, safe, relationship="direct"):
        p = dict(_rec()["plans"][0], ecosystem=eco, component=name, current_version=cur, safe_version=safe,
                 relationship=relationship)
        return pr_body(_rec(), p)["body"]

    py = body("PyPI", "requests", "2.31.0", "2.32.0")
    assert "- 대상 파일: `requirements.txt / pyproject.toml`" in py
    assert "`requests==2.31.0` → `requests==2.32.0`" in py
    mvn = body("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.17.1")
    assert "mvn versions:use-dep-version -Dincludes=\"org.apache.logging.log4j:log4j-core\" -DdepVersion=2.17.1" in mvn
    assert "versions:set " not in mvn
    assert "-Dincludes=\"*:log4j-core\"" in body("Maven", "log4j-core", "2.14.1", "2.17.1")
    go = body("Go", "golang.org/x/net", "v0.10.0", "0.17.0")
    assert "go get golang.org/x/net@v0.17.0" in go and "require golang.org/x/net v0.10.0 → v0.17.0" in go
    std = body("Go", "stdlib", "1.22.1", "1.22.5")
    assert "go get toolchain@go1.22.5" in std and "stdlib@" not in std
    npm = body("npm", "minimist", "1.2.0", "1.2.6", relationship="transitive")
    assert '"overrides": {"minimist": "1.2.6"}' in npm and "npm install minimist@" not in npm
    deep = body("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.9.8", "2.9.10.8", relationship="transitive")
    assert "<dependencyManagement>" in deep and "use-dep-version" not in deep
    composer = body("composer", "guzzlehttp/guzzle", "7.4.0", "7.4.5")
    assert '"guzzlehttp/guzzle": "7.4.0" → "7.4.5"' in composer
    held = body("composer", "psr/http-message", "1.0.1", "1.1", relationship="transitive")
    assert "composer update psr/http-message -W" in held and "composer why-not psr/http-message 1.1" in held
    assert "composer require" not in held and '"psr/http-message": "^1.1"' not in held        # stays transitive
    for text in (py, mvn, go, std, npm, deep, composer, held):
        assert not any(mark in text for mark in ("<pkg>", "<CURRENT>", "<SAFE>"))


def test_a_yarn_pnpm_or_bun_project_is_relocked_by_its_own_package_manager():
    """AC: BSA-AC-1474 - "npm install" in a yarn, pnpm or bun project writes a second lockfile and leaves the real one stale."""
    def body(lock, relationship):
        p = dict(_rec()["plans"][0], ecosystem="npm", component="minimist", current_version="1.2.0", safe_version="1.2.6",
                 relationship=relationship, files=["package.json", "web/" + lock])
        return pr_body(_rec(), p)["body"]

    keys = {"yarn.lock": '"resolutions": {"minimist": "1.2.6"}', "pnpm-lock.yaml": '"pnpm": {"overrides": {"minimist": "1.2.6"}}',
            "bun.lock": '"overrides": {"minimist": "1.2.6"}'}
    for lock, override in keys.items():
        manager = lock.split("-")[0].split(".")[0]
        direct, deep = body(lock, "direct"), body(lock, "transitive")
        assert "`%s install`" % manager in direct and "`npm install" not in direct, lock   # "pnpm install" holds "npm install"
        assert override in deep and "`%s install`" % manager in deep and "`npm install" not in deep, lock
    assert "npm install minimist@1.2.6" in body("package-lock.json", "direct")


def test_unknown_ecosystem_falls_back_honestly_not_with_a_fabricated_command():
    """AC: BSA-AC-1474 - gradle/cargo/nuget (and any other ecosystem this tool has no fix template for) must
    read as "we don't know the exact command", never pretend one of the other ecosystems' commands applies."""
    for eco in ("gradle", "cargo", "nuget", "rubygems"):
        p = dict(_rec()["plans"][0], ecosystem=eco, component="somepkg", current_version="1.0.0", safe_version="1.0.1")
        body = pr_body(_rec(), p)["body"]
        assert not any(mark in body for mark in ("<pkg>", "<CURRENT>", "<SAFE>"))
        assert "표준 upgrade 명령" in body                 # the honest "the package manager's own standard command" label
        for wrong in ("pip install", "npm install", "mvn ", "composer update", "go get"):
            assert wrong not in body                        # never another ecosystem's command on an unmatched one


def test_pr_pack_writes_a_maven_coordinate_component_without_crashing_on_windows(tmp_path):
    """AC: BSA-AC-1444/1474 - a Maven component is named ``groupId:artifactId`` (remediate.py's own ``_is_maven``
    test for it); on Windows a bare ``:`` in a path segment is a drive separator and ``os.makedirs`` raised
    ``NotADirectoryError`` before the component name was sanitized for every reserved character, not just ``/``."""
    rec = dict(_rec(), plans=[dict(_rec()["plans"][0], ecosystem="maven",
                                    component="org.apache.logging.log4j:log4j-core",
                                    current_version="2.14.1", safe_version="2.17.1")])
    res = pr_pack(rec, str(tmp_path / "out"))
    assert res["prs"] == 1
    assert os.path.isfile(tmp_path / "out" / "org.apache.logging.log4j_log4j-core" / "PR_BODY.md")


def test_gate_passes_within_limits_with_baseline():
    rec, prev = _rec(), _rec()["__prev__"]
    res = evaluate(rec, prev, max_new_critical=0, max_new_high=1)
    assert res["verdict"] == "pass" and res["exit_code"] == 0
    checks = {c["check"]: c for c in res["checks"]}
    assert checks["new_high"]["measured"] == 1 and checks["new_critical"]["measured"] == 0
    assert res["baseline"] == "previous-analysis"


def test_gate_fails_over_limit_and_reports_measured():
    rec, prev = _rec(), _rec()["__prev__"]
    res = evaluate(rec, prev, max_new_high=0)
    assert res["verdict"] == "fail" and res["exit_code"] == 1
    bad = [c for c in res["checks"] if not c["pass"]]
    assert bad and bad[0]["check"] == "new_high" and bad[0]["measured"] == 1


def test_first_run_is_labelled_not_passed_silently():
    res = evaluate(_rec(), None, max_new_critical=5, max_new_high=5)
    assert res["baseline"] == "first-run(current-state)"
    assert any(c["check"] == "critical_total" and "첫 실행" in c["basis"] for c in res["checks"])


def test_incomplete_data_fails_only_when_required():
    rec = _rec()
    rec["engine"]["data_status"] = "query_missing"
    assert [c for c in evaluate(rec, None, max_new_critical=99, max_new_high=99)["checks"] if not c["pass"]] == []
    res = evaluate(rec, None, max_new_critical=99, max_new_high=99, require_complete=True)
    assert res["verdict"] == "fail"


def test_gate_md_and_cli(tmp_path):
    from bts_sbom_app.cli import main
    res = evaluate(_rec(), _rec()["__prev__"], max_new_high=1)
    md = render_md(res)
    assert "PASS" in md and "측정값" in md
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    (runs / "Demo.prev.json").write_text(json.dumps(_rec()["__prev__"]), encoding="utf-8")
    rc = main(["ci-gate", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--max-new-high", "1", "--json"])
    assert rc == 0
