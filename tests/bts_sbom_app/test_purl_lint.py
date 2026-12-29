"""Round 20: the Package URL linter (Dependency-Track/Syft convergence, clean-room) -
purl-spec grammar plus 5 declared ecosystem type rules, 1 reason per malformed purl,
missing purls counted as missing and never as valid.
AC: BSA-AC-1535.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.purl_lint import lint_document, lint_file, lint_purl, lint_strings, write_report

GOOD = [
    "pkg:npm/lodash@4.17.21",
    "pkg:npm/%40angular/core@16.0.0",
    "pkg:pypi/requests@2.31.0",
    "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
    "pkg:maven/org.apache.commons/commons-lang3@3.14.0",
    "pkg:rpm/opensuse/curl@8.1.2?arch=x86_64&distro=opensuse-tumbleweed",
    "pkg:cargo/serde@1.0.190",
    "pkg:npm/%40types/node?subpath=package.json",
]


def test_valid_purls_pass():
    for p in GOOD:
        r = lint_purl(p)
        assert r["ok"], (p, r["reason"])
        assert r["parsed"]["known_type"]


def test_missing_scheme_and_empty_name():
    assert lint_purl("npm/lodash@1.0.0")["reason"] == "missing scheme pkg:"
    assert lint_purl("pkg:npm/@1.0.0")["reason"] == "empty name"
    assert lint_purl("pkg:npm/@1.0.0")["ok"] is False


def test_uppercase_rejected_for_declared_lowercase_types():
    assert lint_purl("pkg:npm/Lodash@4.17.21")["reason"] == "npm name must be lowercase"
    assert lint_purl("pkg:pypi/Requests@2.31.0")["reason"] == "pypi name must be lowercase"
    assert lint_purl("pkg:golang/github.com/gin-gonic/GIN@v1.9.1")["reason"] == "golang name must be lowercase"
    assert lint_purl("pkg:golang/github.com/Gin-Gonic/gin@v1.9.1")["reason"] == "golang namespace must be lowercase"
    assert lint_purl("pkg:maven/org.Apache/commons@1.0")["ok"] is True          # maven not declared lowercase


def test_npm_scope_rule_and_pypi_underscore():
    assert lint_purl("pkg:npm/angular/core@16.0.0")["reason"] == "npm scope must start with encoded @ (%40)"
    assert lint_purl("pkg:pypi/some_pkg@1.0")["reason"] == "pypi name uses hyphens (underscore normalised away)"


def test_rpm_requires_version_and_qualifier_pairs():
    assert lint_purl("pkg:rpm/opensuse/curl")["reason"] == "rpm purl requires a version"
    assert lint_purl("pkg:rpm/opensuse/curl@8.1.2?arch")["reason"] == "invalid qualifier pair"
    assert lint_purl("pkg:rpm/opensuse/curl@8.1.2?arch=x86_64&distro=rockylinux-9.3")["ok"] is True


def test_empty_version_and_empty_purl():
    assert lint_purl("pkg:npm/lodash@")["reason"] == "empty version"
    assert lint_purl("")["reason"] == "empty"
    assert lint_purl("   ")["reason"] == "empty"


def test_document_counts_missing_as_missing():
    doc = {"components": [
        {"name": "good", "purl": "pkg:npm/lodash@4.17.21"},
        {"name": "bad", "purl": "pkg:npm/Lodash@4.17.21"},
        {"name": "nopurl"},
    ]}
    res = lint_document(doc)
    assert res["component_count"] == 3 and res["valid"] == 1
    assert res["malformed"] == 1 and res["missing"] == 1
    assert res["findings"][0]["reason"] == "npm name must be lowercase"
    assert "valid로 세지 않는다" in res["note"]


def test_spdx_external_refs_consumed():
    doc = {"packages": [{"name": "py", "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
         "referenceLocator": "pkg:pypi/requests@2.31.0"}]}]}
    res = lint_document(doc)
    assert res["valid"] == 1 and res["malformed"] == 0


def test_lint_strings_and_file(tmp_path):
    rs = lint_strings(["pkg:npm/lodash@4.17.21", "pkg:npm/BAD@1"])
    assert rs["valid"] == 1 and rs["findings"][0]["reason"] == "npm name must be lowercase"
    doc = {"components": [{"name": "x", "purl": "pkg:cargo/serde@1.0.190"}]}
    p = tmp_path / "sbom.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert lint_file(str(p))["valid"] == 1


def test_report_written(tmp_path):
    res = lint_document({"components": [{"name": "bad", "purl": "npm/x@1"}]})
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "malformed" in md and "missing" in md
    assert os.path.isfile(arts[1])


def test_cli_purl_lint(tmp_path):
    from bts_sbom_app.cli import main
    doc = {"components": [{"name": "g", "purl": "pkg:npm/lodash@4.17.21"},
                          {"name": "b", "purl": "pkg:npm/BAD@1"}]}
    p = tmp_path / "sbom.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    rc = main(["purl-lint", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "purl_lint.json")
