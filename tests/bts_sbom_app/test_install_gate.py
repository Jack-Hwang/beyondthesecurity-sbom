"""Tests for bts_sbom_app/install_gate.py — before-install blocking gate. Offline: every OSV lookup goes
through an injected net.TRANSPORT (the project-wide test hook from conftest.py's autouse no_network
fixture), never a real network call."""
from __future__ import annotations

import json
import os

import pytest

from bts_sbom_app import install_gate as ig
from bts_sbom_app import net


def _osv_transport(mal_names=frozenset(), fail=False):
    def _fn(url, headers, body):
        if fail:
            return 500, None
        results = []
        for q in body["queries"]:
            name = q["package"]["name"]
            results.append({"vulns": [{"id": "MAL-0001-evil"}]} if name in mal_names else {"vulns": []})
        return 200, {"results": results}
    return _fn


# --------------------------------------------------------------------------------------- coordinate / manifest parsing

def test_parse_coordinate_purl_and_simple_forms():
    """AC: BSA-AC-1398"""
    c1 = ig.parse_coordinate("pkg:npm/lodash@4.17.11")
    assert c1 == ig.Coordinate("npm", "lodash", "4.17.11", source="pkg:npm/lodash@4.17.11")
    c2 = ig.parse_coordinate("pypi:requests@2.19.0")
    assert c2.ecosystem == "PyPI" and c2.name == "requests" and c2.version == "2.19.0"
    assert ig.parse_coordinate("not-a-coordinate-at-all") is None


def test_parse_requirements_txt_only_pins_exact_versions():
    """AC: BSA-AC-1398"""
    text = "requests==2.19.0\nflask>=1.0\n# comment\npyyaml==5.3.1  # pinned\n\n"
    coords = ig.parse_requirements_txt(text, "requirements.txt")
    names = {(c.name, c.version) for c in coords}
    assert names == {("requests", "2.19.0"), ("pyyaml", "5.3.1")}
    assert all(c.ecosystem == "PyPI" for c in coords)


def test_parse_package_json_skips_ranges_keeps_exact_pins():
    """AC: BSA-AC-1398"""
    doc = {"dependencies": {"lodash": "4.17.11", "left-pad": "^1.3.0"}, "devDependencies": {"jest": "29.0.0"}}
    coords = ig.parse_package_json(json.dumps(doc), "package.json")
    names = {(c.name, c.version) for c in coords}
    assert names == {("lodash", "4.17.11"), ("jest", "29.0.0")}        # left-pad (range) skipped
    assert all(c.ecosystem == "npm" for c in coords)


def test_parse_npm_lock_v7_packages_shape_and_v1_dependencies_shape():
    """AC: BSA-AC-1398"""
    v7 = {"packages": {"": {"name": "root"}, "node_modules/lodash": {"name": "lodash", "version": "4.17.11"}}}
    coords_v7 = ig.parse_npm_lock(json.dumps(v7), "package-lock.json")
    assert ("lodash", "4.17.11") in {(c.name, c.version) for c in coords_v7}

    v1 = {"dependencies": {"lodash": {"version": "4.17.11", "dependencies": {"nested-dep": {"version": "1.0.0"}}}}}
    coords_v1 = ig.parse_npm_lock(json.dumps(v1), "package-lock.json")
    names = {(c.name, c.version) for c in coords_v1}
    assert ("lodash", "4.17.11") in names and ("nested-dep", "1.0.0") in names


def test_load_targets_dispatches_by_basename_and_rejects_unknown(tmp_path):
    """AC: BSA-AC-1398"""
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.19.0\n", encoding="utf-8")
    assert len(ig.load_targets(str(req))) == 1

    other = tmp_path / "Cargo.toml"
    other.write_text("[package]\nname='x'\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unrecognized manifest"):
        ig.load_targets(str(other))


# --------------------------------------------------------------------------------------- the gate itself

def test_a_malicious_osv_advisory_blocks(monkeypatch):
    """AC: BSA-AC-1398

    A coordinate whose OSV advisory ids include one starting with MAL- is reported as a CRITICAL
    malicious_advisory finding and the gate blocks.
    """
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(mal_names={"evil-pkg"}))
    coord = ig.Coordinate("PyPI", "evil-pkg", "1.0.0")
    result = ig.check([coord])
    assert result.blocked is True
    kinds = {f.kind for f in result.findings}
    assert "malicious_advisory" in kinds
    mal = next(f for f in result.findings if f.kind == "malicious_advisory")
    assert mal.severity == "CRITICAL" and mal.advisory_ids == ("MAL-0001-evil",)


def test_a_clean_lookup_with_no_supply_chain_hit_does_not_block(monkeypatch):
    """AC: BSA-AC-1398"""
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport())
    coord = ig.Coordinate("PyPI", "requests", "2.19.0")    # exact popular name: supply_chain never flags it
    result = ig.check([coord])
    assert result.blocked is False and result.findings == [] and result.unverified == []


def test_supply_chain_typosquat_is_caught_offline_alongside_the_osv_check(monkeypatch):
    """AC: BSA-AC-1398, BSA-AC-1399

    bts_sbom.supply_chain's offline analyzer runs regardless of the OSV answer: a typosquat name with a
    CLEAN OSV lookup still blocks, because the typosquat finding alone is enough.
    """
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport())     # OSV says clean for everything
    coord = ig.Coordinate("PyPI", "reqeusts", "1.0.0")           # one edit away from "requests"
    result = ig.check([coord])
    assert result.blocked is True
    kinds = {f.kind for f in result.findings}
    assert "supply_chain" in kinds and "malicious_advisory" not in kinds


def test_a_failed_osv_lookup_blocks_by_default(monkeypatch):
    """AC: BSA-AC-1399

    Fail-closed: when the OSV query itself fails (transport returns a non-2xx/malformed response), the
    coordinate is unverified and the gate BLOCKS by default — a failed lookup is never read as clean.
    """
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(fail=True))
    coord = ig.Coordinate("PyPI", "requests", "2.19.0")
    result = ig.check([coord])
    assert result.blocked is True
    assert coord in result.unverified
    lf = next(f for f in result.findings if f.kind == "lookup_failed")
    assert lf.severity == "blocked_unverified"


def test_allow_unverified_explicitly_lets_a_failed_lookup_through(monkeypatch):
    """AC: BSA-AC-1399

    The explicit override (allow_on_failure=True, equivalently BTS_SBOM_INSTALL_GATE_ALLOW_UNVERIFIED=1) lets
    an otherwise-blocking failed lookup pass, when nothing else blocks.
    """
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(fail=True))
    coord = ig.Coordinate("PyPI", "requests", "2.19.0")
    result = ig.check([coord], allow_on_failure=True)
    assert result.blocked is False and result.allowed_unverified is True
    assert coord in result.unverified     # still reported as unverified, just not blocking


def test_allow_unverified_env_var_is_read_when_the_argument_is_omitted(monkeypatch):
    """AC: BSA-AC-1399"""
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(fail=True))
    monkeypatch.setenv(ig.ENV_ALLOW_ON_FAILURE, "1")
    coord = ig.Coordinate("PyPI", "requests", "2.19.0")
    result = ig.check([coord])
    assert result.blocked is False and result.allowed_unverified is True


def test_format_report_names_every_finding_and_the_verdict(monkeypatch):
    """AC: BSA-AC-1398"""
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(mal_names={"evil-pkg"}))
    result = ig.check([ig.Coordinate("PyPI", "evil-pkg", "1.0.0")])
    report = ig.format_report(result)
    assert "evil-pkg" in report and "BLOCKED" in report


# --------------------------------------------------------------------------------------- CLI

def test_run_cli_blocks_on_a_requirements_file_with_a_malicious_package(tmp_path, monkeypatch, capsys):
    """AC: BSA-AC-1398, BSA-AC-1399

    End to end: a requirements.txt naming a MAL-flagged package makes run_cli() exit 1 and print the finding;
    a clean requirements.txt exits 0.
    """
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(mal_names={"evil-pkg"}))
    bad = tmp_path / "requirements.txt"
    bad.write_text("evil-pkg==1.0.0\n", encoding="utf-8")
    code = ig.run_cli([str(bad)])
    out = capsys.readouterr().out
    assert code == 1 and "BLOCKED" in out and "evil-pkg" in out

    monkeypatch.setattr(net, "TRANSPORT", _osv_transport())
    good = tmp_path / "requirements2.txt"
    good.write_text("requests==2.19.0\n", encoding="utf-8")
    code2 = ig.run_cli([str(good)])
    out2 = capsys.readouterr().out
    assert code2 == 0 and "OK" in out2


def test_run_cli_accepts_a_bare_coordinate_argument(monkeypatch, capsys):
    """AC: BSA-AC-1398"""
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport())
    code = ig.run_cli(["pypi:requests@2.19.0"])
    assert code == 0


def test_run_cli_exits_2_on_an_unparseable_target(capsys):
    """AC: BSA-AC-1398"""
    code = ig.run_cli(["definitely-not-a-file-or-coordinate.xyz"])
    assert code == 2
    assert "cannot parse" in capsys.readouterr().err
