"""The S2 install bundle (AC-1433): the portable folder, the self SBOM inside it, the air-gap
guide, and a SHA256SUMS ledger that verifies every bundled file.
AC: BSA-AC-1433.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from bts_sbom_app.install_bundle import make_bundle, verify_ledger, verify_seed

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_bundle_assembles_source_sbom_guide_and_ledger(tmp_path):
    m = make_bundle(str(tmp_path / "bundle"))
    assert set(m["packages"]) == {"bts_sbom", "bts_sbom_app"}
    assert m["files"] > 50                                              # the real trees, not a stub
    assert m["self_sbom"]["components"] >= 1
    for name in ("self_sbom.json", "INSTALL_AIRGAP.md", "SHA256SUMS"):
        assert os.path.isfile(os.path.join(m["out"], name))
    doc = json.load(open(tmp_path / "bundle" / "self_sbom.json", encoding="utf-8"))
    assert doc.get("bomFormat") == "CycloneDX"                          # the same format selfsbom emits
    guide = open(tmp_path / "bundle" / "INSTALL_AIRGAP.md", encoding="utf-8").read()
    assert "BTS_SBOM_OSV_DB_PATH" in guide and "SHA256SUMS" in guide    # the seeding recipe is in


def test_ledger_recompute_matches_and_detects_tampering(tmp_path):
    m = make_bundle(str(tmp_path / "bundle"))
    v = verify_ledger(m["out"])
    assert v["ok"] is True and v["checked"] == m["files"] + 2           # source files + the self SBOM + the guide
    victim = os.path.join(m["out"], "INSTALL_AIRGAP.md")
    with open(victim, "a", encoding="utf-8") as fh:
        fh.write("\ntampered\n")
    v2 = verify_ledger(m["out"])
    assert v2["ok"] is False and "INSTALL_AIRGAP.md" in v2["failed"]


def test_bundle_refuses_to_write_inside_the_source_tree(tmp_path):
    with pytest.raises(ValueError):
        make_bundle(os.path.join(REPO, "evidence", "_bundle_should_not_exist"))


def test_verify_seed_reports_missing_and_seeded_db(tmp_path, monkeypatch):
    missing = verify_seed(str(tmp_path / "nope.db"))
    assert missing["exists"] is False
    from bts_sbom._internal import osv_local_db
    db = str(tmp_path / "seed.db")
    monkeypatch.setattr(osv_local_db, "DB_PATH", db)
    osv_local_db.init_db()
    v = verify_seed(db)
    assert v["ok"] is True and set(v["tables"]) == {"exact_cache", "vulns", "pkg_map", "import_meta"}


def test_bundle_runs_standalone_via_subprocess(tmp_path):
    """Integration: the copied tree alone imports and answers selfsbom (PYTHONPATH = the bundle)."""
    m = make_bundle(str(tmp_path / "bundle"))
    env = dict(os.environ, PYTHONPATH=m["out"])
    out = subprocess.run([sys.executable, "-m", "bts_sbom", "selfsbom"], cwd=str(tmp_path),
                         env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-500:]
    doc = json.loads(out.stdout[out.stdout.index("{"):])
    assert doc.get("bomFormat") == "CycloneDX"


def test_cli_install_bundle(tmp_path):
    from bts_sbom_app.cli import main
    rc = main(["install-bundle", "--out", str(tmp_path / "bundle"), "--json"])
    assert rc == 0
    assert os.path.isfile(tmp_path / "bundle" / "SHA256SUMS")
