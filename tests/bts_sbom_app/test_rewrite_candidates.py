"""The rewrite-candidate classifier (AC-1439): measured primary reasons, context-only signals
that never trigger alone, and the dossier's honest gaps.
AC: BSA-AC-1439.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.rewrite_candidates import build_report, classify, dossier


def _rec(lic=None, plans=None, vulns=None, eol=None):
    comps = [{"name": "libx", "version": "1.0.0", "ecosystem": "pypi", "license": lic or "MIT"}]
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo", "components": comps, "vulns": vulns or []}
    if plans:
        rec["plans"] = plans
    if eol:
        rec["eol_ledger"] = eol
    return rec


def test_copyleft_licence_is_a_primary_reason():
    cands = classify(_rec(lic="GPL-3.0-only"))
    assert len(cands) == 1 and cands[0]["reasons"][0]["id"] == "licence"
    assert cands[0]["licence_category"] == "strong-copyleft"


def test_advisories_surviving_the_planned_upgrade(tmp_path):
    rec = _rec(lic="MIT",
               plans=[{"component": "libx", "safe_version": "2.0.0"}],
               vulns=[{"id": "CVE-2026-1", "package": "libx", "ecosystem": "pypi", "severity": "HIGH",
                       "fixed_version": "2.1.0"},
                      {"id": "CVE-2026-2", "package": "other", "ecosystem": "pypi", "severity": "LOW",
                       "fixed_version": "9.9"}])
    cands = classify(rec)
    ids = [r["id"] for r in cands[0]["reasons"]]
    assert "advisories-after-upgrade" in ids
    assert "CVE-2026-1" in cands[0]["reasons"][ids.index("advisories-after-upgrade")]["evidence"]


def test_eol_ledger_triggers_and_scheduled_eol_never_alone():
    rec_eol = _rec(eol=[{"package": "libx", "state": "eol", "eol_date": "2026-01"}])
    cands = classify(rec_eol)
    assert [r["id"] for r in cands[0]["reasons"]] == ["end-of-life"]
    rec_sched = _rec(eol=[{"package": "libx", "state": "scheduled", "eol_date": "2027-06"}])
    assert classify(rec_sched) == []                                     # context-only never triggers alone


def test_operator_declaration_counts_and_clean_licence_stays_out():
    cands = classify(_rec(lic="MIT"), operator_incompatible=["libx"])
    assert cands[0]["reasons"][0]["id"] == "operator-incompatible"
    assert classify(_rec(lic="MIT")) == []                               # no measured reason -> no candidate


def test_dossier_names_its_gaps():
    d = dossier(_rec(lic="GPL-3.0-only"), classify(_rec(lic="GPL-3.0-only"))[0])
    assert "not-measured" in str(d["5_legacy_interface"])
    assert "not-run" in str(d["6_rea_facts"]) and d["7_rea_commands"]
    assert any("REA" in g or "미측정" in g for g in d["10_honest_gaps"])


def test_report_written_and_honest(tmp_path):
    rec = _rec(lic="AGPL-3.0-only")
    res = build_report(rec, str(tmp_path / "out"))
    assert res["count"] == 1
    md = open(tmp_path / "out" / "rewrite_candidates.md", encoding="utf-8").read()
    assert "network-copyleft" in md and "법적 판단이 아니다" in md
    assert os.path.isfile(tmp_path / "out" / "rewrite_candidates.json")


def test_cli_rewrite_candidates(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec(lic="GPL-3.0-only")), encoding="utf-8")
    rc = main(["rewrite-candidates", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "rewrite_candidates.md")
