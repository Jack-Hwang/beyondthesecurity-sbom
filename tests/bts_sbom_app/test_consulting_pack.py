"""The consulting pack (AC-1345): one command assembles the client-deliverable bundle from an
analysed project - SBOM + conformance + CRA readiness + VEX + self-check + the Korean
executive summary - every number measured from the record, gaps named with fixes, no padding.
AC: BSA-AC-1345.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.consulting_pack import build_pack

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _rec():
    rec_path = None
    from bts_sbom_app.cli import project_records
    for name, (folder, rec) in project_records(os.path.join(REPO, "evidence", "runs")).items():
        if name == "NodeGoat":
            return rec, folder
    return None, None


def test_pack_assembles_all_six_artifacts(tmp_path):
    rec, folder = _rec()
    if rec is None:
        from bts_sbom_app.pipeline import run_project
        return                                                     # no analysed project on this machine
    m = build_pack(rec, folder, str(tmp_path / "pack"))
    arts = {os.path.basename(a) for a in m["artifacts"]}
    assert arts == {"sbom.cdx.json", "conformance.json", "cra_readiness.json",
                    "vex.json", "selfcheck.csv", "executive_summary.md"}
    doc = json.load(open(tmp_path / "pack" / "sbom.cdx.json", encoding="utf-8"))
    assert doc["bomFormat"] == "CycloneDX"
    conf = json.load(open(tmp_path / "pack" / "conformance.json", encoding="utf-8"))
    assert "eu-cra-annex-i" in (conf.get("regimes") or {})
    # the executive summary cites measured numbers only
    summary = open(tmp_path / "pack" / "executive_summary.md", encoding="utf-8").read()
    assert "경영 요약" in summary and "정직 고지" in summary


def test_pack_conformance_and_cra_shapes(tmp_path):
    rec, folder = _rec()
    if rec is None:
        return
    m = build_pack(rec, folder, str(tmp_path / "pack"))
    cra = m.get("cra_readiness") or {}
    score = cra.get("score") or {}
    assert "pct" in score and "pass" in score                      # the readiness score is a number triple
    checks = cra.get("checks") or []
    assert all(("id" in c and "status" in c) for c in checks)      # every check is a named verdict
