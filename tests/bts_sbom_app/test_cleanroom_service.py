"""The S6 clean-room service frame (AC-1437): the 5 engagement documents, the measured legal
checklist, the automatic Understand-1271+ exclusion marker, and the not-a-legal-judgement rule.
AC: BSA-AC-1437.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.cleanroom_service import scan_eula, service_frame


def _rec(source=None):
    return {"schema": "bts-sbom.project.v1", "name": "Demo", "source": source,
            "components": [
                {"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0"},
                {"name": "flask", "version": "3.0.0", "ecosystem": "pypi", "license": "BSD-3-Clause"},
                {"name": "oldpkg", "version": "1.0", "ecosystem": "pypi"},
            ],
            "vulns": []}


def test_frame_produces_the_five_documents(tmp_path):
    m = service_frame(_rec(), None, str(tmp_path / "frame"), "ACME")
    assert {os.path.basename(a) for a in m["artifacts"]} == {
        "01_proposal.md", "02_wbs.md", "03_legal_checklist.md", "04_deliverables.md", "05_executive_summary.md"}
    assert m["client"] == "ACME" and m["components"] == 3
    legal = open(tmp_path / "frame" / "03_legal_checklist.md", encoding="utf-8").read()
    assert "법적 판단이 아니다" in legal                                # the honesty rule is mandatory
    assert "Apache-2.0" in legal and "(미기록)" in legal               # the licence histogram is measured
    wbs = open(tmp_path / "frame" / "02_wbs.md", encoding="utf-8").read()
    assert "reimpl" in wbs and "publish-dest" in wbs                   # the WBS cites the REAL engine commands


def test_unmeasured_eula_stays_unmeasured(tmp_path):
    m = service_frame(_rec(source=None), None, str(tmp_path / "frame"), "")
    assert m["eula_measured"] is False and m["ai_ban"] is False
    text = open(tmp_path / "frame" / "01_proposal.md", encoding="utf-8").read()
    assert "미측정" in text


def test_ai_ban_eula_is_excluded_automatically(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "EULA.txt").write_text("Licensee shall not use artificial intelligence or machine "
                                  "learning tools to reverse engineer the Software. (build 1271)",
                                  encoding="utf-8")
    scan = scan_eula(str(src))
    assert scan["measured"] is True and scan["ai_ban"] is True
    m = service_frame(_rec(source=str(src)), None, str(tmp_path / "frame"), "")
    assert m["ai_ban"] is True and m["eula_files"] == 1
    text = open(tmp_path / "frame" / "01_proposal.md", encoding="utf-8").read()
    assert "대상 제외" in text and "1271" in text                      # the automatic exclusion marker


def test_clean_eula_is_not_flagged(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "LICENSE.txt").write_text("MIT License\n\nPermission is hereby granted, free of charge...", encoding="utf-8")
    m = service_frame(_rec(source=str(src)), None, str(tmp_path / "frame"), "")
    assert m["eula_files"] == 1 and m["ai_ban"] is False


def test_cli_cleanroom_frame(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["cleanroom-frame", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--client", "ACME", "--out", str(tmp_path / "frame"), "--json"])
    assert rc == 0 and len(os.listdir(tmp_path / "frame")) == 5
