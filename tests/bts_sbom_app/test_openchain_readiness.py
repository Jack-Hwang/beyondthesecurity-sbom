"""Round 59: the OpenChain 2.1 readiness matrix (ISO/IEC 5230's 22 verification materials,
clean-room) - presence checked per clause, 18-month affirmation expiry named, presence is
not conformance, gap list for humans.
AC: BSA-AC-1574.
"""
from __future__ import annotations

import datetime
import json
import os

from bts_sbom_app.openchain_readiness import MATERIALS, check, write_report


def _full_evidence(tmp_path, affirmation_date="2026-06-15"):
    ev = tmp_path / "evidence"
    ev.mkdir(parents=True)
    names = [
        "opensource-policy.md", "awareness-procedure.md", "roles.md", "competencies.md",
        "competence-evidence.md", "awareness-evidence.md", "scope.md", "obligations.md",
        "inquiry-channel.md", "inquiry-procedure.md", "staffing.md", "funding.md",
        "legal-expertise.md", "responsibilities-procedure.md", "remediation.md",
        "bom-procedure.md", "bom-record.md", "use-cases.md", "artifacts-procedure.md",
        "archive.md", "contribution-policy.md",
    ]
    for n in names:
        (ev / n).write_text("documented material\n", encoding="utf-8")
    (ev / ("affirmation-%s.md" % affirmation_date)).write_text("affirmed\n", encoding="utf-8")
    return str(ev)


def test_all_22_materials_present(tmp_path):
    res = check(_full_evidence(tmp_path), today=datetime.date(2026, 12, 31))
    assert res["present_count"] == len(MATERIALS) == 22
    assert res["missing_clauses"] == []
    assert res["status"] == "measured"


def test_missing_materials_named(tmp_path):
    ev = tmp_path / "partial"
    ev.mkdir(parents=True)
    (ev / "opensource-policy.md").write_text("policy\n", encoding="utf-8")
    res = check(str(ev))
    assert res["present_count"] == 1 and res["total"] == 22
    assert "3.1.1.2" in res["missing_clauses"] and "3.6.1.1" in res["missing_clauses"]


def test_affirmation_expired_named(tmp_path):
    res = check(_full_evidence(tmp_path, affirmation_date="2024-06-15"),
                today=datetime.date(2026, 12, 31))
    assert res["affirmation_expired_days"] is not None and res["affirmation_expired_days"] > 300
    affirm = next(m for m in res["matrix"] if m["clause"] == "3.6.1.1")
    assert "expired" in affirm["file"]


def test_affirmation_fresh_not_expired(tmp_path):
    res = check(_full_evidence(tmp_path, affirmation_date="2026-06-15"),
                today=datetime.date(2026, 12, 31))
    assert res["affirmation_expired_days"] is None


def test_absent_folder_honest(tmp_path):
    res = check(str(tmp_path / "nope"))
    assert res["status"] == "not_present"
    md = write_report(res, str(tmp_path / "out"))
    assert "does not exist" in open(md[0], encoding="utf-8").read()


def test_use_case_questions_emitted(tmp_path):
    res = check(_full_evidence(tmp_path))
    assert len(res["use_cases"]) == 6
    assert any("attribution" in u["case"] for u in res["use_cases"])
    assert all(u["section"] == "3.3.2" for u in res["use_cases"])


def test_presence_is_not_conformance_stated(tmp_path):
    res = check(_full_evidence(tmp_path))
    md = write_report(res, str(tmp_path / "out"))
    md_text = open(md[0], encoding="utf-8").read()
    assert "자료 존재는 적합이 아니다" in md_text
    assert "적합을 선언하지 않는다" in md_text


def test_cli_openchain_readiness(tmp_path):
    from bts_sbom_app.cli import main
    ev = _full_evidence(tmp_path)
    rc = main(["openchain-readiness", "--evidence", ev,
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "openchain_readiness.json")
