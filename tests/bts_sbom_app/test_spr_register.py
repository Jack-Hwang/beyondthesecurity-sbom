"""Round 45: the security problem report register (windshock's oh-my-secuaudit SPR bridge,
clean-room) - HIGH/CRITICAL findings become SPR-* proposals with stable ids, requirement and
acceptance, owner unassigned, lifecycle delta measured between registers.
AC: BSA-AC-1560.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.spr_register import analyse, build, delta, write_report


def _rec(name, vulns):
    return {"name": name, "vulns": vulns}


def V(sev, vid, pkg, fix=None):
    return {"id": vid, "severity": sev, "package": pkg, "fixed_version": fix}


def test_only_high_critical_become_sprs():
    sprs = build(_rec("d", [V("CRITICAL", "CVE-1", "a", "2.0"), V("HIGH", "CVE-2", "b"),
                            V("MEDIUM", "CVE-3", "c"), V("LOW", "CVE-4", "d")]))
    assert len(sprs) == 2
    assert all(s["id"].startswith(("SPR-C-", "SPR-H-")) for s in sprs)
    assert len({s["id"] for s in sprs}) == 2
    assert all(s["owner"] == "unassigned" and s["status"] == "open" for s in sprs)


def test_stable_ids_survive_set_shift():
    """The same advisory keeps its SPR id even when other findings come and go."""
    one = build(_rec("d", [V("HIGH", "CVE-1", "y")]))
    many = build(_rec("d", [V("HIGH", "CVE-1", "y"), V("HIGH", "CVE-9", "x"),
                            V("CRITICAL", "CVE-5", "z")]))
    id_one = one[0]["id"]
    assert id_one in {s["id"] for s in many}                  # stable across set shift
    assert id_one != {s["id"] for s in many if s["advisory"] == "CVE-9"}.pop()


def test_requirement_and_acceptance_with_and_without_fix():
    sprs = build(_rec("d", [V("CRITICAL", "CVE-1", "a", "2.0"), V("HIGH", "CVE-2", "b")]))
    assert sprs[0]["requirement"] == "upgrade a to 2.0"
    assert "no open advisory" in sprs[0]["acceptance"]
    assert sprs[1]["requirement"].startswith("investigate CVE-2")
    assert "triage decision" in sprs[1]["acceptance"]


def test_delta_added_closed_updated_unchanged():
    prev = build(_rec("p", [V("CRITICAL", "CVE-1", "a", "2.0"), V("HIGH", "CVE-2", "b")]))
    cur = build(_rec("c", [V("CRITICAL", "CVE-1", "a", "2.1"),      # requirement moved -> updated
                           V("HIGH", "CVE-3", "c")]))               # CVE-2 closed, CVE-3 added
    d = delta(cur, prev)
    assert len(d["added"]) == 1 and len(d["closed"]) == 1 and len(d["updated"]) == 1
    id_c1 = build(_rec("x", [V("CRITICAL", "CVE-1", "a", "2.0")]))[0]["id"]
    assert d["updated"] == [id_c1]                                  # CVE-1 keeps its stable id
    assert d["added"][0] != d["closed"][0]                          # different advisories, different ids


def test_unchanged_when_identical():
    rec = _rec("d", [V("HIGH", "CVE-1", "a", "2.0")])
    d = delta(build(rec), build(rec))
    assert len(d["unchanged"]) == 1 and d["added"] == []


def test_empty_register_is_data():
    res = analyse(_rec("clean", [V("LOW", "CVE-1", "x")]))
    assert res["register"] == [] and res["counts"]["total"] == 0
    md = write_report(res, __import__("tempfile").mkdtemp())
    assert "빈 등록부는 데이터다" in open(md[0], encoding="utf-8").read()


def test_analyse_with_previous_measures_delta():
    prev = _rec("p", [V("CRITICAL", "CVE-1", "a", "2.0")])
    cur = _rec("c", [V("CRITICAL", "CVE-1", "a", "2.1")])
    res = analyse(cur, prev)
    assert len(res["delta"]["updated"]) == 1 and res["previous_total"] == 1


def test_report_written(tmp_path):
    res = analyse(_rec("demo", [V("HIGH", "CVE-1", "a", "2.0")]))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "임명이 아니다" in md and "SPR-H-" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["total"] == 1


def test_cli_spr_register(tmp_path):
    from bts_sbom_app.cli import main
    cur = tmp_path / "cur.json"
    cur.write_text(json.dumps(_rec("d", [V("HIGH", "CVE-1", "a", "2.0")])), encoding="utf-8")
    prev = tmp_path / "prev.json"
    prev.write_text(json.dumps(_rec("d", [V("CRITICAL", "CVE-1", "a", "2.0")])), encoding="utf-8")
    rc = main(["spr-register", "--file", str(cur), "--prev", str(prev),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "spr_register.json")
