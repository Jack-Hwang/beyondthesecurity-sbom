"""S1 CRA diagnosis: gap -> fix roadmap, remediation plan, re-diagnosis and the client bundle.  AC: BSA-AC-1346."""
from __future__ import annotations

import datetime
import json
import os

import pytest

from bts_sbom._internal import osv_local_db
from bts_sbom_app import cli, consulting_pack, roadmap
from bts_sbom_app.cli import project_records

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FILES = ["conformance.json", "cover.md", "cra_readiness.json", "diagnosis.json", "executive_summary.md", "remediation.md",
         "report.html", "roadmap.md", "sbom.cdx.json", "selfcheck.csv", "vex.json"]
HEADER = "| 체크 ID | 제목 | 기간(목표일) | CRA 조항 | 측정 근거 | 수정안 |"
PKG = '{"name":"shop","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}'


@pytest.fixture(autouse=True)
def _private_osv_db(tmp_path_factory, monkeypatch):
    monkeypatch.setattr(osv_local_db, "DB_PATH", str(tmp_path_factory.mktemp("osvdb") / "osv_local.db"))


def _check(cid, status, fix="do it"):
    return {"id": cid, "title": "t-" + cid, "status": status, "fix": fix}


def _onboard(tmp_path, out="deliver", client="shop client", **kw):
    """An offline diagnosis of a one-package project -> (manifest, bundle folder, evidence folder)."""
    src = tmp_path / "shop"
    if not src.exists():
        src.mkdir()
        (src / "package.json").write_text(PKG, encoding="utf-8")
    bundle = tmp_path / out
    m = roadmap.client_onboarding(str(src), str(bundle), client, offline=True, work_root=str(tmp_path / "work"), **kw)
    return m, bundle, tmp_path / (out + ".evidence")


def _plan(name, *, safe="2.0.0", clean=True, major=False, top="CRITICAL", clears=("X",), status="upgrade", **kw):
    return dict({"component": name, "current_version": "1.0.0", "safe_version": safe, "status": status, "major_bump": major,
                 "max_severity": top, "clears": list(clears), "uncleared": [], "verification": {"clean": clean}}, **kw)


def test_three_gaps_land_in_three_stages_and_partial_is_30_days():
    """AC: BSA-AC-1346 - 3 gaps -> 3 stages with target dates; partial -> days30; pass is not listed; an empty fix is named."""
    ready = {"checks": [_check("support_period", "gap"), _check("triage_disclosure", "gap"), _check("sbom_refresh_history", "gap", ""),
                        _check("security_txt_deployed", "partial"), _check("vex_document", "pass")]}
    road = roadmap.build_roadmap(ready, None, today=datetime.date(2026, 12, 24))
    assert [(i["id"], i["due"]) for i in road["immediate"]] == [("support_period", "2026-12-31")]
    assert [i["id"] for i in road["days30"]] == ["triage_disclosure", "security_txt_deployed"]
    assert [(i["id"], i["fix"], i["due"]) for i in road["days90"]] == [("sbom_refresh_history", "자료 보완 필요", "2027-03-24")]
    md = roadmap.render_md(road)
    assert md.count(HEADER) == 1 and "90일 (~2027-03-24)" in md and "자료 보완 필요" in md and "vex_document" not in md
    assert "측정값이 아니다" in md                                     # the placement is policy, and says so
    assert "넘는다" in roadmap.render_md(roadmap.build_roadmap(ready, None, weeks=4))   # days90 is beyond a 4 week plan


def test_unjudged_is_never_a_pass():
    """AC: BSA-AC-1346 - an unknown status is a gap, an unknown id goes last, 0 checks is 'not assessed'."""
    road = roadmap.build_roadmap({"checks": [_check("new_check", "unknown")]}, None)
    assert [(i["id"], i["status"]) for i in road["days90"]] == [("new_check", "gap")]
    empty = roadmap.build_roadmap({}, None)
    assert empty["assessed"] is False and "미판정" in roadmap.render_md(empty)
    with pytest.raises(ValueError):
        roadmap.build_roadmap({}, None, weeks=0)


def test_every_plan_is_grouped_once_and_uncovered_findings_are_counted():
    """AC: BSA-AC-1347 - 4 groups; unverified and unfixable go to review; findings covered by 0 plans are counted."""
    sev = {"a": "CRITICAL", "b": "MEDIUM", "c": "HIGH", "d": "HIGH", "e": "LOW", "f": "LOW", "x": "HIGH"}
    rec = {"vulns": [{"id": n.upper() + "1", "package": n, "severity": s} for n, s in sev.items()],
           "plans": [_plan("a", clears=["A1"]), _plan("b", top="MEDIUM", clears=["B1"], relationship="transitive"),
                     _plan("c", major=True, top="HIGH", clears=["C1"]), _plan("d", safe="", status="no_fix", top="HIGH", clears=["D1"]),
                     _plan("e", clean=False, top="LOW", clears=["E-ALIAS"]), _plan("f", major=True, top="LOW", clears=["F1"])]}
    rec["vulns"][4]["aliases"] = ["E-ALIAS"]                             # a plan may name the finding by an alias
    rem = roadmap.build_remediation(rec)
    assert {r["component"]: r["stage"] for r in rem["rows"]} == {"a": "immediate", "b": "days30", "c": "days30", "d": "review",
                                                                 "e": "review", "f": "days90"}
    assert [r["stage"] for r in rem["rows"]] == ["immediate", "days30", "days30", "days90", "review", "review"]
    assert rem["unplanned"] == 1 and rem["total"] == 7 and rem["severity"] == {"CRITICAL": 1, "HIGH": 3, "MEDIUM": 1, "LOW": 2}
    md = roadmap.render_remediation(rem, "2026-12-24T00:00:00+00:00", ["1 package(s) were never queried"])
    assert "never queried" in md and "조치 계획에 없는 취약점: 1건" in md and "(전이 의존성)" in md and "미판정" in md


def test_coverage_gaps_reach_every_document_and_block_vulnerability_comparison(tmp_path):
    """AC: BSA-AC-1347, BSA-AC-1348 - an offline run says so everywhere, and it is never compared as 'resolved'."""
    m, bundle, _ = _onboard(tmp_path)
    for name in ("cover.md", "remediation.md", "executive_summary.md"):
        assert "측정 한계" in (bundle / name).read_text(encoding="utf-8"), name
    diag = json.loads((bundle / "diagnosis.json").read_text(encoding="utf-8"))
    assert diag["vulns_measured"] is False
    text = roadmap.render_progress(roadmap.compare(diag, diag))
    assert "비교 불가" in text and "해소 0" in text                       # the gaps were judged, the findings were not


def test_compare_names_resolved_new_and_remaining():
    """AC: BSA-AC-1348 - resolved / new / remaining for gaps and findings; another project is refused."""
    old = {"schema": roadmap.SCHEMA, "project": "p", "report_date": "2026-11-01", "score_pct": 25.0, "assessed": True,
           "gaps": ["support_period", "triage_disclosure"], "vulns_measured": True, "vulns": [["a", "A1"], ["b", "B1"]]}
    new = dict(old, report_date="2026-12-01", score_pct=None, gaps=["support_period", "vex_document"], vulns=[["b", "B1"], ["c", "C1"]])
    c = roadmap.compare(old, new)
    assert c["gaps"] == {"resolved": ["triage_disclosure"], "new": ["vex_document"], "remaining": ["support_period"]}
    assert c["vulns"] == {"resolved": [("a", "A1")], "new": [("c", "C1")], "remaining": 1}
    text = roadmap.render_progress(c)
    assert "25.0% → 미판정" in text and "- a A1" in text and "- c C1" in text and "보고되지 않았다는 뜻" in text
    with pytest.raises(ValueError):
        roadmap.compare(old, dict(new, project="other"))


def test_decisions_count_only_when_they_settle_a_finding(tmp_path):
    """AC: BSA-AC-1349 - a decision about another finding is no disposition; a matching one reaches the VEX."""
    _, _, ev = _onboard(tmp_path)
    folder, rec = next(iter(project_records(str(ev)).values()))
    rec["vulns"] = [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2020-0001"], "package": "lodash", "version": "4.17.21",
                     "severity": "HIGH"}]
    store = ev / ".triage.json"
    why = {"status": "false-positive", "justification": "vulnerable_code_not_in_execute_path", "note": "the code path is not reachable here"}

    def checks():
        return {c["id"]: c for c in consulting_pack.assess(rec, folder)["checks"]}

    store.write_text(json.dumps({"CVE-1999-9999": why}), encoding="utf-8")
    assert checks()["triage_disclosure"]["status"] == "gap"
    store.write_text(json.dumps({"CVE-1999-9999": why, "CVE-2020-0001": why}), encoding="utf-8")
    ready = checks()
    assert ready["triage_disclosure"]["status"] == "pass"
    consulting_pack.build_pack(rec, folder, str(tmp_path / "pack"))
    vex = json.loads((tmp_path / "pack" / "vex.json").read_text(encoding="utf-8"))
    assert [s["status"] for s in vex["statements"]] == ["not_affected"]
    assert "components" in ready["sbom_machine_readable"]["basis"]        # the stored document was read, not reported missing
    fixes = " ".join(c["fix"] for c in ready.values())
    assert "BTS_SBOM_" not in fixes and "탭" not in fixes


def test_client_onboarding_writes_the_bundle_and_leaves_the_source_alone(tmp_path):
    """AC: BSA-AC-1346 - 11 files, escaped report, record outside the client folder, no local path, source unchanged."""
    m, bundle, ev = _onboard(tmp_path, client="<ACME|Co>")
    assert sorted(os.listdir(bundle)) == FILES == sorted(os.path.basename(a) for a in m["artifacts"])
    cover = (bundle / "cover.md").read_text(encoding="utf-8")
    assert roadmap.DISCLAIMER in cover and "<ACME\\|Co>" in cover
    page = (bundle / "report.html").read_text(encoding="utf-8")
    assert "<ACME" not in page and "&lt;ACME|Co&gt;" in page and page.count("<section>") == 3 and "<table>" in page
    local = str(tmp_path)
    for name in FILES:
        text = (bundle / name).read_text(encoding="utf-8")
        assert not any(p in text for p in (local, local.replace("\\", "/"), json.dumps(local)[1:-1])), name
    assert ev.is_dir()
    assert os.listdir(tmp_path / "shop") == ["package.json"] and (tmp_path / "shop" / "package.json").read_text(encoding="utf-8") == PKG


def _nodegoat():
    hit = project_records(os.path.join(REPO, "evidence", "runs")).get("NodeGoat")
    if not hit:
        pytest.skip("evidence/runs/NodeGoat is not on this machine (gitignored): the measured check did not run")
    return hit


def test_nodegoat_measured_record_is_fully_placed():
    """AC: BSA-AC-1346, BSA-AC-1347 - integration on the measured NodeGoat record: every check and every plan exactly once."""
    folder, rec = _nodegoat()
    ready = consulting_pack.assess(rec, folder)
    road = roadmap.build_roadmap(ready, None)
    placed = sorted(i["id"] for k in ("immediate", "days30", "days90") for i in road[k])
    assert placed == sorted(c["id"] for c in ready["checks"] if c["status"] != "pass")
    assert [len(road[k]) for k in ("immediate", "days30", "days90")] == [3, 3, 1]      # measured 2026-12-24
    assert all("| %s |" % cid in roadmap.render_md(road) for cid in placed)
    rem = roadmap.build_remediation(rec)
    assert len(rem["rows"]) == len(rec["plans"]) and rem["unplanned"] == 0 and sum(rem["severity"].values()) == len(rec["vulns"])


def test_cli_writes_the_bundle_and_compares_with_a_baseline(tmp_path, capsys):
    """AC: BSA-AC-1346, BSA-AC-1348 - E2E: cra-roadmap --out writes 11 files, --baseline adds progress.md; refusals write nothing."""
    _, first, ev = _onboard(tmp_path, out="first")
    name = next(iter(project_records(str(ev))))

    def run(*extra):
        return cli.main(["cra-roadmap", "--project", name, "--evidence", str(ev), *extra])

    out = tmp_path / "bundle"
    assert run("--out", str(out)) == 0
    assert sorted(os.listdir(out)) == FILES and HEADER in capsys.readouterr().out
    again = tmp_path / "again"
    assert run("--out", str(again), "--baseline", str(first)) == 0
    assert sorted(os.listdir(again)) == sorted(FILES + ["progress.md"])
    assert "재진단 비교" in (again / "report.html").read_text(encoding="utf-8")
    other = json.loads((first / "diagnosis.json").read_text(encoding="utf-8"))
    (tmp_path / "other.json").write_text(json.dumps(dict(other, project="other")), encoding="utf-8")
    for bad in (str(tmp_path / "other.json"), str(tmp_path / "missing.json")):
        assert run("--out", str(tmp_path / "refused"), "--baseline", bad) == 2
    assert not (tmp_path / "refused").exists()
    assert run("--baseline", str(first)) == 2                              # a comparison without a bundle
    assert run() == 0
    assert cli.main(["cra-roadmap", "--project", "no-such", "--evidence", str(ev)]) == 2


def test_the_client_copy_of_the_sbom_has_no_local_path_or_credential():
    """AC: BSA-AC-1346 - lineage values that are local paths keep the last name, a URL loses its userinfo, others stay."""
    values = {"source": r"C:\Users\someone\client\shop", "remote": "https://user:token@git.example.com/org/shop.git",
              "branch": "feature/x", "commit": "abc123", "ref": "file:///home/someone/shop/"}
    doc = {"metadata": {"timestamp": "t", "properties": [{"name": "bts-sbom:lineage:" + k, "value": v} for k, v in values.items()]
                        + [{"name": "other", "value": "/usr/lib"}]}}
    got = {p["name"].split(":")[-1]: p["value"] for p in consulting_pack.client_copy(doc)["metadata"]["properties"]}
    assert got == {"source": "shop", "remote": "https://git.example.com/org/shop.git", "branch": "feature/x", "commit": "abc123",
                   "ref": "shop", "other": "/usr/lib"}
    assert doc["metadata"]["properties"][0]["value"] == values["source"]          # the record's own document is untouched
