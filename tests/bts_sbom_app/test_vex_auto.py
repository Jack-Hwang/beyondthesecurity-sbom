# -*- coding: utf-8 -*-
"""vex_auto.py: the vulnerability fixability classifier and the VEX auto-generator
(the Snyk Computed Fixability convergence, clean-room).
AC: BSA-AC-1598 (fixability), BSA-AC-1599 (vex-auto).

계약: fixability는 레코드의 취약점을 auto_fixable(안전 버전 존재+패치 레인 적용 가능)/
manual_pin(수동 핀 처방)/no_fix(수정 버전 없음)로 분류하고, vex-auto는 분류 결과를 OpenVEX
문서로 자동 생성한다(affected 문에 action_statement로 수정 경로 명시). 모든 수치는 레코드의
plan/results에서 위임 — 새 판정 로직이 아니다.
"""
import json
import os

from bts_sbom_app.vex_auto import classify, vex_auto, render_md, write_report

REC = {
    "name": "demo",
    "vulns": [
        {"id": "CVE-2024-0001", "package": "requests", "version": "2.19.1", "severity": "HIGH", "fixed_version": "2.31.0"},
        {"id": "CVE-2024-0002", "package": "flask", "version": "2.0.0", "severity": "MEDIUM", "fixed_version": "3.0.0"},
        {"id": "CVE-2024-0003", "package": "old-lib", "version": "1.0", "severity": "LOW", "fixed_version": ""},
    ],
    "plans": [
        {"component": "requests", "status": "upgrade", "safe_version": "2.31.0", "files": ["requirements.txt"]},
        {"component": "flask", "status": "upgrade", "safe_version": "3.0.0", "files": ["requirements.txt"]},
        {"component": "old-lib", "status": "no_fix", "files": ["requirements.txt"]},
    ],
}


def test_classify_auto_fixable_and_no_fix():
    """AC: BSA-AC-1598 — 안전 버전·패치 레인·전이 여부로 4분류 및 정직 판정."""
    r = classify(REC)
    by_id = {f["id"]: f["fixability"] for f in r["findings"]}
    assert by_id["CVE-2024-0001"] == "auto_fixable"
    assert by_id["CVE-2024-0002"] == "auto_fixable"
    assert by_id["CVE-2024-0003"] == "no_fix"
    assert r["summary"]["total"] == 3 and r["summary"]["auto_fixable"] == 2 and r["summary"]["no_fix"] == 1
    assert r["verdict"] == "mixed"
    only_nofix = classify({"name": "x", "vulns": [REC["vulns"][2]], "plans": [REC["plans"][2]]})
    assert only_nofix["verdict"] == "no_fix"
    trans = classify({
        "name": "t",
        "components": [{"name": "sublib", "relationship": "transitive"}],
        "vulns": [{"id": "CVE-2024-0099", "package": "sublib", "version": "1.0", "severity": "HIGH", "fixed_version": "1.2"}],
        "plans": [],
    })
    assert trans["findings"][0]["fixability"] == "transitive" and trans["summary"]["transitive"] == 1


def test_vex_auto_generates_valid_openvex():
    """AC: BSA-AC-1599 — 미패치 취약점은 fixed로 위장하지 않고 affected + action_statement로 발행한다."""
    vex = vex_auto(REC)
    assert vex["kind"] == "vex-auto" and vex["status"] == "measured"
    doc = vex["vex"]
    assert doc["author"] == "bts_sbom_app"
    assert len(doc["statements"]) == 3
    assert vex["summary"]["total"] == 3
    by_cve = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    # Unpatched findings must NEVER claim status='fixed' before a re-scan proves absence
    assert by_cve["CVE-2024-0001"]["status"] == "affected"
    assert "Auto-fixable" in by_cve["CVE-2024-0001"]["action_statement"]
    assert by_cve["CVE-2024-0003"]["status"] == "affected"
    assert "No fixed version" in by_cve["CVE-2024-0003"]["action_statement"]
    # Explicit verified_fixed_ids (proven absent by re-scan) do emit status='fixed'
    vex2 = vex_auto(REC, verified_fixed_ids=["CVE-2024-0001"])
    by_cve2 = {s["vulnerability"]["name"]: s for s in vex2["vex"]["statements"]}
    assert by_cve2["CVE-2024-0001"]["status"] == "fixed"
    assert by_cve2["CVE-2024-0002"]["status"] == "affected"


def test_render_and_report(tmp_path):
    """렌더+리포트 파일 산출 (md + json)."""
    cls = classify(REC)
    cls["kind"] = "fixability"
    md = render_md(cls)
    assert "수정 가능성" in md and "auto_fixable" in md
    p1, p2 = write_report({**cls, "kind": "fixability"}, str(tmp_path / "out"))
    assert os.path.exists(p1) and os.path.exists(p2)
    vex = vex_auto(REC)
    md2 = render_md(vex)
    assert "VEX" in md2
    files = write_report(vex, str(tmp_path / "out"))
    assert all(os.path.exists(f) for f in files)


def test_vex_auto_report_files_carry_kind(tmp_path):
    """AC: BSA-AC-1599 — write_report가 kind별 파일을 산출하고 vex JSON을 포함한다."""
    rec = {"name": "demo", "vulns": REC["vulns"], "plans": REC["plans"]}
    vex = vex_auto(rec)
    vex["kind"] = "vex-auto"
    p1, p2, p3 = write_report(vex, str(tmp_path / "out"))
    assert os.path.exists(p1) and os.path.exists(p2) and os.path.exists(p3)
    j = json.load(open(p3, encoding="utf-8"))
    assert j["author"] == "bts_sbom_app" and len(j["statements"]) == 3


def test_http_fixability_and_vex_auto_routes(tmp_path):
    """AC: BSA-AC-1598 / BSA-AC-1599 — GET /api/fixability/<p> 및 /api/vex-auto/<p> 통합 검증."""
    from bts_sbom_app import parity_api, pipeline, server
    ev = str(tmp_path / "ev")
    pipeline.persist(dict(REC, schema=pipeline.PROJECT_SCHEMAS_ACCEPTED[0], components=[{"name": "requests", "version": "2.19.1", "purl": "pkg:pypi/requests@2.19.1", "license": "Apache-2.0", "license_category": "permissive"}]), ev)
    st_obj = server.State(".", ev, None)
    r1 = parity_api.route("GET", "/api/fixability/demo", {}, {}, st_obj)
    assert r1 and r1[0] == 200 and r1[1]["summary"]["auto_fixable"] == 2
    r2 = parity_api.route("GET", "/api/vex-auto/demo", {}, {}, st_obj)
    assert r2 and r2[0] == 200 and len(r2[1]["statements"]) == 3
    assert all(s["status"] == "affected" for s in r2[1]["statements"])


def test_http_skt_and_submission_routes(tmp_path):
    """AC: BSA-AC-1596 / BSA-AC-1595 — GET /api/skt/license-policy/<p> 및 /api/skt/submission-check/<p> 통합 검증."""
    from bts_sbom_app import parity_api, pipeline, server
    ev = str(tmp_path / "ev")
    rec = dict(REC, schema=pipeline.PROJECT_SCHEMAS_ACCEPTED[0], components=[
        {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0", "license": "Apache-2.0", "license_category": "permissive", "relationship": "direct"},
        {"name": "agpl-pkg", "version": "1.0.0", "purl": "pkg:pypi/agpl-pkg@1.0.0", "license": "AGPL-3.0", "license_category": "network-copyleft", "relationship": "transitive"},
    ], artifacts={"cdx": "demo.cdx.json", "spdx": "demo.spdx.json"})
    pipeline.persist(rec, ev)
    st_obj = server.State(".", ev, None)
    r1 = parity_api.route("GET", "/api/skt/license-policy/demo", {"distribution": ["saas"]}, {}, st_obj)
    assert r1 and r1[0] == 200 and r1[1]["tiers"]["free"]["count"] == 1 and r1[1]["tiers"]["review_required"]["count"] == 1
    assert any("AGPL" in f["flag"] for f in r1[1]["special_flags"])
    r2 = parity_api.route("GET", "/api/skt/submission-check/demo", {}, {}, st_obj)
    assert r2 and r2[0] == 200 and r2[1]["total"] == 5 and r2[1]["passed"] == 3
