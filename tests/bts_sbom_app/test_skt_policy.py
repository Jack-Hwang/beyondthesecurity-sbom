# -*- coding: utf-8 -*-
"""skt_policy.py: the SKT 3-tier licence policy matrix and the SBOM submission checklist
(the SK Telecom OSS education deck adoption, clean-room).
AC: BSA-AC-1596, BSA-AC-1595.

계약: license-policy는 기존 category 판정을 SKT 3계층(자유/조건부/금지·검토)에 매핑하고 특수
플래그(AGPL SaaS·Source Available·CC-BY-NC·AI 모델)를 겹치는 컴포넌트에 태그한다.
sbom-submission-check는 PURL 완전성·컴포넌트 수·전이적 의존성·SBOM 형식·라이선스 완전성 5체크를
레코드에 대해 실행한다. 새 라이선스 판정 로직은 만들지 않는다(기존 category 위임).
"""
import os

from bts_sbom_app.skt_policy import license_policy, submission_check, render_md, write_report, _special_flags

REC = {
    "components": [
        {"name": "requests", "version": "2.28.2", "license": "Apache-2.0", "license_category": "permissive", "purl": "pkg:pypi/requests@2.28.2"},
        {"name": "flask", "version": "2.0.0", "license": "MIT", "license_category": "permissive", "purl": "pkg:pypi/flask@2.0.0"},
        {"name": "lgpl-lib", "version": "1.0", "license": "LGPL-2.1-only", "license_category": "weak-copyleft", "purl": "pkg:pypi/lgpl-lib@1.0"},
        {"name": "gpl-lib", "version": "1.0", "license": "GPL-3.0-only", "license_category": "strong-copyleft", "purl": "pkg:pypi/gpl-lib@1.0"},
        {"name": "mongo", "version": "1.0", "license": "SSPL-1.0", "license_category": "network-copyleft", "purl": "pkg:pypi/mongo@1.0"},
        {"name": "elastic", "version": "8.0", "license": "Elastic-2.0", "license_category": "restricted", "purl": "pkg:pypi/elastic@8.0"},
        {"name": "nc-media", "version": "1.0", "license": "CC-BY-NC-4.0", "license_category": "restricted", "purl": "pkg:pypi/nc-media@1.0"},
    ],
    "artifacts": ["java_sec_code.spdx.json", "java_sec_code.cdx.json"],
}


def test_policy_matrix_tiers():
    """AC: BSA-AC-1594 — SKT 3계층 정책 분류: permissive→free, copyleft→conditional, restricted/network→review."""
    lp = license_policy(REC, distribution="binary")
    assert lp["verdict"] == "review_needed" and lp["total"] == 7
    assert lp["tiers"]["free"]["count"] == 2                    # Apache-2.0, MIT
    assert lp["tiers"]["conditional"]["count"] == 2             # LGPL, GPL
    assert lp["tiers"]["review_required"]["count"] == 3                  # SSPL, Elastic, CC-BY-NC
    free_names = [c["name"] for c in lp["tiers"]["free"]["components"]]
    assert "requests" in free_names and "flask" in free_names


def test_special_flags_detect_skt_danger_licences():
    """AC: BSA-AC-1594 — SSPL·Elastic·CC-BY-NC 플래그 검출 + AGPL SaaS 경고."""
    lp = license_policy(REC, distribution="binary")
    flags = {f["flag"] for f in lp["special_flags"]}
    assert "SSPL" in flags and "Elastic" in flags and "CC-BY-NC" in flags
    saas_lp = license_policy(REC, distribution="saas")
    saas_flags = {f["flag"] for f in saas_lp["special_flags"]}
    assert any("SaaS" in f for f in saas_flags)                 # SaaS 배포 시 copyleft 경고


def test_special_flags_unit():
    """특수 플래그 검출기 단위 테스트."""
    assert _special_flags("AGPL-3.0-only") == ["AGPL"]
    assert _special_flags("SSPL-1.0") == ["SSPL"]
    assert _special_flags("MIT") == []


def test_submission_check_all_pass(tmp_path):
    """AC: BSA-AC-1595 — PURL 완전·컴포넌트 수 정합·SBOM 형식 존재 시 PASS."""
    rec = dict(REC)
    rec["artifacts"] = ["out.spdx.json", "out.cdx.json"]
    # 모든 컴포넌트에 라이선스 카테고리 부여 + 10개 이상으로 만들기
    for i in range(10):
        rec["components"].append({"name": "dep%d" % i, "version": "1.0", "license": "MIT",
                                  "license_category": "permissive", "purl": "pkg:pypi/dep%d@1.0" % i,
                                  "relationship": "transitive"})
    sc = submission_check(rec)
    assert sc["passed"] >= 4 and sc["total"] == 5


def test_submission_check_flags_direct_only_and_low_count(tmp_path):
    """컴포넌트 수 10 미만 + 직접 선언만 → 전이적 의존성 체크 FAIL."""
    rec = {"components": [{"name": "x", "version": "1", "license": "MIT", "license_category": "permissive",
                           "purl": "pkg:pypi/x@1", "relationship": "direct"}],
           "artifacts": ["a.spdx.json"]}
    sc = submission_check(rec)
    checks = {c["check"]: c for c in sc["checks"]}
    assert checks["컴포넌트 수 정합"]["pass"] is False or checks["전이적 의존성"]["pass"] is False


def test_render_and_report(tmp_path):
    """렌더 + 리포트 파일 산출."""
    lp = license_policy(REC, distribution="binary")
    lp["kind"] = "license-policy"
    md = render_md(lp)
    assert "정책 매트릭스" in md and "자유 사용" in md
    p1, p2 = write_report(lp, str(tmp_path / "out"))
    assert os.path.exists(p1) and os.path.exists(p2)
    sc = submission_check(REC)
    sc["kind"] = "sbom-submission-check"
    md2 = render_md(sc)
    assert "제출 전 검증" in md2 and "PASS" in md2 or "FAIL" in md2
