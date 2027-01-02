# -*- coding: utf-8 -*-
"""dep_age.py: the dependency age/freshness report (the Snyk dependency freshness convergence,
clean-room). AC: BSA-AC-1600.

계약: 각 의존성의 현재 버전을 deps.dev 최신 버전과 비교하여 등급(current/patch_behind/minor_behind/
major_behind/unknown)을 산정한다. 노후도는 CVE 유무와 무관한 선제적 공급망 위험 지표이며, 업그레이드
결정은 운영자의 몫이다. deps.dev 조회 실패는 unknown으로 정직 보고한다.
"""
import os

from bts_sbom_app.dep_age import _grade, _parse_semver, render_md, write_report


def test_grade_current():
    assert _grade("2.31.0", "2.31.0") == "current"


def test_grade_patch_behind():
    assert _grade("2.31.0", "2.31.1") == "patch_behind"


def test_grade_minor_behind():
    assert _grade("2.30.0", "2.31.0") == "minor_behind"


def test_grade_major_behind():
    assert _grade("1.5.1", "3.5.12") == "major_behind"


def test_grade_unknown_version_format():
    assert _grade("abc", "1.0.0") == "unknown"
    assert _grade("1.0", "1.0.0") == "current"                # 2-part semver: minor만 비교


def test_parse_semver_variants():
    assert _parse_semver("2.31.0") == [2, 31, 0]
    assert _parse_semver("v1.2") == [1, 2, 0]
    assert _parse_semver("3.5.12.RELEASE") == [3, 5, 12]
    assert _parse_semver("abc") is None


def test_check_reports_grades(tmp_path):
    """deps.dev 조회 없이 _grade 함수를 직접 테스트 (네트워크 독립)."""
    # 실제 check()는 deps.dev 조회가 필요하므로 여기서는 등급 함수만 검증
    assert _grade("1.0.0", "2.0.0") == "major_behind"
    assert _grade("3.5.12", "3.5.12") == "current"
    assert _grade("2.9.0", "2.9.9") == "patch_behind"


def test_render_and_report(tmp_path):
    """렌더+리포트 파일 산출."""
    res = {"status": "measured", "kind": "dep-age", "total": 2,
           "grades": {"current": 1, "patch_behind": 1, "minor_behind": 0, "major_behind": 0, "unknown": 0},
           "fresh_ratio": 50.0,
           "rows": [{"name": "requests", "version": "2.31.0", "latest": "2.31.0", "grade": "current", "ecosystem": "PyPI"},
                    {"name": "flask", "version": "2.0.0", "latest": "3.0.0", "grade": "major_behind", "ecosystem": "PyPI"}],
           "note": "deps.dev 기준"}
    p1, p2 = write_report(res, str(tmp_path / "out"))
    assert os.path.exists(p1) and os.path.exists(p2)
    md = render_md(res)
    assert "노후도" in md and "신선도" in md
