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


def test_grade_ahead_is_current():
    """회귀: 현재 버전이 최신보다 높을 때 minor_behind/patch_behind로 떨어지지 않는다."""
    assert _grade("2.0.0", "1.5.0") == "current"
    assert _grade("2.2.0", "2.1.5") == "current"
    assert _grade("3.3.1", "3.1.7") == "current"


def test_check_picks_true_highest_stable_and_filters_direct():
    """회귀: deps.dev 배열이 정렬되지 않아도 semver 최고 안정 버전을 고르고 transitive를 건너뛴다."""
    from bts_sbom_app.dep_age import check

    fake_db = {
        ("MAVEN", "cn.hutool:hutool-all"): [
            {"versionKey": {"version": "4.0.0"}},
            {"versionKey": {"version": "5.8.12"}},
            {"versionKey": {"version": "6.0.0-alpha1"}},
        ],
        ("MAVEN", "com.alibaba:fastjson"): [
            {"versionKey": {"version": "1.1.15"}},
            {"versionKey": {"version": "1.2.83"}},
            {"versionKey": {"version": "2.0.53"}},
        ],
        ("MAVEN", "com.alibaba:QLExpress"): [
            {"versionKey": {"version": "3.1.7"}},
            {"versionKey": {"version": "3.3.2"}},
        ],
    }
    rec = {
        "components": [
            {"name": "cn.hutool:hutool-all", "version": "5.8.10", "ecosystem": "Maven", "relationship": "direct"},
            {"name": "com.alibaba:fastjson", "version": "1.2.24", "ecosystem": "Maven", "relationship": "direct"},
            {"name": "com.alibaba:QLExpress", "version": "3.3.1", "ecosystem": "Maven", "relationship": "direct"},
            {"name": "org.transitive:lib", "version": "1.0.0", "ecosystem": "Maven", "relationship": "transitive"},
        ]
    }
    res = check(rec, query_fn=lambda eco, name: fake_db.get((eco.upper(), name), []))
    by_name = {r["name"]: r for r in res["rows"]}
    assert res["total"] == 3 and res["skipped_transitive"] == 1
    assert by_name["cn.hutool:hutool-all"]["latest"] == "5.8.12"
    assert by_name["cn.hutool:hutool-all"]["grade"] == "patch_behind"
    assert by_name["com.alibaba:fastjson"]["latest"] == "2.0.53"
    assert by_name["com.alibaba:fastjson"]["grade"] == "major_behind"
    assert by_name["com.alibaba:QLExpress"]["latest"] == "3.3.2"
    assert by_name["com.alibaba:QLExpress"]["grade"] == "patch_behind"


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


def test_http_dep_age_route_offline(tmp_path, monkeypatch):
    """AC: BSA-AC-1600 — GET /api/dep-age/<project> 라우트 통합 검증 (네트워크 모킹)."""
    from bts_sbom_app import dep_age, parity_api, pipeline, server
    ev = str(tmp_path / "ev")
    rec = {"schema": pipeline.PROJECT_SCHEMAS_ACCEPTED[0], "name": "ageproj", "components": [
        {"name": "requests", "version": "2.28.0", "ecosystem": "PyPI", "relationship": "direct"},
        {"name": "urllib3", "version": "1.26.0", "ecosystem": "PyPI", "relationship": "transitive"},
    ]}
    pipeline.persist(rec, ev)
    monkeypatch.setattr(dep_age, "_all_versions", lambda eco, name: [
        {"versionKey": {"version": "2.27.0"}},
        {"versionKey": {"version": "2.32.3"}},
        {"versionKey": {"version": "3.0.0a1"}},
    ])
    st = server.State(".", ev, None)
    r = parity_api.route("GET", "/api/dep-age/ageproj", {"max_components": ["10"]}, {}, st)
    assert r and r[0] == 200
    assert r[1]["total"] == 1 and r[1]["skipped_transitive"] == 1
    assert r[1]["rows"][0]["latest"] == "2.32.3" and r[1]["rows"][0]["grade"] == "minor_behind"
