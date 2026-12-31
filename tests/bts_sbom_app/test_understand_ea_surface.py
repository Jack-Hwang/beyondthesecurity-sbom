# -*- coding: utf-8 -*-
"""understand_ea_surface + CLI verbs + API routes: the INTEGRATION direction (round 59) - the
0.7.x REA modules had their own suites but no product entry point; these tests pin the surfaces
through the real product entries (cli.main dispatch and the server routes).
AC: BSA-AC-1575 (understand-catalog), BSA-AC-1576 (ea-contracts), BSA-AC-1577 (ea-model-verify,
umlprofile-validate) - measured numbers come from the underlying REA modules, never synthesised;
unavailable/not_present are the honest states on machines without the REA carve.
"""
import json
import os

from bts_sbom_app import cli
from bts_sbom_app.understand_ea_surface import (
    check_ea, check_model_verify, check_understand, check_umlprofile, render_md, write_report)


def _run_cli(args):
    import io as _io
    import contextlib
    buf = _io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(list(args) + ["--json"])
    out = buf.getvalue()
    data = {}
    if "{" in out:
        try:
            data = json.loads(out[out.index("{"):out.rindex("}") + 1])
        except ValueError:
            pass
    return rc, data, out


def test_understand_catalog_reports_the_measured_carve():
    """AC: BSA-AC-1575 — CodeCheck 2,266·계측법 사다리·upython 38·언어 카탈로그(가이드: 실측값만)."""
    rc, j, _ = _run_cli(["understand-catalog"])
    assert rc == 0 and j["status"] in ("measured", "unavailable")
    if j["status"] == "measured":                      # REA carve가 있는 머신: 실측값 단정
        assert j["codecheck"] >= 2000                  # AC-1342의 2,266 카탈로그 계열
        assert j["upython_classes"] >= 30              # reflection 38클래스 계열
        assert j["languages"] >= 10
    u = check_understand()
    md = render_md({**u, "kind": "understand-catalog"})
    assert "CodeCheck" in md and "upython" in md
    p1, p2 = write_report({**u, "kind": "understand-catalog"}, u"이 테스트는 쓰지 않는다")
    assert p1.endswith("understand_catalog.md")


def test_ea_contracts_reports_the_verification_surface():
    """AC: BSA-AC-1576 — 검증 계약 6메서드·java surface·카빙 프로파일 33."""
    rc, j, _ = _run_cli(["ea-contracts"])
    assert rc == 0 and j["status"] == "measured"
    assert j["contract_methods"] == 6                  # R6-4: 외부 호출 가능 계약 6메서드
    assert j["java_classes"] >= 140                    # AC-1342의 eaapi 143클래스 계열
    assert j["profiles"] == 33                         # EA 17.2 R6 카빙 프로파일
    e = check_ea()
    md = render_md({**e, "kind": "ea-contracts"})
    assert "ValidateDiagram" in md and "R6-4" in md


def test_model_verify_honest_states(tmp_path):
    """AC: BSA-AC-1577 — 없는 DB는 not_present(정직), sblo 스토어는 282/94·코어 10/10 재현."""
    rc, j, _ = _run_cli(["ea-model-verify", "--db", str(tmp_path / "nope.db")])
    assert rc == 0 and j["status"] == "not_present"
    md = render_md(check_model_verify(str(tmp_path / "nope.db")))
    assert "not found" in md or "없다" in md


def test_model_verify_measures_the_built_store(tmp_path):
    """AC: BSA-AC-1577 — 실제 구축 스토어에서 282/94·코어 10/10·커버리지 15~25% 재현."""
    from bts_sbom_app.sblo import model_db as M, ea_rea6
    dbp = str(tmp_path / "m.db")
    db = M.ModelDb(dbp)
    pid = db.add_package("com.demo")
    a = db.add_object("Requests", "Component", package_id=pid, version="2.19.1")
    b = db.add_object("Flask", "Component", package_id=pid, version="3.0")
    db.add_attribute(a, "license", "Apache-2.0")
    db.add_connector(a, b, "Usage")
    did = db.add_diagram("demo")
    db.place_in_diagram(did, a)
    db.close()
    rc, j, _ = _run_cli(["ea-model-verify", "--db", dbp])
    assert rc == 0 and j["status"] == "measured"
    r = ea_rea6.verify_model_tables(dbp)
    assert r["measured_total"] == 282 and r["base_total"] == 94
    assert r["core_complete"] is True and r["base_total"] == 94
    assert 15 <= r["covered_pct"] <= 25
    md = render_md(check_model_verify(dbp))
    assert "정직 부분" in md and "282" in md


def test_umlprofile_validate_real_carve_and_not_present():
    """AC: BSA-AC-1577 — EA 실물 카빙 XML에서 ok=True·검사 6종, 없는 파일은 not_present."""
    import glob
    prof = glob.glob(r"C:/firebaseprojects/REA/scitools/r6_evidence/umlprofile_00_*.xml")
    if not prof:
        prof = glob.glob(r"F:/REA projects/REA/scitools/r6_evidence/umlprofile_00_*.xml")
    if not prof:                                       # 카빙 데이터 없는 머신: 정직 not_present
        rc, j, _ = _run_cli(["umlprofile-validate", "--file", "nope.xml"])
        assert rc == 0 and j["status"] == "not_present"
        return
    rc, j, _ = _run_cli(["umlprofile-validate", "--file", prof[0]])
    assert rc == 0 and j["status"] == "measured" and j["ok"] is True
    md = render_md(check_umlprofile(prof[0]))
    assert "root_umlprofile" in md


def test_api_routes_serve_the_surfaces(tmp_path):
    """AC: BSA-AC-1575/1576 — 서버 라우트가 같은 실측 표면을 JSON으로 서빙한다."""
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer
    from bts_sbom_app import server as server_mod
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    st = server_mod.State(root, os.path.join(root, "evidence"), None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_mod.make_handler(st))
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/api/understand/catalog" % port, timeout=10) as res:
            body = json.load(res)
        assert body["status"] in ("measured", "unavailable")
        if body["status"] == "measured":
            assert body["codecheck"]["count"] >= 2000
        with urllib.request.urlopen("http://127.0.0.1:%d/api/ea/contracts" % port, timeout=10) as res:
            body = json.load(res)
        assert body["status"] == "measured" and body["verification_contract"]["count"] == 6
    finally:
        httpd.shutdown()


def test_cli_verb_registration_three_points():
    """cli_ext 신동사 3점 세트(COMMANDS choices 원장·add_parser·디스패치) — 조용한 rc=2 예방."""
    from bts_sbom_app import cli_ext
    src = open(cli_ext.__file__, encoding="utf-8").read()
    for verb in ("understand-catalog", "ea-contracts", "ea-model-verify", "umlprofile-validate"):
        assert verb in cli_ext.COMMANDS                                   # 점1: choices 원장
        assert ('sub.add_parser("%s"' % verb) in src                      # 점2: 파서 등록
        assert ('a.cmd == "%s"' % verb) in src                            # 점3: 디스패치
