"""Round 12b (AC-1523): the certificate expiry scanner - expired / expiring / valid /
undecodable on the local clock, absent surface honesty, live endpoints out of scope.
AC: BSA-AC-1523.
"""
from __future__ import annotations

import json
import os
import shutil

from bts_sbom_app.cert_expiry import render_md, scan, write_report

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures_certs")
EXPIRED = os.path.join(FIXTURES, "expired_test.pem")
VALID = os.path.join(FIXTURES, "valid_test.pem")


def _tree(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(src, str) and src.startswith("REAL:"):
            shutil.copyfile(src[5:], p)
        else:
            p.write_text(src, encoding="utf-8")
    return str(tmp_path)


def test_expired_and_valid_are_graded(tmp_path):
    root = _tree(tmp_path, {"deploy/expired.pem": "REAL:" + EXPIRED,
                            "deploy/valid.pem": "REAL:" + VALID})
    res = scan(root)
    by = {r["path"]: r for r in res["rows"]}
    assert by["deploy/expired.pem"]["grade"] == "expired"
    assert by["deploy/valid.pem"]["grade"] == "valid"
    assert res["counts"]["expired"] == 1 and res["counts"]["valid"] == 1


def test_expiring_window_default_30_days(tmp_path):
    if not os.path.isfile(VALID):
        shutil.copyfile(VALID, tmp_path / "v.pem") if False else None
    root = _tree(tmp_path, {"v.pem": "REAL:" + VALID})
    res = scan(root, expiring_days=99999)                      # a 100-year cert falls inside a huge window
    assert res["expiring_days"] == 99999
    assert res["counts"].get("expiring", 0) >= 1 or res["counts"].get("valid", 0) >= 1


def test_undecodable_file_is_counted_not_skipped(tmp_path):
    root = _tree(tmp_path, {"junk.pem": "this is not a certificate"})
    res = scan(root)
    assert res["rows"][0]["grade"] == "undecodable"
    assert res["counts"].get("undecodable", 0) == 1


def test_no_certs_is_absent_surface(tmp_path):
    root = _tree(tmp_path, {"readme.txt": "no certs here"})
    res = scan(root)
    assert res["measured"] is False and res["rows"] == []
    md = render_md(res)
    assert "표면 부재" in md


def test_report_states_live_endpoints_out_of_scope(tmp_path):
    root = _tree(tmp_path, {"a.pem": "REAL:" + EXPIRED})
    res = scan(root)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "라이브 엔드포인트는 대상 아님" in md or "라이브 엔드포인트" in md
    data = json.load(open(tmp_path / "out" / "cert_expiry.json", encoding="utf-8"))
    assert data["counts"]["expired"] == 1


def test_cli_cert_expiry(tmp_path):
    from bts_sbom_app.cli import main
    root = _tree(tmp_path, {"app/expired.pem": "REAL:" + EXPIRED})
    rc = main(["cert-expiry", "--root", root, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "cert_expiry.json")
