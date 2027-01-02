# -*- coding: utf-8 -*-
"""pqc_readiness.py: Post-Quantum Cryptography readiness, HNDL exposure, crypto-agility
redesign advisor and SBOM crypto-library inventory (NIST IR 8547 / FIPS 203-205).
AC: BSA-AC-1601.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.pqc_readiness import (
    assess_record,
    assess_tree,
    crypto_libraries_from_record,
    render_md,
    write_report,
)


def _make_tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return str(tmp_path)


def test_assess_tree_mixed_classical_shor_and_pqc(tmp_path):
    """AC: BSA-AC-1601 — 4계층 분류·HNDL 위험도·준비도 점수·암호 민첩성 측정."""
    root = _make_tree(tmp_path, {
        "tls.cfg": "min=TLS 1.0\nmax=TLS 1.3\n",
        "auth.py": "algo = 'RSA'\nsig = 'ECDSA'\nh = hashlib.md5(b'x')\n",
        "sym.py": "c = AES-128-GCM\n",
        "pqc.py": "kem = ML-KEM-768\nsig2 = ML-DSA-65\nh2 = hashlib.sha256(b'y')\n",
    })
    res = assess_tree(root)
    assert res["status"] == "measured" and res["source_present"] is True
    c = res["counts"]
    assert c["classically_broken"] >= 2      # md5 + TLS 1.0
    assert c["shor_broken"] >= 2             # rsa + ecdsa
    assert c["grover_weakened"] >= 1         # aes-128
    assert c["pqc_ready"] >= 3               # ml-kem + ml-dsa + sha2 + TLS 1.3
    assert res["hndl_risk"] == "critical"    # TLS 1.0 + Shor-broken co-occur
    assert res["readiness_score"] is not None and 0.0 < res["readiness_score"] < 100.0
    assert res["agility"]["agility_level"] == "hardcoded"
    priorities = {r["priority"] for r in res["recommendations"]}
    assert {"P0-IMMEDIATE", "P1-HNDL", "P2-SYMMETRIC", "P2-ARCHITECTURE"} <= priorities


def test_assess_tree_pqc_ready_and_abstracted(tmp_path):
    """PQC-ready 알고리즘 + CryptoFactory 추상화 사용 시 높은 점수와 low HNDL."""
    root = _make_tree(tmp_path, {
        "crypto_provider.py": (
            "class CryptoFactory:\n"
            "    kem = 'ML-KEM-768'\n"
            "    sig = 'ML-DSA-65'\n"
            "    sym = 'AES-256-GCM'\n"
            "    ctx = SSLContext()\n"
        ),
    })
    res = assess_tree(root)
    assert res["status"] == "measured"
    assert res["counts"]["shor_broken"] == 0 and res["counts"]["classically_broken"] == 0
    assert res["counts"]["pqc_ready"] == res["counts"]["total"]
    assert res["readiness_score"] == 100.0
    assert res["hndl_risk"] == "low"
    assert res["agility"]["agility_level"] == "abstracted"


def test_assess_tree_empty_is_honest_unmeasured_score(tmp_path):
    """암호 자산이 0건이면 100%로 지어내지 않고 readiness_score=None."""
    root = _make_tree(tmp_path, {"hello.txt": "plain text only\n"})
    res = assess_tree(root)
    assert res["status"] == "no_crypto_found"
    assert res["readiness_score"] is None
    assert res["hndl_risk"] == "none"


def test_assess_missing_tree_not_present(tmp_path):
    res = assess_tree(str(tmp_path / "does_not_exist"))
    assert res["status"] == "not_present" and res["source_present"] is False
    assert res["readiness_score"] is None


def test_assess_tree_respects_max_files_budget_honestly(tmp_path):
    """회귀: 대형 모노레포(자기 자신 스캔)에서 _attic을 건너뛰고 max_files 상한·truncated를 정직 보고한다."""
    files = {f"f{i}.py": "h = hashlib.sha256(b'x')\n" for i in range(10)}
    files["_attic/old.py"] = "x = 'MD5'\n"
    root = _make_tree(tmp_path, files)
    res = assess_tree(root, max_files=3)
    assert res["files_seen"] == 3 and res["truncated"] is True and res["max_files"] == 3
    assert all(a["name"] != "crypto-algorithm:md5" for a in res["assets"])


def test_crypto_libraries_from_record_pqc_capability():
    """SBOM 레코드 컴포넌트에서 OpenSSL/BouncyCastle 버전별 PQC 역량 판별."""
    rec = {
        "name": "fin-app",
        "components": [
            {"name": "openssl", "version": "3.0.12", "ecosystem": "PyPI"},
            {"name": "org.bouncycastle:bcprov-jdk18on", "version": "1.78.1", "ecosystem": "Maven"},
            {"name": "liboqs", "version": "0.10.0", "ecosystem": "C"},
            {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"},
        ],
    }
    libs = crypto_libraries_from_record(rec)
    by_lib = {lib["library"]: lib for lib in libs}
    assert by_lib["openssl"]["status"] == "upgrade_for_pqc" and not by_lib["openssl"]["pqc_capable"]
    assert by_lib["bouncycastle"]["status"] == "pqc_capable" and by_lib["bouncycastle"]["pqc_capable"]
    assert by_lib["liboqs"]["status"] == "pqc_capable"
    assert "requests" not in by_lib


def test_assess_record_sbom_only_and_report_files(tmp_path):
    """로컬 소스가 없는 원격 스캔 레코드는 sbom_only로 정직 보고하고 md/json을 산출한다."""
    rec = {
        "name": "remote-app",
        "source": "https://github.com/example/remote-app.git",
        "components": [{"name": "openssl", "version": "3.2.0", "ecosystem": "PyPI"}],
    }
    res = assess_record(rec)
    assert res["status"] == "sbom_only" and res["source_present"] is False
    assert len(res["crypto_libraries"]) == 1
    p1, p2 = write_report(res, str(tmp_path / "out"))
    assert os.path.isfile(p1) and os.path.isfile(p2)
    md = render_md(res)
    assert "PQC 양자내성" in md and "NIST IR 8547" in md
    data = json.load(open(p2, encoding="utf-8"))
    assert data["kind"] == "pqc-readiness"


def test_cli_pqc_readiness(tmp_path, capsys):
    """CLI: pqc-readiness --root-dir --out --json."""
    from bts_sbom_app.cli import main
    root = _make_tree(tmp_path, {"kex.py": "kex = 'ECDH'\ncipher = 'AES-256-GCM'\n"})
    out_dir = str(tmp_path / "out")
    rc = main(["pqc-readiness", "--root-dir", root, "--out", out_dir, "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "measured" and payload["hndl_risk"] == "high"
    assert os.path.isfile(os.path.join(out_dir, "pqc_readiness.md"))
    assert os.path.isfile(os.path.join(out_dir, "pqc_readiness.json"))


def test_http_pqc_readiness_route(tmp_path):
    """AC: BSA-AC-1601 — GET /api/pqc-readiness/<project> 라우트 통합 검증."""
    from bts_sbom_app import parity_api, pipeline, server
    src = _make_tree(tmp_path / "src", {
        "net.py": "kex = 'ECDH'\nctx.minimum_version = 'TLS 1.2'\nc = 'AES-256-GCM'\n",
    })
    ev = str(tmp_path / "ev")
    rec = {
        "schema": pipeline.PROJECT_SCHEMAS_ACCEPTED[0],
        "name": "pqchttp",
        "source": src,
        "components": [{"name": "org.bouncycastle:bcprov-jdk18on", "version": "1.78.1", "ecosystem": "Maven"}],
    }
    pipeline.persist(rec, ev)
    st = server.State(".", ev, None)
    r = parity_api.route("GET", "/api/pqc-readiness/pqchttp", {}, {}, st)
    assert r and r[0] == 200
    body = r[1]
    assert body["status"] == "measured" and body["source_present"] is True
    assert body["hndl_risk"] == "high"
    assert body["crypto_libraries"][0]["library"] == "bouncycastle"
    assert body["crypto_libraries"][0]["pqc_capable"] is True


def test_chat_supply_readiness_routing_and_a2ui_surface(tmp_path):
    """AC: BSA-AC-1601 — 채팅 supply_readiness 라우팅·3측면(pqc/fixability/skt)·A2UI 서피스 합성."""
    from bts_sbom_app import rag
    from bts_sbom_app.chat import Chatbot
    src = _make_tree(tmp_path / "src", {"crypto.py": "k = 'RSA'\nc = 'AES-128-GCM'\n"})
    rec = {
        "name": "chatdemo",
        "source": src,
        "components": [
            {"name": "requests", "version": "2.19.1", "purl": "pkg:pypi/requests@2.19.1",
             "license": "Apache-2.0", "license_category": "permissive", "relationship": "direct"},
        ],
        "vulns": [
            {"id": "CVE-2023-32681", "package": "requests", "version": "2.19.1",
             "severity": "HIGH", "fixed_version": "2.31.0", "summary": "Proxy header leak"},
        ],
        "plans": [
            {"component": "requests", "status": "upgrade", "safe_version": "2.31.0", "files": ["requirements.txt"]},
        ],
        "license": {"stats": {"resolved": 1, "total": 1}},
    }
    bot = Chatbot(rag.Index(), {"chatdemo": rec})
    r_pqc = bot.ask("이 프로젝트 PQC 양자내성 준비도 알려줘", project="chatdemo")
    assert "supply_readiness" in r_pqc["tools"]
    assert any(s.get("createSurface", {}).get("surfaceId") == "s1" for s in r_pqc["surfaces"])
    assert "HNDL" in r_pqc["answer"]

    r_fx = bot.ask("취약점 수정 가능성 분류해줘", project="chatdemo")
    assert "supply_readiness" in r_fx["tools"]
    assert "auto_fixable 1" in r_fx["answer"]

    r_skt = bot.ask("SKT 제출 체크 결과 보여줘", project="chatdemo")
    assert "supply_readiness" in r_skt["tools"]
    assert "SKT 3계층" in r_skt["answer"] and "SKT SBOM 제출 전 5체크" in r_skt["answer"]
