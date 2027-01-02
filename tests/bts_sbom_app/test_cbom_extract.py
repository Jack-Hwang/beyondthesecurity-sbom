"""Round 71: the CBOM extraction (CycloneDX 1.6 cryptographic bill of materials,
ECMA-424, Dependency-Track only gained support through #3145/#3584, clean-room) -
algorithm/protocol mentions, key material files, PEM blocks committed in source,
weak choices framed per NIST IR 8547, parameter sizes only when the text states them.
AC: BSA-AC-1589.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.cbom_extract import scan, to_cbom, write_report

SRC = {
    "app/crypto.py": (
        "CIPHER = 'AES-256-GCM'\n"
        "def h(x):\n"
        "    return hashlib.md5(x)\n"
    ),
    "config/tls.yaml": (
        "min_version: TLSv1.0\n"
        "max_version: TLSv1.3\n"
        "enabled: RSA\n"
    ),
    "secrets/server_key.pem": "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    "certs/server.crt": "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
    "src/inline.py": "PEM = '''-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----'''\n",
    "node_modules/lib/index.js": "const c = 'MD5';\n",
    "readme.md": "nothing cryptographic here\n",
}


def _tree(tmp_path):
    for rel, text in SRC.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return str(tmp_path)


def test_scan_assets(tmp_path):
    res = scan(_tree(tmp_path))
    names = {a["name"] for a in res["assets"]}
    assert "crypto-algorithm:aes" in names
    assert "crypto-algorithm:md5" in names
    assert "crypto-algorithm:rsa" in names
    assert "crypto-protocol:TLS 1.0" in names and "crypto-protocol:TLS 1.3" in names
    # node_modules skipped - MD5 only from our source
    md5 = [a for a in res["assets"] if a["name"] == "crypto-algorithm:md5"][0]
    assert all(not f.startswith("node_modules") for f in md5["files"])
    assert res["private_key_blocks"] == 2                    # server_key.pem + inline.py


def test_weak_framed(tmp_path):
    res = scan(_tree(tmp_path))
    weak = {a["name"] for a in res["assets"] if a.get("weak")}
    assert "crypto-algorithm:md5" in weak
    assert "crypto-protocol:TLS 1.0" in weak
    assert "crypto-protocol:TLS 1.3" not in weak
    assert "crypto-algorithm:aes" not in weak
    assert "IR 8547" in [a.get("note", "") for a in res["assets"] if a.get("weak")][0]


def test_param_sizes_only_when_stated(tmp_path):
    res = scan(_tree(tmp_path))
    aes = [a for a in res["assets"] if a["name"] == "crypto-algorithm:aes"][0]
    assert aes.get("parameter_sizes") == ["256"]             # from AES-256-GCM, not invented
    rsa = [a for a in res["assets"] if a["name"] == "crypto-algorithm:rsa"][0]
    assert "parameter_sizes" not in rsa


def test_key_material_types(tmp_path):
    res = scan(_tree(tmp_path))
    kinds = {a["name"]: a["assetType"] for a in res["assets"] if a["assetType"] in
             ("certificate", "key-related-material")}
    assert kinds["crypto-material:certs/server.crt"] == "certificate"
    assert kinds["crypto-material:secrets/server_key.pem"] == "key-related-material"
    inline = kinds["crypto-material:src/inline.py"]
    assert inline == "key-related-material"


def test_empty_and_absent(tmp_path):
    res = scan(str(tmp_path / "nope"))
    assert res["status"] == "not_present"
    (tmp_path / "void").mkdir()
    (tmp_path / "void" / "a.txt").write_text("plain text\n", encoding="utf-8")
    res2 = scan(str(tmp_path / "void"))
    assert res2["status"] == "measured" and res2["asset_count"] == 0


def test_cbom_skeleton(tmp_path):
    res = scan(_tree(tmp_path))
    cbom = to_cbom(res)
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    types = {c["type"] for c in cbom["components"]}
    assert types == {"cryptographic-asset"}
    md5 = [c for c in cbom["components"] if c["name"] == "crypto-algorithm:md5"][0]
    assert md5["cryptoProperties"]["assetType"] == "algorithm"
    assert md5["cryptoProperties"]["context"] == "weak-choice"


def test_report_written(tmp_path):
    res = scan(_tree(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    assert os.path.isfile(tmp_path / "out" / "cbom.json")
    md = open(arts[0], encoding="utf-8").read()
    assert "CycloneDX 1.6" in md and "운영자" in md
    json.load(open(arts[1], encoding="utf-8"))


def test_cli_cbom_extract(tmp_path):
    from bts_sbom_app.cli import main
    root = _tree(tmp_path)
    rc = main(["cbom-extract", "--root-dir", root, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "cbom.json")


def test_spaced_tls_versions_and_protocol_properties(tmp_path):
    """회귀: 공백 포함 'TLS 1.2'/'TLS 1.3'이 SSLv3로 오분류되지 않고 CycloneDX protocolProperties를 싣는다."""
    (tmp_path / "client.py").write_text("ctx.minimum_version = 'TLS 1.2'\nctx.maximum_version = 'TLS 1.3'\n", encoding="utf-8")
    res = scan(str(tmp_path))
    by_name = {a["name"]: a for a in res["assets"]}
    assert "crypto-protocol:TLS 1.2" in by_name
    assert "crypto-protocol:TLS 1.3" in by_name
    assert "crypto-protocol:SSLv3" not in by_name
    assert not by_name["crypto-protocol:TLS 1.2"].get("weak")
    cbom = to_cbom(res)
    tls12 = [c for c in cbom["components"] if c["name"] == "crypto-protocol:TLS 1.2"][0]
    assert tls12["cryptoProperties"]["protocolProperties"] == {"type": "tls", "version": "1.2"}
