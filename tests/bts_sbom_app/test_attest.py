"""The in-toto statement export (AC-1440): the subject digest re-verified against the predicate
document's own canonical bytes, and the unsigned declaration that never implies a signature.
AC: BSA-AC-1440.
"""
from __future__ import annotations

import hashlib
import json
import os

from bts_sbom_app.sbom import cyclonedx, intoto_statement


def _doc():
    comps = [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0",
              "purl": "pkg:pypi/requests@2.31.0"}]
    return cyclonedx("Demo", comps, [], lifecycle="pre-build")


def test_statement_shape_and_subject_digest():
    doc = _doc()
    st = intoto_statement(doc)
    assert st["_type"] == "https://in-toto.io/Statement/v1"
    assert st["predicateType"] == "https://cyclonedx.org/bom"
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert st["subject"][0]["digest"]["sha256"] == hashlib.sha256(canonical).hexdigest()
    assert st["predicate"] == doc


def test_unsigned_is_declared_never_implied():
    st = intoto_statement(_doc())
    assert "not-signed" in st["metadata"]["signing"]
    assert not any(k in st for k in ("signatures", "annotations"))       # no implied signature envelope


def test_cli_attest_from_record_file(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo",
           "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0",
                           "purl": "pkg:pypi/requests@2.31.0"}], "vulns": []}
    (runs / "Demo.json").write_text(json.dumps(rec), encoding="utf-8")
    (runs / "Demo.cdx.json").write_text(json.dumps(cyclonedx("Demo", rec["components"], [])), encoding="utf-8")
    rc = main(["attest", "--source", str(runs / "Demo.json"), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "statement.json")
    st = json.load(open(tmp_path / "out" / "statement.json", encoding="utf-8"))
    assert st["_type"].endswith("/Statement/v1") and st["predicate"]["bomFormat"] == "CycloneDX"


def test_cli_attest_refuses_a_non_sbom(tmp_path):
    from bts_sbom_app.cli import main
    junk = tmp_path / "junk.json"
    junk.write_text("{\"hello\": 1}", encoding="utf-8")
    rc = main(["attest", "--source", str(junk), "--json"])
    assert rc == 2


def _write_source(tmp_path):
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo",
           "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "license": "Apache-2.0",
                           "purl": "pkg:pypi/requests@2.31.0"}], "vulns": []}
    (runs / "Demo.json").write_text(json.dumps(rec), encoding="utf-8")
    (runs / "Demo.cdx.json").write_text(json.dumps(cyclonedx("Demo", rec["components"], [])), encoding="utf-8")
    return str(runs / "Demo.json")


def test_cli_attest_with_key_creates_it_and_writes_a_dsse_envelope_and_pem_pubkey(tmp_path):
    """AC: BSA-AC-1473 - a DSSE envelope (payload type application/vnd.in-toto+json, Ed25519 over the PAE)
    plus a PEM public key an independent verifier accepts; the --key file is created on first use."""
    from bts_sbom_app import sbom_sign
    from bts_sbom_app.cli import main
    source = _write_source(tmp_path)
    keyfile = tmp_path / "signing.key"
    assert not keyfile.exists()
    rc = main(["attest", "--source", source, "--key", str(keyfile), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0
    assert keyfile.is_file() and len(keyfile.read_bytes()) == 32          # the raw 32-byte Ed25519 seed, created on first use
    pub_pem_path = tmp_path / "signing.key.pub.pem"
    assert pub_pem_path.is_file() and "BEGIN PUBLIC KEY" in pub_pem_path.read_text(encoding="ascii")
    envelope = json.load(open(tmp_path / "out" / "envelope.json", encoding="utf-8"))
    assert envelope["payloadType"] == sbom_sign.DSSE_INTOTO_PAYLOAD_TYPE and envelope["signatures"]
    pub = sbom_sign.public_key_from_pem(pub_pem_path.read_text(encoding="ascii"))
    assert sbom_sign.dsse_verify(envelope, pub)["ok"] is True
    payload = sbom_sign.dsse_payload_json(envelope)
    assert payload["_type"].endswith("/Statement/v1") and payload["predicate"]["bomFormat"] == "CycloneDX"
    out_pub = (tmp_path / "out" / "pub.pem").read_text(encoding="ascii")
    assert sbom_sign.public_key_from_pem(out_pub) == pub                 # the same key is also dropped next to the envelope


def test_cli_attest_with_key_never_overwrites_an_existing_key_file(tmp_path):
    from bts_sbom_app.cli import main
    source = _write_source(tmp_path)
    keyfile = tmp_path / "signing.key"
    assert main(["attest", "--source", source, "--key", str(keyfile), "--out", str(tmp_path / "out1"), "--json"]) == 0
    first = keyfile.read_bytes()
    assert main(["attest", "--source", source, "--key", str(keyfile), "--out", str(tmp_path / "out2"), "--json"]) == 0
    assert keyfile.read_bytes() == first                                 # the second run reused the same key, never regenerated it


def test_cli_attest_verify_accepts_a_genuine_envelope_and_rejects_a_tampered_one(tmp_path):
    """AC: BSA-AC-1473 - a tampered envelope fails verification."""
    from bts_sbom_app.cli import main
    source = _write_source(tmp_path)
    keyfile = tmp_path / "signing.key"
    out = tmp_path / "out"
    assert main(["attest", "--source", source, "--key", str(keyfile), "--out", str(out), "--json"]) == 0
    pub_pem = tmp_path / "signing.key.pub.pem"
    rc = main(["attest", "--verify", str(pub_pem), "--source", str(out / "envelope.json"), "--json"])
    assert rc == 0
    envelope = json.loads((out / "envelope.json").read_text(encoding="utf-8"))
    envelope["payload"] = envelope["payload"][:-4] + ("A" if envelope["payload"][-4] != "A" else "B") + envelope["payload"][-3:]
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(envelope), encoding="utf-8")
    rc2 = main(["attest", "--verify", str(pub_pem), "--source", str(tampered), "--json"])
    assert rc2 == 1


def test_cli_attest_verify_needs_a_source():
    from bts_sbom_app.cli import main
    assert main(["attest", "--verify", "nope.pem", "--json"]) == 2


def test_cli_attest_without_source_or_verify_is_an_error():
    from bts_sbom_app.cli import main
    assert main(["attest", "--json"]) == 2
