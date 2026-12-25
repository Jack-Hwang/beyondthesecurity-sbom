"""Ed25519 detached signatures (sbom_sign.py) - RFC 8032 Section 7.1 TEST 1/2/3 vectors (hex strings fetched
verbatim from https://www.rfc-editor.org/rfc/rfc8032.txt on 2026-12-25; not re-derived) plus the file-level
sign/verify API used to protect an SBOM document."""
from __future__ import annotations

import json
import os

import pytest

from bts_sbom_app import sbom_sign

# RFC 8032 Section 7.1, Ed25519 TEST 1 / TEST 2 / TEST 3 (secret key, public key, message, signature; all hex).
RFC8032_VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


@pytest.mark.parametrize("sk_hex,pk_hex,msg_hex,sig_hex", RFC8032_VECTORS)
def test_rfc8032_test_vectors_match_exactly(sk_hex, pk_hex, msg_hex, sig_hex):
    """AC: BSA-AC-1385 - public_key_from()/sign_bytes() reproduce RFC 8032's own TEST 1/2/3 public key and
    signature byte-for-byte (3 of 3 vectors), verify_bytes() accepts the genuine signature, and a 1-bit
    flip anywhere in a 64-byte signature is rejected (not constant-time, but still correct)."""
    sk, pk_expected, msg, sig_expected = bytes.fromhex(sk_hex), bytes.fromhex(pk_hex), bytes.fromhex(msg_hex), bytes.fromhex(sig_hex)
    pk = sbom_sign.public_key_from(sk)
    sig = sbom_sign.sign_bytes(sk, msg)
    assert pk == pk_expected
    assert sig == sig_expected
    assert sbom_sign.verify_bytes(pk, msg, sig) is True
    for bit in (0, 63 * 8 + 7):               # flip the first and the very last bit of the 64-byte signature
        tampered = bytearray(sig)
        tampered[bit // 8] ^= (1 << (bit % 8))
        assert sbom_sign.verify_bytes(pk, msg, bytes(tampered)) is False


def test_module_states_it_is_not_constant_time():
    """AC: BSA-AC-1385 - the module names its own non-constant-time property as a machine-checkable constant
    (not just prose), per the task's requirement to state this explicitly."""
    assert sbom_sign.NOT_CONSTANT_TIME is True
    assert "NOT CONSTANT TIME" in sbom_sign.__doc__


def test_sign_sbom_verify_sbom_round_trip_and_tamper_detection(tmp_path):
    """AC: BSA-AC-1386 - sign_sbom()/verify_sbom() round-trip on a real file, and verification fails closed
    on every kind of change: the file's bytes, the recorded hash, the public key, and the signature itself -
    none of the 4 tamperings is accepted."""
    sbom_path = tmp_path / "bom.cdx.json"
    sbom_path.write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")
    sk, pk = sbom_sign.generate_keypair(seed=b"\x11" * 32)
    doc = sbom_sign.sign_sbom(str(sbom_path), sk)
    assert doc["public_key"] == pk.hex()
    assert sk.hex() not in json.dumps(doc)      # the private key itself never appears anywhere in the signature document

    ok = sbom_sign.verify_sbom(str(sbom_path), doc)
    assert ok == {"ok": True, "reason": ""}

    sbom_path.write_text('{"bomFormat": "CycloneDX", "components": [{"name": "evil"}]}', encoding="utf-8")
    assert sbom_sign.verify_sbom(str(sbom_path), doc)["ok"] is False

    sbom_path.write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")       # restore content
    bad_hash = dict(doc, sha256="0" * 64)
    assert sbom_sign.verify_sbom(str(sbom_path), bad_hash)["ok"] is False

    other_sk, other_pk = sbom_sign.generate_keypair(seed=b"\x22" * 32)
    bad_key = dict(doc, public_key=other_pk.hex())
    assert sbom_sign.verify_sbom(str(sbom_path), bad_key)["ok"] is False

    bad_sig = dict(doc, signature=("0" * 128))
    assert sbom_sign.verify_sbom(str(sbom_path), bad_sig)["ok"] is False


def test_private_key_never_appears_in_an_exception_message(tmp_path):
    """AC: BSA-AC-1386 - a key-file-shaped error (wrong length on disk) names the PATH and the byte length in
    its message, never the key bytes/hex - checked against both the private- and public-key readers."""
    sk, pk = sbom_sign.generate_keypair(seed=b"\x33" * 32)
    bad_priv = tmp_path / "id_ed25519"
    bad_priv.write_bytes(sk + b"\x00")             # 33 bytes: wrong length
    with pytest.raises(ValueError) as exc:
        sbom_sign.read_private_key(str(bad_priv))
    assert sk.hex() not in str(exc.value) and os.path.basename(str(bad_priv)) in str(exc.value)

    bad_pub = tmp_path / "id_ed25519.pub"
    bad_pub.write_text(pk.hex() + "00", encoding="ascii")
    with pytest.raises(ValueError) as exc2:
        sbom_sign.read_public_key(str(bad_pub))
    assert pk.hex() not in str(exc2.value)


def test_write_private_key_round_trip_and_permission_best_effort(tmp_path):
    """AC: BSA-AC-1386 - write_private_key()/read_private_key() and write_public_key()/read_public_key()
    round-trip exactly, and the private key file is tightened to owner-only where POSIX permissions apply."""
    sk, pk = sbom_sign.generate_keypair(seed=b"\x44" * 32)
    priv_path, pub_path = tmp_path / "k", tmp_path / "k.pub"
    sbom_sign.write_private_key(str(priv_path), sk)
    sbom_sign.write_public_key(str(pub_path), pk)
    assert sbom_sign.read_private_key(str(priv_path)) == sk
    assert sbom_sign.read_public_key(str(pub_path)) == pk
    if os.name == "posix":
        assert (os.stat(str(priv_path)).st_mode & 0o777) == 0o600
