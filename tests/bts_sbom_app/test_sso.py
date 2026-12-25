"""Tests for bts_sbom_app/sso.py — OIDC RS256 bearer-token verification.

Fully offline: no network call is made (jwks is always injected directly), and the RSA keys used here are
generated and signed with a small pure-Python PKCS#1 v1.5 helper defined in this file for test purposes only
(sso.py itself only ever VERIFIES — it never signs). Key sizes are kept just large enough (512-bit modulus,
room for a SHA-256 DigestInfo with a legal >= 8 byte padding string) to keep generation fast; this is a test
fixture, not a production key size recommendation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
import time

import pytest

from bts_sbom_app import rbac, sso

ISSUER = "https://idp.example.invalid/"
AUDIENCE = "bts-sbom-app"
JWKS_URL = "https://idp.example.invalid/.well-known/jwks.json"


# --------------------------------------------------------------------------------------- tiny pure-Python RSA (test-only)

def _is_probable_prime(n: int, rounds: int = 12) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        cand = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(cand):
            return cand


def _egcd(a: int, b: int):
    if b == 0:
        return (a, 1, 0)
    g, x, y = _egcd(b, a % b)
    return (g, y, x - (a // b) * y)


def _modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("no modular inverse")
    return x % m


def gen_rsa_key(bits: int = 512, e: int = 65537) -> dict:
    while True:
        p, q = _gen_prime(bits // 2), _gen_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        if n.bit_length() < bits - 4:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = _modinv(e, phi)
        except ValueError:
            continue
        return {"n": n, "e": e, "d": d}


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _int_b64url(x: int, nbytes=None) -> str:
    nbytes = nbytes or (x.bit_length() + 7) // 8
    return _b64url(x.to_bytes(nbytes, "big"))


def jwk_of(key: dict, kid: str = "test-key-1") -> dict:
    return {"kty": "RSA", "kid": kid, "n": _int_b64url(key["n"]), "e": _int_b64url(key["e"])}


def _em_len(key: dict) -> int:
    return (key["n"].bit_length() + 7) // 8


def _sign_em(em: bytes, key: dict) -> bytes:
    s = pow(int.from_bytes(em, "big"), key["d"], key["n"])
    return s.to_bytes(_em_len(key), "big")


def make_token(key: dict, *, kid: str = "test-key-1", alg: str = "RS256", header_extra=None,
               payload=None, em_override=None) -> str:
    """Build a RS256-ish token. `em_override(digest, em_len) -> bytes` replaces the canonical PKCS#1 v1.5
    encoded message with a deliberately malformed one (for the padding-forgery negative test) while still
    signing it with the REAL private key — isolating the test to the verifier's structural strictness."""
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    header.update(header_extra or {})
    payload = dict(payload or {})
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = (h_b64 + "." + p_b64).encode("ascii")
    digest = hashlib.sha256(signing_input).digest()
    em_len = _em_len(key)
    em = em_override(digest, em_len) if em_override else sso._expected_em(digest, em_len)
    sig_b64 = _b64url(_sign_em(em, key))
    return h_b64 + "." + p_b64 + "." + sig_b64


@pytest.fixture(scope="module")
def key_a():
    return gen_rsa_key()


@pytest.fixture(scope="module")
def key_b():
    return gen_rsa_key()


def _good_payload(**extra):
    now = time.time()
    base = {"iss": ISSUER, "aud": AUDIENCE, "sub": "user-1", "exp": now + 300, "nbf": now - 10, "roles": ["eng-admins"]}
    base.update(extra)
    return base


ROLE_MAP = {"claim": "roles", "map": {"eng-admins": "owner", "eng": "analyst"}, "default_role": "viewer"}
CFG = {"issuer": ISSUER, "audience": AUDIENCE, "jwks_url": JWKS_URL, "leeway": 60.0}


def test_off_unless_configured(monkeypatch):
    """AC: BSA-AC-1393

    With BTS_SBOM_OIDC_ISSUER unset, configured() is None and verify_bearer() fails closed with
    sso_not_configured — this module changes nothing for a deployment that never opts in.
    """
    monkeypatch.delenv(sso.ENV_ISSUER, raising=False)
    assert sso.configured({}) is None
    result = sso.verify_bearer("whatever.token.here")
    assert result.ok is False and result.reason == "sso_not_configured"


def test_a_valid_rs256_token_verifies_and_maps_roles_from_rbac(key_a):
    """AC: BSA-AC-1393, BSA-AC-1395

    A correctly-signed, correctly-claimed token verifies, and its configured claim is mapped onto this app's
    EXISTING built-in roles (rbac.BUILTIN_ROLES) — "eng-admins" -> "owner" here — which then grants admin
    permission via rbac.builtin_can, reused rather than duplicated.
    """
    token = make_token(key_a, payload=_good_payload())
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert result.ok is True and result.reason == ""
    assert result.claims.subject == "user-1"
    assert result.claims.roles == ("owner",)
    assert sso.permission_ok(result.claims, "admin") is True
    assert sso.permission_ok(result.claims, "read") is True


def test_an_unmapped_claim_value_falls_back_to_the_configured_default_role(key_a):
    """AC: BSA-AC-1395

    A claim value absent from the role table is dropped, never guessed; the configured default_role (itself
    one of rbac.BUILTIN_ROLES) applies instead.
    """
    token = make_token(key_a, payload=_good_payload(roles=["some-unmapped-group"]))
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert result.ok is True
    assert result.claims.roles == ("viewer",)
    assert sso.permission_ok(result.claims, "admin") is False
    assert sso.permission_ok(result.claims, "read") is True


@pytest.mark.parametrize("bad_header", [{"alg": "none"}, {"alg": "HS256"}, {"alg": "RS512"}, {"alg": ""}])
def test_alg_other_than_rs256_is_refused(key_a, bad_header):
    """AC: BSA-AC-1394

    Negative case: alg none (and every non-RS256 value) is refused before any key lookup or signature check
    runs — the alg-confusion defense.
    """
    header = {"alg": bad_header["alg"], "typ": "JWT", "kid": "test-key-1"}
    h_b64 = _b64url(json.dumps(header).encode())
    p_b64 = _b64url(json.dumps(_good_payload()).encode())
    token = h_b64 + "." + p_b64 + "." + _b64url(b"not-a-real-signature")
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert result.ok is False and result.reason == "alg_not_allowed"


def test_wrong_key_is_refused(key_a, key_b):
    """AC: BSA-AC-1394

    Negative case: a token signed by key A but verified against a JWKS whose matching kid actually holds key
    B's (different) modulus must fail the signature check, not pass because "a key was found".
    """
    token = make_token(key_a, payload=_good_payload())
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_b)])  # same kid, wrong key
    assert result.ok is False and result.reason == "signature_mismatch"


def test_padding_forgery_is_refused_by_the_strict_full_em_comparison(key_a):
    """AC: BSA-AC-1394

    Negative case ("padding forgery"): several structurally-malformed PKCS#1 v1.5 encoded messages — a
    non-0xFF byte inside the padding string, a too-short padding string, and extra bytes trailing the digest
    instead of T sitting at the very end of EM — are each genuinely signed with the REAL private key (so this
    isolates the verifier's structural strictness from any key-recovery concern) and must all be rejected.
    A verifier that only checks for a "0001...FF00 then somewhere the right ASN.1+digest" PREFIX, instead of
    comparing the full exact-length encoded message, would accept at least one of these.
    """
    digest_holder = {}

    def _capture_then(builder):
        def _wrapped(digest, em_len):
            digest_holder["digest"] = digest
            digest_holder["em_len"] = em_len
            return builder(digest, em_len)
        return _wrapped

    def _ps_byte_flipped(digest, em_len):
        em = bytearray(sso._expected_em(digest, em_len))
        mid = 10          # inside the 0xFF run (always true: em_len is >= 62 here with a 10+ byte PS)
        assert em[mid] == 0xFF
        em[mid] = 0x00
        return bytes(em)

    def _trailing_garbage_after_digest(digest, em_len):
        # 0001 FF00 || DigestInfo || digest placed EARLY, garbage filling the rest (the classic
        # "digest not at the very end" shape a prefix/search-only parser would still accept).
        t = sso._DIGEST_INFO_SHA256 + digest
        fixed = b"\x00\x01" + b"\xff" + b"\x00" + t
        pad = em_len - len(fixed)
        assert pad > 0
        return fixed + (b"\x01" * pad)

    def _too_short_padding(digest, em_len):
        t = sso._DIGEST_INFO_SHA256 + digest
        ps_len = 1       # legal minimum is 8; this is deliberately too short
        pad = em_len - 3 - len(t)
        filler = b"\xff" * ps_len + b"\x00" * (pad - ps_len)
        return b"\x00\x01" + filler + b"\x00" + t

    for builder in (_ps_byte_flipped, _trailing_garbage_after_digest, _too_short_padding):
        token = make_token(key_a, payload=_good_payload(), em_override=builder)
        result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
        assert result.ok is False and result.reason == "signature_mismatch", builder.__name__


def test_expired_token_is_refused(key_a):
    """AC: BSA-AC-1394

    Negative case: exp in the past (beyond the configured leeway) is refused.
    """
    token = make_token(key_a, payload=_good_payload(exp=time.time() - 1000))
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert result.ok is False and result.reason == "expired"


def test_not_yet_valid_token_is_refused(key_a):
    """AC: BSA-AC-1394"""
    token = make_token(key_a, payload=_good_payload(nbf=time.time() + 1000))
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert result.ok is False and result.reason == "not_yet_valid"


def test_wrong_audience_is_refused(key_a):
    """AC: BSA-AC-1394

    Negative case: wrong aud (both a plain string and a non-matching list form of the claim) is refused.
    """
    t1 = make_token(key_a, payload=_good_payload(aud="someone-else"))
    r1 = sso.verify_bearer(t1, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert r1.ok is False and r1.reason == "bad_audience"

    t2 = make_token(key_a, payload=_good_payload(aud=["someone-else", "another"]))
    r2 = sso.verify_bearer(t2, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert r2.ok is False and r2.reason == "bad_audience"


def test_wrong_issuer_is_refused(key_a):
    """AC: BSA-AC-1394"""
    token = make_token(key_a, payload=_good_payload(iss="https://not-the-configured-issuer.invalid/"))
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
    assert result.ok is False and result.reason == "bad_issuer"


def test_unknown_kid_is_refused(key_a):
    """AC: BSA-AC-1394

    A kid that does not name any key in the JWKS is refused — it never falls back to "try the only key" once
    a kid was explicitly named.
    """
    token = make_token(key_a, kid="does-not-exist", payload=_good_payload())
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a, kid="test-key-1")])
    assert result.ok is False and result.reason == "unknown_kid"


def test_a_failed_jwks_lookup_blocks_rather_than_passing(key_a, monkeypatch):
    """AC: BSA-AC-1394

    Fail-closed: when no jwks is injected and the live fetch fails (net.http_json returns None, simulated
    here without any real network call), verification is refused with jwks_unavailable — never silently
    treated as "nothing to check against".
    """
    monkeypatch.setattr(sso, "_fetch_jwks", lambda url, force=False: None)
    token = make_token(key_a, payload=_good_payload())
    result = sso.verify_bearer(token, config=CFG, role_map=ROLE_MAP)
    assert result.ok is False and result.reason == "jwks_unavailable"


def test_malformed_token_shapes_are_refused(key_a):
    """AC: BSA-AC-1394"""
    for bad in ("not-a-jwt", "a.b", "a.b.c.d", "", "...", "a..c"):
        result = sso.verify_bearer(bad, config=CFG, role_map=ROLE_MAP, jwks=[jwk_of(key_a)])
        assert result.ok is False and result.reason == "malformed", bad
