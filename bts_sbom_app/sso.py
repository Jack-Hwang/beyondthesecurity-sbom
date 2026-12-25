"""bts_sbom_app/sso.py — OIDC bearer-token verification (RS256 only, stdlib integer math).

Scope and honesty contract:

* **RS256 only.** ``alg`` is checked against an explicit allow-list containing exactly ``{"RS256"}`` before
  anything else runs — ``"none"``, ``"HS256"`` (which would let a client sign with the PUBLIC key as an HMAC
  secret — the classic alg-confusion attack) and every other value are refused at the door.
* **Stdlib integer math.** RSA verification uses Python's built-in arbitrary-precision ``int`` and the 3-arg
  ``pow(base, exp, mod)`` (already a fast modular exponentiation) — no cryptography dependency.
* **Strict PKCS#1 v1.5 encoding comparison.** Signature verification reconstructs the FULL expected encoded
  message (``EM = 0x00 0x01 0xFF..0xFF 0x00 || DigestInfo(SHA-256) || digest``, padded to the exact modulus
  byte length) and compares it byte-for-byte, constant-time, against the signature's own RSA-decrypted value.
  This is deliberately NOT "does a 0001...FF00 prefix appear, followed somewhere by the right ASN.1 OID and
  digest" — a prefix-only or search-based check is exactly what historical PKCS#1 v1.5 forgery attacks (e.g.
  low-exponent signature forgery, trailing-garbage-after-digest) exploit. See :func:`_rsa_pkcs1v15_verify`.
* **Issuer / audience / exp / nbf** are all checked; a clock-skew leeway (default 60s, ``BTS_SBOM_OIDC_LEEWAY_SECONDS``)
  applies to both.
* **JWKS from the configured issuer, cached** (:data:`JWKS_CACHE_TTL` seconds) via ``bts_sbom_app.net`` — the
  same stdlib HTTP helper, SSRF guard and test ``TRANSPORT`` hook every other outbound call in this app uses.
* **Fail closed.** Every error path (malformed token, disallowed alg, unknown key id, a JWKS fetch that
  FAILS, a signature mismatch, an expired/not-yet-valid/wrong-issuer/wrong-audience token) returns
  ``ok=False`` with a machine-readable ``reason`` — never a default-allow. A JWKS lookup failure is reported
  as ``jwks_unavailable``, not silently treated as "no keys needed" or "token accepted".
* **OFF unless configured.** :func:`configured` returns ``None`` (and :func:`verify_bearer` returns
  ``reason="sso_not_configured"``) unless ``BTS_SBOM_OIDC_ISSUER`` is set — this module changes nothing for a
  deployment that never sets it, the same opt-in discipline as ``access.py``'s shared-token gate and
  ``rbac.py``'s workspace config.
* **Claims map to this app's EXISTING roles** (``rbac.BUILTIN_ROLES`` / ``rbac.builtin_can`` — not duplicated
  here, not a new role system): a configured claim (default ``"roles"``) is looked up in an operator-supplied
  ``{idp_value: our_role}`` table; an unmapped value is dropped, never guessed into a role.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from . import net, rbac

ENV_ISSUER = "BTS_SBOM_OIDC_ISSUER"
ENV_AUDIENCE = "BTS_SBOM_OIDC_AUDIENCE"
ENV_JWKS_URL = "BTS_SBOM_OIDC_JWKS_URL"
ENV_ROLE_MAP = "BTS_SBOM_OIDC_ROLE_MAP"
ENV_LEEWAY = "BTS_SBOM_OIDC_LEEWAY_SECONDS"
DEFAULT_LEEWAY_SECONDS = 60.0

#: alg confusion defense: nothing but RS256 is ever accepted, "none" included.
ALLOWED_ALGS = frozenset({"RS256"})

JWKS_CACHE_TTL = 600.0

#: DER-encoded SHA-256 DigestInfo prefix (RFC 8017 appendix B.1 / RFC 3447) — 19 bytes, SHA-256 only (RS256).
_DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
_MIN_PS_LEN = 8          # RFC 8017 section 9.2 step 3: the padding string must be at least 8 bytes


@dataclass(frozen=True)
class Claims:
    subject: str
    issuer: str
    audience: Tuple[str, ...]
    expires_at: float
    not_before: Optional[float]
    raw: Dict[str, Any] = field(default_factory=dict)
    roles: Tuple[str, ...] = ()


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: str = ""
    claims: Optional[Claims] = None


# --------------------------------------------------------------------------------------- configuration (OFF unless set)

def configured(env: Optional[Mapping[str, str]] = None) -> Optional[Dict[str, Any]]:
    """The issuer/audience/JWKS config, or ``None`` when SSO is off (``BTS_SBOM_OIDC_ISSUER`` unset/blank)."""
    e = env if env is not None else os.environ
    issuer = (e.get(ENV_ISSUER) or "").strip()
    if not issuer:
        return None
    audience = (e.get(ENV_AUDIENCE) or "").strip()
    jwks_url = (e.get(ENV_JWKS_URL) or "").strip() or issuer.rstrip("/") + "/.well-known/jwks.json"
    try:
        leeway = float(e.get(ENV_LEEWAY) or DEFAULT_LEEWAY_SECONDS)
    except ValueError:
        leeway = DEFAULT_LEEWAY_SECONDS
    return {"issuer": issuer, "audience": audience, "jwks_url": jwks_url, "leeway": leeway}


def _role_map_config(env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    e = env if env is not None else os.environ
    path = (e.get(ENV_ROLE_MAP) or "").strip()
    default: Dict[str, Any] = {"claim": "roles", "map": {}, "default_role": None}
    if not path:
        return default
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return default            # a broken role-map file never half-applies: fall back to "map nothing"
    if not isinstance(cfg, dict):
        return default
    role_map = {str(k): str(v) for k, v in (cfg.get("map") or {}).items() if isinstance(cfg.get("map"), dict)}
    return {"claim": str(cfg.get("claim") or "roles"), "map": role_map, "default_role": cfg.get("default_role")}


# --------------------------------------------------------------------------------------- base64url helpers

def _b64url_decode(s: str) -> bytes:
    s = (s or "").strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64url_to_int(s: str) -> int:
    raw = _b64url_decode(s)
    return int.from_bytes(raw, "big") if raw else 0


# --------------------------------------------------------------------------------------- JWKS fetch + cache

_JWKS_CACHE: Dict[str, Tuple[float, List[Dict[str, Any]]]] = {}
_CACHE_LOCK = threading.Lock()


def clear_jwks_cache() -> None:
    with _CACHE_LOCK:
        _JWKS_CACHE.clear()


def _fetch_jwks(jwks_url: str, *, force: bool = False) -> Optional[List[Dict[str, Any]]]:
    now = time.time()
    if not force:
        with _CACHE_LOCK:
            hit = _JWKS_CACHE.get(jwks_url)
        if hit is not None and (now - hit[0]) < JWKS_CACHE_TTL:
            return hit[1]
    doc = net.http_json(jwks_url, timeout=10)
    keys = (doc or {}).get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list):
        return None               # fetch failed OR malformed JWKS — caller must fail closed, never "no keys needed"
    with _CACHE_LOCK:
        _JWKS_CACHE[jwks_url] = (now, keys)
    return keys


def _find_key(keys: Sequence[Dict[str, Any]], kid: Optional[str]) -> Optional[Dict[str, Any]]:
    rsa_keys = [k for k in keys if k.get("kty") == "RSA" and k.get("n") and k.get("e")]
    if kid:
        for k in rsa_keys:
            if k.get("kid") == kid:
                return k
        return None                            # a named kid that is not in the set is never "try another key"
    return rsa_keys[0] if len(rsa_keys) == 1 else None   # no kid: only safe when exactly one RSA key is published


# --------------------------------------------------------------------------------------- strict PKCS#1 v1.5 (RFC 8017 §9.2)

def _expected_em(digest: bytes, em_len: int) -> Optional[bytes]:
    """The ONE correct encoded message for this digest and modulus size, built to the exact RFC shape — not a
    regex over a prefix. ``None`` when the modulus is too small to hold a SHA-256 DigestInfo with a legal
    (>= 8 byte) padding string, which must be refused rather than padded-around."""
    t = _DIGEST_INFO_SHA256 + digest
    ps_len = em_len - 3 - len(t)
    if ps_len < _MIN_PS_LEN:
        return None
    return b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t


def _rsa_pkcs1v15_verify(message: bytes, signature: bytes, n: int, e: int) -> bool:
    """RSASSA-PKCS1-v1_5-VERIFY for SHA-256: recompute the digest, build the ONE byte-exact expected encoded
    message for this (digest, modulus) pair, RSA-"decrypt" the signature with the public key, and compare the
    two full-length byte strings in constant time. A signature of the wrong length, an out-of-range integer,
    or any byte difference anywhere in the encoded message (not just a missing prefix) is rejected."""
    em_len = (n.bit_length() + 7) // 8
    if em_len <= 0 or len(signature) != em_len:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n or s < 0:
        return False
    m = pow(s, e, n)
    try:
        em_actual = m.to_bytes(em_len, "big")
    except OverflowError:
        return False
    digest = hashlib.sha256(message).digest()
    em_expected = _expected_em(digest, em_len)
    if em_expected is None:
        return False
    return hmac.compare_digest(em_actual, em_expected)


# --------------------------------------------------------------------------------------- role mapping (reuses rbac.py)

def roles_for_claims(payload: Mapping[str, Any], role_map: Mapping[str, Any]) -> Tuple[str, ...]:
    """Map ONE configured claim's value(s) to this app's built-in role names (``rbac.BUILTIN_ROLES``). A value
    the table does not name is dropped, never guessed; ``default_role`` (if configured and itself a built-in
    role) applies only when nothing else mapped."""
    raw = payload.get(role_map.get("claim", "roles"))
    values = raw if isinstance(raw, list) else ([raw] if isinstance(raw, str) else [])
    table = role_map.get("map") or {}
    mapped: List[str] = []
    for v in values:
        r = table.get(str(v))
        if r in rbac.BUILTIN_ROLES and r not in mapped:
            mapped.append(r)
    if not mapped:
        default_role = role_map.get("default_role")
        if default_role in rbac.BUILTIN_ROLES:
            mapped.append(default_role)
    return tuple(mapped)


def permission_ok(claims: Claims, permission: str) -> bool:
    """True when ANY role mapped onto these claims grants ``permission`` under the existing built-in role
    capability sets (``rbac.builtin_can``) — the same any-allow spirit as ``rbac.py``'s custom-role
    combination, without re-implementing it."""
    return any(rbac.builtin_can(r, permission) for r in claims.roles)


# --------------------------------------------------------------------------------------- the verifier

def verify_bearer(token: str, *, config: Optional[Mapping[str, Any]] = None, role_map: Optional[Mapping[str, Any]] = None,
                   jwks: Optional[Sequence[Dict[str, Any]]] = None, now: Optional[float] = None) -> VerifyResult:
    """Verify one ``Authorization: Bearer <token>`` value end to end. Fails closed on every error path.

    ``config``/``role_map``/``jwks`` let a caller (or a test) inject the configuration and key set directly;
    omitted, they come from :func:`configured`/:func:`_role_map_config`/a live JWKS fetch respectively.
    """
    cfg = config if config is not None else configured()
    if cfg is None:
        return VerifyResult(False, "sso_not_configured")
    rmap = role_map if role_map is not None else _role_map_config()
    at = time.time() if now is None else now

    parts = (token or "").split(".")
    if len(parts) != 3 or not all(parts):
        return VerifyResult(False, "malformed")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except Exception:          # malformed base64url / malformed JSON — never a 500, always a fail-closed reason
        return VerifyResult(False, "malformed")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return VerifyResult(False, "malformed")

    if header.get("alg") not in ALLOWED_ALGS:
        return VerifyResult(False, "alg_not_allowed")

    keys = jwks if jwks is not None else _fetch_jwks(cfg["jwks_url"])
    if keys is None:
        return VerifyResult(False, "jwks_unavailable")   # a failed lookup is never "proceed anyway"

    key = _find_key(keys, header.get("kid"))
    if key is None:
        return VerifyResult(False, "unknown_kid")
    try:
        n = _b64url_to_int(key["n"])
        e = _b64url_to_int(key["e"])
    except Exception:
        return VerifyResult(False, "malformed_key")
    if n <= 0 or e <= 0:
        return VerifyResult(False, "malformed_key")

    try:
        signing_input = (header_b64 + "." + payload_b64).encode("ascii")
    except UnicodeEncodeError:
        return VerifyResult(False, "malformed")
    if not _rsa_pkcs1v15_verify(signing_input, signature, n, e):
        return VerifyResult(False, "signature_mismatch")

    if payload.get("iss") != cfg["issuer"]:
        return VerifyResult(False, "bad_issuer")

    aud_claim = payload.get("aud")
    if isinstance(aud_claim, list):
        auds = tuple(str(a) for a in aud_claim)
    elif aud_claim:
        auds = (str(aud_claim),)
    else:
        auds = ()
    if cfg.get("audience") and cfg["audience"] not in auds:
        return VerifyResult(False, "bad_audience")

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)):
        return VerifyResult(False, "malformed")
    leeway = float(cfg.get("leeway", DEFAULT_LEEWAY_SECONDS))
    if at > exp + leeway:
        return VerifyResult(False, "expired")

    nbf = payload.get("nbf")
    if isinstance(nbf, (int, float)) and at < nbf - leeway:
        return VerifyResult(False, "not_yet_valid")

    roles = roles_for_claims(payload, rmap)
    claims = Claims(subject=str(payload.get("sub") or ""), issuer=str(payload.get("iss") or ""), audience=auds,
                     expires_at=float(exp), not_before=(float(nbf) if isinstance(nbf, (int, float)) else None),
                     raw=dict(payload), roles=roles)
    return VerifyResult(True, "", claims)
