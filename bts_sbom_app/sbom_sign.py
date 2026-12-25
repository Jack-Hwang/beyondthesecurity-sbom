"""Ed25519 (RFC 8032) detached signatures for an SBOM file - pure Python, stdlib-only (this repo has zero
third-party runtime dependencies - see CLAUDE.md), so signing/verification never needs a crypto library that
may not be installed. The field arithmetic below (``_point_add``/``_point_mul``/``_sign``/``_verify``) is the
reference algorithm from RFC 8032 Section 5.1, checked against its own Section 7.1 TEST 1/2/3 vectors in
``tests/bts_sbom_app/test_sbom_sign.py`` (fetched verbatim from rfc-editor.org - the secret/public/message/
signature hex strings in that test file are the RFC's own, not re-derived).

NOT CONSTANT TIME. This is the straightforward RFC 8032 arithmetic (Python big-int ``pow()``/``%``, branches
on bit values during scalar multiplication) - it does NOT defend against timing side channels on the private
scalar. Do not use this to sign requests from a party who can measure your response time with a long-lived
key; for this repo's use (signing a file locally, on this machine, before it leaves it) that threat model
does not apply, but the module says so rather than implying a security property it lacks.

Key handling: a private key is a raw 32-byte Ed25519 seed; a public key is its raw 32-byte compressed point.
NEITHER key is ever written to a log line, a print(), or an exception message by this module - every
exception message below names a PATH or a LENGTH, never key bytes or their hex. ``write_private_key()``
is the only place a private key touches a file, and it best-effort tightens permissions to owner-only.
"""
from __future__ import annotations

import hashlib
import os
from typing import Any, Dict, Optional, Tuple

from .util import now_iso

NOT_CONSTANT_TIME = True   # see module docstring - this is a documented property, not an oversight
SCHEMA = "bts-sbom.sign.v1"
ALGORITHM = "ed25519"

# ---------------------------------------------------------------- RFC 8032 Section 5.1 field arithmetic
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493


def _modp_inv(x: int) -> int:
    return pow(x, _P - 2, _P)


_D = -121665 * _modp_inv(121666) % _P
_MODP_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _modp_inv(_D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _MODP_SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_G_Y = 4 * _modp_inv(5) % _P
_G_X = _recover_x(_G_Y, 0)
_G = (_G_X, _G_Y, 1, _G_X * _G_Y % _P)
_IDENT = (0, 1, 1, 0)


def _point_add(P: Tuple[int, int, int, int], Q: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % _P, (P[1] + P[0]) * (Q[1] + Q[0]) % _P
    C, D = 2 * P[3] * Q[3] * _D % _P, 2 * P[2] * Q[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _point_mul(s: int, P: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    Q = _IDENT
    while s > 0:
        if s & 1:
            Q = _point_add(Q, P)
        P = _point_add(P, P)
        s >>= 1
    return Q


def _point_equal(P: Tuple[int, int, int, int], Q: Tuple[int, int, int, int]) -> bool:
    if (P[0] * Q[2] - Q[0] * P[2]) % _P != 0:
        return False
    return (P[1] * Q[2] - Q[1] * P[2]) % _P == 0


def _point_compress(P: Tuple[int, int, int, int]) -> bytes:
    zinv = _modp_inv(P[2])
    x, y = P[0] * zinv % _P, P[1] * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _point_decompress(s: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(s) != 32:
        raise ValueError("a compressed Ed25519 point must be 32 bytes, got %d" % len(s))
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _sha512_modq(s: bytes) -> int:
    return int.from_bytes(hashlib.sha512(s).digest(), "little") % _Q


def _secret_expand(secret: bytes) -> Tuple[int, bytes]:
    if len(secret) != 32:
        raise ValueError("an Ed25519 private key (seed) must be 32 bytes, got %d" % len(secret))
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a, h[32:]


def _sign(secret: bytes, msg: bytes) -> bytes:
    a, prefix = _secret_expand(secret)
    A = _point_compress(_point_mul(a, _G))
    r = _sha512_modq(prefix + msg)
    Rs = _point_compress(_point_mul(r, _G))
    h = _sha512_modq(Rs + A + msg)
    s = (r + h * a) % _Q
    return Rs + int.to_bytes(s, 32, "little")


def _verify(public: bytes, msg: bytes, signature: bytes) -> bool:
    if len(public) != 32:
        raise ValueError("an Ed25519 public key must be 32 bytes, got %d" % len(public))
    if len(signature) != 64:
        raise ValueError("an Ed25519 signature must be 64 bytes, got %d" % len(signature))
    A = _point_decompress(public)
    if A is None:
        return False
    Rs = signature[:32]
    R = _point_decompress(Rs)
    if R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    h = _sha512_modq(Rs + public + msg)
    return _point_equal(_point_mul(s, _G), _point_add(R, _point_mul(h, A)))


# ---------------------------------------------------------------- public API
def generate_keypair(seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """``(private_key, public_key)``, both 32 raw bytes. ``seed`` lets a test pin a deterministic key; a real
    caller omits it and gets ``os.urandom(32)`` - never a weaker source."""
    sk = seed if seed is not None else os.urandom(32)
    if len(sk) != 32:
        raise ValueError("a seed must be exactly 32 bytes, got %d" % len(sk))
    return sk, public_key_from(sk)


def public_key_from(private_key: bytes) -> bytes:
    a, _prefix = _secret_expand(private_key)
    return _point_compress(_point_mul(a, _G))


def sign_bytes(private_key: bytes, data: bytes) -> bytes:
    """The raw 64-byte Ed25519 signature of ``data``."""
    return _sign(private_key, data)


def verify_bytes(public_key: bytes, data: bytes, signature: bytes) -> bool:
    """``True`` iff ``signature`` is a valid Ed25519 signature of ``data`` under ``public_key`` - a malformed
    key/signature length raises ``ValueError`` (never silently ``False``, so a caller cannot mistake a
    programming error for a failed verification); any other mismatch (wrong key, tampered data, tampered
    signature) returns ``False``."""
    return _verify(public_key, data, signature)


def sign_sbom(path: str, private_key: bytes) -> Dict[str, Any]:
    """A detached-signature document for the file at ``path``: ``{schema, algorithm, created, file, sha256,
    public_key, signature}``. The PRIVATE key never appears in the return value (only its derived public
    key, as hex)."""
    with open(path, "rb") as fh:
        data = fh.read()
    pub = public_key_from(private_key)
    return {"schema": SCHEMA, "algorithm": ALGORITHM, "created": now_iso(), "file": os.path.basename(path),
            "sha256": hashlib.sha256(data).hexdigest(), "public_key": pub.hex(), "signature": sign_bytes(private_key, data).hex()}


def verify_sbom(path: str, signature_doc: Dict[str, Any]) -> Dict[str, Any]:
    """``{"ok": bool, "reason": str}``. Recomputes the file's sha256 first (a byte that changed after signing
    is caught there, before the costlier EC verify) and then checks the Ed25519 signature itself over the
    raw bytes - ANY change to the file, the recorded hash, the public key or the signature fails this."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return {"ok": False, "reason": "cannot read %r: %s" % (path, exc.strerror or str(exc))}
    digest = hashlib.sha256(data).hexdigest()
    if digest != signature_doc.get("sha256"):
        return {"ok": False, "reason": "file content hash does not match the signed hash - the file changed after signing"}
    try:
        pub = bytes.fromhex(str(signature_doc.get("public_key") or ""))
        sig = bytes.fromhex(str(signature_doc.get("signature") or ""))
    except ValueError:
        return {"ok": False, "reason": "signature document has malformed public_key/signature hex"}
    try:
        ok = verify_bytes(pub, data, sig)
    except ValueError as exc:
        return {"ok": False, "reason": "signature document is malformed: %s" % exc}
    return {"ok": ok, "reason": "" if ok else "Ed25519 signature does not verify against the public key"}


def write_private_key(path: str, private_key: bytes) -> None:
    """Writes the raw 32 private-key bytes to ``path`` and best-effort tightens permissions to owner-only
    (POSIX 0600; a platform without POSIX permission bits, e.g. Windows ACLs, is left as-is - never fatal).
    The key bytes never appear in a log line or an exception message anywhere in this module."""
    if len(private_key) != 32:
        raise ValueError("a private key must be 32 bytes, got %d" % len(private_key))
    with open(path, "wb") as fh:
        fh.write(private_key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def read_private_key(path: str) -> bytes:
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) != 32:
        raise ValueError("key file %r is not a 32-byte Ed25519 private key (got %d bytes)" % (path, len(data)))
    return data


def write_public_key(path: str, public_key: bytes) -> None:
    with open(path, "w", encoding="ascii") as fh:
        fh.write(public_key.hex())


def read_public_key(path: str) -> bytes:
    with open(path, "r", encoding="ascii") as fh:
        hexstr = fh.read().strip()
    data = bytes.fromhex(hexstr)
    if len(data) != 32:
        raise ValueError("key file %r is not a 32-byte Ed25519 public key (got %d bytes)" % (path, len(data)))
    return data


__all__ = ["NOT_CONSTANT_TIME", "SCHEMA", "ALGORITHM", "generate_keypair", "public_key_from", "sign_bytes",
           "verify_bytes", "sign_sbom", "verify_sbom", "write_private_key", "read_private_key",
           "write_public_key", "read_public_key"]
