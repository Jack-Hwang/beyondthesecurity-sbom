"""Post-Quantum Cryptography (PQC) readiness, HNDL risk & crypto-agility redesign advisor
(round 79 - NIST IR 8547 / FIPS 203-205 / CNSA 2.0 enterprise convergence, clean-room, stdlib-only).

Builds directly on ``cbom_extract.scan(root)`` (single CBOM discovery source of truth) and extends
it with:
  1. Additional PQC-ready (ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+) and Shor-vulnerable
     key-exchange/signature (X25519, ECDH, DH, DSA) detections.
  2. Four-tier quantum-risk classification per asset:
       - classically_broken : MD5, SHA-1, DES, 3DES, RC4, TLS 1.0/1.1, SSLv3 (immediate replacement)
       - shor_broken        : RSA, ECDSA, Ed25519, ECDH, X25519, DH, DSA (broken by CRQC -> FIPS 203/204/205)
       - grover_weakened    : AES-128 (64-bit PQ security -> upgrade to AES-256)
       - pqc_ready          : ML-KEM, ML-DSA, SLH-DSA, AES-256, ChaCha20, SHA-2/3, HMAC, TLS 1.3
  3. Harvest-Now, Decrypt-Later (HNDL) exposure level and deterministic PQC readiness score
     (None / unmeasured when zero cryptographic assets are found — never fabricated as 100%).
  4. Crypto-agility architecture assessment: detects hardcoded algorithm literals vs abstracted
     crypto provider/factory calls and emits concrete, file-anchored redesign recommendations.
  5. SBOM crypto-library capability inventory (OpenSSL, BouncyCastle, liboqs, mbedTLS, WolfSSL,
     cryptography, PyCryptodome, libsodium, gnutls) from the record when available.

Report-only: observes and recommends only; code migration and compliance attestation stay the
operator's decision.
AC: BSA-AC-1601.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from . import cbom_extract

_SKIP_DIRS = cbom_extract._SKIP_DIRS
_TEXT_SUFFIXES = cbom_extract._TEXT_SUFFIXES
_CACHE: Dict[Tuple[str, int], Tuple[float, Dict[str, Any]]] = {}
_CACHE_TTL_S = 60.0
_CODE_SUFFIXES = {
    ".py", ".java", ".c", ".h", ".cpp", ".hpp", ".go", ".rs", ".js", ".ts", ".cs", ".rb", ".php",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml", ".env", ".sh", ".ps1",
}

# Extra patterns beyond cbom_extract._ALGO_PATTERNS (PQC algorithms + key-exchange / DSA)
_EXTRA_ALGO_PATTERNS: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(r"\bML-?KEM(?:[-_]?(?:512|768|1024))?\b|\bKyber[-_]?(?:512|768|1024)\b", re.I), "ml-kem", "pqc-kem"),
    (re.compile(r"\bML-?DSA(?:[-_]?(?:44|65|87))?\b|\bDilithium[-_]?(?:2|3|5)?\b", re.I), "ml-dsa", "pqc-sig"),
    (re.compile(r"\bSLH-?DSA\b|\bSPHINCS\+?\b", re.I), "slh-dsa", "pqc-sig"),
    (re.compile(r"\bX25519\b|\bCurve25519\b|\bECDH\b|\bX448\b", re.I), "ecdh", "key-exchange"),
    (re.compile(r"\bDiffie[-_ ]?Hellman\b|\bDH_(?:PARAM|KEY|EXCHANGE)\b|\bDHE[-_]?(?:RSA|DSS)\b", re.I), "dh", "key-exchange"),
    (re.compile(r"\bDSA\b(?!\s*[-_]?(?:44|65|87)\b)", re.I), "dsa", "asymmetric"),
]

# Crypto-agility abstraction indicators in source code
_AGILITY_ABSTRACT_PATTERNS: List[re.Pattern] = [
    re.compile(r"\bSSLContext\b|\bTLSContext\b|\bcreate_default_context\b"),
    re.compile(r"\bCipher\.getInstance\b|\bSecurity\.addProvider\b|\bKeyPairGenerator\.getInstance\b"),
    re.compile(r"\bcreateCipheriv\b|\bcrypto\.createCipher\b"),
    re.compile(r"\bCryptoFactory\b|\bCryptoProvider\b|\bAlgorithmRegistry\b|\bOQSProvider\b"),
]

# Hardcoded classical/weak algorithm string literals (signal of low crypto-agility when no abstraction exists)
_HARDCODED_ALGO_RE = re.compile(
    r"""['"](?:RSA|ECDSA|Ed25519|AES-?128(?:-(?:GCM|CBC|CTR|ECB))?|DES|3DES|RC4|MD5|SHA-?1|TLSv?1\.[0-1]|SSLv3)['"]""",
    re.I,
)

# Known cryptographic libraries in SBOM components -> (canonical_id, pqc_capability_rule)
# pqc_since: (major, minor) minimum version with native ML-KEM / ML-DSA support, or None if classical-only
_CRYPTO_LIBS: Dict[str, Tuple[str, Optional[Tuple[int, int]], str]] = {
    "liboqs": ("liboqs", (0, 1), "Open Quantum C library (ML-KEM / ML-DSA native)"),
    "oqs-provider": ("oqs-provider", (0, 1), "OpenSSL 3 PQC provider"),
    "openssl": ("openssl", (3, 5), "OpenSSL >= 3.5 adds native ML-KEM / ML-DSA / SLH-DSA"),
    "pyopenssl": ("pyopenssl", None, "Python OpenSSL binding — PQC requires OpenSSL >= 3.5 backend"),
    "cryptography": ("python-cryptography", None, "Python cryptography — classical primitives; PQC tracking upstream"),
    "pycryptodome": ("pycryptodome", None, "Classical symmetric/asymmetric primitives — no native FIPS 203/204"),
    "bouncycastle": ("bouncycastle", (1, 78), "BouncyCastle >= 1.78 supports FIPS 203/204/205 (bcprov-lts8 / bcprov-jdk18on)"),
    "bcprov": ("bouncycastle", (1, 78), "BouncyCastle >= 1.78 supports FIPS 203/204/205"),
    "mbedtls": ("mbedtls", None, "mbedTLS — classical TLS/crypto; PQC migration roadmap in progress"),
    "wolfssl": ("wolfssl", None, "wolfSSL — optional liboqs build flag required for PQC"),
    "gnutls": ("gnutls", None, "GnuTLS — classical TLS; PQC requires liboqs/nettle backend"),
    "libsodium": ("libsodium", None, "libsodium — classical primitives (X25519/Ed25519/AES/ChaCha20); no FIPS 203/204"),
    "java.security": ("jdk-jca", None, "JDK JCA — requires external PQC JCA provider (e.g. BouncyCastle >= 1.78)"),
}

_MIGRATION_MAP: Dict[str, Tuple[str, str, str]] = {
    # asset_id -> (quantum_tier, nist_target, rationale)
    "md5": ("classically_broken", "SHA-256 / SHA-3 (FIPS 202)", "Collision-broken classically; replace immediately"),
    "sha1": ("classically_broken", "SHA-256 / SHA-3 (FIPS 202)", "Collision-broken classically; replace immediately"),
    "des": ("classically_broken", "AES-256-GCM", "56-bit key broken classically; replace immediately"),
    "3des": ("classically_broken", "AES-256-GCM", "64-bit block / deprecated by NIST SP 800-131A"),
    "rc4": ("classically_broken", "AES-256-GCM / ChaCha20-Poly1305", "Biased keystream broken classically"),
    "TLS 1.0": ("classically_broken", "TLS 1.3 + X25519MLKEM768 hybrid", "Deprecated protocol (RFC 8996); immediate HNDL exposure"),
    "TLS 1.1": ("classically_broken", "TLS 1.3 + X25519MLKEM768 hybrid", "Deprecated protocol (RFC 8996); immediate HNDL exposure"),
    "SSLv3": ("classically_broken", "TLS 1.3 + X25519MLKEM768 hybrid", "Broken protocol (POODLE); disable immediately"),
    "rsa": ("shor_broken", "ML-KEM (FIPS 203) for key transport / ML-DSA (FIPS 204) for signatures", "Polynomial-time factoring by Shor's algorithm; HNDL risk for encrypted data"),
    "ecdsa": ("shor_broken", "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)", "Polynomial-time ECDLP by Shor's algorithm; migrate signatures via crypto-agile interface"),
    "ed25519": ("shor_broken", "ML-DSA (FIPS 204) or hybrid Ed25519+ML-DSA", "Elliptic-curve signature vulnerable to CRQC; adopt hybrid/PQC signature"),
    "ecdh": ("shor_broken", "X25519MLKEM768 hybrid / ML-KEM-768 (FIPS 203)", "Key exchange vulnerable to Shor's algorithm — HIGH Harvest-Now-Decrypt-Later risk"),
    "dh": ("shor_broken", "ML-KEM-768 / ML-KEM-1024 (FIPS 203)", "Finite-field DH broken by Shor's algorithm — HIGH HNDL risk"),
    "dsa": ("shor_broken", "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)", "Discrete-log signature broken by Shor's algorithm and deprecated by NIST"),
    "aes": ("grover_weakened", "AES-256-GCM (if 128-bit) / keep AES-256", "Grover's algorithm halves symmetric key strength: AES-128 -> 64-bit PQ margin; AES-256 stays quantum-safe"),
    "ml-kem": ("pqc_ready", "ML-KEM-768 / ML-KEM-1024 (FIPS 203)", "NIST standardized post-quantum key encapsulation mechanism"),
    "ml-dsa": ("pqc_ready", "ML-DSA-65 / ML-DSA-87 (FIPS 204)", "NIST standardized post-quantum digital signature"),
    "slh-dsa": ("pqc_ready", "SLH-DSA (FIPS 205)", "NIST standardized stateless hash-based post-quantum signature"),
    "chacha20": ("pqc_ready", "ChaCha20-Poly1305 (256-bit key)", "256-bit symmetric cipher — adequate post-quantum security margin"),
    "sha2": ("pqc_ready", "SHA-256 / SHA-384 / SHA-512", "Adequate post-quantum preimage/collision resistance (CNSA 2.0 prefers SHA-384/512)"),
    "sha3": ("pqc_ready", "SHA-3 / SHAKE (FIPS 202)", "Sponge-based hash — strong post-quantum security margin"),
    "hmac": ("pqc_ready", "HMAC-SHA-256 / HMAC-SHA-384", "Symmetric MAC — quantum-resistant with >= 256-bit key"),
    "TLS 1.3": ("pqc_ready", "TLS 1.3 with X25519MLKEM768 hybrid key exchange", "Modern transport baseline; enable hybrid PQC key share for long-lived confidentiality"),
}


def _ver_tuple(ver: str) -> Optional[Tuple[int, int]]:
    m = re.match(r"^v?(\d+)\.(\d+)", str(ver or "").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def crypto_libraries_from_record(rec: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Identify cryptographic libraries in an SBOM record and assess their PQC capability."""
    if not isinstance(rec, dict):
        return []
    found: Dict[str, Dict[str, Any]] = {}
    for c in rec.get("components") or []:
        raw_name = str(c.get("name") or "").strip()
        if not raw_name:
            continue
        # Handle Maven group:artifact and plain names
        short = raw_name.split(":", 1)[-1].lower()
        full_low = raw_name.lower()
        matched_key = None
        for key in _CRYPTO_LIBS:
            if key == short or key == full_low or full_low.endswith("/" + key) or full_low.endswith(":" + key) or short.startswith(key + "-"):
                matched_key = key
                break
            if key in ("openssl", "bouncycastle", "mbedtls", "wolfssl", "liboqs", "pycryptodome", "libsodium", "gnutls", "cryptography"):
                if re.search(r"(?:^|[:/\-_.])" + re.escape(key) + r"(?:$|[:/\-_.])", full_low):
                    matched_key = key
                    break
        if not matched_key:
            continue
        canon, pqc_since, note = _CRYPTO_LIBS[matched_key]
        ver = str(c.get("version") or "").strip()
        vt = _ver_tuple(ver)
        if pqc_since is not None and vt is not None and vt >= pqc_since:
            pqc_capable = True
            status = "pqc_capable"
        elif pqc_since is not None and vt is not None:
            pqc_capable = False
            status = "upgrade_for_pqc"
        else:
            pqc_capable = False
            status = "classical_only"
        prev = found.get(canon)
        if prev is None or (pqc_capable and not prev["pqc_capable"]):
            found[canon] = {
                "library": canon,
                "component": raw_name,
                "version": ver,
                "pqc_capable": pqc_capable,
                "status": status,
                "note": note,
            }
    return [found[k] for k in sorted(found)]


def _classify_asset(asset: Dict[str, Any]) -> Dict[str, Any]:
    name = str(asset.get("name") or "")
    aid = name.split(":", 1)[-1] if ":" in name else name
    aid_low = aid.lower()
    params = list(asset.get("parameter_sizes") or [])
    atype = str(asset.get("assetType") or "algorithm")

    if atype == "certificate":
        tier, target, rationale = (
            "pqc_ready",
            "Verify certificate chain & plan ML-DSA / hybrid X.509 transition",
            "X.509 certificate asset; quantum readiness depends on its signing algorithm",
        )
    elif atype == "key-related-material":
        tier, target, rationale = (
            "shor_broken" if asset.get("private_key_block") else "pqc_ready",
            "Inventory key algorithm; rotate classical asymmetric private keys to FIPS 203/204",
            "Committed or on-disk private key material — verify storage hygiene and algorithm family",
        )
    elif aid_low == "aes":
        # Only AES-128 (or unspecified AES with no >=256 evidence) is flagged for Grover check;
        # explicit AES-256 is pqc_ready. If mixed 128 & 256, flag grover_weakened so 128 isn't hidden.
        if "256" in params and "128" not in params:
            tier, target, rationale = (
                "pqc_ready",
                _MIGRATION_MAP["aes"][1],
                "AES-256 provides 128-bit post-quantum security margin (CNSA 2.0 compliant)",
            )
        elif "128" in params:
            tier, target, rationale = _MIGRATION_MAP["aes"]
        else:
            # Parameter size not stated in source — stay honest, note key-size verification
            tier, target, rationale = (
                "grover_weakened",
                "Verify key size is AES-256 (upgrade if AES-128)",
                "AES key size not stated in source — AES-128 drops to 64-bit PQ margin under Grover",
            )
    elif aid_low in _MIGRATION_MAP:
        tier, target, rationale = _MIGRATION_MAP[aid_low]
    elif aid.upper() in _MIGRATION_MAP:
        tier, target, rationale = _MIGRATION_MAP[aid.upper()]
    else:
        tier, target, rationale = ("grover_weakened", "Review against NIST IR 8547", "Unclassified cryptographic primitive")

    return {
        "name": name,
        "assetType": atype,
        "quantum_tier": tier,
        "target": target,
        "rationale": rationale,
        "files": list(asset.get("files") or []),
        "file_count": int(asset.get("file_count") or len(asset.get("files") or [])),
        "parameter_sizes": params,
        "weak": bool(asset.get("weak")),
        "private_key_block": bool(asset.get("private_key_block")),
    }


_EXTRA_SKIP_DIRS = _SKIP_DIRS | {"evidence", "evidence_e2e", "usertest", "docs", "tests", ".zcode", "_attic"}


def _collect_candidate_files(root: str, max_files: int) -> Tuple[List[Tuple[str, str]], bool]:
    """Collect candidate (path, rel) files prioritizing source/config over docs/json, skipping vendored bundles."""
    code_files: List[Tuple[str, str]] = []
    doc_files: List[Tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        skip_set = _EXTRA_SKIP_DIRS if rel_dir == "." else (_SKIP_DIRS | {"*.egg-info"})
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in skip_set and not d.endswith((".egg-info", ".dist-info"))
        )
        for fn in sorted(filenames):
            if fn.endswith((".min.js", ".min.css", ".map")):
                continue
            path = os.path.join(dirpath, fn)
            suffix = os.path.splitext(fn)[1].lower()
            is_keyfile = suffix in cbom_extract._KEY_SUFFIXES
            if not is_keyfile and suffix not in _TEXT_SUFFIXES:
                continue
            rel = os.path.relpath(path, root).replace("\\", "/")
            if is_keyfile or suffix in _CODE_SUFFIXES:
                code_files.append((path, rel))
            else:
                doc_files.append((path, rel))
    ordered = code_files + doc_files
    if max_files and len(ordered) > max_files:
        return ordered[:max_files], True
    return ordered, False


def _scan_single_pass(root: str, *, max_files: int = 1200) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any]]:
    """Single-pass tree scan combining cbom_extract asset discovery + PQC/key-exchange + crypto-agility."""
    algos: Dict[str, Dict[str, Any]] = {}
    tls: Dict[str, Dict[str, Any]] = {}
    keyfiles: List[Dict[str, Any]] = []
    extra: Dict[str, Dict[str, Any]] = {}
    private_key_hits = 0
    unreadable = 0
    files_seen = 0
    abstract_hits = 0
    hardcoded_hits = 0
    hardcoded_files: List[str] = []
    abstract_files: List[str] = []

    candidates, truncated = _collect_candidate_files(root, max_files)
    for path, rel in candidates:
        suffix = os.path.splitext(path)[1].lower()
        is_keyfile = suffix in cbom_extract._KEY_SUFFIXES
        files_seen += 1
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(250_000)
        except OSError:
            unreadable += 1
            continue
        if is_keyfile:
            if suffix == ".pem":
                kind = "certificate" if "BEGIN CERTIFICATE" in text else "key-related-material"
            else:
                kind = "certificate" if suffix in (".crt", ".cer") else "key-related-material"
            kf_entry: Dict[str, Any] = {"path": rel, "assetType": kind}
            if "PRIVATE KEY" in text:
                private_key_hits += 1
                kf_entry["private_key_block"] = True
            keyfiles.append(kf_entry)
            continue
        for rx, aid, family, weak in cbom_extract._ALGO_PATTERNS:
            ms = rx.findall(text)
            if not ms:
                continue
            e = algos.setdefault(aid, {"family": family, "weak": weak, "files": set(), "params": set()})
            e["files"].add(rel)
            if aid == "aes":
                for m0 in ms:
                    val = m0[0] if isinstance(m0, tuple) else m0
                    if val in ("128", "256"):
                        e["params"].add(val)
        for m in cbom_extract._TLS_PATTERN.finditer(text):
            token = cbom_extract._norm_tls(m.group(0))
            e_tls = tls.setdefault(token, {"files": set()})
            e_tls["files"].add(rel)
        pm = cbom_extract._PEM_BLOCK.search(text)
        if pm:
            label = pm.group(1).strip()
            entry_kf: Dict[str, Any] = {
                "path": rel,
                "assetType": "key-related-material" if "KEY" in label else "certificate",
            }
            if "PRIVATE KEY" in label:
                private_key_hits += 1
                entry_kf["private_key_block"] = True
            keyfiles.append(entry_kf)
        for rx, aid, family in _EXTRA_ALGO_PATTERNS:
            if rx.search(text):
                ex = extra.setdefault(aid, {"family": family, "files": set()})
                ex["files"].add(rel)
        abs_in_file = any(rx.search(text) for rx in _AGILITY_ABSTRACT_PATTERNS)
        hc_in_file = bool(_HARDCODED_ALGO_RE.search(text))
        if abs_in_file:
            abstract_hits += 1
            abstract_files.append(rel)
        if hc_in_file:
            hardcoded_hits += 1
            hardcoded_files.append(rel)

    raw_assets: List[Dict[str, Any]] = []
    for aid, e in sorted(algos.items()):
        entry: Dict[str, Any] = {
            "name": "crypto-algorithm:" + aid,
            "assetType": "algorithm",
            "family": e["family"],
            "files": sorted(e["files"])[:10],
            "file_count": len(e["files"]),
        }
        if e["params"]:
            entry["parameter_sizes"] = sorted(e["params"])
        if e["weak"]:
            entry["weak"] = True
            entry["note"] = cbom_extract._WEAK_NOTE
        raw_assets.append(entry)
    for aid, ex in sorted(extra.items()):
        files_sorted = sorted(ex["files"])
        raw_assets.append({
            "name": "crypto-algorithm:" + aid,
            "assetType": "algorithm",
            "family": ex["family"],
            "files": files_sorted[:10],
            "file_count": len(files_sorted),
            "weak": False,
        })
    for token, e_tls in sorted(tls.items()):
        files_sorted = sorted(e_tls["files"])
        entry = {"name": "crypto-protocol:" + token, "assetType": "protocol",
                 "files": files_sorted[:10], "file_count": len(files_sorted)}
        if token in ("TLS 1.0", "TLS 1.1", "SSLv3"):
            entry["weak"] = True
            entry["note"] = cbom_extract._WEAK_NOTE
        raw_assets.append(entry)
    for kf in keyfiles:
        raw_assets.append({
            "name": "crypto-material:" + kf["path"],
            "assetType": kf["assetType"],
            "files": [kf["path"]],
            "path": kf["path"],
            **({"private_key_block": True} if kf.get("private_key_block") else {}),
        })

    if abstract_hits > 0 and hardcoded_hits == 0:
        agility_level = "abstracted"
    elif abstract_hits > 0 and hardcoded_hits > 0:
        agility_level = "partial"
    elif hardcoded_hits > 0:
        agility_level = "hardcoded"
    else:
        agility_level = "unmeasured"

    scan_meta = {
        "tree": os.path.basename(os.path.abspath(root)),
        "files_seen": files_seen,
        "unreadable": unreadable,
        "truncated": truncated,
        "max_files": max_files,
        "private_key_blocks": private_key_hits,
    }
    agility = {
        "agility_level": agility_level,
        "abstract_files": sorted(abstract_files)[:10],
        "abstract_file_count": abstract_hits,
        "hardcoded_files": sorted(hardcoded_files)[:10],
        "hardcoded_file_count": hardcoded_hits,
    }
    return scan_meta, raw_assets, agility


def _compute_hndl(classified: List[Dict[str, Any]]) -> str:
    tiers = {c["quantum_tier"] for c in classified}
    names = {c["name"].split(":", 1)[-1].lower() for c in classified}
    has_shor = "shor_broken" in tiers
    has_legacy_tls = bool(names & {"sslsv3", "sslv3", "tls 1.0", "tls 1.1"})
    has_kex = bool(names & {"rsa", "ecdh", "dh"})
    if has_legacy_tls and has_shor:
        return "critical"
    if has_shor and has_kex:
        return "high"
    if has_shor:
        return "high"
    if "classically_broken" in tiers:
        return "high"
    if "grover_weakened" in tiers:
        return "medium"
    if classified:
        return "low"
    return "none"


def _build_recommendations(classified: List[Dict[str, Any]], agility: Dict[str, Any],
                           libs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    recs: List[Dict[str, Any]] = []
    # 1. Immediate classical breaks
    cb = [c for c in classified if c["quantum_tier"] == "classically_broken"]
    if cb:
        recs.append({
            "priority": "P0-IMMEDIATE",
            "title": "즉시 교체: 고전 취약 암호/TLS 제거 (%d건)" % len(cb),
            "action": "MD5·SHA-1·DES·3DES·RC4·TLS 1.0/1.1·SSLv3를 SHA-256/AES-256-GCM/TLS 1.3으로 교체",
            "targets": [c["name"] for c in cb[:8]],
        })
    # 2. Shor-broken asymmetric + HNDL
    sb = [c for c in classified if c["quantum_tier"] == "shor_broken"]
    if sb:
        recs.append({
            "priority": "P1-HNDL",
            "title": "양자 취약 비대칭 암호 전환 계획 (%d건)" % len(sb),
            "action": "키 교환(RSA/ECDH/DH)은 ML-KEM(FIPS 203) 하이브리드(X25519MLKEM768)로, 서명(RSA/ECDSA/Ed25519/DSA)은 ML-DSA(FIPS 204)·SLH-DSA(FIPS 205)로 단계적 전환",
            "targets": [c["name"] for c in sb[:8]],
        })
    # 3. Grover-weakened symmetric
    gw = [c for c in classified if c["quantum_tier"] == "grover_weakened"]
    if gw:
        recs.append({
            "priority": "P2-SYMMETRIC",
            "title": "대칭키 길이 점검·AES-256 상향 (%d건)" % len(gw),
            "action": "AES-128 사용 구간을 AES-256-GCM으로 상향하여 Grover 후 128-bit 안전 여유 확보",
            "targets": [c["name"] for c in gw[:6]],
        })
    # 4. Crypto-agility architecture redesign
    ag = agility.get("agility_level")
    if ag == "hardcoded":
        recs.append({
            "priority": "P2-ARCHITECTURE",
            "title": "아키텍처 재설계 권고: 암호 민첩성(Crypto-Agility) 추상화 계층 도입",
            "action": "%d개 파일에 알고리즘 리터럴이 하드코딩됨 — CryptoFactory/Provider 어댑터 뒤로 격리해 향후 FIPS 203/204 교체 비용을 국소화" % agility.get("hardcoded_file_count", 0),
            "targets": agility.get("hardcoded_files", [])[:6],
        })
    elif ag == "partial":
        recs.append({
            "priority": "P3-ARCHITECTURE",
            "title": "암호 민첩성 부분 적용 — 하드코딩 잔여 구간 통합",
            "action": "추상화 계층이 %d개 파일에 존재하나 %d개 파일에 하드코딩 리터럴 잔존 — 단일 암호 프로바이더 레지스트리로 수렴 권고" % (
                agility.get("abstract_file_count", 0), agility.get("hardcoded_file_count", 0)),
            "targets": agility.get("hardcoded_files", [])[:6],
        })
    # 5. Crypto library backend upgrades
    up_libs = [lib for lib in libs if lib["status"] == "upgrade_for_pqc"]
    if up_libs:
        recs.append({
            "priority": "P2-BACKEND",
            "title": "PQC 지원 버전으로 암호 라이브러리 백엔드 업그레이드 (%d건)" % len(up_libs),
            "action": ", ".join("%s(%s)" % (lib["component"], lib["version"]) for lib in up_libs[:5]) + " → PQC 네이티브 지원 버전 업그레이드 검토",
            "targets": [lib["component"] for lib in up_libs[:6]],
        })
    return recs


def _assemble(tree_name: str, source_present: bool, raw_assets: List[Dict[str, Any]],
              agility: Dict[str, Any], libs: List[Dict[str, Any]],
              files_seen: int = 0, private_key_blocks: int = 0,
              truncated: bool = False, max_files: int = 2500) -> Dict[str, Any]:
    # Deduplicate by asset name (cbom_extract + extras)
    merged: Dict[str, Dict[str, Any]] = {}
    for a in raw_assets:
        name = str(a.get("name") or "")
        if not name:
            continue
        if name not in merged:
            merged[name] = dict(a)
        else:
            files = sorted(set(merged[name].get("files") or []) | set(a.get("files") or []))
            merged[name]["files"] = files[:10]
            merged[name]["file_count"] = max(int(merged[name].get("file_count") or 0), len(files))
            params = sorted(set(merged[name].get("parameter_sizes") or []) | set(a.get("parameter_sizes") or []))
            if params:
                merged[name]["parameter_sizes"] = params

    classified = [_classify_asset(a) for _, a in sorted(merged.items())]
    tier_order = {"classically_broken": 0, "shor_broken": 1, "grover_weakened": 2, "pqc_ready": 3}
    classified.sort(key=lambda x: (tier_order.get(x["quantum_tier"], 9), x["name"]))

    counts = {
        "classically_broken": sum(1 for c in classified if c["quantum_tier"] == "classically_broken"),
        "shor_broken": sum(1 for c in classified if c["quantum_tier"] == "shor_broken"),
        "grover_weakened": sum(1 for c in classified if c["quantum_tier"] == "grover_weakened"),
        "pqc_ready": sum(1 for c in classified if c["quantum_tier"] == "pqc_ready"),
        "total": len(classified),
    }
    score: Optional[float] = (
        round(counts["pqc_ready"] / counts["total"] * 100.0, 1) if counts["total"] > 0 else None
    )
    hndl = _compute_hndl(classified)
    if not source_present and libs:
        status = "sbom_only"
    elif not source_present:
        status = "not_present"
    elif counts["total"] == 0 and not libs:
        status = "no_crypto_found"
    else:
        status = "measured"

    recs = _build_recommendations(classified, agility, libs)
    return {
        "status": status,
        "kind": "pqc-readiness",
        "tree": tree_name,
        "source_present": source_present,
        "files_seen": files_seen,
        "truncated": truncated,
        "max_files": max_files,
        "private_key_blocks": private_key_blocks,
        "readiness_score": score,
        "hndl_risk": hndl,
        "counts": counts,
        "agility": agility,
        "crypto_libraries": libs,
        "assets": classified,
        "recommendations": recs,
        "note": ("NIST IR 8547 / FIPS 203·204·205 기준 정적 관측 보고서 — 실제 마이그레이션·규제 적합성 판정은 운영자의 몫이며 "
                 "암호 자산이 0건이면 점수를 지어내지 않는다."),
    }


def assess_tree(root: str, rec: Optional[Dict[str, Any]] = None, *, max_files: int = 1200,
                use_cache: bool = False) -> Dict[str, Any]:
    """Assess PQC readiness, HNDL risk and crypto-agility over a local source tree (+ optional SBOM record)."""
    libs = crypto_libraries_from_record(rec)
    if not root or not os.path.isdir(root):
        name = str((rec or {}).get("name") or os.path.basename(root) or "unknown")
        return _assemble(name, False, [], {"agility_level": "unmeasured", "abstract_files": [],
                                           "abstract_file_count": 0, "hardcoded_files": [],
                                           "hardcoded_file_count": 0}, libs, max_files=max_files)
    abs_root = os.path.abspath(root)
    ckey = (abs_root, int(max_files))
    if use_cache:
        cached = _CACHE.get(ckey)
        if cached and (time.monotonic() - cached[0]) < _CACHE_TTL_S:
            return dict(cached[1], crypto_libraries=libs)
    scan_meta, all_assets, agility = _scan_single_pass(abs_root, max_files=max_files)
    out = _assemble(
        str(scan_meta["tree"]),
        True,
        all_assets,
        agility,
        libs,
        files_seen=int(scan_meta["files_seen"]),
        private_key_blocks=int(scan_meta["private_key_blocks"]),
        truncated=bool(scan_meta["truncated"]),
        max_files=max_files,
    )
    if use_cache:
        if len(_CACHE) >= 32:
            _CACHE.clear()
        _CACHE[ckey] = (time.monotonic(), out)
    return out


def assess_record(rec: Dict[str, Any], *, max_files: int = 400, use_cache: bool = False) -> Dict[str, Any]:
    """Assess PQC readiness using the record's source directory if present locally, else SBOM-only inventory."""
    src = str(rec.get("source") or "").strip()
    if src and os.path.isdir(src):
        return assess_tree(src, rec=rec, max_files=max_files, use_cache=use_cache)
    return assess_tree("", rec=rec, max_files=max_files, use_cache=False)


def render_md(res: Dict[str, Any]) -> str:
    score_str = ("%.1f%%" % res["readiness_score"]) if res.get("readiness_score") is not None else "미측정(암호 자산 없음)"
    c = res["counts"]
    ag = res.get("agility") or {}
    lines = [
        "# PQC 양자내성 준비도·HNDL 위험·암호 민첩성 [O — NIST IR 8547 / FIPS 203-205]",
        "",
        "- 상태: **%s** | 대상: `%s` (로컬 소스: %s)" % (res["status"], res["tree"], "있음" if res["source_present"] else "없음"),
        "- PQC 준비도 점수: **%s** | HNDL 위험도: **%s** | 암호 민첩성: **%s**" % (
            score_str, res["hndl_risk"], ag.get("agility_level", "unmeasured")),
        "- 자산 분류: classically_broken %d · shor_broken %d · grover_weakened %d · pqc_ready %d (총 %d건)" % (
            c["classically_broken"], c["shor_broken"], c["grover_weakened"], c["pqc_ready"], c["total"]),
    ]
    if res.get("crypto_libraries"):
        lines += ["", "## SBOM 암호 라이브러리 역량", "", "| 라이브러리 | 버전 | PQC 역량 | 비고 |", "|---|---|---|---|"]
        for lib in res["crypto_libraries"]:
            lines.append("| %s | %s | %s | %s |" % (lib["component"], lib["version"] or "-", lib["status"], lib["note"]))
    if res.get("assets"):
        lines += ["", "## 암호 자산별 양자 위험 분류", "", "| 자산 | 등급 | 목표 표준 | 파일 수 |", "|---|---|---|---|"]
        for a in res["assets"][:30]:
            lines.append("| %s | %s | %s | %d |" % (a["name"], a["quantum_tier"], a["target"], a["file_count"]))
    if res.get("recommendations"):
        lines += ["", "## 아키텍처 재설계·마이그레이션 권고", ""]
        for r in res["recommendations"]:
            lines.append("- **[%s] %s**: %s" % (r["priority"], r["title"], r["action"]))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "pqc_readiness.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "pqc_readiness.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1, default=str))
    return [p1, p2]
