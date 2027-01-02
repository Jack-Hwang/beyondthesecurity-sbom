"""CBOM extraction (round 71 - the CycloneDX 1.6 cryptographic bill of materials that
Dependency-Track only gained support for through issues #3145/#3584, ECMA-424, clean-room):
a project tree is scanned for cryptographic asset usage and a CycloneDX 1.6 CBOM skeleton
is emitted - algorithm mentions in source and config (AES, RSA, ECDSA, Ed25519, SHA-2,
SHA-3, HMAC, ChaCha20 and the weak MD5/SHA-1/DES/3DES/RC4 named per the NIST IR 8547
transition framing), TLS protocol versions in config (TLS 1.0/1.1 flagged deprecated,
SSLv3 more so), and certificate/key material on disk (.pem/.crt/.cer/.key/.p12/.pfx files
and PEM blocks - a PRIVATE KEY block is flagged as sensitive so the operator can check the
store). Every asset becomes a components[] entry with type cryptographic-asset and a
cryptoProperties block (assetType algorithm/protocol/certificate/key-related-material,
algorithmProperties carrying the parameter size ONLY where the matched text states it -
no size is invented); weak choices carry the transition note. Text inside node_modules,
.git and venv trees is skipped; files that fail to read are counted as data. The extract
observes and inventories only - importing the CBOM anywhere or managing keys is the
operator's action.
AC: BSA-AC-1589.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List

_SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build",
              ".claude", ".pytest_cache", ".mypy_cache", ".ruff_cache", "rel_out_dir", "target", ".gradle", "vendor", "_attic"}
_TEXT_SUFFIXES = {".py", ".js", ".ts", ".java", ".go", ".rs", ".c", ".h", ".cpp", ".hpp",
                  ".cs", ".rb", ".php", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg",
                  ".conf", ".properties", ".xml", ".md", ".txt", ".sh", ".ps1", ".env"}

# (regex, asset id, algorithm family, weak?)
_ALGO_PATTERNS = [
    # re.I everywhere: hashlib.md5 and AES must both match (fixture caught the uppercase-only lens)
    (re.compile(r"\bAES-(128|256)-(GCM|CBC|CTR|ECB)\b", re.I), "aes", "symmetric", None),
    (re.compile(r"\bAES\b", re.I), "aes", "symmetric", None),
    (re.compile(r"\bRSA\b", re.I), "rsa", "asymmetric", None),
    (re.compile(r"\bECDSA\b", re.I), "ecdsa", "asymmetric", None),
    (re.compile(r"\bEd25519\b", re.I), "ed25519", "asymmetric", None),
    (re.compile(r"\bChaCha20\b", re.I), "chacha20", "symmetric", None),
    (re.compile(r"\bHMAC\b", re.I), "hmac", "symmetric", None),
    (re.compile(r"\bSHA-?3\b", re.I), "sha3", "hash", None),
    (re.compile(r"\bSHA-?256\b|\bSHA-?512\b|\bSHA-?384\b", re.I), "sha2", "hash", None),
    (re.compile(r"\bSHA-?1\b", re.I), "sha1", "hash", "weak"),
    (re.compile(r"\bMD5\b", re.I), "md5", "hash", "weak"),
    (re.compile(r"\b3DES\b|\bTriple-?DES\b", re.I), "3des", "symmetric", "weak"),
    (re.compile(r"\bDES\b", re.I), "des", "symmetric", "weak"),
    (re.compile(r"\bRC4\b", re.I), "rc4", "symmetric", "weak"),
]
_TLS_PATTERN = re.compile(r"\bTLSv?1\.(0|1|2|3)\b|\bTLS 1\.(0|1|2|3)\b|\bSSLv3\b", re.I)
_PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z ]*(?:CERTIFICATE|KEY|REQUEST)[A-Z ]*)-----")
_KEY_SUFFIXES = {".pem", ".crt", ".cer", ".key", ".p12", ".pfx"}

_WEAK_NOTE = ("NIST IR 8547 전환 프레임: 약한/폐기 예정 선택 - 마이그레이션 결정은 운영자의 몫이다.")


def _norm_tls(token: str) -> str:
    token = token.strip()
    m = re.match(r"(?i)(?:TLSv?|TLS\s+)1\.(\d)", token)
    if m:
        return "TLS 1." + m.group(1)
    return "SSLv3"


def scan(root: str, *, max_files: int = 5000) -> Dict[str, Any]:
    """Scan a tree for cryptographic assets (report-only inventory)."""
    if not os.path.isdir(root):
        return {"status": "not_present", "reason": "tree %r does not exist" % root}
    algos: Dict[str, Dict[str, Any]] = {}
    tls: Dict[str, Dict[str, Any]] = {}
    keyfiles: List[Dict[str, Any]] = []
    private_key_hits = 0
    unreadable = 0
    files_seen = 0
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            if fn.endswith((".min.js", ".min.css", ".map")):
                continue
            if max_files and files_seen >= max_files:
                truncated = True
                break
            path = os.path.join(dirpath, fn)
            suffix = os.path.splitext(fn)[1].lower()
            is_keyfile = suffix in _KEY_SUFFIXES
            if not is_keyfile and suffix not in _TEXT_SUFFIXES:
                continue
            files_seen += 1
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read(2_000_000)
            except OSError:
                unreadable += 1
                continue
            rel = os.path.relpath(path, root).replace("\\", "/")
            if is_keyfile:
                # .pem is decided by content, not guessed from the suffix
                if suffix == ".pem":
                    if "BEGIN CERTIFICATE" in text:
                        kind = "certificate"
                    elif "PRIVATE KEY" in text:
                        kind = "key-related-material"
                    else:
                        kind = "key-related-material"
                else:
                    kind = "certificate" if suffix in (".crt", ".cer") else "key-related-material"
                keyfiles.append({"path": rel, "assetType": kind})
                if "PRIVATE KEY" in text:
                    private_key_hits += 1
                    keyfiles[-1]["private_key_block"] = True
                continue
            for rx, aid, family, weak in _ALGO_PATTERNS:
                ms = rx.findall(text)
                if not ms:
                    continue
                e = algos.setdefault(aid, {"family": family, "weak": weak,
                                           "files": set(), "params": set()})
                e["files"].add(rel)
                if aid == "aes":
                    for m0 in ms:
                        val = m0[0] if isinstance(m0, tuple) else m0   # group patterns yield tuples
                        if val in ("128", "256"):
                            e["params"].add(val)
            for m in _TLS_PATTERN.finditer(text):
                token = _norm_tls(m.group(0))
                e = tls.setdefault(token, {"files": set()})
                e["files"].add(rel)
            pm = _PEM_BLOCK.search(text)
            if pm:
                label = pm.group(1).strip()
                entry_kf = {"path": rel,
                            "assetType": "key-related-material" if "KEY" in label else "certificate"}
                if "PRIVATE KEY" in label:
                    private_key_hits += 1
                    entry_kf["private_key_block"] = True
                keyfiles.append(entry_kf)
        if truncated:
            break
    # PEM blocks inside plain text files also carry certificates/keys
    assets: List[Dict[str, Any]] = []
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
            entry["note"] = _WEAK_NOTE
        assets.append(entry)
    for token, e in sorted(tls.items()):
        entry = {"name": "crypto-protocol:" + token, "assetType": "protocol",
                 "files": sorted(e["files"])[:10], "file_count": len(e["files"])}
        if token in ("TLS 1.0", "TLS 1.1", "SSLv3"):
            entry["weak"] = True
            entry["note"] = _WEAK_NOTE
        assets.append(entry)
    for kf in keyfiles:
        assets.append({"name": "crypto-material:" + kf["path"],
                       "assetType": kf["assetType"], "files": [kf["path"]], "path": kf["path"],
                       **({"private_key_block": True, "note": "민감 키 블록 - 보관 상태 확인은 운영자의 몫."}
                          if kf.get("private_key_block") else {})})
    return {"status": "measured", "tree": os.path.basename(os.path.abspath(root)),
            "files_seen": files_seen, "unreadable": unreadable, "truncated": truncated,
            "private_key_blocks": private_key_hits,
            "asset_count": len(assets), "assets": assets,
            "weak_count": sum(1 for a in assets if a.get("weak")),
            "note": "이 추출은 관측·목록화만 한다 - CBOM import·키 관리는 운영자의 행동이다. "
                    "매개변수 크기는 매칭 텍스트가 직접 밝힐 때만 실린다(AES-256 등) - 없는 값을 "
                    "만들지 않는다."}


def to_cbom(res: Dict[str, Any], tool_version: str = "1.0.0") -> Dict[str, Any]:
    """CycloneDX 1.6 CBOM skeleton from a scan result."""
    components = []
    for a in res.get("assets", []):
        comp: Dict[str, Any] = {
            "type": "cryptographic-asset",
            "name": a["name"],
            "bom-ref": a["name"],
        }
        cp: Dict[str, Any] = {"assetType": a["assetType"]}
        if a["assetType"] == "algorithm":
            cp["algorithmProperties"] = {"family": a.get("family", ""),
                                         **({"parameterSizeIdentifier": a["parameter_sizes"][0]}
                                            if a.get("parameter_sizes") else {})}
        elif a["assetType"] == "protocol":
            pname = a["name"].split(":", 1)[-1]
            if pname.upper().startswith("TLS "):
                cp["protocolProperties"] = {"type": "tls", "version": pname.split(None, 1)[1]}
            elif pname.upper().startswith("SSL"):
                cp["protocolProperties"] = {"type": "ssl", "version": pname[3:].lstrip("vV") or "3"}
        if a.get("weak"):
            cp.setdefault("context", "weak-choice")
        comp["cryptoProperties"] = cp
        comp["description"] = "; ".join(a.get("files", [])[:5])
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "bts-sbom-app", "name": "cbom-extract", "version": tool_version}],
            "note": "CBOM skeleton - the operator imports and maintains it",
        },
        "components": components,
    }


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# CBOM 추출\n\n- %s\n" % res["reason"]
    lines = ["# CBOM 추출 (CycloneDX 1.6) [O]", ""]
    lines += ["- 트리 %s: 파일 %d개 → 암호 자산 %d건(약한 선택 %d건) · 민감 키 블록 %d건" % (
        res["tree"], res["files_seen"], res["asset_count"], res["weak_count"],
        res["private_key_blocks"])]
    if res["assets"]:
        lines += ["", "| 자산 | 유형 | 약함 | 파일 수 |", "|---|---|---|---|"]
        for a in res["assets"][:25]:
            lines.append("| %s | %s | %s | %d |" % (
                a["name"], a.get("assetType"),
                "Y" if a.get("weak") else "-", a.get("file_count", 0)))
        if len(res["assets"]) > 25:
            lines.append("- 외 %d건" % (len(res["assets"]) - 25))
    else:
        lines.append("- 암호 자산 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "cbom.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "cbom.json")
    _w(p2, json.dumps(to_cbom(res), ensure_ascii=False, indent=1))
    p3 = os.path.join(out_dir, "cbom_scan.json")
    _w(p3, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2, p3]
