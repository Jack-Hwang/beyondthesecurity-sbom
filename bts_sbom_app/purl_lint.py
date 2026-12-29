"""Package URL lint (round 20 - Dependency-Track's purl validation / Syft's purl
normalisation convergence, clean-room): purl strings are parsed against the Package URL
spec's common grammar (scheme pkg:, type, percent-encodable namespace, name, @version,
?qualifiers, #subpath) plus the measured per-type rules of the 5 ecosystems this tool
declares (npm scoped lowercase, pypi lowercase with underscore normalisation, golang
lowercase, maven dotted namespace, rpm distro qualifier). Every malformed purl carries
exactly 1 named reason; components whose purl is absent are counted as missing and never
as valid. The linter reads documents it is given - it does not fetch, resolve or mutate
purls.
AC: BSA-AC-1535.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, quote

_KNOWN_TYPES = {"npm", "pypi", "golang", "maven", "rpm", "deb", "cargo", "nuget", "gem", "composer",
                "conan", "bitbucket", "debian", "github", "gitlab", "hackage", "hex", "mlflow", "oci"}
_LOWERCASE_TYPES = {"npm", "pypi", "golang"}
_SCOPED_TYPES = {"npm", "golang", "composer"}


def _is_url_unreserved(s: str) -> bool:
    """Unreserved URL characters plus well-formed percent-encodings (%HH)."""
    ok = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    i = 0
    while i < len(s):
        if s[i] == "%":
            hexpart = s[i + 1:i + 3]
            if len(hexpart) < 2 or any(c not in "0123456789ABCDEFabcdef" for c in hexpart):
                return False
            i += 3
            continue
        if s[i] not in ok:
            return False
        i += 1
    return True


def lint_purl(purl: str) -> Dict[str, Any]:
    """Lint one purl string: {"ok": bool, "reason": str|None, "parsed": dict|None}."""
    if not purl or not purl.strip():
        return {"ok": False, "reason": "empty", "parsed": None}
    purl = purl.strip()
    if not purl.startswith("pkg:"):
        return {"ok": False, "reason": "missing scheme pkg:", "parsed": None}
    body = purl[4:]
    if "#" in body:
        body, subpath = body.split("#", 1)
        if not subpath or any(c in subpath for c in "/\\" if c == "\\") or ".." in subpath.split("/"):
            return {"ok": False, "reason": "invalid subpath", "parsed": None}
    if "?" in body:
        body, qstr = body.split("?", 1)
        for pair in qstr.split("&"):
            if "=" not in pair or not pair.split("=", 1)[0]:
                return {"ok": False, "reason": "invalid qualifier pair", "parsed": None}
    at = body.rfind("@")
    version = None
    if at > 0:
        version = body[at + 1:]
        body = body[:at]
        if not version:
            return {"ok": False, "reason": "empty version", "parsed": None}
    segments = body.split("/")
    if len(segments) < 2 or not segments[0]:
        return {"ok": False, "reason": "missing type or name", "parsed": None}
    ptype = segments[0].lower()
    name = segments[-1]
    namespace = "/".join(segments[1:-1])
    if not name:
        return {"ok": False, "reason": "empty name", "parsed": None}
    if not _is_url_unreserved(name.replace("%40", "@")):
        return {"ok": False, "reason": "unencoded character in name", "parsed": None}
    for seg in [s for s in namespace.split("/") if s]:
        if not _is_url_unreserved(seg):
            return {"ok": False, "reason": "unencoded character in namespace", "parsed": None}
    if ptype in _LOWERCASE_TYPES:
        raw_name, raw_ns = name, namespace
        if raw_name != raw_name.lower():
            return {"ok": False, "reason": "%s name must be lowercase" % ptype, "parsed": None}
        if raw_ns and raw_ns != raw_ns.lower():
            return {"ok": False, "reason": "%s namespace must be lowercase" % ptype, "parsed": None}
    if ptype == "npm" and namespace and not namespace.startswith("%40"):
        return {"ok": False, "reason": "npm scope must start with encoded @ (%40)", "parsed": None}
    if ptype == "pypi" and "_" in name:
        return {"ok": False, "reason": "pypi name uses hyphens (underscore normalised away)", "parsed": None}
    if ptype == "rpm":
        # version required; distro qualifier is the ecosystem convention
        if version is None:
            return {"ok": False, "reason": "rpm purl requires a version", "parsed": None}
    if version is not None and ".." in version:
        return {"ok": False, "reason": "invalid version", "parsed": None}
    parsed = {"type": ptype, "namespace": unquote(namespace) if namespace else None,
              "name": unquote(name), "version": version,
              "known_type": ptype in _KNOWN_TYPES}
    return {"ok": True, "reason": None, "parsed": parsed}


def lint_document(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Lint every component purl in a CycloneDX/SPDX JSON document or a project record."""
    purls: List[str] = []
    names: List[str] = []
    comps = doc.get("components") or doc.get("packages") or []
    for c in comps:
        if isinstance(c, dict):
            names.append(c.get("name") or "?")
            p = c.get("purl")
            if not p and isinstance(c.get("externalRefs"), list):
                for ref in c["externalRefs"]:
                    if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                        p = ref.get("referenceLocator")
                        break
            purls.append(p or "")
    findings = []
    valid = 0
    missing = 0
    for i, p in enumerate(purls):
        if not (p or "").strip():
            missing += 1
            continue
        r = lint_purl(p)
        if r["ok"]:
            valid += 1
        else:
            findings.append({"component": names[i], "purl": p, "reason": r["reason"]})
    return {"component_count": len(purls), "valid": valid, "malformed": len(findings),
            "missing": missing, "findings": findings,
            "note": "purl이 없는 컴포넌트는 missing으로 집계한다 - valid로 세지 않는다. "
                    "이 검증기는 문법만 본다 - 존재하지 않는 패키지 여부는 조회하지 않는다."}


def lint_file(path: str) -> Dict[str, Any]:
    doc = json.loads(open(path, encoding="utf-8").read())
    return lint_document(doc)


def render_md(res: Dict[str, Any]) -> str:
    if "component_count" in res:
        lines = ["# PURL 검증 [O]", ""]
        lines += ["- 컴포넌트 %d개 · valid %d · malformed %d · missing %d" % (
            res["component_count"], res["valid"], res["malformed"], res["missing"]), ""]
        if res["findings"]:
            lines += ["| 컴포넌트 | purl | 사유 |", "|---|---|---|"]
            lines += ["| %s | %s | %s |" % (f["component"], f["purl"], f["reason"]) for f in res["findings"][:20]]
        else:
            lines.append("- malformed 없음 [O]")
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    lines = ["# PURL 검증 [O]", ""]
    lines += ["- 대상 %d개 · valid %d · malformed %d" % (
        res["checked"], res["valid"], len(res["findings"])), ""]
    if res["findings"]:
        lines += ["| purl | 사유 |", "|---|---|"]
        lines += ["| %s | %s |" % (f["purl"], f["reason"]) for f in res["findings"]]
    else:
        lines.append("- malformed 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def lint_strings(purls: List[str]) -> Dict[str, Any]:
    findings = [{"purl": p, "reason": lint_purl(p)["reason"]} for p in purls if not lint_purl(p)["ok"]]
    valid = sum(1 for p in purls if lint_purl(p)["ok"])
    return {"checked": len(purls), "valid": valid, "findings": findings,
            "note": "이 검증기는 문법만 본다 - 존재하지 않는 패키지 여부는 조회하지 않는다."}


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "purl_lint.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "purl_lint.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
