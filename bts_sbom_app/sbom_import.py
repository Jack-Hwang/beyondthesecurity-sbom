"""Supplier SBOM ingestion: a CycloneDX or SPDX (JSON) document from OUTSIDE this install, turned into the
same evidence-record shape ``pipeline.run_project()`` writes (schema ``bts-sbom.project.v1``: a flat
``components``/``vulns`` list in ``engine.normalize()``'s own shape - see ``engine.py`` lines around
``comps[key] = {...}``) so the result can be matched, triaged (``triage.py``) and monitored for drift
(``changes.py`` ``diff``/``load_previous``) exactly like a project this install scanned itself - not a
second-class data shape nobody else's code can read.

Why (commercial-SCA parity): "upload a vendor/supplier SBOM and track it" is table stakes for Dependency-
Track, FOSSLight Hub, and every commercial SCA console; almost everything downstream in this repo
(``changes.py``, ``triage.py``, ``conformance.py``, ``fleet.py``, ``server.py``'s project views) only reads
the one project-record shape, so a parser that emits anything else cannot be plugged into them.

HOSTILE INPUT - the document comes from a supplier, not from our own scan, and is never trusted:
  * the byte size is capped (``MAX_BYTES``) BEFORE ``json.loads`` runs - a decompression-bomb-shaped huge
    document is refused outright, reported as ``rec["error"]``, never a crash or an unbounded parse;
  * the parsed JSON must be a top-level object; a list/string/number/null is refused;
  * a component or vulnerability list past ``MAX_ITEMS`` is truncated and the truncation is COUNTED as an
    ``import_gaps`` entry - never a silent drop that still claims a clean total;
  * every string pulled out of the document is length-clipped (``util.clip``) before it is stored;
  * this module makes 0 network calls - no ``externalReferences``/``services``/``documentNamespace`` URL in
    the document is ever fetched;
  * a document whose declared format cannot be matched to CycloneDX (``bomFormat``) or SPDX (``spdxVersion``)
    is refused with a named reason, never guessed at from loosely-matching fields.

Honesty: a refusal is always ``rec["error"]`` (never an exception the caller must remember to catch) with
``rec["components"] == [] and rec["vulns"] == []`` - the same "error means empty, not zero findings" contract
``pipeline.run_project()`` already uses. SPDX carries no vulnerability section at all: importing one records
that as an ``import_gaps`` entry rather than implying the supplier's dependencies are clean.

A component is filed under the name advisories use, taken from its purl (Maven ``group:artifact``, npm
``@scope/name``, Composer ``vendor/name``, the Go module path; a distro package also under its release and
SOURCE package) - a bare supplier name would be looked up as something else and read as clean.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from bts_sbom._internal import distro_advisories

from . import conformance, engine
from .util import clip, now_iso, safe_name

#: kept in sync with pipeline.PROJECT_SCHEMA by construction (see _project_schema()) - imported, not copied,
#: so an imported record is accepted everywhere PROJECT_SCHEMAS_ACCEPTED is checked (changes.load_previous()).
MAX_BYTES = 25_000_000
MAX_ITEMS = 20_000
MAX_STRING = 4_000

_ECO = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
        "nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub", "cocoapods": "CocoaPods",
        "swift": "SwiftURL", "deb": "Debian", "rpm": "RPM", "apk": "Alpine", "generic": "generic"}
_SEV = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"}
_PURL_RE = re.compile(r"^pkg:([a-z0-9.+-]+)/", re.I)


class SbomImportError(ValueError):
    """Raised only for a programmer error (an unsupported ``raw`` type) - a malformed SUPPLIER document is
    never raised, it is reported as ``rec["error"]`` (fail-closed but non-throwing, see module docstring)."""


def _project_schema() -> str:
    from .pipeline import PROJECT_SCHEMA       # lazy: pipeline.py's own import chain is heavy (ai/arch/deliver/...)
    return PROJECT_SCHEMA                        # and changes.py's load_previous() imports it the same way.


def _clip(v: Any, n: int = MAX_STRING) -> str:
    return clip(v if isinstance(v, str) else ("" if v is None else str(v)), n)


def _eco_of_purl(purl: str) -> str:
    m = _PURL_RE.match(str(purl or ""))
    return _ECO.get(m.group(1).lower(), m.group(1)) if m else ""


#: purl namespace of a distro package -> its OSV ecosystem (another namespace keeps no ecosystem rather than a guess)
_DISTROS = {("deb", "debian"): "Debian", ("deb", "ubuntu"): "Ubuntu", ("apk", "alpine"): "Alpine",
            ("apk", "wolfi"): "Wolfi", ("apk", "chainguard"): "Chainguard"}
_CODENAMES = {"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14"}


def _purl_parts(purl: str) -> Tuple[str, str, str, str, Dict[str, str]]:
    """``(type, namespace, name, version, qualifiers)``, percent-decoded; empty strings for what is not there."""
    body = str(purl or "")[4:].split("#", 1)[0] if str(purl or "").lower().startswith("pkg:") else ""
    body, _, query = body.partition("?")
    at = body.rfind("@")
    path, version = (body[:at], body[at + 1:]) if at > body.rfind("/") + 1 else (body, "")
    parts = [unquote(p) for p in path.strip("/").split("/") if p]
    if len(parts) < 2:
        return "", "", "", "", {}
    quals = {k.lower(): unquote(v) for k, _, v in (q.partition("=") for q in query.split("&") if q)}   # "+" stays "+"
    return parts[0].lower(), "/".join(parts[1:-1]), parts[-1], unquote(version), quals


def _release_of(ecosystem: str, distro: str) -> str:
    """The OSV release qualifier named by a ``distro=`` purl qualifier (``debian-12.5``, ``bookworm``, ``3.20.3``)."""
    m = re.match(r"^(?:[a-z]+-)?v?(\d+)(?:\.(\d+))?", distro.strip().lower())
    if ecosystem == "Debian":
        return m.group(1) if m else _CODENAMES.get(distro.strip().lower(), "")
    if ecosystem in ("Ubuntu", "Alpine") and m and m.group(2):
        return ("v%s.%s" if ecosystem == "Alpine" else "%s.%s") % (m.group(1), m.group(2))
    return ""


def _identify(rec: Dict[str, Any], source: Tuple[str, str], omits_equal: bool) -> None:
    """Rename / re-file a component the way advisories name it, from its purl. ``source`` is a source package
    (name, version) the document states beside the purl; ``omits_equal``: the producer states one only when it
    differs from the binary package."""
    kind, namespace, name, _version, quals = _purl_parts(rec["purl"])
    if not name:
        return
    if kind == "rpm":                       # release-qualified, asked under source and binary name (distro_advisories)
        derived = distro_advisories.queries_from_purl(rec["purl"], source=source[0], source_version=source[1])
        if derived is None:
            return
        rec["ecosystem"] = derived["label"] or "rpm"
        if derived["queries"]:
            rec["query_name"] = _clip(derived["queries"][0][1], 400)
            rec["query_version"] = _clip(derived["queries"][0][2], 200)
            rec["osv_queries"] = [list(q) for q in derived["queries"]]
        else:
            rec["query_gap"] = derived["gap"] or "no advisory database for this package"
        return
    if kind in ("deb", "apk"):
        eco = _DISTROS.get((kind, namespace.lower()), "")
        if not eco:
            rec["ecosystem"] = "%s:%s" % (kind, namespace.lower()) if namespace else "generic"
            return
        release = _release_of(eco, quals.get("distro", ""))
        rec["ecosystem"] = eco + ":" + release if release else eco
        no_data = distro_advisories.no_data_reason(eco.lower(), release.lstrip("v"))
        if no_data:
            rec["query_gap"] = no_data
        upstream, _, upstream_version = quals.get("upstream", "").partition("@")
        src_name = upstream or source[0] or (name if omits_equal and release else "")
        if src_name:
            rec["query_name"] = _clip(src_name, 400)
            rec["query_version"] = _clip(upstream_version or source[1] or rec["version"], 200)
        return
    if namespace:
        if kind == "maven":
            rec["name"] = _clip("%s:%s" % (namespace, name))
        elif kind == "npm":
            rec["name"] = _clip("%s/%s" % (namespace if namespace.startswith("@") else "@" + namespace, name))
        elif kind in ("composer", "golang"):
            rec["name"] = _clip("%s/%s" % (namespace, name))


def _trivy_source(component: Dict[str, Any]) -> Tuple[str, str]:
    """(source name, source version) from Trivy's component properties, ("", "") when it states none."""
    props = {str(p.get("name")): str(p.get("value") or "") for p in component.get("properties") or [] if isinstance(p, dict)}
    name = props.get("aquasecurity:trivy:SrcName", "")
    version = props.get("aquasecurity:trivy:SrcVersion", "")
    if version and props.get("aquasecurity:trivy:SrcRelease"):
        version += "-" + props["aquasecurity:trivy:SrcRelease"]
    if version and props.get("aquasecurity:trivy:SrcEpoch", "") not in ("", "0"):
        version = props["aquasecurity:trivy:SrcEpoch"] + ":" + version
    return name, version


def _omits_equal_source(tool_names: List[str]) -> bool:
    """Syft and this tool write ``upstream=`` only when the source package differs from the binary one."""
    return any(str(t).lower().startswith(("syft", "bts_sbom", "bts-sbom")) for t in tool_names)


def detect_format(doc: Dict[str, Any]) -> str:
    """``'cyclonedx'`` | ``'spdx'`` | ``''`` - empty means the caller refuses rather than guesses."""
    if str(doc.get("bomFormat", "")).strip().lower() == "cyclonedx":
        return "cyclonedx"
    if str(doc.get("spdxVersion", "")).strip().upper().startswith("SPDX-"):
        return "spdx"
    return ""


# ------------------------------------------------------------------ CycloneDX
def _cdx_license(c: Dict[str, Any]) -> str:
    for e in c.get("licenses") or []:
        if not isinstance(e, dict):
            continue
        lic = e.get("license") if isinstance(e.get("license"), dict) else {}
        v = lic.get("id") or lic.get("name") or e.get("expression")
        if v and str(v).strip().upper() not in ("NOASSERTION", "NONE"):
            return _clip(v, 200)
    return ""


def _cdx_components(doc: Dict[str, Any], omits_equal: bool = False) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]], bool]:
    out: List[Dict[str, Any]] = []
    by_ref: Dict[str, Dict[str, Any]] = {}
    truncated = [False]

    def walk(items: Any) -> None:
        for c in items or []:
            if not isinstance(c, dict):
                continue
            if len(out) >= MAX_ITEMS:
                truncated[0] = True
                return
            purl = _clip(c.get("purl") or "", 400)
            lic = _cdx_license(c)
            group = _clip(c.get("group") or "", 300)
            bare = _clip(c.get("name") or "")
            if group and not purl:                       # no purl: keep the group visible (advisories need the ecosystem anyway)
                bare = _clip("%s%s%s" % (group, "/" if group.startswith("@") else ":", bare))
            rec = {"name": bare, "version": _clip(c.get("version") or ""),
                   "ecosystem": _eco_of_purl(purl), "purl": purl, "scope": None,
                   "relationship": "direct" if str(c.get("type") or "") == "application" else "",
                   "depth": None, "files": [], "query_status": "imported", "vulns": 0,
                   "license": lic, "license_source": "supplier-sbom" if lic else "", "license_raw": ""}
            _identify(rec, _trivy_source(c), omits_equal)
            out.append(rec)
            if c.get("bom-ref"):
                by_ref[_clip(c["bom-ref"], 400)] = rec
            walk(c.get("components") or [])

    walk(doc.get("components") or [])
    return out, by_ref, truncated[0]


def _cdx_vulns(doc: Dict[str, Any], by_ref: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for v in (doc.get("vulnerabilities") or [])[:MAX_ITEMS]:
        if not isinstance(v, dict) or not v.get("id"):
            continue
        vid = _clip(v["id"], 80)
        ratings = [r for r in v.get("ratings") or [] if isinstance(r, dict)]
        sev = next((str(r.get("severity")).upper() for r in ratings
                    if r.get("severity") and str(r.get("severity")).lower() not in ("unknown", "none")), "UNKNOWN")
        sev = sev if sev in _SEV else "UNKNOWN"
        scores = [float(r["score"]) for r in ratings if isinstance(r.get("score"), (int, float))]
        aliases: List[str] = []
        for p in v.get("properties") or []:
            if isinstance(p, dict) and p.get("name") in ("bts-sbom:aliases",):
                aliases = [a for a in str(p.get("value") or "").split(",") if a]
        for a in v.get("affects") or []:
            if not isinstance(a, dict):
                continue
            comp = by_ref.get(_clip(a.get("ref") or "", 400))
            if not comp:
                continue           # unresolvable affects[] ref: never invent the component it must have meant
            out.append({"id": vid, "aliases": [_clip(x, 80) for x in aliases if x != vid], "osv_ids": [],
                        "package": comp["name"], "version": comp["version"], "ecosystem": comp["ecosystem"],
                        "purl": comp["purl"], "severity": sev, "cvss": max(scores) if scores else None,
                        "score_source": "supplier-sbom", "malicious": False, "fixed_version": "",
                        "fixed_candidates": [], "affects_confirmed": False,
                        "summary": _clip(v.get("description") or "", 240), "published": "", "files": [],
                        "references": []})
            comp["vulns"] += 1
    return out


# ------------------------------------------------------------------ SPDX 2.x JSON
def _spdx_components(doc: Dict[str, Any], omits_equal: bool = False) -> Tuple[List[Dict[str, Any]], bool]:
    pkgs_all = [p for p in doc.get("packages") or [] if isinstance(p, dict)]
    truncated = len(pkgs_all) > MAX_ITEMS
    out: List[Dict[str, Any]] = []
    for p in pkgs_all[:MAX_ITEMS]:
        purl = next((str(x.get("referenceLocator") or "") for x in p.get("externalRefs") or []
                     if isinstance(x, dict) and str(x.get("referenceType", "")).lower() == "purl"), "")
        purl = _clip(purl, 400)
        lic_raw = str(p.get("licenseConcluded") or p.get("licenseDeclared") or "")
        lic = "" if lic_raw.strip().upper() in ("NOASSERTION", "NONE", "") else _clip(lic_raw, 200)
        out.append({"name": _clip(p.get("name") or ""), "version": _clip(p.get("versionInfo") or ""),
                    "ecosystem": _eco_of_purl(purl), "purl": purl, "scope": None, "relationship": "",
                    "depth": None, "files": [], "query_status": "imported", "vulns": 0, "license": lic,
                    "license_source": "supplier-sbom" if lic else "", "license_raw": ""})
        _identify(out[-1], ("", ""), omits_equal)
    return out, truncated


# ------------------------------------------------------------------ provenance
def _provenance(doc: Dict[str, Any], fmt: str, raw_bytes: bytes, supplied_by: str) -> Dict[str, Any]:
    if fmt == "cyclonedx":
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        tools = meta.get("tools")
        if isinstance(tools, dict):
            tools = list(tools.get("components") or []) + list(tools.get("services") or [])
        tool_names = [_clip(t.get("name"), 120) for t in (tools or []) if isinstance(t, dict) and t.get("name")]
        timestamp, doc_id, spec_version = _clip(meta.get("timestamp") or "", 80), _clip(doc.get("serialNumber") or "", 120), \
            _clip(doc.get("specVersion") or "", 20)
    else:
        info = doc.get("creationInfo") if isinstance(doc.get("creationInfo"), dict) else {}
        creators = [str(c) for c in info.get("creators") or [] if isinstance(c, (str, int, float))]
        tool_names = [_clip(c.split("Tool:", 1)[1].strip(), 120) for c in creators if c.lower().startswith("tool:")]
        timestamp, doc_id, spec_version = _clip(info.get("created") or "", 80), \
            _clip(doc.get("documentNamespace") or doc.get("SPDXID") or "", 200), _clip(doc.get("spdxVersion") or "", 20)
    return {"format": fmt, "spec_version": spec_version, "generating_tools": tool_names[:10],
            "document_timestamp": timestamp, "document_id": doc_id, "supplied_by": _clip(supplied_by, 200),
            "ingested_at": now_iso(), "sha256": hashlib.sha256(raw_bytes).hexdigest(), "size_bytes": len(raw_bytes)}


def import_sbom(raw: Any, *, name: Optional[str] = None, source: str = "", supplied_by: str = "") -> Dict[str, Any]:
    """``raw``: the untrusted document - ``bytes``, ``str`` (either is treated as UTF-8 JSON text) or an
    already-parsed ``dict``/``list`` (e.g. a caller that decoded an HTTP body itself). Returns a project
    record in ``pipeline.PROJECT_SCHEMA`` shape, ready for ``pipeline.persist()``: ``components``/``vulns``
    filled from the supplier document (``vulns`` is ``[]`` when the document carries none - SPDX always,
    CycloneDX when it declares no ``vulnerabilities``), or ``rec["error"]`` set with both lists empty when the
    input is refused - checked the exact same way ``pipeline.run_project()``'s own callers already check it.

    Raises ``TypeError`` only for a ``raw`` of an unsupported Python type (programmer error); a malformed or
    hostile DOCUMENT never raises, it is refused via ``rec["error"]`` (see module docstring)."""
    if isinstance(raw, (dict, list)):
        try:
            raw_bytes = json.dumps(raw, ensure_ascii=False).encode("utf-8", "replace")
        except (TypeError, ValueError) as exc:
            raise SbomImportError("raw could not be re-serialised to measure its size: %s" % exc) from exc
        parsed: Any = raw
    elif isinstance(raw, bytes):
        raw_bytes, parsed = raw, None
    elif isinstance(raw, str):
        raw_bytes, parsed = raw.encode("utf-8", "replace"), None
    else:
        raise TypeError("raw must be bytes, str, or an already-parsed dict/list, not %s" % type(raw).__name__)

    rec: Dict[str, Any] = {"schema": _project_schema(), "name": safe_name(name or "imported-sbom"),
                           "source": _clip(source, 400) or "supplier-upload", "ref": "", "components": [],
                           "vulns": [], "plans": [], "license": {}, "arch": {}, "sectors": {}, "patch": {},
                           "proposals": {}, "sbom_check": {}, "engine": {"core": ""}, "error": None,
                           "imported": True, "provenance": {}, "conformance": {}, "import_gaps": []}

    if len(raw_bytes) > MAX_BYTES:
        rec["error"] = "refused: document is %d bytes, over the %d byte import limit" % (len(raw_bytes), MAX_BYTES)
        return rec

    if parsed is None:
        try:
            parsed = json.loads(raw_bytes.decode("utf-8", "replace"))
        except (ValueError, RecursionError) as exc:
            rec["error"] = "refused: not valid JSON (%s: %s)" % (type(exc).__name__, str(exc)[:160])
            return rec

    if not isinstance(parsed, dict):
        rec["error"] = "refused: the top-level JSON value must be an object, got %s" % type(parsed).__name__
        return rec

    fmt = detect_format(parsed)
    if not fmt:
        rec["error"] = "refused: neither bomFormat=CycloneDX nor a recognised spdxVersion field was found"
        return rec

    gaps: List[str] = []
    provenance = _provenance(parsed, fmt, raw_bytes, supplied_by)
    omits_equal = _omits_equal_source(provenance["generating_tools"])
    if fmt == "cyclonedx":
        comps, by_ref, truncated = _cdx_components(parsed, omits_equal)
        vulns = _cdx_vulns(parsed, by_ref)
        meta = parsed.get("metadata") if isinstance(parsed.get("metadata"), dict) else {}
        proj_name = _clip(((meta.get("component") or {}) if isinstance(meta.get("component"), dict) else {}).get("name") or "")
        if not vulns and not (parsed.get("vulnerabilities") or []):
            gaps.append("the document declares no vulnerabilities section - unscanned, not verified clean")
        declared = [_clip(v["id"], 80) for v in (parsed.get("vulnerabilities") or []) if isinstance(v, dict) and v.get("id")]
        kept = {v["id"] for v in vulns}
        lost = [i for i in dict.fromkeys(declared) if i not in kept]
        if lost:
            gaps.append("%d of %d declared vulnerabilities name no component listed in this document (e.g. %s) - they are NOT in this record"
                        % (len(lost), len(set(declared)), ", ".join(lost[:3])))
    else:
        comps, truncated = _spdx_components(parsed, omits_equal)
        vulns = []
        proj_name = _clip(parsed.get("name") or "")
        gaps.append("SPDX carries no vulnerability section (format limitation) - vulnerabilities are unverified, not absent")

    unfiled = sum(1 for c in comps if c["ecosystem"].split(":", 1)[0] in ("Debian", "Ubuntu", "Alpine", "Wolfi", "Chainguard")
                  and not c.get("query_name"))
    if unfiled:
        gaps.append("%d distro package(s) name no source package: advisories are filed by source name, so a re-check "
                    "reports them as unmeasured" % unfiled)
    if truncated:
        gaps.append("component list truncated at %d entries (the document declared more) - counts below are a lower bound" % MAX_ITEMS)
    if not comps:
        gaps.append("no components were parsed from the document")

    rec["name"] = safe_name(name or proj_name or "imported-sbom")
    rec["components"], rec["vulns"] = comps, vulns
    rec["provenance"] = provenance
    rec["import_gaps"] = gaps
    try:
        conf = conformance.evaluate(parsed)
        rec["conformance"] = conformance.compact(conf)
    except Exception as exc:                 # noqa: BLE001 - a conformance crash must never block the import itself
        rec["conformance"] = {"status": "ERROR", "reason": "%s: %s" % (type(exc).__name__, str(exc)[:160])}
    rec["metrics"] = {"components": len(comps), "vulns": len(vulns), "severity": engine.severity_counts(vulns)}
    return rec


__all__ = ["SbomImportError", "MAX_BYTES", "MAX_ITEMS", "detect_format", "import_sbom"]
