"""bts_sbom_app/install_gate.py — before-install blocking gate.

Commercial SCA tools (Socket.dev, Snyk) can sit in front of ``npm install``/``pip install`` and refuse a
dependency BEFORE it lands on disk. This module gives BTS-SBOM the same shape of check, built only from
stdlib + this repo's own engine pieces:

* **Inputs**: a lockfile/manifest path (``requirements*.txt``, ``package.json`` pinned deps, ``package-lock.json``
  / ``npm-shrinkwrap.json``) OR one bare coordinate (``pypi:requests@2.19.0`` / ``pkg:npm/lodash@4.17.11``).
* **Checks**: (1) OSV malicious-package advisories (AC-1469) — the SAME signal ``engine.py`` already escalates
  to CRITICAL for a completed scan, asked here BEFORE install instead of after. ``osv.query_batch`` answers
  with advisory IDS ONLY, so a package is flagged malicious when ANY of its ids has an advisory DOCUMENT
  (fetched via ``osv.get_vulns``) whose own ``id`` or any ``aliases`` entry starts with ``MAL-``, OR whose
  ``database_specific.cwe_ids`` names ``CWE-506`` (Embedded Malicious Code) — real GHSA malware advisories
  (e.g. the ua-parser-js, event-stream, node-ipc incidents) carry the CWE classification with no ``MAL-``
  alias at all, so checking the id prefix alone misses them. An id that is ITSELF "MAL-" is malicious
  regardless of whether its document could be fetched (that document fetch is bounded to ``MAX_DOC_FETCHES``
  ids per call, for a lockfile naming far more distinct advisories than that); a document that IS fetched and
  says ``withdrawn`` never blocks, MAL-/CWE-506 included — a retracted advisory is not evidence of anything.
  (2) ``bts_sbom.supply_chain``'s offline typosquat/homoglyph/dependency-confusion analyzer, which needs no
  network at all.
* **Exit code**: 0 = clear to install, 1 = blocked, 2 = a target could not be parsed at all. Designed to run
  as a pre-install hook (a thin wrapper script around ``pip install``/``npm install``, a git pre-commit hook,
  or a CI step) via ``python -m bts_sbom_app.install_gate <target> [...]``.
* **Fail-closed on what could not be checked.** ``osv.query_batch`` reports a per-coordinate query failure as
  ``None`` (never as "no advisories"), a dependency that names no exact version has nothing to look up, and an
  advisory document that ``osv.get_vulns`` could not fetch (so its id/alias/CWE classification can never be
  read) leaves the coordinate unverified too — ALL THREE are listed and BLOCKING by default —
  ``--allow-unverified`` (or ``BTS_SBOM_INSTALL_GATE_ALLOW_UNVERIFIED=1``) is the one explicit, loud way to
  let them through anyway.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import osv
from bts_sbom import supply_chain
from bts_sbom._internal.npm_names import is_project_folder, npm_identity

ENV_ALLOW_ON_FAILURE = "BTS_SBOM_INSTALL_GATE_ALLOW_UNVERIFIED"

_ECO_ALIASES = {"pip": "PyPI", "pypi": "PyPI", "python": "PyPI", "npm": "npm", "node": "npm",
                "cargo": "crates.io", "crates": "crates.io", "rust": "crates.io",
                "gem": "RubyGems", "rubygems": "RubyGems", "ruby": "RubyGems",
                "maven": "Maven", "go": "Go", "golang": "Go"}


def _canon_eco(raw: str) -> str:
    return _ECO_ALIASES.get(raw.strip().lower(), raw.strip())


@dataclass(frozen=True)
class Coordinate:
    ecosystem: str
    name: str
    version: str
    source: str = ""


@dataclass(frozen=True)
class GateFinding:
    coordinate: Coordinate
    kind: str                   # malicious_advisory | supply_chain | lookup_failed
    severity: str
    detail: str
    advisory_ids: Tuple[str, ...] = ()


@dataclass(frozen=True)
class GateResult:
    findings: List[GateFinding]
    unverified: List[Coordinate]
    checked: int
    blocked: bool
    allowed_unverified: bool
    skipped: List[Coordinate] = field(default_factory=list)          # no exact version to look up: ``version`` is the spec


# --------------------------------------------------------------------------------------- coordinate parsing

_PURL_RE = re.compile(r"^pkg:([A-Za-z.\-]+)/(.+?)@([^?#]+)")
_SIMPLE_RE = re.compile(r"^([A-Za-z.\-]+):([^@]+)@(.+)$")


def parse_coordinate(text: str) -> Optional[Coordinate]:
    """``pkg:npm/lodash@4.17.11`` (a purl) or ``pypi:requests@2.19.0`` (ecosystem:name@version). ``None`` when
    ``text`` matches neither shape — the caller then tries it as a manifest path instead."""
    t = text.strip()
    m = _PURL_RE.match(t)
    if m:
        eco, name, ver = m.groups()
        return Coordinate(_canon_eco(eco), name, ver, source=text)
    m = _SIMPLE_RE.match(t)
    if m:
        eco, name, ver = m.groups()
        return Coordinate(_canon_eco(eco), name, ver, source=text)
    return None


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*==(?!=)\s*([^\s;#,]+)")
_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)(?:\[[^\]]*\])?\s*(.*)$")
_REQ_INCLUDES = ("-r", "--requirement", "-e", "--editable")          # options that install something this file does not show


def parse_requirements_txt(text: str, path: str = "requirements.txt",
                           skipped: Optional[List[Coordinate]] = None) -> List[Coordinate]:
    """``name==version`` pins (extras allowed). Anything else that installs a package names no single version:
    it is never guessed at, and is appended to ``skipped`` with the spec as its version."""
    out: List[Coordinate] = []
    for i, line in enumerate(text.splitlines(), 1):
        req = line.split(" #", 1)[0].strip()
        if not req or req.startswith("#"):
            continue
        m = _REQ_LINE.match(req)
        if m and "*" not in m.group(2):
            out.append(Coordinate("PyPI", m.group(1), m.group(2), source="%s:%d" % (path, i)))
            continue
        if skipped is None or (req.startswith("-") and not req.startswith(_REQ_INCLUDES)):
            continue                                                   # --index-url, --hash, ... install nothing
        named = None if req.startswith("-") or "://" in req.split(";", 1)[0] else _REQ_NAME.match(req)
        name, spec = (named.group(1), named.group(2).rstrip(" \\").strip()) if named else (req[:120], "")
        skipped.append(Coordinate("PyPI", name, spec, source="%s:%d" % (path, i)))
    return out


_SEMVER_PIN = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
_LOCAL_SPEC = ("file:", "link:", "workspace:", "portal:")             # nothing is downloaded for these
_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def parse_package_json(text: str, path: str = "package.json",
                       skipped: Optional[List[Coordinate]] = None) -> List[Coordinate]:
    """Exact-version (pinned) direct dependencies, from every section npm installs. A caret/tilde/range/URL spec
    names no single version and is appended to ``skipped`` with the spec as its version."""
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    out: List[Coordinate] = []
    unpinned: List[Coordinate] = []
    for section in _NPM_SECTIONS:
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        for key, spec in deps.items():
            name, spec_s = str(key), str(spec).strip()
            if spec_s.startswith("npm:"):               # an alias installs the package the spec names, not the key
                target, _, version = spec_s[4:].rpartition("@")
                name, spec_s = (target, version) if target else (spec_s[4:], "")
            exact = re.sub(r"^=?v?(?=\d)", "", spec_s)
            if _SEMVER_PIN.match(exact):
                out.append(Coordinate("npm", name, exact, source="%s#%s" % (path, key)))
            elif not spec_s.startswith(_LOCAL_SPEC):
                unpinned.append(Coordinate("npm", name, spec_s, source="%s#%s" % (path, key)))
    if skipped is not None:
        pinned = {c.name for c in out}                                 # a peer range beside a dev pin: the pin installs
        skipped.extend(c for c in unpinned if c.name not in pinned)
    return out


def _walk_npm_v1(deps: Dict[str, Any], path: str, out: List[Coordinate]) -> None:
    for name, meta in deps.items():
        if isinstance(meta, dict) and meta.get("version"):
            real, version = npm_identity(str(name), meta)
            out.append(Coordinate("npm", real, version, source="%s#%s" % (path, name)))
            nested = meta.get("dependencies")
            if isinstance(nested, dict):
                _walk_npm_v1(nested, path, out)


def parse_npm_lock(text: str, path: str = "package-lock.json") -> List[Coordinate]:
    """npm v7+ ``packages`` shape or the older v1/v2 ``dependencies`` tree."""
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    out: List[Coordinate] = []
    pkgs = doc.get("packages")
    if isinstance(pkgs, dict):
        for key, meta in pkgs.items():
            if not key or not isinstance(meta, dict) or meta.get("link") or is_project_folder(key):
                continue
            name, ver = npm_identity(key.rsplit("node_modules/", 1)[-1], meta)
            if name and ver:
                out.append(Coordinate("npm", str(name), str(ver), source="%s#%s" % (path, key)))
        return out
    deps = doc.get("dependencies")
    if isinstance(deps, dict):
        _walk_npm_v1(deps, path, out)
    return out


def load_targets(path: str, skipped: Optional[List[Coordinate]] = None) -> List[Coordinate]:
    """Parse ``path`` by its recognized basename; raises :class:`ValueError` for anything else (never a
    silent empty result for a manifest type this module does not understand). Dependencies with no exact version
    go to ``skipped``."""
    base = os.path.basename(path).lower()
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if base == "package.json":
        return parse_package_json(text, path, skipped)
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        return parse_npm_lock(text, path)
    if base.startswith("requirements") and base.endswith(".txt"):
        return parse_requirements_txt(text, path, skipped)
    raise ValueError("unrecognized manifest: %r (supported: requirements*.txt, package.json, package-lock.json, npm-shrinkwrap.json)" % path)


# --------------------------------------------------------------------------------------- the gate

_MALWARE_CWE = "CWE-506"          # Embedded Malicious Code - GHSA malware advisories carry this, often with no MAL- alias
#: a lockfile with more distinct advisory ids than this would otherwise open this many individual
#: ``/v1/vulns/<id>`` connections at once (there is no batch document endpoint) - fetch at most this many
#: (deterministic: the lowest ids, sorted) and treat the rest exactly like any other unfetchable document:
#: never silently skipped, never read as clean (see the MAL- shortcut below, which needs no fetch at all).
MAX_DOC_FETCHES = 2000


def _doc_malware_ids(doc: Dict[str, Any]) -> List[str]:
    """``[doc_id]`` when the fetched OSV advisory document ``doc`` is itself (or one of its aliases) a
    ``MAL-`` id, OR its ``database_specific.cwe_ids`` names CWE-506 - the real shape ua-parser-js
    (GHSA-pjwm-rvh2-c87w), event-stream (GHSA-mh6f-8j2x-4483) and node-ipc (GHSA-97m3-w2cp-4xx6) take: a
    CWE-506 classification with no ``MAL-`` alias whatsoever. ``[]`` when neither signal fires, OR when the
    advisory itself is ``withdrawn`` (a retracted advisory - MAL- id/alias or CWE-506 included - must never
    block)."""
    if doc.get("withdrawn"):
        return []
    vid = str(doc.get("id") or "")
    aliases = [str(a) for a in (doc.get("aliases") or [])]
    is_mal_id = vid.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases)
    cwes = {str(x).upper() for x in ((doc.get("database_specific") or {}).get("cwe_ids") or [])}
    is_cwe_506 = _MALWARE_CWE in cwes
    return [vid] if (is_mal_id or is_cwe_506) else []


def check(coords: Sequence[Coordinate], *, allow_on_failure: Optional[bool] = None,
          internal_names: Optional[Sequence[str]] = None, skipped: Sequence[Coordinate] = ()) -> GateResult:
    """Run both checks over ``coords``: OSV malicious-package advisories - id/alias ``MAL-`` or CWE-506 (AC-1469),
    fail-closed on a lookup OR document-fetch failure - and ``bts_sbom.supply_chain``'s offline
    typosquat/confusion analyzer (always runs, needs no network)."""
    allow = (os.environ.get(ENV_ALLOW_ON_FAILURE, "").strip() == "1") if allow_on_failure is None else bool(allow_on_failure)
    findings: List[GateFinding] = []
    unverified: List[Coordinate] = []

    query_coords = [(c.ecosystem, c.name, c.version) for c in coords]
    osv_result: Dict[Tuple[str, str, str], Optional[List[str]]] = osv.query_batch(query_coords) if query_coords else {}

    all_ids = sorted({i for ids in osv_result.values() if ids for i in ids})
    fetch_ids = all_ids[:MAX_DOC_FETCHES]           # bounded regardless of how many distinct ids a huge
                                                     # lockfile names - see MAX_DOC_FETCHES
    docs: Dict[str, Optional[Dict[str, Any]]] = osv.get_vulns(fetch_ids) if fetch_ids else {}

    for c in coords:
        ids = osv_result.get((c.ecosystem, c.name, c.version))
        if ids is None:
            unverified.append(c)
            findings.append(GateFinding(c, "lookup_failed", "blocked_unverified",
                                        "OSV lookup failed for %s %s@%s — treated as blocking, never as clean"
                                        % (c.ecosystem, c.name, c.version)))
            continue
        if not ids:
            continue
        mal: List[str] = []
        unfetchable: List[str] = []
        for vid in ids:
            doc = docs.get(vid)
            if doc is not None:
                mal.extend(_doc_malware_ids(doc))
                continue
            # the document could not be fetched (a real failure, or MAX_DOC_FETCHES was hit): an id that is
            # ITSELF "MAL-" is malicious by construction (that's what the OSV malicious-packages feed names
            # it) - a fetch failure must never un-block it (the regression this fixes: --allow-unverified
            # used to let a known-malicious package through because this case only recorded "unverified").
            if vid.startswith("MAL-"):
                mal.append(vid)
                continue
            unfetchable.append(vid)
        if unfetchable:
            unverified.append(c)
            findings.append(GateFinding(c, "lookup_failed", "blocked_unverified",
                                        "OSV advisory document(s) %s for %s %s@%s could not be fetched — "
                                        "id/alias/CWE classification unknown, treated as blocking, never as clean"
                                        % (", ".join(unfetchable), c.ecosystem, c.name, c.version)))
        if mal:
            findings.append(GateFinding(c, "malicious_advisory", "CRITICAL",
                                        "%s %s@%s is flagged by an OSV malicious-package advisory (MAL- id/alias or %s)"
                                        % (c.ecosystem, c.name, c.version, _MALWARE_CWE),
                                        advisory_ids=tuple(sorted(set(mal)))))

    analyzer = supply_chain.SupplyChainAnalyzer(internal_names=internal_names)
    for c in list(coords) + [s for s in skipped if not s.name.startswith("-")]:     # a typosquat needs no version
        hit = analyzer.analyze_one(c.name, c.ecosystem)
        if hit:
            findings.append(GateFinding(c, "supply_chain", hit["confidence"], hit["description"]))

    blocking = [f for f in findings if f.kind != "lookup_failed" or not allow]
    return GateResult(findings=findings, unverified=unverified, checked=len(coords),
                      blocked=bool(blocking) or bool(skipped and not allow), allowed_unverified=allow, skipped=list(skipped))


def format_report(result: GateResult) -> str:
    lines = ["install-gate: checked %d coordinate(s)" % result.checked]
    for f in result.findings:
        lines.append("  [%s] %s %s@%s - %s" % (f.severity, f.coordinate.ecosystem, f.coordinate.name, f.coordinate.version, f.detail))
    if not result.findings:
        lines.append("  no malicious-advisory or supply-chain findings")
    if result.unverified:
        lines.append("  %d coordinate(s) UNVERIFIED (OSV lookup failed)%s" %
                     (len(result.unverified),
                      " - allowed through (%s=1)" % ENV_ALLOW_ON_FAILURE if result.allowed_unverified else " - BLOCKING"))
    if result.skipped:
        lines.append("  %d dependency spec(s) NOT CHECKED (no exact version to look up - use a lockfile)%s: %s" %
                     (len(result.skipped), " - allowed through" if result.allowed_unverified else " - BLOCKING",
                      "; ".join(("%s %s" % (c.name, c.version)).strip() for c in result.skipped[:20]) +
                      (" ..." if len(result.skipped) > 20 else "")))
    lines.append("install-gate: %s" % ("BLOCKED" if result.blocked else "OK"))
    return "\n".join(lines)


# --------------------------------------------------------------------------------------- CLI entry point

def run_cli(argv: Optional[Sequence[str]] = None) -> int:
    """``python -m bts_sbom_app.install_gate <target> [...]``. Exit 0 = clear to install, 1 = blocked, 2 = a
    target could not be parsed as a coordinate OR a recognized manifest path."""
    ap = argparse.ArgumentParser(prog="bts-sbom-install-gate",
                                 description="Block installing a dependency flagged by an OSV MAL- advisory or bts_sbom's supply-chain analyzer.")
    ap.add_argument("targets", nargs="+", help="a manifest path (requirements*.txt, package.json, package-lock.json) or a coordinate (eco:name@version / purl)")
    ap.add_argument("--allow-unverified", action="store_true", help="let a failed OSV lookup or an unpinned dependency pass instead of blocking")
    args = ap.parse_args(argv)

    coords: List[Coordinate] = []
    skipped: List[Coordinate] = []
    for t in args.targets:
        c = parse_coordinate(t)
        if c is not None:
            coords.append(c)
            continue
        if os.path.isfile(t):
            try:
                coords.extend(load_targets(t, skipped))
            except ValueError as exc:
                print("install-gate: %s" % exc, file=sys.stderr)
                return 2
        else:
            print("install-gate: cannot parse %r as a coordinate or a readable manifest path" % t, file=sys.stderr)
            return 2

    result = check(coords, allow_on_failure=(True if args.allow_unverified else None), skipped=skipped)
    print(format_report(result))
    return 1 if result.blocked else 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
