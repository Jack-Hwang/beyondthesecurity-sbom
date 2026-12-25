"""Reachability evidence for an analysed project record's vulnerable components: for every (ecosystem, package,
version) that carries a vulnerability finding, say whether the package is ``imported``, ``called``, ``not_found``
or ``unknown`` in the project's own source, with file:line evidence - not a VEX decision, usage evidence.

Verified by reading ``bts_sbom/reachability.py`` before trusting it (it is not re-implemented here, it is wrapped):
  * ``ReachabilityEngine`` is C/C++ ONLY (it parses with ``bts_sbom._internal.callgraph``) and needs a
    function-level CVE mapping to probe anything: either ``vuln["affected_functions"]`` (never set by
    ``bts_sbom_app.engine``'s vuln records - checked by reading ``engine.py``) or a hit in its own hardcoded
    ``_CVE_FUNCTION_MAP`` (11 CVE ids: OpenSSL, libcurl, expat, zlib, glibc, busybox, mbedTLS). Every other CVE id
    returns REACHABILITY_UNKNOWN with "no function-level CVE mapping available" - that is the real engine's
    behaviour, not a bug in this wrapper.
  * its own ``ReachabilityResult.reachable_via`` is a bare list of FUNCTION NAMES - no file, no line. File:line
    evidence for a REACHABLE verdict is reconstructed here, by re-parsing the same source files with the same
    lower-level primitive the engine itself uses (``bts_sbom._internal.callgraph.parse_functions`` + ``CallGraph``,
    which keeps each call site's line number - the engine's own wrapper throws that away when it builds its
    name-only adjacency graph).

Consequence, stated plainly: for the overwhelming majority of SBOM components (pip/npm/maven/go/... manifest
dependencies - not the analysed project's own C/C++ source), the native engine never fires at all. What actually
answers "is this vulnerable package used" for those is this module's OWN cross-ecosystem fallback: a bounded,
read-only text scan of the project tree for the package's identifier on an import/include line (``imported``) or
on any other line (``called`` - a usage SIGNAL, not a proven call graph). ``not_found`` is reported ONLY when that
scan ran to completion (no file-count or byte-budget cutoff) and still saw nothing; a scan that did not complete,
or that found no source tree at all, reports ``unknown`` - never ``not_found``. Absence of evidence is never
"not affected" (see ``HONESTY`` below and CLAUDE.md's honesty contract).
AC: BSA-AC-1375, BSA-AC-1376, BSA-AC-1377, BSA-AC-1378, BSA-AC-1379.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from bts_sbom import reachability as _native
from bts_sbom._internal.callgraph import CallGraph, parse_functions

SCHEMA = "bts-sbom-app-reach/1"
VERDICTS = ("called", "imported", "not_found", "unknown")

MAX_FILES = 20_000
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 200_000_000
MAX_EVIDENCE = 8
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "dist", "build", ".venv", "venv", "target", ".tox",
            "bower_components", "vendor", ".mypy_cache"}
_SRC_EXT = {".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".go", ".rb", ".php",
           ".cs", ".rs", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".scala", ".swift", ".m", ".mm"}
_NATIVE_EXT = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"}
_IMPORT_LINE = re.compile(r"^\s*(?:import|from|require|use|using|include|#include|extern\s+crate|@import)\b|\brequire\s*\(|\bimport\s*\(")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_DOTTED = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)+")      # package names like lodash.once, ipaddr.js

HONESTY = (
    "not_found means no textual reference to the package name was seen in the scanned source tree WITHIN the "
    "stated budget - it is never a VEX 'not affected' judgement. Dynamic/reflective loading, a minified bundle, "
    "generated code, or a scan that hit its file-count or byte budget would all hide real usage without changing "
    "this verdict to unknown by themselves; see scan.complete.",
    "called means the package's identifier was seen outside an import/include line - a usage SIGNAL, not a "
    "verified call graph, EXCEPT for C/C++ components where the vendored call-graph engine proved a path; that "
    "case carries file:line evidence of the actual call site, not just a text match.",
    "unknown is the default whenever the scan could not run to completion, no source tree was given, or (for "
    "C/C++) the native engine could not prove either REACHABLE or UNREACHABLE. REACHABILITY_UNKNOWN from the "
    "native engine is never relaxed into not_found.",
)


# ------------------------------------------------------------------------------------------------ safe, bounded source walk
def _is_link(path: str) -> bool:
    if os.path.islink(path):
        return True
    try:
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & 0x400)      # Windows reparse point
    except (OSError, ValueError):
        return True


def _inside(root: str, path: str) -> bool:
    r, p = os.path.realpath(root), os.path.realpath(path)
    return p == r or p.startswith(r + os.sep)


def _rel(root: str, f: str) -> str:
    try:
        return os.path.relpath(f, root).replace("\\", "/")
    except ValueError:
        return f


def _walk(root: str) -> Tuple[List[str], bool]:
    """-> (source files under SRC_EXT, truncated). ``truncated`` means MAX_FILES was hit: the file list itself is
    incomplete, so a `not_found` verdict built from it would be a false claim of absence."""
    files: List[str] = []
    truncated = False
    seen_dirs = {os.path.realpath(root)}
    for dp, dns, fns in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dns):
            full = os.path.join(dp, d)
            real = os.path.realpath(full)
            if d in SKIP_DIRS or _is_link(full) or not _inside(root, full) or real in seen_dirs:
                continue
            seen_dirs.add(real)
            keep.append(d)
        dns[:] = keep
        for fn in sorted(fns):
            if os.path.splitext(fn)[1].lower() not in _SRC_EXT:
                continue
            full = os.path.join(dp, fn)
            if _is_link(full) or not _inside(root, full):
                continue
            if len(files) >= MAX_FILES:
                truncated = True
                continue
            files.append(full)
    return files, truncated


# ------------------------------------------------------------------------------------------------ candidate identifier tokens
def _tokens(ecosystem: str, name: str) -> List[str]:
    eco = (ecosystem or "").split(":", 1)[0].lower()
    name = name or ""
    base: Set[str] = {name}
    if eco == "npm" and name.startswith("@") and "/" in name:
        base.add(name.split("/", 1)[1])
    elif eco == "maven" and ":" in name:
        group, artifact = name.split(":", 1)
        base.add(artifact)
        if "." in group:
            base.add(group.rsplit(".", 1)[-1])
    elif eco in ("go", "golang") and "/" in name:
        base.add(name.rsplit("/", 1)[-1])
    out: Set[str] = set()
    for t in base:
        t = t.strip()
        if len(t) < 3:
            continue
        out.add(t)
        out.add(t.replace("-", "_"))
        out.add(t.replace("_", "-"))
    return sorted(out)


# ------------------------------------------------------------------------------------------------ cross-ecosystem text scan
def _text_scan(root: str, files: List[str], tokens: Dict[Tuple[str, str, str], List[str]]
              ) -> Tuple[Dict[Tuple[str, str, str], List[Dict[str, Any]]], Dict[Tuple[str, str, str], List[Dict[str, Any]]], List[str]]:
    index: Dict[str, List[Tuple[str, str, str]]] = {}
    for key, toks in tokens.items():
        for t in toks:
            index.setdefault(t, []).append(key)
    imported: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    called: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    oversized: List[str] = []
    total = 0
    for f in files:
        try:
            size = os.path.getsize(f)
        except OSError:
            continue
        rel = _rel(root, f)
        if size > MAX_FILE_BYTES:
            oversized.append(rel)
            continue
        try:
            with open(f, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except OSError:
            continue
        if len(data) > MAX_FILE_BYTES or b"\0" in data[:4096]:
            continue
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            oversized.append("(read budget of %d bytes exceeded, remaining files not scanned)" % MAX_TOTAL_BYTES)
            break
        text = data.decode("utf-8", "replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            hit_keys: Set[Tuple[str, str, str]] = set()
            for w in _WORD.findall(line) + _DOTTED.findall(line):
                hit_keys.update(index.get(w, ()))
            if not hit_keys:
                continue
            bucket = imported if _IMPORT_LINE.search(line) else called
            item = {"file": rel, "line": lineno, "text": line.strip()[:200], "kind": "import" if bucket is imported else "usage"}
            for key in hit_keys:
                lst = bucket.setdefault(key, [])
                if len(lst) < 5:
                    lst.append(item)
    return imported, called, oversized


# ------------------------------------------------------------------------------------------------ native C/C++ wrap
def _derive_cve_ids(v: Dict[str, Any]) -> List[str]:
    ids = [str(v.get("id") or "")] + [str(i) for i in (v.get("aliases") or [])] + [str(i) for i in (v.get("osv_ids") or [])]
    return [i for i in dict.fromkeys(ids) if re.match(r"^CVE-\d{4}-\d+$", i)]


def _native_functions_index(native_files: List[str]) -> Tuple[Dict[str, List[Tuple[str, Any]]], List[str]]:
    """Re-parses the project's own C/C++ sources with the engine's own lower-level primitive, keeping the
    ParsedFunction objects (with their line numbers) that ``reachability._build_graph_from_sources`` discards."""
    per_file: List[Tuple[str, List[Any]]] = []
    failed: List[str] = []
    for f in native_files:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                code = fh.read()
            fns = parse_functions(code)
        except Exception:                                      # noqa: BLE001 - one unparsable file must not sink the rest
            failed.append(f)
            continue
        if fns:
            per_file.append((f, fns))
    all_fns = [fn for _f, fns in per_file for fn in fns]
    if not all_fns:
        return {}, failed
    CallGraph(all_fns)                                          # populates fn.calls (callee, lineno, ...) in place
    by_name: Dict[str, List[Tuple[str, Any]]] = {}
    for f, fns in per_file:
        for fn in fns:
            by_name.setdefault(fn.name, []).append((f, fn))
    return by_name, failed


def _native_evidence(by_name: Dict[str, List[Tuple[str, Any]]], chain: List[str], root: str) -> List[Dict[str, Any]]:
    ev: List[Dict[str, Any]] = []
    for caller, callee in zip(chain, chain[1:]):
        for f, fn in by_name.get(caller, []):
            hit = next((cs for cs in fn.calls if cs.callee == callee), None)
            if hit is not None:
                ev.append({"file": _rel(root, f), "line": hit.lineno, "text": "%s -> %s" % (caller, callee), "kind": "call_graph"})
                break
    return ev


def _native_pass(root: str, native_files: List[str], vulnerable: Dict[Tuple[str, str, str], List[Dict[str, Any]]],
                 entry_points: Optional[Set[str]], build_model: Optional[Dict[str, Any]]
                 ) -> Tuple[Dict[Tuple[str, str, str], Dict[str, Any]], List[str]]:
    if not native_files:
        return {}, []
    flat_vulns: List[Dict[str, Any]] = []
    flat_keys: List[Tuple[str, str, str]] = []
    for key, vulns in vulnerable.items():
        for v in vulns:
            for cve in _derive_cve_ids(v):
                if cve in _native._CVE_FUNCTION_MAP:            # only probe what the engine can actually map
                    flat_vulns.append({"cve_id": cve, "package": v.get("package", ""), "version": v.get("version", "")})
                    flat_keys.append(key)
    if not flat_vulns:
        return {}, []
    by_name, parse_failed = _native_functions_index(native_files)
    engine = _native.ReachabilityEngine(entry_points=entry_points, build_model=build_model)
    results = engine.analyze(native_files, flat_vulns)
    rank = {_native.VERDICT_REACHABLE: 2, _native.VERDICT_UNREACHABLE: 1, _native.VERDICT_UNKNOWN: 0}
    best: Dict[Tuple[str, str, str], Any] = {}
    for key, res in zip(flat_keys, results):
        if key not in best or rank[res.verdict] > rank[best[key].verdict]:
            best[key] = res
    out: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for key, res in best.items():
        entry: Dict[str, Any] = {"native_verdict": res.verdict, "detail": res.detail,
                                 "assumptions": res.assumptions, "unknown_reasons": res.unknown_reasons, "evidence": []}
        if res.verdict == _native.VERDICT_REACHABLE:
            entry["hint"], entry["evidence"] = "called", _native_evidence(by_name, res.reachable_via, root)
        elif res.verdict == _native.VERDICT_UNREACHABLE:
            entry["hint"] = "not_found"
        else:
            entry["hint"] = "unknown"
        out[key] = entry
    return out, parse_failed


# ------------------------------------------------------------------------------------------------ public
def _summarize(results: List[Dict[str, Any]]) -> Dict[str, int]:
    return {v: sum(1 for r in results if r["verdict"] == v) for v in VERDICTS}


def analyze(path: str, components: List[Dict[str, Any]], vulns: List[Dict[str, Any]], *,
           native_entry_points: Optional[Set[str]] = None, native_build_model: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """For every (ecosystem, package, version) carrying a vuln finding: imported | called | not_found | unknown,
    with file:line evidence. ``components``/``vulns`` are a project record's own fields (see pipeline.py); C/C++
    reachability is additionally wrapped when the source tree has C/C++ files AND a vuln's CVE id is one the
    vendored engine's hardcoded table maps to a function name - otherwise the native pass never fires (see
    the module docstring)."""
    vulnerable: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for v in vulns or []:
        key = (str(v.get("ecosystem") or "").lower(), str(v.get("package") or ""), str(v.get("version") or ""))
        vulnerable.setdefault(key, []).append(v)
    comp_by_key = {(str(c.get("ecosystem") or "").lower(), str(c.get("name") or ""), str(c.get("version") or "")): c
                  for c in (components or [])}

    if not path or not os.path.isdir(path):
        results = [{"ecosystem": k[0], "name": k[1], "version": k[2], "purl": comp_by_key.get(k, {}).get("purl", ""),
                   "verdict": "unknown", "evidence": [], "detail": "no source tree available to search (%r)" % (path,),
                   "native": None, "vulns": sorted({v.get("id", "") for v in vs if v.get("id")})}
                  for k, vs in vulnerable.items()]
        return {"schema": SCHEMA, "scan": {"files_scanned": 0, "native_files": 0, "truncated_file_list": False,
                                           "oversized_files_skipped": [], "complete": False, "native_parse_failed": []},
                "components": results, "summary": _summarize(results), "honesty": list(HONESTY)}

    files, truncated = _walk(path)
    native_files = [f for f in files if os.path.splitext(f)[1].lower() in _NATIVE_EXT]
    tokens = {key: _tokens(key[0], key[1]) for key in vulnerable}
    imported, called, oversized = _text_scan(path, files, tokens)
    scan_complete = not truncated and not oversized
    native_out, native_failed = _native_pass(path, native_files, vulnerable, native_entry_points, native_build_model)

    results = []
    for key, vs in vulnerable.items():
        eco, name, ver = key
        c_hits, i_hits = called.get(key) or [], imported.get(key) or []
        verdict = "called" if c_hits else "imported" if i_hits else ("not_found" if scan_complete else "unknown")
        evidence = (c_hits + i_hits)[:MAX_EVIDENCE]
        native = native_out.get(key)
        detail = ""
        if native:
            detail = native["detail"]
            if native["hint"] == "called" and native["evidence"]:
                verdict = "called"
                evidence = (native["evidence"] + evidence)[:MAX_EVIDENCE]
            elif verdict in ("not_found", "unknown") and native["hint"] == "not_found" and scan_complete:
                verdict = "not_found"
        results.append({"ecosystem": eco, "name": name, "version": ver, "purl": comp_by_key.get(key, {}).get("purl", ""),
                        "verdict": verdict, "evidence": evidence, "detail": detail, "native": native,
                        "vulns": sorted({v.get("id", "") for v in vs if v.get("id")})})

    return {"schema": SCHEMA, "scan": {"files_scanned": len(files), "native_files": len(native_files),
                                       "truncated_file_list": truncated, "oversized_files_skipped": oversized,
                                       "complete": scan_complete, "native_parse_failed": native_failed},
            "components": sorted(results, key=lambda r: (r["ecosystem"], r["name"], r["version"])),
            "summary": _summarize(results), "honesty": list(HONESTY)}


def analyze_record(rec: Dict[str, Any], *, source_path: Optional[str] = None, **opts: Any) -> Dict[str, Any]:
    """Convenience wrapper over an analysed project record (``bts_sbom_app.pipeline.run_project``'s return value):
    uses ``rec['path']`` (the work copy) unless ``source_path`` is given."""
    return analyze(source_path or rec.get("path") or "", rec.get("components") or [], rec.get("vulns") or [], **opts)


def _cell(v: Any) -> str:
    return " ".join(str(v).split()).replace("|", "\\|")


def render_md(data: Dict[str, Any]) -> str:
    s = data.get("summary") or {}
    scan = data.get("scan") or {}
    lines = ["# 취약 구성요소 도달성 근거", "",
             "- 소스 파일 %d개 스캔 (네이티브 C/C++ %d개), 완전 스캔 여부: %s" % (scan.get("files_scanned", 0), scan.get("native_files", 0), scan.get("complete")),
             "- called %d · imported %d · not_found %d · unknown %d" % tuple(s.get(v, 0) for v in VERDICTS), "",
             "| 생태계 | 패키지 | 버전 | 판정 | 근거 |", "|---|---|---|---|---|"]
    for c in data.get("components") or []:
        ev = "; ".join("%s:%d" % (e["file"], e["line"]) for e in (c.get("evidence") or [])[:3]) or "-"
        lines.append("| %s |" % " | ".join(_cell(x) for x in (c["ecosystem"], c["name"], c["version"], c["verdict"], ev)))
    lines += ["", "## 정직 고지", ""] + ["- %s" % _cell(x) for x in HONESTY]
    return "\n".join(lines) + "\n"


__all__ = ["analyze", "analyze_record", "render_md", "SCHEMA", "VERDICTS", "HONESTY"]
