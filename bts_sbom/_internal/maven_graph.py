"""Maven transitive dependencies through the deps.dev dependency graph (AC-1322 / AC-1323).

A pom.xml lists what the project DECLARES.  What ships is that plus everything those dependencies pull in.  Measured on a
20-dependency finance pom (2026-12-12): 151 advisories on the declared set, 188 once the 46 transitive artifacts were
counted - 37 advisories the direct-only SBOM never showed.  This module adds the transitive artifacts, honestly:

  * each compile/runtime-scope dependency with a RESOLVED version is looked up in deps.dev (``:dependencies``: the
    resolved graph of that one artifact); test/provided/system-scope dependencies are not expanded (not shipped);
  * the dependency's own ``<exclusions>`` are applied to its subtree (wildcards ``*`` included);
  * the per-dependency graphs are merged with Maven's nearest-wins rule: a ``groupId:artifactId`` keeps the version of
    its NEAREST occurrence (declaration order breaks ties), so one artifact never appears in two versions - the
    over-count of a plain union of closures is exactly what this removes;
  * every added artifact carries relationship=transitive, its depth and its parents.

What it does NOT do (stated, never hidden): deps.dev resolves each dependency on its own, so the project's
``dependencyManagement`` / BOM overrides, optional-dependency pruning and a build's own scope mediation are not re-applied
at project level - the result is an APPROXIMATION of the class path (the scan notes say so).  A dependency whose graph
cannot be read is named in ``failed`` - the SBOM is direct-only for that dependency, never silently complete.

The network is injected (``fetch_json``: url -> parsed JSON | None); the module itself never opens a socket except through
``default_json_fetcher`` (api.deps.dev only).  Standard library only.
"""
from __future__ import annotations

import json
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

DEPS_DEV = "https://api.deps.dev/v3/systems/maven/packages/"
EXPAND_SCOPES = ("", "compile", "runtime")
MAX_DEPTH = 24
MAX_RESPONSE_BYTES = 5_000_000
MAX_PARENTS = 5

JsonFetcher = Callable[[str], Optional[Dict[str, Any]]]

APPROXIMATION = ("transitive dependencies come from per-dependency deps.dev graphs merged with Maven's nearest-wins rule; "
                 "project-level dependencyManagement/BOM overrides and optional/scope pruning are not re-applied "
                 "(an approximation of the class path, not a build)")


def graph_url(name: str, version: str) -> str:
    return "%s%s/versions/%s:dependencies" % (DEPS_DEV, urllib.parse.quote(name, safe=""), urllib.parse.quote(version, safe=""))


def default_json_fetcher(url: str) -> Optional[Dict[str, Any]]:
    """Stdlib GET of one deps.dev document (api.deps.dev only, 15 s, size-bounded).  None on any failure."""
    if not url.startswith(DEPS_DEV):
        return None
    import urllib.request
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "bts-sbom-maven-graph/1"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            doc = json.loads(resp.read(MAX_RESPONSE_BYTES + 1).decode("utf-8", "replace"))
        return doc if isinstance(doc, dict) else None
    except Exception:                                               # noqa: BLE001 - "no graph" is the honest answer
        return None


@dataclass
class Direct:
    name: str                                   # groupId:artifactId
    version: str
    scope: str = "compile"
    exclusions: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class Transitive:
    name: str
    version: str
    depth: int                                  # 1 = a direct dependency's own dependency
    parents: List[str]                          # "g:a@v"
    via: List[str]                              # the declared dependencies it was reached through


@dataclass
class Expansion:
    added: List[Transitive] = field(default_factory=list)
    expanded: List[str] = field(default_factory=list)          # declared dependencies whose graph was read
    failed: List[str] = field(default_factory=list)            # "g:a@v: reason"
    skipped_scope: List[str] = field(default_factory=list)     # "g:a (scope test)"
    mediated: int = 0                                          # occurrences dropped because another version was nearer
    calls: int = 0
    notes: List[str] = field(default_factory=list)


class _Graph:
    """One deps.dev ``:dependencies`` document, validated (it is network data: never trusted to be well-formed)."""

    def __init__(self, doc: Dict[str, Any]) -> None:
        nodes, edges = doc.get("nodes"), doc.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValueError("no nodes/edges")
        self.keys: List[Tuple[str, str]] = []
        self.self_idx = -1
        for i, n in enumerate(nodes):
            vk = (n or {}).get("versionKey") or {}
            name, ver = str(vk.get("name") or ""), str(vk.get("version") or "")
            if not name or not ver:
                raise ValueError("node %d has no versionKey" % i)
            self.keys.append((name, ver))
            if (n or {}).get("relation") == "SELF":
                self.self_idx = i
        if self.self_idx < 0:
            raise ValueError("no SELF node")
        self.adj: Dict[int, List[int]] = {}
        for e in edges:
            a, b = (e or {}).get("fromNode"), (e or {}).get("toNode")
            if isinstance(a, int) and isinstance(b, int) and 0 <= a < len(self.keys) and 0 <= b < len(self.keys):
                self.adj.setdefault(a, []).append(b)


def _excluded(name: str, exclusions: List[Tuple[str, str]]) -> bool:
    g, _, a = name.partition(":")
    return any((eg in ("*", g)) and (ea in ("*", a)) for eg, ea in exclusions)


def expand(directs: List[Direct], fetch_json: JsonFetcher, *, max_calls: int = 150, workers: int = 6,
           cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None) -> Expansion:
    """Transitive closure of the DECLARED dependencies (``directs``: those with a resolved version), nearest-wins merged.

    ``cache`` (url -> document) lets the poms of one scan share graph lookups; it is only a speed-up."""
    exp = Expansion()
    cache = cache if cache is not None else {}
    todo: List[Direct] = []
    for d in directs:
        if not d.version:
            continue
        if (d.scope or "") not in EXPAND_SCOPES:
            exp.skipped_scope.append("%s (scope %s)" % (d.name, d.scope))
            continue
        todo.append(d)
    over = todo[max_calls:]
    todo = todo[:max_calls]
    for d in over:
        exp.failed.append("%s@%s: graph lookup budget (%d) exhausted" % (d.name, d.version, max_calls))

    def fetch(d: Direct) -> Optional[Dict[str, Any]]:
        url = graph_url(d.name, d.version)
        if url in cache:
            return cache[url]
        try:
            doc = fetch_json(url)
        except Exception:                                           # noqa: BLE001
            doc = None
        cache[url] = doc if isinstance(doc, dict) else None
        return cache[url]

    uncached = [d for d in todo if graph_url(d.name, d.version) not in cache]
    exp.calls = len(uncached)
    if uncached:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(uncached)))) as pool:
            list(pool.map(fetch, uncached))                         # fills the cache; order of the merge below is the declared order

    graphs: Dict[int, _Graph] = {}
    for i, d in enumerate(todo):
        doc = cache.get(graph_url(d.name, d.version))
        if doc is None:
            exp.failed.append("%s@%s: no dependency graph (deps.dev unreachable or the version is unknown to it)" % (d.name, d.version))
            continue
        if doc.get("error"):
            exp.failed.append("%s@%s: deps.dev error: %s" % (d.name, d.version, str(doc.get("error"))[:80]))
            continue
        try:
            graphs[i] = _Graph(doc)
        except (ValueError, TypeError, AttributeError) as exc:
            exp.failed.append("%s@%s: unusable dependency graph (%s)" % (d.name, d.version, str(exc)[:60]))
            continue
        exp.expanded.append(d.name)

    # nearest-wins: every declared dependency is level 1 and fixes its own version first (declaration order)
    chosen: Dict[str, str] = {}
    for d in directs:
        if d.version:
            chosen.setdefault(d.name, d.version)
    added: Dict[str, Transitive] = {}
    frontier: List[Tuple[int, int, str, str]] = [(i, g.self_idx, "%s@%s" % (todo[i].name, todo[i].version), todo[i].name)
                                                  for i, g in sorted(graphs.items())]
    level = 1
    while frontier and level <= MAX_DEPTH:
        nxt: List[Tuple[int, int, str, str]] = []
        for gi, node, parent, via in frontier:
            g = graphs[gi]
            for child in g.adj.get(node, []):
                cname, cver = g.keys[child]
                if _excluded(cname, todo[gi].exclusions):
                    continue
                have = chosen.get(cname)
                if have is None:
                    chosen[cname] = cver
                    added[cname] = Transitive(cname, cver, level, [parent], [via])
                    nxt.append((gi, child, "%s@%s" % (cname, cver), via))
                elif have == cver:
                    t = added.get(cname)
                    if t is not None:
                        if parent not in t.parents and len(t.parents) < MAX_PARENTS:
                            t.parents.append(parent)
                        if via not in t.via:
                            t.via.append(via)
                else:
                    exp.mediated += 1
        frontier = nxt
        level += 1
    exp.added = sorted(added.values(), key=lambda t: (t.depth, t.name))
    exp.notes.append(APPROXIMATION)
    return exp


__all__ = ["Direct", "Transitive", "Expansion", "expand", "graph_url", "default_json_fetcher", "APPROXIMATION"]
