"""Maven POM model resolution: which version does each ``pom.xml`` dependency REALLY have? (AC-1319 / AC-1320)

Before this module the vendored pom parser read every ``<dependency>`` element and silently skipped any whose version was
a ``${property}`` or was left out in favour of ``dependencyManagement``.  A project written that way scanned as
"0 components, 0 vulnerabilities" - an empty result that looks exactly like a clean one (measured 2026-12-12 on a
20-dependency finance pom: 151 advisories with literal versions, 0 with the same versions written as properties).

What this module does (a small, honest subset of Maven's model building - never a build, never a plugin run):

  * the ``<dependencies>`` of the pom are the components; ``dependencyManagement`` entries are only a SOURCE of versions
    (they used to be listed as components themselves, which listed unused managed entries and hid the real answer);
  * a ``${property}`` is interpolated from the pom's ``<properties>``, the built-in ``project.*`` / ``parent.*`` names and
    the parent chain (child overrides parent, interpolated in the CHILD's context exactly as Maven does);
  * a missing ``<version>`` is taken from the effective ``dependencyManagement`` - the parent chain's explicit entries,
    then imported BOMs (``scope=import``, ``type=pom``) in declaration order, first declaration wins;
  * a parent is read from the scanned tree (``relativePath``, default ``../pom.xml``, GAV must match) and otherwise - only
    when the caller hands in a fetcher - from Maven Central.  No fetcher (offline) means "not available", never a guess;
  * whatever still cannot be resolved (undefined property, parent/BOM not reachable, version range, LATEST/RELEASE) is
    returned as an UNRESOLVED dependency with the reason, so the caller can show a coverage gap instead of dropping it.

Untrusted input: every POM (local or fetched) goes through ``safe_xml`` (DOCTYPE/ENTITY refused), is size-bounded, and a
fetched coordinate must be a plain ``[A-Za-z0-9_.-]`` Maven coordinate (no path tricks reach the URL).  Nothing is
executed; plugins are not run; profiles are not activated (their dependencies are reported as profile-conditional).
Standard library only.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from bts_sbom._internal import safe_xml

CENTRAL_BASE = "https://repo1.maven.org/maven2"
MAX_PARENT_DEPTH = 8
MAX_IMPORT_DEPTH = 4
MAX_POM_BYTES = 1_000_000
DEFAULT_MAX_FETCHES = 40

_COORD = re.compile(r"^[A-Za-z0-9_.\-]+$")
_VERSION = re.compile(r"^[A-Za-z0-9_.+~\-]+$")
_PLACEHOLDER = re.compile(r"\$\{([^${}]+)\}")
_RANGE_EXACT = re.compile(r"^\[\s*([^,\[\]()\s]+)\s*\]$")
_SYSTEM_PREFIXES = ("env.", "java.", "os.", "user.", "sys.", "maven.", "settings.", "project.build.", "basedir")

Fetcher = Callable[[str], Optional[str]]


# ------------------------------------------------------------------------------------------------------------ data
@dataclass
class _Entry:
    """One ``<dependency>`` element exactly as written (nothing interpolated yet)."""
    group: str
    artifact: str
    version: str = ""
    scope: str = ""
    optional: str = ""
    type: str = ""
    classifier: str = ""
    where: str = "dependencies"            # dependencies | profile:<id> | plugin:<g>:<a> | management
    exclusions: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class _Pom:
    source: str                            # file:<path> | central:<g>:<a>:<v>
    path: Optional[str]
    group: str
    artifact: str
    version: str
    parent: Optional[Tuple[str, str, str, Optional[str]]]      # groupId, artifactId, version, relativePath (None = default)
    props: Dict[str, str]
    profile_props: Dict[str, List[str]]
    depmgmt: List[_Entry]
    deps: List[_Entry]


@dataclass
class ResolvedDep:
    """One pom dependency after resolution.  ``version == ""`` means UNRESOLVED and ``reason`` says why."""
    group: str
    artifact: str
    version: str
    version_expr: str                      # what the pom says (``${spring.version}``, ``""`` when inherited)
    how: str                               # literal | property | managed | unresolved
    reason: str
    scope: str
    optional: bool
    type: str
    classifier: str
    where: str
    evidence: List[str]
    exclusions: List[Tuple[str, str]]

    @property
    def name(self) -> str:
        return "%s:%s" % (self.group, self.artifact)

    @property
    def resolved(self) -> bool:
        return bool(self.version)


@dataclass
class PomResult:
    deps: List[ResolvedDep] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    chain: List[str] = field(default_factory=list)          # the pom and the parents that WERE read
    missing: List[str] = field(default_factory=list)        # parents / BOMs that could not be read, with the reason
    error: str = ""                                         # the pom itself could not be parsed
    fetches: int = 0


# ----------------------------------------------------------------------------------------------------- xml helpers
def _local(tag: object) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _kids(el, name: str) -> list:
    return [c for c in el if _local(c.tag) == name] if el is not None else []


def _kid(el, name: str):
    for c in (el if el is not None else []):
        if _local(c.tag) == name:
            return c
    return None


def _txt(el, name: str) -> str:
    c = _kid(el, name)
    return (c.text or "").strip() if c is not None and c.text else ""


def _entries(deps_el, where: str) -> List[_Entry]:
    out: List[_Entry] = []
    for d in _kids(deps_el, "dependency"):
        ex: List[Tuple[str, str]] = []
        for e in _kids(_kid(d, "exclusions"), "exclusion"):
            ex.append((_txt(e, "groupId") or "*", _txt(e, "artifactId") or "*"))
        out.append(_Entry(group=_txt(d, "groupId"), artifact=_txt(d, "artifactId"), version=_txt(d, "version"),
                          scope=_txt(d, "scope"), optional=_txt(d, "optional"), type=_txt(d, "type"),
                          classifier=_txt(d, "classifier"), where=where, exclusions=ex))
    return out


def parse_pom(text: str, source: str, path: Optional[str]) -> _Pom:
    """Parse one POM (DOCTYPE/ENTITY refused).  Raises ValueError/ParseError when it is not a usable POM."""
    root = safe_xml.fromstring(text)
    if _local(root.tag) != "project":
        raise ValueError("not a Maven POM (root element <%s>)" % _local(root.tag))
    par = _kid(root, "parent")
    parent: Optional[Tuple[str, str, str, Optional[str]]] = None
    pg = pa = pv = ""
    if par is not None:
        rel_el = _kid(par, "relativePath")
        rel = None if rel_el is None else (rel_el.text or "").strip()
        pg, pa, pv = _txt(par, "groupId"), _txt(par, "artifactId"), _txt(par, "version")
        parent = (pg, pa, pv, rel)
    props: Dict[str, str] = {}
    props_el = _kid(root, "properties")
    for c in (list(props_el) if props_el is not None else []):
        n = _local(c.tag)
        if n:
            props[n] = (c.text or "").strip()
    profile_props: Dict[str, List[str]] = {}
    deps = _entries(_kid(root, "dependencies"), "dependencies")
    for prof in _kids(_kid(root, "profiles"), "profile"):
        pid = _txt(prof, "id") or "?"
        prof_props_el = _kid(prof, "properties")
        for c in (list(prof_props_el) if prof_props_el is not None else []):
            n = _local(c.tag)
            if n:
                profile_props.setdefault(n, []).append(pid)
        deps += _entries(_kid(prof, "dependencies"), "profile:%s" % pid)
    build = _kid(root, "build")
    for container in (_kid(build, "plugins"), _kid(_kid(build, "pluginManagement"), "plugins")):
        for plug in _kids(container, "plugin"):
            tag = "plugin:%s:%s" % (_txt(plug, "groupId") or "org.apache.maven.plugins", _txt(plug, "artifactId") or "?")
            deps += _entries(_kid(plug, "dependencies"), tag)
    depmgmt = _entries(_kid(_kid(root, "dependencyManagement"), "dependencies"), "management")
    return _Pom(source=source, path=path, group=_txt(root, "groupId") or pg, artifact=_txt(root, "artifactId"),
                version=_txt(root, "version") or pv, parent=parent, props=props, profile_props=profile_props,
                depmgmt=depmgmt, deps=deps)


# --------------------------------------------------------------------------------------------------------- context
def default_central_fetcher(url: str) -> Optional[str]:
    """Stdlib GET of one Maven Central POM (https://repo1.maven.org/ only, 8 s, size-bounded).  None on any failure."""
    if not url.startswith(CENTRAL_BASE + "/"):
        return None
    import urllib.request
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "bts-sbom-maven-model/1"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.read(MAX_POM_BYTES + 1).decode("utf-8", "replace")
    except Exception:                                               # noqa: BLE001 - "not available" is the honest answer
        return None


def central_pom_url(group: str, artifact: str, version: str) -> str:
    return "%s/%s/%s/%s/%s-%s.pom" % (CENTRAL_BASE, group.replace(".", "/"), artifact, version, artifact, version)


def plain_coordinate(group: str, artifact: str, version: str = "x") -> bool:
    """True when the coordinate is safe to put in a repository URL (no path tricks, no placeholders)."""
    return bool(_COORD.match(group or "") and ".." not in group and _COORD.match(artifact or "") and _VERSION.match(version or ""))


class PomContext:
    """Shared by the pom.xml files of ONE scan: the parent/BOM cache and the fetch budget.

    ``fetcher`` is ``url -> text | None``; ``None`` means offline (nothing outside the scanned tree is read)."""

    def __init__(self, fetcher: Optional[Fetcher] = None, max_fetches: int = DEFAULT_MAX_FETCHES) -> None:
        self.fetcher = fetcher
        self.max_fetches = max_fetches
        self.fetches = 0
        # directories a LOCAL parent POM may be read from (the scanned tree / its git work tree).  A scanned repository is
        # untrusted: its <relativePath> must not make the scanner read an arbitrary XML file elsewhere on the machine.
        # None = unrestricted (library use, e.g. a unit test that builds its own tree).
        self.roots: Optional[List[str]] = None
        self._cache: Dict[Tuple[str, str, str], Tuple[Optional[_Pom], str]] = {}
        self._mgmt_cache: Dict[Tuple[str, str, str], Dict[tuple, "_Managed"]] = {}

    def central_pom(self, group: str, artifact: str, version: str) -> Tuple[Optional[_Pom], str]:
        key = (group, artifact, version)
        if key not in self._cache:
            self._cache[key] = self._fetch(group, artifact, version)
        return self._cache[key]

    def _fetch(self, group: str, artifact: str, version: str) -> Tuple[Optional[_Pom], str]:
        if not plain_coordinate(group, artifact, version):
            return None, "refused: not a plain Maven coordinate"
        if self.fetcher is None:
            return None, "not in the scanned tree and no network fetcher (offline)"
        if self.fetches >= self.max_fetches:
            return None, "POM fetch budget (%d) exhausted" % self.max_fetches
        self.fetches += 1
        try:
            text = self.fetcher(central_pom_url(group, artifact, version))
        except Exception as exc:                                    # noqa: BLE001
            return None, "fetch failed (%s)" % type(exc).__name__
        if not text:
            return None, "not found on Maven Central (or unreachable)"
        if len(text) > MAX_POM_BYTES:
            return None, "POM larger than %d bytes" % MAX_POM_BYTES
        try:
            return parse_pom(text, "central:%s:%s:%s" % (group, artifact, version), None), "central"
        except Exception as exc:                                    # noqa: BLE001
            return None, "unparseable POM (%s)" % type(exc).__name__


def allowed_root(target: str) -> str:
    """The folder a LOCAL parent POM may be read from while ``target`` is scanned: the target itself, widened to the git work tree
    around it (so one module of a multi-module checkout still finds its ``../pom.xml``)."""
    base = os.path.abspath(target if os.path.isdir(target) else os.path.dirname(os.path.abspath(target)))
    d = base
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        up = os.path.dirname(d)
        if up == d:
            return base
        d = up


def _within(path: str, roots: List[str]) -> bool:
    real = os.path.realpath(path)
    for r in roots:
        base = os.path.realpath(r)
        try:
            if os.path.commonpath([real, base]) == base:
                return True
        except ValueError:                                           # another drive: not inside
            continue
    return False


def _read_local(path: str) -> Optional[str]:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_POM_BYTES:
            return None
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            return fh.read(MAX_POM_BYTES + 1)
    except OSError:
        return None


# ---------------------------------------------------------------------------------------------------- model building
def _load_parent(cur: _Pom, pg: str, pa: str, pv: str, rel: Optional[str], ctx: PomContext) -> Tuple[Optional[_Pom], str]:
    refused = ""
    if cur.path and rel != "":                                       # <relativePath/> (empty) = repository only
        cand = os.path.normpath(os.path.join(os.path.dirname(cur.path), rel if rel is not None else "../pom.xml"))
        if os.path.isdir(cand):
            cand = os.path.join(cand, "pom.xml")
        if ctx.roots is not None and not _within(cand, ctx.roots):
            refused = "relativePath %s points outside the scanned tree (not read); " % (rel if rel is not None else "../pom.xml")
        else:
            text = _read_local(cand)
            if text is not None:
                try:
                    p = parse_pom(text, "file:" + cand, cand)
                except Exception:                                    # noqa: BLE001 - fall through to the repository
                    p = None
                if p is not None and p.group == pg and p.artifact == pa and (not pv or p.version == pv):
                    return p, "local"
    if not pv:
        return None, refused + "the parent declares no version"
    if "${" in pv:
        return None, refused + "the parent version is a property (%s)" % pv
    par, how = ctx.central_pom(pg, pa, pv)
    return par, (how if par is not None else refused + how)


def _build_chain(pom: _Pom, ctx: PomContext, missing: List[str]) -> List[_Pom]:
    chain = [pom]
    seen = {(pom.group, pom.artifact, pom.version)}
    cur = pom
    while cur.parent is not None:
        if len(chain) > MAX_PARENT_DEPTH:
            missing.append("parent chain deeper than %d levels" % MAX_PARENT_DEPTH)
            break
        pg, pa, pv, rel = cur.parent
        par, how = _load_parent(cur, pg, pa, pv, rel, ctx)
        if par is None:
            missing.append("parent %s:%s:%s - %s" % (pg, pa, pv or "?", how))
            break
        key = (par.group, par.artifact, par.version)
        if key in seen:
            missing.append("parent cycle at %s:%s:%s" % key)
            break
        seen.add(key)
        chain.append(par)
        cur = par
    return chain


def _context(chain: List[_Pom]) -> Dict[str, str]:
    """Interpolation context of the chain's FIRST pom: inherited properties (child wins) + the model's own names."""
    ctx: Dict[str, str] = {}
    for m in reversed(chain):
        ctx.update(m.props)
    p = chain[0]
    for pre in ("project.", "pom.", ""):
        for k, v in (("groupId", p.group), ("artifactId", p.artifact), ("version", p.version)):
            if v:
                ctx[pre + k] = v
    if p.parent is not None:
        for pre in ("project.parent.", "parent."):
            for k, v in (("groupId", p.parent[0]), ("artifactId", p.parent[1]), ("version", p.parent[2])):
                if v:
                    ctx[pre + k] = v
    return ctx


def _interp(s: str, ctx: Dict[str, str]) -> Tuple[str, List[str]]:
    """(value, names still undefined) - up to 10 passes so nested properties resolve and cycles terminate."""
    for _ in range(10):
        new = _PLACEHOLDER.sub(lambda m: ctx.get(m.group(1), m.group(0)), s)
        if new == s:
            break
        s = new
    return s, sorted({m.group(1) for m in _PLACEHOLDER.finditer(s)})


@dataclass
class _Managed:
    version: str
    scope: str
    source: str
    reason: str = ""


def _key(group: str, artifact: str, typ: str, classifier: str) -> tuple:
    return (group, artifact, typ or "jar", classifier or "")


def _effective_management(chain: List[_Pom], ctx: PomContext, missing: List[str], depth: int = 0,
                          trail: Tuple[tuple, ...] = ()) -> Dict[tuple, _Managed]:
    """The chain's effective dependencyManagement: explicit entries (child over parent), then imported BOMs."""
    ictx = _context(chain)
    explicit: Dict[tuple, _Managed] = {}
    imports: List[Tuple[str, str, str]] = []
    for m in reversed(chain):                                        # root-most first, so the child's entry wins
        for e in m.depmgmt:
            g, _ = _interp(e.group, ictx)
            a, _ = _interp(e.artifact, ictx)
            typ, _ = _interp(e.type, ictx)
            cls, _ = _interp(e.classifier, ictx)
            ver, undefined = _interp(e.version, ictx)
            scope, _ = _interp(e.scope, ictx)
            if scope == "import" and (typ or "jar") == "pom":
                if ver and not undefined:
                    imports.append((g, a, ver))
                else:
                    missing.append("BOM %s:%s - version is not resolvable (%s)" % (g, a, ", ".join(undefined) or "empty"))
                continue
            reason = ("property %s is not defined" % ", ".join(undefined)) if undefined else ""
            explicit[_key(g, a, typ, cls)] = _Managed("" if undefined else ver, scope, "dependencyManagement of %s" % m.source, reason)
    result = dict(explicit)
    if depth >= MAX_IMPORT_DEPTH:
        if imports:
            missing.append("BOM imports nested deeper than %d levels were not followed" % MAX_IMPORT_DEPTH)
        return result
    for g, a, v in imports:
        if (g, a, v) in trail:
            continue
        cache_key = (g, a, v)
        bom_map = ctx._mgmt_cache.get(cache_key)
        if bom_map is None:
            bom, how = ctx.central_pom(g, a, v)
            if bom is None:
                missing.append("BOM %s:%s:%s - %s" % (g, a, v, how))
                continue
            bom_missing: List[str] = []
            bom_map = _effective_management(_build_chain(bom, ctx, bom_missing), ctx, bom_missing, depth + 1, trail + ((g, a, v),))
            missing.extend("BOM %s:%s:%s: %s" % (g, a, v, x) for x in bom_missing[:2])
            ctx._mgmt_cache[cache_key] = bom_map
        for k, mv in bom_map.items():
            if k not in result:
                result[k] = _Managed(mv.version, mv.scope, "imported BOM %s:%s:%s" % (g, a, v), mv.reason)
    return result


def _check_version(val: str) -> Tuple[str, str]:
    """(exact version, "") or ("", reason)."""
    v = val.strip()
    if not v:
        return "", "the version is empty"
    if v.upper() in ("LATEST", "RELEASE"):
        return "", "%s is a meta version: the build picks the release, so it is not known statically" % v
    if v[0] in "[(" or "," in v:
        m = _RANGE_EXACT.match(v)
        if m:
            return m.group(1), ""
        return "", "version range %s: the build picks the version, so it is not known statically" % v
    if "${" in v or any(ch.isspace() for ch in v):
        return "", "the version %r is not a plain version" % v
    return v, ""


def _undefined_reason(names: List[str], chain: List[_Pom], missing: List[str]) -> str:
    parts: List[str] = []
    ctx = _context(chain)
    profile = {}
    for m in chain:
        for k, v in m.profile_props.items():
            profile.setdefault(k, []).extend(v)
    for n in names[:3]:
        if n in profile:
            parts.append("property %s is defined only inside profile(s) %s (which profile is active is unknown)" % (n, ", ".join(sorted(set(profile[n]))[:3])))
        elif n.startswith(_SYSTEM_PREFIXES):
            parts.append("%s is a system/environment property" % n)
        elif n in ctx:
            parts.append("property %s is defined but does not resolve (cycle or an undefined nested property)" % n)
        else:
            parts.append("property %s is not defined in this pom%s (it may be passed with -D on the command line)" % (
                n, " or its readable parents" if len(chain) > 1 else ""))
    if missing:
        parts.append("not read: " + "; ".join(missing[:2]))
    return "; ".join(parts)


def resolve_pom(text: str, path: str = "", *, ctx: Optional[PomContext] = None) -> PomResult:
    """Resolve every dependency of one pom.xml.  Never raises: a pom that cannot be parsed sets ``error``."""
    res = PomResult()
    ctx = ctx or PomContext()
    try:
        pom = parse_pom(text, ("file:" + path) if path else "text", path or None)
    except Exception as exc:                                        # noqa: BLE001 - reported, never swallowed silently
        res.error = "%s: %s" % (type(exc).__name__, str(exc)[:160])
        return res
    fetches_before = ctx.fetches
    chain = _build_chain(pom, ctx, res.missing)
    res.chain = ["%s:%s:%s" % (m.group, m.artifact, m.version) for m in chain]
    ictx = _context(chain)
    mgmt = _effective_management(chain, ctx, res.missing)
    entries: List[Tuple[_Entry, str]] = [(e, pom.source) for e in pom.deps]
    for m in chain[1:]:                                              # a fetched parent's own <dependencies> are inherited
        if m.source.startswith("central:"):
            entries += [(e, m.source) for e in m.deps if e.where == "dependencies"]
    for e, origin in entries:
        try:
            dep = _resolve_entry(e, origin, chain, ictx, mgmt, res.missing)
        except Exception as exc:                                    # noqa: BLE001 - one odd entry must not hide the rest
            res.notes.append("dependency %s:%s skipped: %s" % (e.group, e.artifact, type(exc).__name__))
            continue
        if dep is None:
            res.notes.append("dependency with unresolvable coordinates skipped: %s:%s" % (e.group or "?", e.artifact or "?"))
            continue
        res.deps.append(dep)
    res.fetches = ctx.fetches - fetches_before
    return res


def _resolve_entry(e: _Entry, origin: str, chain: List[_Pom], ictx: Dict[str, str], mgmt: Dict[tuple, _Managed],
                   missing: List[str]) -> Optional[ResolvedDep]:
    g, _ = _interp(e.group, ictx)
    a, _ = _interp(e.artifact, ictx)
    if not g or not a or "${" in g or "${" in a:
        return None
    typ, _ = _interp(e.type, ictx)
    cls, _ = _interp(e.classifier, ictx)
    typ = typ or "jar"
    managed = mgmt.get(_key(g, a, typ, cls))
    scope, _ = _interp(e.scope, ictx)
    scope = scope or (managed.scope if managed and managed.scope not in ("", "import") else "") or "compile"
    optional = e.optional.strip().lower() == "true"
    evidence: List[str] = []
    version = ""
    how = "unresolved"
    reason = ""
    if e.version:
        val, undefined = _interp(e.version, ictx)
        if undefined:
            reason = _undefined_reason(undefined, chain, missing)
        else:
            version, reason = _check_version(val)
            if version:
                how = "literal" if val == e.version else "property"
                if how == "property":
                    names = [m.group(1) for m in _PLACEHOLDER.finditer(e.version)]
                    src = next((m.source for n in names[:1] for m in chain if n in m.props), "the pom model")
                    evidence.append("version %s -> %s (from %s)" % (e.version, version, src))
    elif managed is not None:
        if managed.version:
            version, reason = _check_version(managed.version)
            if version:
                how = "managed"
                evidence.append("version %s managed by %s" % (version, managed.source))
        else:
            reason = managed.reason or "the managed version is empty"
    else:
        reason = "no <version> and no dependencyManagement entry for it" + (
            "; not read: " + "; ".join(missing[:2]) if missing else "")
    if where_is_plugin(e.where):
        evidence.append("declared as a dependency of build plugin %s (build-time, not shipped)" % e.where[len("plugin:"):])
    elif e.where.startswith("profile:"):
        evidence.append("declared only inside profile %s (active only when that profile is enabled)" % e.where[len("profile:"):])
    if origin.startswith("central:"):
        evidence.append("inherited from parent %s" % origin[len("central:"):])
    return ResolvedDep(group=g, artifact=a, version=version, version_expr=e.version, how=how, reason=reason, scope=scope,
                       optional=optional, type=typ, classifier=cls, where=e.where, evidence=evidence, exclusions=list(e.exclusions))


def where_is_plugin(where: str) -> bool:
    return where.startswith("plugin:")


# ------------------------------------------------------------------------------------------------- scan integration
def scan_package(dep: ResolvedDep) -> dict:
    """The package dict the scanner works with (``version == ""`` keeps an unresolved dependency visible)."""
    purl = "pkg:maven/%s/%s" % (dep.group, dep.artifact) + ("@" + dep.version if dep.version else "")
    dev = True if (dep.scope == "test" or where_is_plugin(dep.where)) else (False if dep.scope else None)
    out = {"name": dep.name, "version": dep.version, "ecosystem": "maven", "purl": purl, "license": None,
           "relationship": "direct", "depth": 0, "dependency_parents": [],
           "scope": {"dev": dev, "optional": None}, "scope_basis": "maven-scope:%s" % (dep.scope or "compile"),
           "maven": {"scope": dep.scope, "type": dep.type, "where": dep.where,
                     "exclusions": ["%s:%s" % x for x in dep.exclusions]}}
    if dep.evidence:
        out["version_evidence"] = "; ".join(dep.evidence)
    if not dep.version:
        out["version_expr"] = dep.version_expr or "(inherited)"
        out["version_reason"] = dep.reason
    return out


__all__ = ["PomContext", "PomResult", "ResolvedDep", "resolve_pom", "scan_package", "default_central_fetcher",
           "central_pom_url", "plain_coordinate", "parse_pom", "allowed_root"]
