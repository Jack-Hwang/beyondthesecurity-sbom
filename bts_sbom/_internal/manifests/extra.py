# vendored from common/manifests/extra.py (Apache-2.0 release) -- imports rewritten to bts_sbom._internal.
"""
Additional ecosystem lockfile/manifest parsers — Rust (Cargo.lock), Ruby
(Gemfile.lock), PHP (composer.lock), Python (Pipfile.lock), Maven (pom.xml),
and Python project declarations (pyproject.toml with [tool.poetry] section).

Each returns DetectedPackage objects with an ecosystem tag that OsvScanner maps to
the OSV.dev ecosystem name (cargo→crates.io, rubygems→RubyGems, composer→Packagist,
pypi→PyPI, maven→Maven), so adding a parser here directly widens how many of a
project's real dependencies get an authoritative OSV vulnerability query.

HONESTY: only pinned/resolved versions are emitted as versions. A declaration that names no single version (a range, a
wildcard, a git or path dependency) is emitted with an empty version and what was written, so it is reported as not
checked; the scanner drops it when a lock file beside or above it names the installed version. A pom.xml dependency whose
version is a `${property}` is resolved from the pom model (properties, parent chain,
dependencyManagement, imported BOMs - see ``maven_pom``); one that still cannot be
resolved is never guessed here, and the scanner reports it as an unresolved
component (a coverage gap) instead of dropping it silently.

pyproject.toml: Poetry version specs are typically version ranges (``^2.28``). The lowest version a range allows is not
the installed one, so a range carries no version here (as for npm); poetry.lock names the installed ones.
"""
import io
import json
import re
import tokenize
import urllib.parse
from typing import List, Any

from bts_sbom._internal import oss_manifests_extra as licence_readers
from bts_sbom._internal.models import DetectedPackage
from bts_sbom._internal.npm_names import yarn_name
from bts_sbom._internal.manifests import cargo as raw_manifests

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None


def _mk(name, version, ecosystem, purl, relationship="direct", expr="", reason=""):
    return DetectedPackage(
        name=name, version=version, ecosystem=ecosystem, purl=purl,
        source=f"manifest:{ecosystem}", provenance=[f"manifest:{ecosystem}"],
        relationship=relationship, depth=0, confidence="high",
        version_expr=expr or None, version_reason=reason or None)


# ── Rust: Cargo.lock (TOML) ───────────────────────────────────────────────────
def _cargo_root_direct(path: str):
    """Names declared by the sibling Cargo.toml, or None when no sibling
    manifest can be read. Cargo.lock itself does not mark which entries are
    the project's own declarations, so the sibling manifest is the only
    honest source for the direct set. [dependencies], [dev-dependencies],
    [build-dependencies] and [workspace.dependencies] all count (all are
    declared by this project rather than pulled in by another crate)."""
    if not path:
        return None
    import os
    ct = os.path.join(os.path.dirname(path), "Cargo.toml")
    if not os.path.isfile(ct):
        return None
    if tomllib is None:
        return None
    try:
        with open(ct, "rb") as fh:                 # tomllib requires binary
            data = tomllib.load(fh)
    except Exception:
        return None
    names = set()
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            names |= {str(n).lower() for n in block}
    for section in ("workspace", "target"):
        block = data.get(section)
        if isinstance(block, dict):
            deps = block.get("dependencies")
            if isinstance(deps, dict):
                names |= {str(n).lower() for n in deps}
    return names


def parse_cargo_lock(text: str, path: str = "") -> List[Any]:
    """Parse Cargo.lock (the resolved transitive closure) — round-2 E1.

    Transitive status: EVERY entry in the lockfile is returned, classified as
    `direct` when the sibling Cargo.toml declares it, `transitive` otherwise.
    When no sibling Cargo.toml can be read the relationship is honestly
    `unknown` — it used to default to `direct` for every entry, which
    mislabeled a resolved graph of hundreds of crates as first-level
    dependencies. For workspace projects the later lockfile-facts pass
    (BFS from the workspace members) overrides this with graph-derived
    depths when it can resolve the roots."""
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    direct = _cargo_root_direct(path)
    out = []
    for pkg in data.get("package", []) or []:
        name, ver = pkg.get("name"), pkg.get("version")
        if name and ver:
            if direct is None:
                rel = "unknown"
            elif str(name).lower() in direct:
                rel = "direct"
            else:
                rel = "transitive"
            dp = _mk(name, ver, "cargo", f"pkg:cargo/{name}@{ver}")
            dp.relationship = rel
            dp.depth = 1 if rel == "transitive" else 0
            out.append(dp)
    return out


def _cargo_unversioned(text: str) -> List[tuple]:
    """(crate, why) for dependencies the raw parser leaves out because this file gives them no version of their own."""
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    out = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        block = data.get(section)
        for name, spec in (block.items() if isinstance(block, dict) else ()):
            if isinstance(spec, dict) and "path" not in spec and ("git" in spec or (spec.get("workspace") and "version" not in spec)):
                out.append((str(spec.get("package") or name), "taken from git: there is no version to look up" if "git" in spec
                            else "the version is set by the Cargo workspace"))
    return out


def parse_cargo_toml(text: str, path: str = "") -> List[Any]:
    """Cargo manifest dependencies.

    In Cargo, ``serde = "1.0"`` is a compatible range rather than an installed
    version. Only ``=1.2.3`` pins are safe to send to OSV without running Cargo's
    resolver; the others carry no version. Normal projects are scanned from Cargo.lock.
    """
    out = []
    for dep in raw_manifests.parse_cargo_toml(text):
        spec = str(dep.get("version") or "").strip()
        name = dep.get("name")
        if not name:
            continue
        exact = re.fullmatch(r"=\s*([0-9][0-9A-Za-z.+-]*)", spec.split(",")[0].strip())
        if exact:
            out.append(_mk(name, exact.group(1), "cargo", f"pkg:cargo/{name}@{exact.group(1)}"))
        else:
            out.append(_mk(name, "", "cargo", f"pkg:cargo/{name}", expr=spec, reason="no exact version is pinned"))
    for name, why in _cargo_unversioned(text):
        out.append(_mk(name, "", "cargo", f"pkg:cargo/{name}", reason=why))
    return out


def parse_gradle_build(text: str, path: str = "") -> List[Any]:
    """Parse the direct Maven coordinates declared in Groovy/Kotlin Gradle files.

    A dynamic version, a property reference or no version at all is not a version: such a row carries none, with what
    was written. A ``gradle.lockfile`` remains the authoritative source for the resolved graph.
    """
    out = []
    for dep in raw_manifests.parse_gradle_build(text):
        group = str(dep.get("group") or "").strip()
        artifact = str(dep.get("name") or "").strip()
        if group and artifact:
            out.append(_maven_row(group, artifact, str(dep.get("version") or "").strip()))
    return out


def _maven_row(group: str, artifact: str, version: str, reason: str = "") -> DetectedPackage:
    name, purl = f"{group}:{artifact}", f"pkg:maven/{group}/{artifact}"
    version = version[:-2] if version.endswith("!!") else version                  # Gradle's "strictly" shorthand
    if not version:
        return _mk(name, "", "maven", purl, reason=reason or "no version is written here: a BOM, a plugin or a platform sets it")
    if any(token in version for token in ("$", "{", "}", "+", "[", "]", "(", ")", ",")) or version.startswith("latest."):
        return _mk(name, "", "maven", purl, expr=version, reason="a dynamic version or a property: the build decides it")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{1,100}", version):
        return _mk(name, "", "maven", purl, expr=version, reason="what is written is not a version number")
    return _mk(name, version, "maven", f"{purl}@{version}")


def parse_version_catalog(text: str, path: str = "") -> List[Any]:
    """A Gradle version catalog (``gradle/libs.versions.toml``): every ``[libraries]`` entry is a declared dependency."""
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    libraries = data.get("libraries") if isinstance(data.get("libraries"), dict) else {}
    out: List[Any] = []
    for entry in libraries.values():
        spec = None
        if isinstance(entry, str):
            group, artifact, spec = (entry.split(":") + ["", ""])[:3]
        elif isinstance(entry, dict):
            if entry.get("module"):
                group, _, artifact = str(entry["module"]).partition(":")
            else:
                group, artifact = str(entry.get("group") or ""), str(entry.get("name") or "")
            spec = entry.get("version")
            if isinstance(spec, dict) and spec.get("ref"):
                spec = versions.get(str(spec["ref"]), "$" + str(spec["ref"]))
        else:
            continue
        if isinstance(spec, dict):              # a rich version: "strictly"/"require" name one; "prefer" alone does not
            spec = spec.get("strictly") or spec.get("require") or ""
        if group and artifact:
            out.append(_maven_row(group, artifact, str(spec or "").strip()))
    return out


# ── Ruby: Gemfile.lock (custom text; GEM/specs section) ───────────────────────
# a spec line is indented exactly 4 spaces: `    name (version)`; deeper (6-space)
# lines are dependency CONSTRAINTS (no exact version) and are skipped.
_GEM_SPEC_RE = re.compile(r"^    ([A-Za-z0-9_.\-]+) \(([0-9][^)]*)\)\s*$")


def parse_gemfile_lock(text: str, path: str = "") -> List[Any]:
    out, in_specs = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "specs:":
            in_specs = True
            continue
        if in_specs and stripped and not line.startswith(" "):
            in_specs = False        # left the GEM block
        if in_specs:
            m = _GEM_SPEC_RE.match(line)
            if m:
                name, ver = m.group(1), m.group(2).strip()
                out.append(_mk(name, ver, "rubygems", f"pkg:gem/{name}@{ver}"))
    return out


# ── PHP: composer.lock (JSON) ─────────────────────────────────────────────────
def parse_composer_lock(text: str, path: str = "") -> List[Any]:
    try:
        data = json.loads(text)
    except Exception:
        return []
    out = []
    for key, rel in (("packages", "direct"), ("packages-dev", "transitive")):
        for pkg in data.get(key, []) or []:
            name, ver = pkg.get("name"), pkg.get("version")
            if not name or not ver:
                continue
            ver = ver[1:] if re.match(r"^v\d", ver) else ver   # strip a leading 'v'
            out.append(_mk(name, ver, "composer", f"pkg:composer/{name}@{ver}", rel))
    return out


# ── Python: Pipfile.lock (JSON) ───────────────────────────────────────────────
# ── lock files and project files read with the licence inventory's own readers ──
# what a lock file can install ("1.2.3", "1.0.0+cu118", "2!1.0rc1"); anything else is not a version
_LOCKED_VERSION_RE = re.compile(r"v?[0-9][0-9A-Za-z.+!_~-]{0,99}")


def _locked_version(entry) -> tuple:
    raw = str(entry.get("version") or "")
    return (raw, "") if _LOCKED_VERSION_RE.fullmatch(raw) else ("", raw)


def _from_licence(entries, ecosystem: str, name_of=None, version_of=None, reason: str = "") -> List[Any]:
    """Licence-inventory rows as scanner rows, once per (name, version)."""
    out: List[Any] = []
    seen: set = set()
    for e in entries:
        name = name_of(e) if name_of else str(e.get("name") or "")
        version, expr = (version_of or _locked_version)(e)
        if not name or (name, version, expr) in seen:
            continue
        seen.add((name, version, expr))
        direct = e.get("direct")
        out.append(_mk(name, version, ecosystem, f"pkg:{ecosystem}/{name}" + (f"@{version}" if version else ""),
                       relationship="direct" if direct else "transitive" if direct is False else "unknown",
                       expr=expr, reason="" if version else reason or "no exact version is pinned"))
    return out


def parse_uv_lock(text: str, path: str = "") -> List[Any]:
    """uv.lock: the whole resolved tree (the project itself is not listed)."""
    return _from_licence(licence_readers.parse_uv_lock(text, path), "pypi", name_of=lambda e: str(e.get("name") or "").lower())


def parse_pdm_lock(text: str, path: str = "") -> List[Any]:
    """pdm.lock: every ``[[package]]`` with a version (a local path package is the project's own code)."""
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    entries = [{"name": str(p.get("name") or "").lower(), "version": str(p.get("version") or "")}
               for p in data.get("package") or [] if isinstance(p, dict) and "path" not in p]
    return _from_licence([e for e in entries if e["version"]], "pypi")


def parse_podfile_lock(text: str, path: str = "") -> List[Any]:
    """Podfile.lock: the resolved CocoaPods graph."""
    return _from_licence(licence_readers.parse_podfile_lock(text, path), "cocoapods")


def _repository_name(entry) -> str:
    """A Swift package is named by where it lives ("github.com/apple/swift-nio"), which is how advisories file it.
    User names, passwords and tokens in the URL are never part of it."""
    location = str(entry.get("homepage") or "").strip()
    if "://" in location:
        try:
            parts = urllib.parse.urlsplit(location)
            location = (parts.hostname or "") + parts.path
        except ValueError:
            location = ""
    else:
        location = location.split("@", 1)[-1].replace(":", "/", 1)
    location = location.strip("/")
    location = location[:-4] if location.lower().endswith(".git") else location
    return location if "/" in location else str(entry.get("name") or "")


def parse_package_resolved(text: str, path: str = "") -> List[Any]:
    """Package.resolved (Swift Package Manager)."""
    return _from_licence(licence_readers.parse_package_resolved(text, path), "swift", name_of=_repository_name,
                         reason="pinned to a commit or a branch: there is no version to look up")


def parse_conan_lock(text: str, path: str = "") -> List[Any]:
    """conan.lock, Conan 2 (``requires`` lists) and Conan 1 (``graph_lock``): "name/version[@user/channel][#rev]"."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    refs = [r for key in ("requires", "build_requires", "python_requires", "config_requires")
            for r in (data[key] if isinstance(data.get(key), list) else []) if isinstance(r, str)]
    graph = data.get("graph_lock")
    nodes = graph.get("nodes") if isinstance(graph, dict) else None
    for node in nodes.values() if isinstance(nodes, dict) else ():
        if isinstance(node, dict) and not node.get("path"):                  # the node with a path is the project itself
            refs.append(str(node.get("ref") or node.get("pref") or ""))
    entries = []
    for ref in refs:
        name, sep, rest = ref.partition("/")
        version = re.split(r"[@#%]", rest if rest.startswith("[") else rest.partition(":")[0], maxsplit=1)[0]
        if sep and name and version:
            entries.append({"name": name, "version": version})
    return _from_licence(entries, "conan", version_of=_conan_version)


def _conan_version(entry) -> tuple:
    """(version, "") for a released number; a range or a label ("system") is not one."""
    raw = str(entry.get("version") or "")
    return (raw, "") if re.fullmatch(r"(?:cci\.)?[0-9][0-9A-Za-z.+_-]*", raw) else ("", raw)


_NUGET_EXACT_RE = re.compile(r"^\[?\s*([0-9][0-9A-Za-z.+-]*)\s*\]?$")


def _nuget_version(entry) -> tuple:
    """(version, "") for one exact NuGet version ("1.2.3" or "[1.2.3]"), else ("", what was written)."""
    raw = str(entry.get("version") or "").strip()
    exact = _NUGET_EXACT_RE.match(raw)
    return (exact.group(1), "") if exact and raw.startswith("[") == raw.endswith("]") else ("", raw)


_CENTRAL = "the version is set elsewhere (central package management or a props file)"


def parse_csproj(text: str, path: str = "") -> List[Any]:
    """*.csproj / *.fsproj / *.vbproj ``PackageReference``."""
    return _from_licence(licence_readers.parse_csproj(text, path), "nuget", version_of=_nuget_version, reason=_CENTRAL)


def parse_directory_packages_props(text: str, path: str = "") -> List[Any]:
    """Directory.Packages.props: the central version of every package of the projects below it."""
    return _from_licence(licence_readers.parse_directory_packages_props(text, path), "nuget", version_of=_nuget_version)


def parse_packages_config(text: str, path: str = "") -> List[Any]:
    """packages.config (.NET Framework): exact versions."""
    return _from_licence(licence_readers.parse_packages_config(text, path), "nuget", version_of=_nuget_version)


def parse_pipfile_lock(text: str, path: str = "") -> List[Any]:
    try:
        data = json.loads(text)
    except Exception:
        return []
    out = []
    for key, rel in (("default", "direct"), ("develop", "transitive")):
        for name, spec in (data.get(key, {}) or {}).items():
            ver = (spec or {}).get("version", "") if isinstance(spec, dict) else ""
            ver = ver.lstrip("=") if ver else ""
            low = name.lower()
            if name and ver:
                out.append(_mk(low, ver, "pypi", f"pkg:pypi/{low}@{ver}", rel))
            elif name and isinstance(spec, dict) and any(k in spec for k in ("git", "file", "hg", "svn")):
                out.append(_mk(low, "", "pypi", f"pkg:pypi/{low}", rel, reason="taken from a repository or an archive: there is no version to look up"))
    return out


# ── Maven: pom.xml (the pom model resolves property / inherited / managed versions) ──────────────────
def parse_pom_xml_full(text: str, path: str = "", ctx: Any = None) -> Any:
    """The full resolution of one pom.xml: resolved AND unresolved dependencies with the reason (a ``PomResult``).

    ``ctx`` is a ``maven_pom.PomContext`` (fetcher + cache shared across the poms of one scan); without one nothing
    outside the scanned tree is read."""
    from bts_sbom._internal import maven_pom
    return maven_pom.resolve_pom(text, path, ctx=ctx)


def pom_result_packages(res: Any) -> List[Any]:
    """The RESOLVED dependencies of a ``PomResult`` as DetectedPackage rows (an unresolved one has no version to report)."""
    out = []
    for d in res.deps:
        if not d.resolved:
            continue
        pkg = _mk(d.name, d.version, "maven", f"pkg:maven/{d.group}/{d.artifact}@{d.version}")
        if d.evidence:
            pkg.evidence = "; ".join(d.evidence)
        out.append(pkg)
    return out


def parse_pom_xml(text: str, path: str = "") -> List[Any]:
    """Direct dependencies of a pom.xml whose version is KNOWN: a literal, a ``${property}`` (own properties and the parent
    chain readable from the scanned tree) or a version taken from dependencyManagement / an imported BOM.

    HONESTY: a dependency whose version still cannot be resolved is not returned here (never guessed); the scanner and the
    OSS dependency report call ``parse_pom_xml_full`` and show those as coverage gaps instead of dropping them silently."""
    return pom_result_packages(parse_pom_xml_full(text, path))


# ── JavaScript: yarn.lock (custom text) ───────────────────────────────────────
_YARN_VER_RE = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')


def parse_yarn_lock(text: str, path: str = "") -> List[Any]:
    """Each block starts with an unindented `spec, spec:` header (name@range) and
    carries an indented `version "x"` line. The package name is the one the first
    spec installs (an alias names another package; a workspace names none)."""
    out, current = [], None
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.lstrip().startswith("#") \
                and line.rstrip().endswith(":"):
            header = line.rstrip()[:-1]
            current = yarn_name(header.split(",")[0].strip().strip('"'))
        elif current:
            m = _YARN_VER_RE.match(line)
            if m:
                out.append(_mk(current, m.group(1), "npm", f"pkg:npm/{current}@{m.group(1)}"))
                current = None
    return out


# ── JavaScript: pnpm-lock.yaml (lockfileVersion 5, 6 and 9) ───────────────────
def parse_pnpm_lock(text: str, path: str = "") -> List[Any]:
    """Every registry package of the lockfile, under the name it installs."""
    from bts_sbom._internal.oss_manifests_extra import parse_pnpm_lock as entries
    return [_mk(e["name"], e["version"], "npm", f"pkg:npm/{e['name']}@{e['version']}",
                "direct" if e["direct"] else "transitive")
            for e in entries(text, path)]


# ── JavaScript: bun.lock (Bun's text lockfile) ────────────────────────────────
def parse_bun_lock(text: str, path: str = "") -> List[Any]:
    """Every registry package of the lockfile; a corrupt file raises (the scanner reports a parse failure)."""
    from bts_sbom._internal.oss_manifests_extra import parse_bun_lock as entries
    return [_mk(e["name"], e["version"], "npm", "pkg:npm/%s" % e["name"] + ("@" + e["version"] if e["version"] else ""),
                "direct" if e["direct"] else "transitive")
            for e in entries(text, path)]


# ── .NET: packages.lock.json (NuGet) ──────────────────────────────────────────
def parse_nuget_lock(text: str, path: str = "") -> List[Any]:
    try:
        data = json.loads(text)
    except Exception:
        return []
    out, seen = [], set()
    for _fw, deps in (data.get("dependencies", {}) or {}).items():
        if not isinstance(deps, dict):
            continue
        for name, info in deps.items():
            ver = (info or {}).get("resolved") if isinstance(info, dict) else None
            if not name or not ver or (name, ver) in seen:
                continue
            seen.add((name, ver))
            rel = "direct" if (info.get("type") == "Direct") else "transitive"
            out.append(_mk(name, ver, "nuget", f"pkg:nuget/{name}@{ver}", rel))
    return out


# ── Go: go.sum (full transitive set, exact versions) ──────────────────────────
def parse_go_sum(text: str, path: str = "") -> List[Any]:
    out, seen = [], set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[1].startswith("v"):
            continue
        name = parts[0]
        ver = parts[1].split("/go.mod")[0]
        if (name, ver) in seen:
            continue
        seen.add((name, ver))
        out.append(_mk(name, ver, "go", f"pkg:golang/{name}@{ver}"))
    return out


# ── Gradle: gradle.lockfile (group:artifact:version=...) ──────────────────────
def parse_gradle_lock(text: str, path: str = "") -> List[Any]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        coord = line.split("=", 1)[0]
        parts = coord.split(":")
        if len(parts) == 3:
            g, a, v = parts
            out.append(_mk(f"{g}:{a}", v, "maven", f"pkg:maven/{g}/{a}@{v}"))
    return out


# ── Dart/Flutter: pubspec.lock (Pub, YAML) ────────────────────────────────────
# (vendored note: pubspec.lock is YAML; the platform parsed it through the
#  third-party pyyaml library, which bts-sbom does NOT vendor in order to stay
#  stdlib-only. This parser therefore yields [] here — an honest empty result,
#  the same answer the platform gave whenever pyyaml was absent.)
def parse_pubspec_lock(text: str, path: str = "") -> List[Any]:
    return []


# ── Elixir: mix.lock (Hex) ────────────────────────────────────────────────────
_MIX_RE = re.compile(r'"[^"]+"\s*:\s*\{\s*:hex\s*,\s*:(\w+)\s*,\s*"([^"]+)"')


def parse_mix_lock(text: str, path: str = "") -> List[Any]:
    out = []
    for m in _MIX_RE.finditer(text):
        name, ver = m.group(1), m.group(2)
        out.append(_mk(name, ver, "hex", f"pkg:hex/{name}@{ver}"))
    return out


# ── Python: pyproject.toml — [tool.poetry] section ───────────────────────────
# a bare version or "==version" is one version in Poetry; "^", "~", ">=", "*" and friends are ranges
_POETRY_EXACT_RE = re.compile(r"^(?:===?\s*)?v?([0-9][0-9A-Za-z.+!_-]*)$")


def _poetry_spec(spec) -> List[tuple]:
    """(version or "", what was written, why no version) for each constraint of one Poetry dependency."""
    if isinstance(spec, list):                                   # one constraint per environment marker
        return [hit for item in spec for hit in _poetry_spec(item)]
    if isinstance(spec, dict):
        if not spec.get("version"):
            where = "git" if "git" in spec else "a URL" if "url" in spec else "a local path" if "path" in spec else "a file"
            return [("", "", "taken from %s: there is no version to look up" % where)]
        spec = spec.get("version")
    raw = str(spec or "").strip()
    exact = _POETRY_EXACT_RE.match(raw)
    if exact and not any(seg in ("x", "X") for seg in exact.group(1).split(".")):
        return [(exact.group(1), raw, "")]
    return [("", raw, "no exact version is pinned")]


def _mk_pypi(name, version, relationship, expr="", reason=""):
    low = name.lower()
    pkg = DetectedPackage(
        name=low, version=version, ecosystem="pypi",
        purl=f"pkg:pypi/{low}" + (f"@{version}" if version else ""),
        source="manifest:pypi",
        provenance=["manifest:pypi"],
        relationship=relationship,
        depth=0,
        confidence="high",
        version_expr=expr or None,
        version_reason=reason or None,
    )
    return pkg


def parse_pyproject_toml(text: str, path: str = "") -> List[Any]:
    """Parse dependency declarations from pyproject.toml.

    Two backends are supported:

    **Poetry** (``[tool.poetry.*]``):
    - ``[tool.poetry.dependencies]``                  → direct
    - ``[tool.poetry.dev-dependencies]``              → transitive  (Poetry < 1.2)
    - ``[tool.poetry.group.<g>.dependencies]``        → direct if group=="main", else transitive
                                                        (Poetry 1.2+ groups)

    **PEP 621** (``[project.dependencies]``): used by hatch, flit, uv, setuptools
    and any build-backend that follows PEP 621.  An entry that pins one version
    carries it; a range carries none (no floor version is safe to infer for PEP 508
    strings without a resolver).

    Every declared dependency is a row; one without a single version says why.
    The ``python`` pseudo-dependency is always skipped.
    """
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []

    out: List[Any] = []
    seen: set = set()   # (name_lower, version) already added

    def _put(name: str, ver: str, relationship: str, expr: str, reason: str) -> None:
        key = (name.lower(), ver)
        if key in seen:
            return
        seen.add(key)
        out.append(_mk_pypi(name, ver, relationship, expr, reason))

    def _add(name: str, spec, relationship: str) -> None:
        if name.lower() == "python":
            return
        for ver, expr, reason in _poetry_spec(spec):
            _put(name, ver, relationship, expr, reason)

    # --- Poetry backend ---
    poetry = (data.get("tool") or {}).get("poetry") or {}
    if poetry:
        # Direct dependencies ([tool.poetry.dependencies])
        for name, spec in (poetry.get("dependencies") or {}).items():
            _add(name, spec, "direct")

        # Dev dependencies — legacy flat section ([tool.poetry.dev-dependencies])
        for name, spec in (poetry.get("dev-dependencies") or {}).items():
            _add(name, spec, "transitive")

        # Groups — Poetry 1.2+ ([tool.poetry.group.<group>.dependencies])
        for group_name, group_data in (poetry.get("group") or {}).items():
            if not isinstance(group_data, dict):
                continue
            rel = "direct" if group_name == "main" else "transitive"
            for name, spec in (group_data.get("dependencies") or {}).items():
                _add(name, spec, rel)

    # --- PEP 621 ([project.dependencies], optional ones), PEP 735 groups and the PDM / uv development lists ---
    # PEP 508 dependency strings: "requests==2.28.0", "flask[async]>=2.0,<3.0", etc.
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    lists = [project.get("dependencies"), ((tool.get("uv") or {}) if isinstance(tool.get("uv"), dict) else {}).get("dev-dependencies")]
    pdm = tool.get("pdm") if isinstance(tool.get("pdm"), dict) else {}
    for groups in (project.get("optional-dependencies"), data.get("dependency-groups"), pdm.get("dev-dependencies")):
        lists.extend(groups.values() if isinstance(groups, dict) else ())
    from bts_sbom._internal.manifests.pip import parse_requirement
    own = re.sub(r"[-_.]+", "-", str(project.get("name") or "").lower())
    for dep_str in (d for deps in lists if isinstance(deps, list) for d in deps):
        hit = parse_requirement(dep_str) if isinstance(dep_str, str) else None   # {include-group = ...} is no requirement
        if hit and re.sub(r"[-_.]+", "-", hit[0].lower()) != own:            # "name[test]" is the project itself
            _put(hit[0], hit[1], "direct", hit[2], hit[3])

    return out

# ── C/C++: conanfile.txt / conanfile.py / vcpkg.json (manifests only) ────────
# Automotive C/C++ package managers. Only an EXACT pin is a version (a floor
# version is not an installed version and would produce false CVE coordinates);
# a ranged requirement is a row without one. Lockfiles (conan.lock) carry the
# resolved graph and are parsed separately.
# name/version[@user/channel][#revision]; a range is written in brackets and may hold spaces
_CONAN_REF_RE = re.compile(r"([A-Za-z0-9_+.-]+)/(\[[^\]]*\]|[^\s@#]+)")
_CONAN_LITERAL_RE = re.compile(r"([A-Za-z0-9_+.-]+)/(\[[^\]]*\]|[^\s@#]+)(?:@[^\s#]*)?(?:#\S*)?")
_CONAN_SECTIONS = ("[requires", "[tool_requires", "[build_requires", "[test_requires")


def _conan_requirement(name: str, version: str, any_label: bool) -> Any:
    """One reference as a row: a released number ("1.2.13", "cci.20230101") is a version, a range or "system" is not.
    None when what follows the "/" is neither and need not be a version at all (a path in a recipe)."""
    if re.fullmatch(r"(?:cci\.)?[0-9][0-9A-Za-z.+_-]*", version):
        return _mk(name, version, "conan", f"pkg:conan/{name}@{version}")
    if any_label or version.startswith("[") or version == "system":
        return _mk(name, "", "conan", f"pkg:conan/{name}", expr=version, reason="no exact version is pinned")
    return None


def parse_conanfile_txt(text: str, path: str = "") -> List[Any]:
    """conanfile.txt: every line of [requires], [tool_requires] and [test_requires] is one requirement."""
    out = []
    in_requires = False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("["):
            in_requires = s.lower().startswith(_CONAN_SECTIONS)
            continue
        if not in_requires:
            continue
        m = _CONAN_REF_RE.match(s)
        if m:
            out.append(_conan_requirement(m.group(1), m.group(2), any_label=True))
    return out


def _python_literals(text: str) -> List[str]:
    """The string literals of a recipe, so that a comment or a docstring declares nothing.  A file the tokenizer refuses
    is read line by line instead, comment lines left out."""
    try:
        tokens = [t.string for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type == tokenize.STRING]
    except (tokenize.TokenError, SyntaxError, ValueError):
        return [m.group(1) for line in text.splitlines() if not line.lstrip().startswith("#")
                for m in re.finditer(r"""["']([^"'\n]{1,300})["']""", line)]
    out = []
    for token in tokens:
        body = token.lstrip("rRbBuUfF")
        quote = 3 if body[:3] in ('"""', "'''") else 1
        out.append(body[quote:-quote])
    return out


def parse_conanfile_py(text: str, path: str = "") -> List[Any]:
    """conanfile.py: every string that is one reference ("name/version@...", a range or "system")."""
    out = []
    seen = set()
    for literal in _python_literals(text):
        ref = literal.strip()
        m = _CONAN_LITERAL_RE.fullmatch(ref) if len(ref) <= 300 else None
        if m and ref not in seen:
            seen.add(ref)
            row = _conan_requirement(m.group(1), m.group(2), any_label=False)
            if row:
                out.append(row)
    return out


def parse_vcpkg_json(text: str, path: str = "") -> List[Any]:
    """vcpkg.json manifest: "dependencies": ["name" | {"name":, "version>=":}], pinned by "overrides".

    An override (or an exact ``version-string`` / bare string in the object form) is a version; a ``version>=`` minimum is
    a range and a plain name has none: those rows carry no version (no lockfile = no resolved graph)."""
    try:
        import json as _json
        data = _json.loads(text)
    except Exception:
        return []
    out = []
    deps = data.get("dependencies") or []
    pinned = {str(o.get("name")): str(o.get("version") or o.get("version-string") or o.get("version-semver") or "")
              for o in data.get("overrides") or [] if isinstance(o, dict)}

    def _row(name, ver, expr=""):
        ver = str(ver or "").split("#", 1)[0]                 # "1.2.11#13": the port revision is not part of the version
        if ver and re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", ver):
            out.append(_mk(name, str(ver), "vcpkg", f"pkg:vcpkg/{name}@{ver}"))
        else:
            out.append(_mk(name, "", "vcpkg", f"pkg:vcpkg/{name}", expr=expr or str(ver or ""), reason="no exact version is pinned"))

    if isinstance(deps, list):
        for d in deps:
            if isinstance(d, str):
                _row(d, pinned.get(d, ""))
            elif isinstance(d, dict) and d.get("name"):
                floor = d.get("version>=")
                _row(str(d["name"]), pinned.get(str(d["name"]), ""), ">=%s" % floor if floor else "")
        return out
    if isinstance(deps, dict):
        for name, spec in deps.items():
            if isinstance(spec, str) and spec:
                _row(name, spec)
            elif isinstance(spec, dict):
                floor = spec.get("version>=")
                _row(name, spec.get("version-string") or spec.get("version"), ">=%s" % floor if floor else "")
    return out
