# vendored from common/manifests/npm.py (Apache-2.0 release) -- imports rewritten to bts_sbom._internal.
"""npm package-lock.json parser (lockfileVersion 2/3) — exact versions + tree."""
import json
import re
from typing import List, Any

from bts_sbom._internal.models import DetectedPackage
from bts_sbom._internal.npm_names import is_project_folder, npm_identity


def _mk(name, version, relationship, depth, parents, expr="", reason=""):
    return DetectedPackage(
        name=name, version=version, ecosystem="npm",
        purl=f"pkg:npm/{name}" + (f"@{version}" if version else ""), source="manifest:npm",
        provenance=["manifest:npm"], relationship=relationship, depth=depth,
        dependency_parents=parents, confidence="high", version_expr=expr or None, version_reason=reason or None,
    )


def parse(text: str, path: str = "") -> List[Any]:
    """Parse a package-lock.json (v2/v3). Direct = a dependency of the root package;
    transitive = nested under node_modules. Depth = node_modules nesting level."""
    try:
        data = json.loads(text)
    except Exception:
        return []

    out: List[Any] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        root = packages.get("", {}) or {}
        direct_names = set(root.get("dependencies", {}) or {}) \
            | set(root.get("devDependencies", {}) or {}) \
            | set(root.get("optionalDependencies", {}) or {})
        for pkg_path, meta in packages.items():
            if pkg_path == "" or not isinstance(meta, dict):
                continue
            # v3 lockfiles include workspace symlinks with "link": true.
            # These are local path aliases, not real npm packages; skip them.
            if meta.get("link") or is_project_folder(pkg_path):
                continue
            # "node_modules/a/node_modules/b" → folder b, depth 2
            segs = [s for s in pkg_path.split("node_modules/") if s]
            folder = segs[-1].strip("/") if segs else pkg_path
            name, version = npm_identity(folder, meta)
            if not version:
                continue
            depth = pkg_path.count("node_modules/")
            relationship = "direct" if (depth == 1 and folder in direct_names) else "transitive"
            out.append(_mk(name, version, relationship, max(0, depth - 1), []))
        return out

    # lockfileVersion 1 fallback: nested "dependencies" tree.
    def walk(deps, depth, parents):
        for folder, meta in (deps or {}).items():
            name, ver = npm_identity(folder, meta)
            if ver:
                rel = "direct" if depth == 0 else "transitive"
                out.append(_mk(name, ver, rel, depth, parents))
            walk(meta.get("dependencies", {}), depth + 1, [name])
    walk(data.get("dependencies", {}), 0, [])
    return out


_EXACT_RE = re.compile(r"^=?\s*v?([0-9]+(?:\.[0-9A-Za-z-]+){1,3}(?:\+[0-9A-Za-z.-]+)?)$")


def _declared(name: str, spec: str):
    """(name installed, version or "", what was written, why no version) for one package.json entry; None: the project's
    own workspace package."""
    spec = spec.strip()
    if spec.startswith("npm:"):                                       # an alias installs another package
        target = spec[4:]
        at = target.rfind("@")
        name, spec = (target[:at], target[at + 1:]) if at > 0 else (target, "")
    if spec.startswith("workspace:"):
        return None
    if spec.startswith(("file:", "link:", "portal:")):
        return (name, "", "", "installed from a local path: there is no version to look up")
    if "://" in spec or spec.startswith(("git@", "github:", "gitlab:", "bitbucket:")) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", spec):
        return (name, "", "", "installed from a URL or a repository: there is no version to look up")
    exact = _EXACT_RE.match(spec)
    if exact and not any(seg in ("x", "X") for seg in exact.group(1).split(".")):
        return (name, exact.group(1), spec, "")
    return (name, "", spec, "no exact version is pinned")


def parse_manifest(text: str, path: str = "") -> List[Any]:
    """Parse the direct dependencies of ``package.json``.

    npm semver ranges cannot identify the installed version, so only a literal
    version (or an explicit ``=version``) is taken; returning an invented floor version
    would create false-negative vulnerability results. A range, a URL or a path is a row
    without a version: the scanner drops it when a lock file names the installed one,
    and reports it as not checked otherwise.
    """
    try:
        data = json.loads(text)
    except Exception:
        return []

    out: List[Any] = []
    seen = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies",
                    "peerDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            hit = _declared(name, str(spec)) if name else None
            if not hit:
                continue
            installed, version, expr, reason = hit
            key = (installed, version)
            if key not in seen:
                seen.add(key)
                out.append(_mk(installed, version, "direct", 0, [], expr if not version else "", reason))
    return out
