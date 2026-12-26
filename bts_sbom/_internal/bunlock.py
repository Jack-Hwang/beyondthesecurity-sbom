"""bun.lock - Bun's text lockfile (JSON with comments and trailing commas).  AC: BSA-AC-1476.

``packages`` maps an install path ("express", "express/debug", "@scope/a/b") to a tuple whose first item is
"name@version" (an alias already names the real package), followed by the registry, an info table with the
dependency names and, for a registry package, a subresource-integrity hash.  ``workspaces`` holds the declared
dependency names of the project and of each workspace.  The binary ``bun.lockb`` is not read here.

``lockfileVersion`` 0 (Bun 1.1.39), 1 (1.2), 2 (1.4) and 3 (1.4, nested ``overrides``) share this layout; any other
value is a format this reader has not seen.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_EDGES = ("dependencies", "optionalDependencies", "peerDependencies")
_LOCAL = ("workspace:", "file:", "link:", "root:")
_INTEGRITY = ("sha1-", "sha256-", "sha384-", "sha512-")
_VERSIONS = (0, 1, 2, 3)


def strip_jsonc(text: str) -> str:
    """``text`` without ``//`` and ``/* */`` comments and without trailing commas; strings are left exactly as written."""
    out: List[str] = []
    i, n, comma = 0, len(text), -1                       # comma: index in ``out`` of a comma that may be a trailing one
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise ValueError("unterminated string")
            out.append(text[i:j + 1])
            i, comma = j + 1, -1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ValueError("unterminated comment")
            i = j + 2
            continue
        if ch in "}]" and comma >= 0:
            out[comma] = ""
        if ch == ",":
            comma = len(out)
        elif ch not in " \t\r\n":
            comma = -1
        out.append(ch)
        i += 1
    return "".join(out)


def _split_spec(spec: str) -> Tuple[str, str]:
    at = spec.find("@", 1)                               # a scope's own leading "@" is not the separator
    if at < 0:
        raise ValueError("package entry without a version: %r" % spec[:60])
    name, version = spec[:at], spec[at + 1:]
    if version.startswith("npm:"):                       # an alias written out: name the package that is installed
        return _split_spec(version[4:])
    return name, version


def _key_parts(key: str) -> List[str]:
    """``"a/@s/b/c"`` -> ``["a", "@s/b", "c"]``: a key is the install path."""
    raw, parts, i = key.split("/"), [], 0
    while i < len(raw):
        step = 2 if raw[i].startswith("@") and i + 1 < len(raw) else 1
        parts.append("/".join(raw[i:i + step]))
        i += step
    return parts


def _resolve(packages: Dict[str, Any], key: str, name: str) -> Optional[str]:
    """Node resolution over install-path keys: ``<key>/<name>``, then one level up at a time."""
    parts = _key_parts(key) if key else []
    while True:
        candidate = "/".join(parts + [name])
        if candidate in packages:
            return candidate
        if not parts:
            return None
        parts.pop()


def read(text: str) -> Dict[str, Any]:
    """``{"entries": {key: {name, version, local, integrity, download, children}}, "roots": [key]}``.  Raises
    ValueError for anything that is not a bun lockfile this reader understands: a format drift must be a parse
    failure, never a shorter list that reads as complete."""
    data = json.loads(strip_jsonc(text.lstrip("﻿")))
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        raise ValueError("not a bun lockfile: lockfileVersion and packages are required")
    version = data.get("lockfileVersion")
    if type(version) is not int or version not in _VERSIONS:       # ``true`` is an int to Python, not a version
        raise ValueError("bun lockfile version %r is not one of %s" % (version, ", ".join(map(str, _VERSIONS))))
    packages: Dict[str, Any] = data["packages"]
    if packages and not (isinstance(data.get("workspaces"), dict) and data["workspaces"]):
        raise ValueError("bun lockfile without a workspaces table: direct dependencies cannot be told apart")
    entries: Dict[str, Dict[str, Any]] = {}
    infos: Dict[str, Dict[str, Any]] = {}
    for key, value in packages.items():
        if not isinstance(value, list) or not value or not isinstance(value[0], str):
            raise ValueError("unexpected package entry %r" % key[:60])
        name, version = _split_spec(value[0])
        local = version.startswith(_LOCAL)
        registry = bool(re.match(r"v?\d", version))        # git, GitHub and tarball sources carry no registry version
        strings = [x for x in value[1:] if isinstance(x, str)]
        entries[key] = {"name": name, "version": version if registry else "", "local": local,
                        "integrity": next((s for s in strings if s.startswith(_INTEGRITY)), None),
                        "download": next((s for s in strings if s.startswith(("https://", "http://"))), None),
                        "children": []}
        infos[key] = next((x for x in value[1:] if isinstance(x, dict)), {})
    for key, info in infos.items():
        for section in _EDGES:
            for dependency in info.get(section) or {}:
                target = _resolve(packages, key, str(dependency))
                if target and target != key and target not in entries[key]["children"]:
                    entries[key]["children"].append(target)
    roots: List[str] = []
    for path, workspace in (data.get("workspaces") or {}).items():
        if not isinstance(workspace, dict):
            continue
        context = str(workspace.get("name") or "") if path else ""
        for section in _SECTIONS:
            for dependency in workspace.get(section) or {}:
                target = _resolve(packages, context, str(dependency))
                if target and not entries[target]["local"] and target not in roots:
                    roots.append(target)
    return {"entries": entries, "roots": roots}


__all__ = ["read", "strip_jsonc"]
