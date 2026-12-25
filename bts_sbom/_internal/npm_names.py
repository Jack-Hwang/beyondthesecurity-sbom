"""The package a JavaScript lockfile entry installs, which is not always the name it is filed under.

``"string-width-cjs": "npm:string-width@^4"`` installs ``string-width``.  Naming the entry after the alias hides the
real package's advisories - and lets a typosquat filed under a well-known name pass as that package.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Tuple

#: what follows "npm:" when it is only a range ("lodash@npm:^4.17.21" in a yarn berry lockfile), not a package name
_RANGE = re.compile(r"^(?:[\^~<>=*]|v?\d+(?:\.|$| )|x$|latest$)")


def npm_identity(folder: str, meta: Dict[str, Any]) -> Tuple[str, str]:
    """(name, version) of a package-lock.json entry filed under ``folder``: v2/v3 record an alias in ``name``,
    v1 writes it into ``version`` as ``npm:<name>@<version>``."""
    version = str(meta.get("version") or "")
    if version.startswith("npm:"):
        at = version.rfind("@")
        if at > 4:
            return version[4:at], version[at + 1:]
    return str(meta.get("name") or folder), version


def is_project_folder(pkg_path: str) -> bool:
    """A v2/v3 entry outside node_modules is a folder of the project itself (a workspace, a ``file:`` dependency),
    not a package from a registry."""
    return "node_modules/" not in pkg_path


def yarn_name(descriptor: str) -> str:
    """The package a yarn.lock descriptor installs; "" for a folder of the project itself (a workspace, ``link:``,
    ``portal:``, a ``file:`` directory) and for lines that describe no package (``__metadata``)."""
    at = descriptor.find("@", 1)                       # a scope's own leading "@" is not the separator
    if at < 0:
        return ""
    name, rest = descriptor[:at], descriptor[at + 1:]
    if rest.startswith(("workspace:", "link:", "portal:")):
        return ""
    if rest.startswith("file:") and not rest.split("::")[0].split("#")[0].endswith((".tgz", ".tar.gz")):
        return ""
    if rest.startswith("npm:"):                        # an alias names the real package; berry's "name@npm:^1" does not
        target = rest[4:]
        cut = target.find("@", 1)
        if cut > 0:
            return target[:cut]
        if target and not _RANGE.match(target):
            return target
    return name
