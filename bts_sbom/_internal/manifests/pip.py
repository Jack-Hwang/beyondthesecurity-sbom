# vendored from common/manifests/pip.py (Apache-2.0 release) -- imports rewritten to bts_sbom._internal.
"""Python dependency parsers: requirements.txt (direct) + poetry.lock (full tree)."""
import re
import urllib.parse
from typing import List, Any, Optional, Tuple

from bts_sbom._internal.models import DetectedPackage

try:
    import tomllib          # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

# PEP 508: name, optional [extras], then what restricts the version (or "@ url")
_NAME_RE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")
_CLAUSE_RE = re.compile(r"^(===|==|~=|!=|<=|>=|<|>)\s*([^\s,]+)$")
_EXACT_VALUE_RE = re.compile(r"^[A-Za-z0-9._!+-]+$")           # a wildcard ("2.*") is not one version
_ARCHIVE_RE = re.compile(r"\.(?:whl|tar\.gz|tar\.bz2|tgz|zip)$", re.IGNORECASE)
_URL_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|git@)")
_COMMENT_RE = re.compile(r"(?:^|(?<=\s))#.*$")                 # a "#" after white space (not one inside a URL); linear time
_COMMENT_LINE_RE = re.compile(r"\s*#")
_OPTION_RE = re.compile(r"(?:^|\s)--?[A-Za-z]")
_EDITABLE_RE = re.compile(r"^(?:-e|--editable)(?:\s+|=)")
_INCLUDE_RE = re.compile(r"^(?:-r|--requirement)[\s=]*(\S+)")
_PROSE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*[:,]?\s+[A-Za-z]")        # words after a word: not a requirement
_PIP_OPTION_RE = re.compile(r"^-(?:[rcefi](?![A-Za-z])|-[A-Za-z])")           # "-r x", "--index-url"; not a "- bullet"
# lists for other package managers that are named like requirements files ("apt-requirements.txt")
_OTHER_MANAGERS = frozenset(("apt", "apk", "brew", "deb", "dnf", "rpm", "yum"))
URL_REASON = "installed from a URL: there is no version to look up"
UNPINNED_REASON = "no exact version is pinned"


def _name_from_url(url: str) -> str:
    """The project a URL installs, for a row without a version: its ``#egg=`` name, else the last path segment.
    Never taken from the host part, which may carry credentials."""
    egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", url)
    if egg:
        return egg.group(1)
    try:
        path = urllib.parse.urlsplit(url).path if "://" in url else url.split(":", 1)[-1]
    except ValueError:
        return ""
    last = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].split("@", 1)[0]
    if len(last) > 200:                                              # no project is named like this; the scanned file is untrusted
        return ""
    last = re.sub(r"\.(?:git|tar\.gz|tar\.bz2|tgz|zip|whl)$", "", last)
    last = re.sub(r"-\d[A-Za-z0-9.!+_]*(?:-[A-Za-z0-9._]+)*$", "", last)          # name-1.2.3, name-1.0-py3-none-any
    return last if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", last) else ""


def parse_requirement(line: str) -> Optional[Tuple[str, str, str, str]]:
    """One PEP 508 / requirements line -> (name, exact version or "", what was written, why no version), or None when it
    names no dependency (a path, an option).  A clause that pins one version counts wherever it stands in the line."""
    s = line.strip()
    first = s.split(None, 1)[0].split(";", 1)[0] if s else ""
    if _URL_RE.match(s) or ("@" not in first and _ARCHIVE_RE.search(first)):     # a wheel or an archive: pip installs that file
        name = _name_from_url(first)
        return (name, "", "", URL_REASON) if name else None
    m = _NAME_RE.match(s)
    if not m:
        return None
    name, rest = m.group(1), m.group(3).split(";", 1)[0]          # an environment marker does not change the version
    if rest.lstrip().startswith("@"):
        return (name, "", "", URL_REASON)
    rest = _OPTION_RE.split(rest, 1)[0].strip()                   # --hash=..., --install-option ...
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    if rest and rest[0] not in "=<>!~":
        return None                                               # a path, a sentence: not a requirement
    clauses = [_CLAUSE_RE.match(clause.strip()) for clause in rest.split(",")] if rest else []
    if not all(clauses):
        return None                                               # "Python >= 3.8 is required" is a sentence
    for cm in clauses:
        if cm.group(1) in ("==", "===") and _EXACT_VALUE_RE.match(cm.group(2)):
            return (name, cm.group(2), rest, "")
    return (name, "", rest, UNPINNED_REASON)


def _is_word(hit) -> bool:
    """A line that is one bare name: a package, or a heading of a document."""
    return bool(hit) and not hit[1] and not hit[2] and hit[3] == UNPINNED_REASON


def _reads_like_document(lines) -> bool:
    """Sentences, and nothing only a requirements file holds (a version clause, a URL, a pip option): a file of prose that
    is merely named like one.  One stray sentence in a real list changes nothing."""
    if not any(_PROSE_RE.match(line) for line in lines):
        return False
    for line in lines:
        hit = None if _PIP_OPTION_RE.match(line) else parse_requirement(line)
        if _PIP_OPTION_RE.match(line) or (hit and not _is_word(hit)):
            return False
    return True


def words_not_taken(text: str) -> int:
    """How many one-word lines of a document-like file are not listed, so that this can be said."""
    lines = list(_logical_lines(text))
    return sum(_is_word(parse_requirement(line)) for line in lines) if _reads_like_document(lines) else 0


def _logical_lines(text: str):
    """The lines pip reads: a trailing backslash joins the next one, comments are dropped."""
    pending: List[str] = []                                  # joined once per line: the file is the analysed project's
    for line in text.splitlines():
        comment = _COMMENT_LINE_RE.match(line)
        if line.endswith("\\") and not comment:
            pending.append(line[:-1])
            continue
        pending.append(" " + line if comment else line)
        yield _COMMENT_RE.sub("", "".join(pending)).strip()
        pending = []
    if pending:
        yield _COMMENT_RE.sub("", "".join(pending)).strip()


def included_files(text: str) -> List[str]:
    """The requirement files a requirements file pulls in (-r), as written; constraint files declare nothing."""
    return [m.group(1) for m in (_INCLUDE_RE.match(line) for line in _logical_lines(text)) if m]


def _mk(name, version, relationship, expr="", reason=""):
    name = name.lower()
    return DetectedPackage(
        name=name, version=version, ecosystem="pypi",
        purl=f"pkg:pypi/{name}" + (f"@{version}" if version else ""), source="manifest:pypi",
        provenance=["manifest:pypi"], relationship=relationship, depth=0,
        confidence="high", version_expr=expr or None, version_reason=reason or None,
    )


def parse_requirements(text: str, path: str = "") -> List[Any]:
    """requirements.txt — every requirement line is a row.  Only a pinned (==) one carries a version; the others carry
    none, with what was written, so that they are reported as not checked instead of being absent.
    Everything listed is treated as direct; transitive info is not available here."""
    out: List[Any] = []
    lines = list(_logical_lines(text))
    stem = re.split(r"[-_.]", path.replace("\\", "/").rsplit("/", 1)[-1].lower())
    words_are_not_packages = bool(_OTHER_MANAGERS.intersection(stem)) or _reads_like_document(lines)
    for line in lines:
        editable = _EDITABLE_RE.match(line)
        if editable:
            line = line[editable.end():].strip()
            if not _URL_RE.match(line):
                continue                                          # the project itself, from a folder
        if not line or line.startswith("-"):
            continue
        hit = parse_requirement(line)
        if hit and not (words_are_not_packages and _is_word(hit)):
            out.append(_mk(hit[0], hit[1], "direct", hit[2], hit[3]))
    return out


def parse_poetry_lock(text: str, path: str = "") -> List[Any]:
    """poetry.lock — exact versions for the WHOLE tree.

    Poetry 1.2+ replaced the per-package ``category`` string with a
    ``groups`` list (e.g. ``groups = ["main"]`` / ``["dev"]``).  We try
    ``groups`` first and fall back to ``category`` for lockfiles produced
    by Poetry < 1.2.  Packages in the "main" or "default" group are
    treated as direct; everything else (dev, test, docs, …) is transitive.
    This remains a best-effort classification because poetry.lock does not
    carry a root-declared / pulled-in bit."""
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    out: List[Any] = []
    for pkg in data.get("package", []) or []:
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version:
            continue
        # Poetry 1.2+: "groups" list supersedes the old "category" string.
        groups = pkg.get("groups")
        if groups is not None:
            # Any package whose groups include "main" or "default" is direct.
            rel = "direct" if any(g in ("main", "default") for g in groups) else "transitive"
        else:
            # Poetry < 1.2 legacy field; defaults to "main" when absent.
            cat = pkg.get("category", "main")
            rel = "direct" if cat == "main" else "transitive"
        out.append(_mk(name, version, rel))
    return out
