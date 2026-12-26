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

Python distribution name vs import name (AC-1466): a package's PyPI distribution name (``Pillow``) and the
name it is imported under (``PIL``) frequently diverge; matching only on the distribution name misses the
usage entirely and a real finding (e.g. a KEV CVE) would rank as if it were unreachable. ``_DIST_IMPORT_MAP``
is a static table of >=30 such divergent pairs, consulted only for the ``pypi``/``pip``/``python`` ecosystem.
Comments and string literals (including docstrings) never count as usage evidence for Python or JS/TS source:
Python is parsed with :mod:`tokenize` (comment and string tokens blanked before the generic word/dotted scan
runs; a file that fails to tokenize falls back to the raw-text scan and is named in ``scan.python_parse_failed``
- never a silent, falsely-complete result) and JS/TS comments and string/template literals are stripped the
same way. A string literal counts only when it is the argument of a recognized import specifier form
(``require("x")``, ``import ... from "x"``, ``import("x")``, ``importlib.import_module("x")``,
``__import__("x")``) - every other string, including one that happens to spell a package name, is inert.
AC: BSA-AC-1375, BSA-AC-1376, BSA-AC-1377, BSA-AC-1378, BSA-AC-1379, BSA-AC-1466, BSA-AC-1472.
"""
from __future__ import annotations

import io
import os
import re
import tokenize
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

#: PyPI distribution name -> the name(s) it is actually imported under, for every pair divergent enough that a
#: plain distribution-name text match would miss the real usage (AC-1466). Keys are normalized with
#: ``_dist_key`` (lowercased, ``-``/``_``/``.`` runs collapsed to one ``-``) so ``Pillow``/``pillow``/``PILLOW``
#: all hit the same entry. At least 30 pairs, as required; several (pywin32, protobuf, google-api-python-client)
#: map to more than one import name because the distribution exposes several top-level modules.
_DIST_IMPORT_MAP: Dict[str, Tuple[str, ...]] = {
    "pillow": ("PIL",),
    "pyyaml": ("yaml",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "opencv-contrib-python": ("cv2",),
    "python-dateutil": ("dateutil",),
    "pyjwt": ("jwt",),
    "protobuf": ("google.protobuf",),            # NOT bare "google" - that would count every google-cloud-* /
                                                   # google-auth / ... import as protobuf usage (a regression)
    "python-dotenv": ("dotenv",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pyopenssl": ("OpenSSL",),
    "mysqlclient": ("MySQLdb",),
    "psycopg2-binary": ("psycopg2",),
    "grpcio": ("grpc",),
    "attrs": ("attr", "attrs"),
    "gitpython": ("git",),
    "python-docx": ("docx",),
    "django": ("django",),
    "djangorestframework": ("rest_framework",),
    "flask-cors": ("flask_cors",),
    "flask-sqlalchemy": ("flask_sqlalchemy",),
    "flask-login": ("flask_login",),
    "flask-wtf": ("flask_wtf",),
    "flask-migrate": ("flask_migrate",),
    "python-jose": ("jose",),
    "pymupdf": ("fitz",),
    "python-memcached": ("memcache",),
    "msgpack-python": ("msgpack",),
    "pynacl": ("nacl",),
    "google-cloud-storage": ("google.cloud.storage",),
    "google-cloud-firestore": ("google.cloud.firestore",),
    "google-api-python-client": ("googleapiclient", "apiclient"),
    "google-auth": ("google.auth",),
    "websocket-client": ("websocket",),
    "python-slugify": ("slugify",),
    "pyserial": ("serial",),
    "dnspython": ("dns",),
    "python-crontab": ("crontab",),
    "pymysql": ("pymysql",),
    "elasticsearch-dsl": ("elasticsearch_dsl",),
    "pywin32": ("win32api", "win32com", "pythoncom", "pywintypes"),
    "typing-extensions": ("typing_extensions",),
    "requests-oauthlib": ("requests_oauthlib",),
}


def _dist_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower())


def _dotted_prefixes(name: str) -> List[str]:
    """``"google.cloud.storage.blob"`` -> every dotted prefix, longest first: a distribution's mapped import
    name is often SHORTER than the dotted name actually used at a call site or in an ``importlib``/``__import__``
    string (``google.cloud.storage`` the component, ``google.cloud.storage.blob.Blob`` the usage) - matching
    only the exact string misses every one of those (AC-1466 regression: a subpath/prefix specifier reads
    not_found)."""
    name = (name or "").strip(".")
    if not name:
        return []
    parts = name.split(".")
    return [".".join(parts[:i]) for i in range(len(parts), 0, -1)]


def _js_specifier_package(spec: str) -> Optional[str]:
    """An npm import specifier's PACKAGE name, discarding any subpath: ``"lodash/merge"`` -> ``"lodash"``,
    ``"@babel/core/lib/index"`` -> ``"@babel/core"`` (scoped: first TWO segments), ``"left-pad"`` -> itself.
    ``None`` for a relative/absolute specifier (``./x``, ``../x``, ``/x``) - never an npm package (AC-1466
    regression: ``require("lodash/merge")`` used to be matched by a plain word scan on ``lodash``; the new
    specifier-only matching must keep doing that, not just match the full, literal subpath string)."""
    spec = (spec or "").strip()
    if not spec or spec[0] in "./":
        return None
    parts = [p for p in spec.split("/") if p]
    if not parts:
        return None
    if spec.startswith("@") and len(parts) >= 2:
        return parts[0] + "/" + parts[1]
    return parts[0]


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
    elif eco in ("pypi", "pip", "python"):
        base.update(_DIST_IMPORT_MAP.get(_dist_key(name), ()))               # AC-1466: distribution -> import name(s)
    out: Set[str] = set()
    for t in base:
        t = t.strip()
        if len(t) < 3:
            continue
        out.add(t)
        out.add(t.replace("-", "_"))
        out.add(t.replace("_", "-"))
    return sorted(out)


# ------------------------------------------------------------------------------------------------ comment/docstring-safe cleaning (AC-1466)
_PY_EXT = {".py", ".pyi"}
_JS_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}

_STRING_TOKEN_TYPES: Set[int] = {tokenize.STRING}
for _tt_name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):           # py3.12+ f-string sub-tokens
    _tt = getattr(tokenize, _tt_name, None)
    if _tt is not None:
        _STRING_TOKEN_TYPES.add(_tt)

_PY_IMPORT_MODULE_RE = re.compile(r"\bimportlib\s*\.\s*import_module\s*\(\s*['\"]([^'\"]+)['\"]")
_PY_DUNDER_IMPORT_RE = re.compile(r"\b__import__\s*\(\s*['\"]([^'\"]+)['\"]")
#: ``from pkg.sub import a, b as c`` - composes "pkg.sub.a"/"pkg.sub.b" so a dotted-prefix match (below) can
#: still find a shorter mapped name (AC-1466: "from google import protobuf" / "from google.cloud import
#: storage" never form a single contiguous dotted token the generic scan could match on its own - "import"
#: sits between the module path and the imported name).
_PY_FROM_IMPORT_RE = re.compile(r"^[ \t]*from\s+([A-Za-z_][\w.]*)\s+import\s+\(?\s*([^#\n)]*)", re.MULTILINE)
#: ``require("x")``/``import("x")`` already tolerate newlines inside the parens (``\s*`` matches them); the
#: ``from``/``export ... from`` forms below needed the same tolerance (AC-1466 defect: a multi-line
#: ``import {\n a,\n b\n} from 'x'`` or ``export {\n a\n} from 'x'`` read not_found because the old pattern
#: excluded ``\n`` from the gap between the keyword and ``from``) - bounded so one `import` keyword can never
#: absorb the rest of a large file looking for a later, unrelated `from`.
_JS_REQUIRE_RE = re.compile(r"\brequire\s*\(\s*['\"]([^'\"]+)['\"]")
_JS_DYNAMIC_IMPORT_RE = re.compile(r"\bimport\s*\(\s*['\"]([^'\"]+)['\"]")
_JS_IMPORT_FROM_RE = re.compile(r"\bimport\b[^'\";]{0,2000}?\bfrom\s+['\"]([^'\"]+)['\"]")
_JS_EXPORT_FROM_RE = re.compile(r"\bexport\b[^'\";]{0,2000}?\bfrom\s+['\"]([^'\"]+)['\"]")
#: a side-effect import has no ``from`` clause at all: ``import "core-js/stable";`` / ``import 'x'\n``.
_JS_SIDE_EFFECT_IMPORT_RE = re.compile(r"\bimport\s+['\"]([^'\"]+)['\"]\s*(?=[;\n]|$)", re.MULTILINE)


def _py_from_import_specs(text: str) -> List[Tuple[int, str]]:
    """-> [(lineno, "module.name"), ...] for every ``from module import name[, name2 as alias, ...]`` on
    ``text`` (comments already blanked). A ``*`` or an unparseable item is skipped - never guessed at; a
    relative import (``from . import x`` / ``from .pkg import x``) is skipped too since its leading dot
    means the module name pattern (which requires a leading letter/underscore) simply does not match."""
    out: List[Tuple[int, str]] = []
    for m in _PY_FROM_IMPORT_RE.finditer(text):
        module = m.group(1)
        lineno = text.count("\n", 0, m.start()) + 1
        for item in m.group(2).split(","):
            name = re.split(r"\bas\b", item.strip(), maxsplit=1)[0].strip()
            if name and re.match(r"^[A-Za-z_]\w*$", name):
                out.append((lineno, module + "." + name))
    return out


def _blank_py_tokens(code: str, token_types: Set[int]) -> Optional[str]:
    """Blank every token of ``token_types`` (newlines kept, so line numbers never shift) - ``None`` on a
    tokenize failure so the caller falls back honestly to the raw text instead of crashing or guessing."""
    lines = [list(l) for l in code.splitlines(keepends=True)]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(code).readline):
            if tok.type not in token_types:
                continue
            (sr, sc), (er, ec) = tok.start, tok.end
            for ln in range(sr, er + 1):
                if ln - 1 >= len(lines):
                    break
                row = lines[ln - 1]
                limit = len(row)
                while limit > 0 and row[limit - 1] in ("\n", "\r"):
                    limit -= 1
                start = sc if ln == sr else 0
                end = min(ec if ln == er else limit, limit)
                for i in range(start, min(end, len(row))):
                    row[i] = " "
    except (tokenize.TokenError, SyntaxError, IndentationError, ValueError, UnicodeDecodeError):
        return None
    return "".join("".join(l) for l in lines)


def _py_clean(code: str) -> Tuple[str, List[Tuple[int, str]], bool]:
    """-> (text for the generic word/dotted scan, [(lineno, import-specifier value)], ok). Comments and EVERY
    string literal (docstrings included) are blanked before the generic scan ever runs - AC-1466's "comments
    shall never count, string literals shall count only as import specifiers". ``ok`` is False when the file
    does not tokenize (a real syntax error): the caller falls back to the raw text and names the file as a
    gap, never pretending the comment/docstring exclusion happened."""
    no_comments = _blank_py_tokens(code, {tokenize.COMMENT})
    if no_comments is None:
        return code, [], False
    specs: List[Tuple[int, str]] = []
    for pat in (_PY_IMPORT_MODULE_RE, _PY_DUNDER_IMPORT_RE):
        for m in pat.finditer(no_comments):
            specs.append((no_comments.count("\n", 0, m.start()) + 1, m.group(1)))
    specs.extend(_py_from_import_specs(no_comments))
    cleaned = _blank_py_tokens(no_comments, _STRING_TOKEN_TYPES)
    if cleaned is None:
        return code, specs, False
    return cleaned, specs, True


_JS_IDENT_CHAR_RE = re.compile(r"[A-Za-z0-9_$]")
#: characters after which a bare ``/`` starts a regex literal, not a division - the common heuristic (every
#: real operator/punctuator that cannot itself be followed by a value), plus start-of-input/line. A ``/``
#: following an IDENTIFIER is ambiguous (``a / b`` vs ``return /x/``) - resolved by the KEYWORD set below.
#: ``<`` is deliberately EXCLUDED (AC-1466 defect found adversarially): a JSX/TSX closing tag (``</Foo>``,
#: ``</div>``) begins with exactly this two-character sequence, and treating it as a regex-literal start makes
#: the "find the next unescaped ``/``" scanner run past the tag - with no other ``/`` later on the same line (or
#: in the rest of the file) it consumes everything to EOF, silently blanking a real ``require()``/``import``
#: call that follows a JSX closing tag on the same line or any later line - a severe false `not_found`. A real
#: ``a < /regex/`` comparison (no JSX involved) is astronomically rarer than a JSX closing tag in any ``.jsx``/
#: ``.tsx`` source, so excluding ``<`` trades that near-nonexistent case for closing a common, unbounded one.
_JS_REGEX_PRECEDING_CHARS = set("([{,;:!&|?=+-*%^~>")
_JS_REGEX_PRECEDING_WORDS = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
                             "throw", "case", "do", "else", "yield", "await"}


def _js_strip_comments(code: str) -> str:
    """Blank ``//``/``/* */`` comments AND regex-literal bodies (newlines kept); strings/templates are left
    intact so the specifier regexes below can still see a real ``require("x")`` while a commented-out one is
    gone. Regex literals are recognized and skipped as a unit here (AC-1466 defect): without that, a quote
    character inside one (``str.replace(/'/g, "")``) is mistaken by this very state machine for the START of
    a string, and everything up to the NEXT matching quote - real code, possibly a real specifier - silently
    vanishes into the fake "string". A ``'``/``\"`` string also cannot span an unescaped newline in real JS;
    this closes it there too, defensively, rather than running on past it."""
    out: List[str] = []
    i, n = 0, len(code)
    in_block = False
    in_str: Optional[str] = None
    last_sig = ""                      # last significant (non-space) character of real code seen so far
    word_buf: List[str] = []
    last_word = ""

    def _flush_word() -> None:
        nonlocal last_word, word_buf
        if word_buf:
            last_word = "".join(word_buf)
            word_buf = []

    while i < n:
        c = code[i]
        if in_block:
            if c == "*" and i + 1 < n and code[i + 1] == "/":
                out.append("  ")
                i += 2
                in_block = False
            else:
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        if in_str:
            if c == "\\" and i + 1 < n:
                out.append(c)
                out.append(code[i + 1])
                i += 2
                continue
            if c == "\n" and in_str != "`":
                in_str = None                       # ' and " cannot span lines
                out.append(c)
                i += 1
                continue
            out.append(c)
            if c == in_str:
                in_str = None
            i += 1
            continue
        if c in "'\"`":
            in_str = c
            out.append(c)
            last_sig = c
            _flush_word()
            i += 1
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "*":
            out.append("  ")
            i += 2
            in_block = True
            continue
        if c == "/":
            if last_sig == "" or last_sig in _JS_REGEX_PRECEDING_CHARS or last_word in _JS_REGEX_PRECEDING_WORDS:
                out.append(" ")
                i += 1
                in_class = False
                while i < n:
                    rc = code[i]
                    if rc == "\\" and i + 1 < n:
                        out.append("  ")
                        i += 2
                        continue
                    if rc == "\n":
                        break                        # unterminated regex literal - bail, don't eat the newline
                    if rc == "[":
                        in_class = True
                    elif rc == "]":
                        in_class = False
                    elif rc == "/" and not in_class:
                        out.append(" ")
                        i += 1
                        while i < n and code[i].isalpha():      # trailing flags (g, i, m, ...)
                            out.append(" ")
                            i += 1
                        break
                    out.append(" ")
                    i += 1
                last_sig = "/"
                _flush_word()
                continue
            out.append(c)
            last_sig = c
            _flush_word()
            i += 1
            continue
        if c.isspace():
            out.append(c)
            _flush_word()
            i += 1
            continue
        if _JS_IDENT_CHAR_RE.match(c):
            word_buf.append(c)
            out.append(c)
            last_sig = c
            i += 1
            continue
        _flush_word()
        out.append(c)
        last_sig = c
        i += 1
    return "".join(out)


def _js_strip_strings(code: str) -> str:
    """Further blank every string/template literal (``code`` already has comments and regex literals
    stripped) - newlines kept, EXCEPT a template literal's ``${...}`` interpolation, which is real JS code
    (it could itself hold a ``require()``/dynamic ``import()`` call, or just an identifier the generic scan
    should see) and must survive blanking rather than being swallowed along with the surrounding backtick
    text (AC-1466 defect). Nested strings/templates inside ``${...}`` are tracked too, so a stray quote in
    there does not end the interpolation early."""
    out: List[str] = []
    i, n = 0, len(code)
    # stack entries: ("q", quote_char) inside a '/" string; ("t",) inside raw backtick text; ("e", depth)
    # inside a ${...} interpolation - real code, not blanked, with depth tracking nested {}.
    stack: List[Tuple[str, Any]] = []
    while i < n:
        c = code[i]
        top = stack[-1] if stack else None
        kind = top[0] if top else None
        if kind == "q":
            quote = top[1]
            if c == "\\" and i + 1 < n:
                out.append(" ")
                out.append("\n" if code[i + 1] == "\n" else " ")
                i += 2
                continue
            if c == "\n":
                stack.pop()                          # ' " cannot span lines
                out.append(c)
                i += 1
                continue
            out.append(c if c == "\n" else " ")
            if c == quote:
                stack.pop()
            i += 1
            continue
        if kind == "t":
            if c == "\\" and i + 1 < n:
                out.append(" ")
                out.append("\n" if code[i + 1] == "\n" else " ")
                i += 2
                continue
            if c == "`":
                stack.pop()
                out.append(" ")
                i += 1
                continue
            if c == "$" and i + 1 < n and code[i + 1] == "{":
                stack.append(("e", 1))
                out.append("${")
                i += 2
                continue
            out.append(c if c == "\n" else " ")
            i += 1
            continue
        if kind == "e":
            if c in "'\"":
                stack.append(("q", c))
                out.append(" ")
                i += 1
                continue
            if c == "`":
                stack.append(("t",))
                out.append(" ")
                i += 1
                continue
            if c == "{":
                stack[-1] = ("e", top[1] + 1)
                out.append(c)
                i += 1
                continue
            if c == "}":
                depth = top[1] - 1
                if depth <= 0:
                    stack.pop()
                else:
                    stack[-1] = ("e", depth)
                out.append(c)
                i += 1
                continue
            out.append(c)                             # code inside ${...} survives, unblanked
            i += 1
            continue
        if c in "'\"":
            stack.append(("q", c))
            out.append(" ")
            i += 1
            continue
        if c == "`":
            stack.append(("t",))
            out.append(" ")
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _js_clean(code: str) -> Tuple[str, List[Tuple[int, str]]]:
    """-> (text for the generic word/dotted scan, [(lineno, import-specifier value)]). AC-1466's "JS/TS
    comments shall never count" plus "a string literal counts only as import specifier": comments are
    stripped first (so a commented-out import is never a specifier either), then require()/import()/
    import-from/export-from are read off that text, and finally every remaining string/template is blanked
    too before the generic scan runs - an arbitrary string that happens to spell a package name is inert."""
    no_comments = _js_strip_comments(code)
    specs: List[Tuple[int, str]] = []
    for pat in (_JS_REQUIRE_RE, _JS_DYNAMIC_IMPORT_RE, _JS_IMPORT_FROM_RE, _JS_EXPORT_FROM_RE,
               _JS_SIDE_EFFECT_IMPORT_RE):
        for m in pat.finditer(no_comments):
            specs.append((no_comments.count("\n", 0, m.start()) + 1, m.group(1)))
    return _js_strip_strings(no_comments), specs


# ------------------------------------------------------------------------------------------------ cross-ecosystem text scan
def _text_scan(root: str, files: List[str], tokens: Dict[Tuple[str, str, str], List[str]]
              ) -> Tuple[Dict[Tuple[str, str, str], List[Dict[str, Any]]], Dict[Tuple[str, str, str], List[Dict[str, Any]]],
                        List[str], List[str]]:
    index: Dict[str, List[Tuple[str, str, str]]] = {}
    for key, toks in tokens.items():
        for t in toks:
            index.setdefault(t, []).append(key)
    imported: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    called: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    oversized: List[str] = []
    python_parse_failed: List[str] = []
    total = 0

    def _record(bucket: Dict[Tuple[str, str, str], List[Dict[str, Any]]], key: Tuple[str, str, str], rel: str,
               lineno: int, line_text: str, kind: str, identifier: str) -> None:
        lst = bucket.setdefault(key, [])
        if len(lst) < 5:
            lst.append({"file": rel, "line": lineno, "text": line_text[:200], "kind": kind, "identifier": identifier})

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
        ext = os.path.splitext(f)[1].lower()
        specs: List[Tuple[int, str]] = []
        scan_text = text
        lang: Optional[str] = None
        if ext in _PY_EXT:
            scan_text, specs, ok = _py_clean(text)
            if not ok:
                python_parse_failed.append(rel)                 # AC-1466: named, never a silent fallback
            lang = "py"
        elif ext in _JS_EXT:
            scan_text, specs = _js_clean(text)
            lang = "js"

        src_lines = text.splitlines()
        for lineno, value in specs:
            # a specifier may name a SUBPATH of the real package (npm: require("lodash/merge"),
            # import x from "@babel/core/lib/y") or a dotted name longer than the mapped import name
            # (python: importlib.import_module("yaml.loader"), __import__("PIL.Image")) - the exact
            # string alone would miss both (AC-1466 regression).
            if lang == "py":
                candidates = _dotted_prefixes(value)
            elif lang == "js":
                pkg = _js_specifier_package(value)
                candidates = [value] if not pkg or pkg == value else [value, pkg]
            else:
                candidates = [value]
            seen_keys: Set[Tuple[str, str, str]] = set()
            for cand in candidates:
                for key in index.get(cand, ()):
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    line_text = src_lines[lineno - 1].strip() if 0 <= lineno - 1 < len(src_lines) else value
                    _record(imported, key, rel, lineno, line_text, "import", cand)   # the identifier that MATCHED,
                                                                                     # not necessarily the full
                                                                                     # specifier/subpath string

        for lineno, line in enumerate(scan_text.splitlines(), 1):
            matches: Dict[Tuple[str, str, str], str] = {}
            for w in _WORD.findall(line):
                for key in index.get(w, ()):
                    matches.setdefault(key, w)
            for w in _DOTTED.findall(line):
                # a longer dotted name used at a call site (google.cloud.storage.blob.Blob) must still
                # match a SHORTER mapped/registered name (google.cloud.storage) - AC-1466.
                for cand in _dotted_prefixes(w):
                    for key in index.get(cand, ()):
                        matches.setdefault(key, w)
            if not matches:
                continue
            is_import = bool(_IMPORT_LINE.search(line))
            bucket = imported if is_import else called
            for key, ident in matches.items():
                _record(bucket, key, rel, lineno, line.strip(), "import" if is_import else "usage", ident)
    return imported, called, oversized, python_parse_failed


# ------------------------------------------------------------------------------------------------ native C/C++ wrap
def _derive_cve_ids(v: Dict[str, Any]) -> List[str]:
    """Every CVE id a vuln record carries - including, per AC-1472, a distribution advisory's own ``upstream``
    list (e.g. a GHSA/PYSEC record keeps its CVE aliases there, not in ``aliases``/``osv_ids``)."""
    ids = ([str(v.get("id") or "")] + [str(i) for i in (v.get("aliases") or [])]
          + [str(i) for i in (v.get("osv_ids") or [])] + [str(i) for i in (v.get("upstream") or [])])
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
                                           "oversized_files_skipped": [], "complete": False, "native_parse_failed": [],
                                           "python_parse_failed": []},
                "components": results, "summary": _summarize(results), "honesty": list(HONESTY)}

    files, truncated = _walk(path)
    native_files = [f for f in files if os.path.splitext(f)[1].lower() in _NATIVE_EXT]
    tokens = {key: _tokens(key[0], key[1]) for key in vulnerable}
    imported, called, oversized, python_parse_failed = _text_scan(path, files, tokens)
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
                                       "complete": scan_complete, "native_parse_failed": native_failed,
                                       "python_parse_failed": python_parse_failed},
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
    py_failed = scan.get("python_parse_failed") or []
    lines = ["# 취약 구성요소 도달성 근거", "",
             "- 소스 파일 %d개 스캔 (네이티브 C/C++ %d개), 완전 스캔 여부: %s" % (scan.get("files_scanned", 0), scan.get("native_files", 0), scan.get("complete")),
             "- called %d · imported %d · not_found %d · unknown %d" % tuple(s.get(v, 0) for v in VERDICTS)]
    if py_failed:
        lines.append("- 파이썬 구문 분석 실패(주석/문자열 제외 없이 원문 텍스트로 대체 스캔) %d개: %s" %
                     (len(py_failed), ", ".join(py_failed[:10])))
    lines += ["", "| 생태계 | 패키지 | 버전 | 판정 | 근거 |", "|---|---|---|---|---|"]
    for c in data.get("components") or []:
        ev = "; ".join("%s:%d" % (e["file"], e["line"]) for e in (c.get("evidence") or [])[:3]) or "-"
        lines.append("| %s |" % " | ".join(_cell(x) for x in (c["ecosystem"], c["name"], c["version"], c["verdict"], ev)))
    lines += ["", "## 정직 고지", ""] + ["- %s" % _cell(x) for x in HONESTY]
    return "\n".join(lines) + "\n"


__all__ = ["analyze", "analyze_record", "render_md", "SCHEMA", "VERDICTS", "HONESTY"]
