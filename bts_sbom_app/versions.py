"""Version ordering for the ecosystems BTS-SBOM patches (PEP 440, semver, Maven-ish, Go, gem, composer).

This is a deliberately small, documented approximation of each ecosystem's rules:
  * a version is tokenised into numbers and qualifiers; numbers compare numerically, missing numbers are 0
    (so 1.0 == 1.0.0);
  * qualifiers rank dev < alpha < beta < milestone < rc < (release) < post/sp < unknown;
  * a leading ``v`` and semver build metadata (``+...``) are ignored; a PEP 440 epoch (``1!``) wins first.
Distro packages are different: ``+deb12u1`` / ``~rc1`` / ``1:`` / ``-r29`` carry order. ``scheme="dpkg"`` (Debian,
Ubuntu) and ``scheme="apk"`` (Alpine) apply those rules; ``scheme_of(ecosystem)`` picks one.
It is NOT a full resolver (no range solving): callers only need "is A before B" and "pick the smallest >= X".
"""
from __future__ import annotations

import functools
import re
from itertools import zip_longest
from typing import Iterable, List, Optional

_TOKEN = re.compile(r"\d+|[A-Za-z]+")
_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_RANK = {"dev": -5, "snapshot": -5, "nightly": -5, "a": -4, "alpha": -4, "b": -3, "beta": -3, "m": -2,
         "milestone": -2, "rc": -1, "cr": -1, "c": -1, "pre": -1, "preview": -1, "final": 0, "ga": 0,
         "release": 0, "sp": 1, "post": 1, "rev": 1, "r": 1}


def is_version(v: object) -> bool:
    """True when ``v`` looks like a real release version (not a git SHA, not empty/'0'-only noise)."""
    s = str(v or "").strip()
    return bool(s) and not _SHA.match(s) and bool(re.search(r"\d", s)) and len(s) <= 64


def _norm(v: str) -> str:
    s = str(v).strip()
    if s[:1] in "vV" and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    s = s.split("+", 1)[0] if "+" in s and not s.startswith("+") else s
    return s.replace("+incompatible", "")


def _tokens(v: str):
    epoch = 0
    s = _norm(v)
    if "!" in s:
        e, s = s.split("!", 1)
        epoch = int(e) if e.isdigit() else 0
    toks = []
    for t in _TOKEN.findall(s):
        if t.isdigit():
            toks.append((1, int(t), ""))
        else:
            low = t.lower()
            toks.append((0, _RANK.get(low, 2), low))
    return epoch, toks


def scheme_of(ecosystem: str) -> str:
    """``"dpkg"`` / ``"apk"`` / ``"rpm"`` for a distro ecosystem (``Debian:12``, ``Alpine:v3.20``, ``Rocky Linux:9``), else ``""``."""
    base = str(ecosystem or "").split(":", 1)[0].lower()
    return {"debian": "dpkg", "ubuntu": "dpkg", "alpine": "apk", "rpm": "rpm", "rocky linux": "rpm",
            "almalinux": "rpm", "red hat": "rpm"}.get(base, "")


def _rpmvercmp(a: str, b: str) -> int:
    """rpm's ``rpmvercmp``: runs of digits or letters compared in turn; ``~`` sorts before anything, ``^`` after the end."""
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not (a[i].isalnum() or a[i] in "~^"):
            i += 1
        while j < len(b) and not (b[j].isalnum() or b[j] in "~^"):
            j += 1
        x, y = a[i:i + 1], b[j:j + 1]
        if x == "~" or y == "~":
            if x != y:
                return -1 if x == "~" else 1
            i, j = i + 1, j + 1
            continue
        if x == "^" or y == "^":
            if not x:
                return -1
            if not y:
                return 1
            if x != y:
                return -1 if x == "^" else 1
            i, j = i + 1, j + 1
            continue
        if not x or not y:
            break
        numeric = x.isdigit()
        same = str.isdigit if numeric else str.isalpha
        m = i
        while m < len(a) and same(a[m]):
            m += 1
        n = j
        while n < len(b) and same(b[n]):
            n += 1
        p, q = a[i:m], b[j:n]
        if not q:                                   # different kinds: the number is the newer one
            return 1 if numeric else -1
        if numeric:
            p, q = p.lstrip("0"), q.lstrip("0")
            if len(p) != len(q):
                return -1 if len(p) < len(q) else 1
        if p != q:
            return -1 if p < q else 1
        i, j = m, n
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def _rpm_split(v: str) -> Tuple[int, str, str]:
    """``[epoch:]version[-release]``; a missing epoch is 0."""
    head, colon, rest = str(v or "").partition(":")
    epoch = 0
    if colon and head.isdigit():
        epoch, v = int(head), rest
    version, dash, release = str(v or "").rpartition("-")
    return (epoch, version, release) if dash else (epoch, release, "")


def _compare_rpm(a: str, b: str) -> int:
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _rpmvercmp(va, vb)
    if c or not ra or not rb:                       # a bound without a release matches every release of that version
        return c
    return _rpmvercmp(ra, rb)


def _dpkg_order(c: str) -> int:
    if not c or c.isdigit():
        return 0
    if c == "~":
        return -1                                   # sorts before everything, the end of the string included
    return ord(c) if c.isalpha() else ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    """dpkg's ``verrevcmp``: alternating non-digit runs (character order above) and numbers."""
    i = j = 0
    while i < len(a) or j < len(b):
        first = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x, y = _dpkg_order(a[i:i + 1]), _dpkg_order(b[j:j + 1])
            if x != y:
                return -1 if x < y else 1
            i, j = i + 1, j + 1
        while a[i:i + 1] == "0":
            i += 1
        while b[j:j + 1] == "0":
            j += 1
        while a[i:i + 1].isdigit() and b[j:j + 1].isdigit():
            first = first or (ord(a[i]) - ord(b[j]))
            i, j = i + 1, j + 1
        if a[i:i + 1].isdigit():
            return 1
        if b[j:j + 1].isdigit():
            return -1
        if first:
            return -1 if first < 0 else 1
    return 0


def _dpkg_split(v: str):
    s = str(v or "").strip()
    epoch, sep, rest = s.partition(":")
    if not (sep and epoch.isdigit()):
        epoch, rest = "0", s
    upstream, sep, revision = rest.rpartition("-")
    if not sep:
        upstream, revision = rest, ""
    return int(epoch), upstream, revision


def _compare_dpkg(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


_APK = re.compile(r"^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$")
_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _cmp(x, y) -> int:
    return (x > y) - (x < y)


def _compare_apk(a: str, b: str) -> Optional[int]:
    """apk-tools ordering: numbers, then the letter, then ``_suffix`` (pre-release below none), then ``-rN``.
    None when either side is not an apk version (the caller then uses the generic rules)."""
    ma, mb = _APK.match(str(a or "").strip()), _APK.match(str(b or "").strip())
    if not ma or not mb:
        return None
    na, nb = ma.group(1).split("."), mb.group(1).split(".")
    for k, (x, y) in enumerate(zip(na, nb)):
        as_text = k and (x.startswith("0") or y.startswith("0"))       # a leading zero reads like a fraction
        c = _cmp(x, y) if as_text else _cmp(int(x), int(y))
        if c:
            return c
    if len(na) != len(nb):
        return _cmp(len(na), len(nb))
    if ma.group(2) != mb.group(2):
        return _cmp(ma.group(2), mb.group(2))
    sa = [(_APK_SUFFIX[n], int(d or 0)) for n, d in re.findall(r"_([a-z]+)(\d*)", ma.group(3))]
    sb = [(_APK_SUFFIX[n], int(d or 0)) for n, d in re.findall(r"_([a-z]+)(\d*)", mb.group(3))]
    for x, y in zip_longest(sa, sb, fillvalue=(0, 0)):
        if x != y:
            return _cmp(x, y)
    return _cmp(int(ma.group(4) or 0), int(mb.group(4) or 0))


def compare(a: str, b: str, scheme: str = "") -> int:
    if scheme == "dpkg":
        return _compare_dpkg(a, b)
    if scheme == "rpm":
        return _compare_rpm(a, b)
    if scheme == "apk":
        c = _compare_apk(a, b)
        if c is not None:
            return c
    ea, ta = _tokens(a)
    eb, tb = _tokens(b)
    if ea != eb:
        return -1 if ea < eb else 1
    for x, y in zip_longest(ta, tb, fillvalue=None):
        if x is None:
            x = (1, 0, "") if (y is not None and y[0] == 1) else (0, 0, "")
        if y is None:
            y = (1, 0, "") if x[0] == 1 else (0, 0, "")
        if x[0] != y[0]:                       # number vs qualifier: a number beats a pre-release qualifier
            q = x if x[0] == 0 else y
            num_wins = q[1] < 0 or q[1] == 0
            return (1 if x[0] == 1 else -1) if num_wins else (-1 if x[0] == 1 else 1)
        if x[0] == 1:
            if x[1] != y[1]:
                return -1 if x[1] < y[1] else 1
        else:
            if x[1] != y[1]:
                return -1 if x[1] < y[1] else 1
            if x[2] != y[2]:
                return -1 if x[2] < y[2] else 1
    return 0


_key = functools.cmp_to_key(compare)


def sort_versions(vs: Iterable[str]) -> List[str]:
    return sorted(vs, key=_key)


def max_version(vs: Iterable[str], scheme: str = "") -> Optional[str]:
    best = None
    for v in vs:
        if is_version(v) and (best is None or compare(v, best, scheme) > 0):
            best = v
    return best


def min_greater_or_equal(vs: Iterable[str], floor: str, scheme: str = "") -> Optional[str]:
    best = None
    for v in vs:
        if is_version(v) and compare(v, floor, scheme) >= 0 and (best is None or compare(v, best, scheme) < 0):
            best = v
    return best


def major(v: str, scheme: str = "") -> Optional[int]:
    if scheme == "dpkg":
        v = _dpkg_split(v)[1]                        # the epoch ("1:2.36") is not the major version
    elif scheme == "rpm":
        v = _rpm_split(v)[1]
    _, toks = _tokens(v)
    nums = [t[1] for t in toks if t[0] == 1]
    return nums[0] if nums else None


def is_prerelease(v: str) -> bool:
    """True when a qualifier ranks below the plain release (dev/snapshot/alpha/beta/milestone/rc/preview...)."""
    _, toks = _tokens(v)
    return any(t[0] == 0 and t[1] < 0 for t in toks)


def lt(a: str, b: str) -> bool:
    return compare(a, b) < 0


def le(a: str, b: str) -> bool:
    return compare(a, b) <= 0
