"""Version ordering of operating-system packages - dpkg (Debian/Ubuntu), rpm and apk - and which advisory release
an ecosystem string names. The one implementation the scan engine and the app both use: a generic comparator puts
``el9_10`` before ``el9_9`` and calls ``+deb12u1`` equal to ``+deb12u10``.
"""
from __future__ import annotations

import re
from itertools import zip_longest
from typing import Optional, Tuple

_SCHEMES = {"debian": "dpkg", "ubuntu": "dpkg", "alpine": "apk", "wolfi": "apk", "chainguard": "apk",
            "rpm": "rpm", "rocky linux": "rpm", "almalinux": "rpm", "red hat": "rpm", "centos": "rpm",
            "fedora": "rpm", "opensuse": "rpm", "suse": "rpm", "sles": "rpm", "azure linux": "rpm", "mageia": "rpm",
            "amazon linux": "rpm", "oracle linux": "rpm", "photon os": "rpm", "centos stream": "rpm"}


def scheme_of(ecosystem: str) -> str:
    """``"dpkg"`` / ``"apk"`` / ``"rpm"`` for a distro ecosystem (``Debian:12``, ``Rocky Linux:9``), else ``""``."""
    return _SCHEMES.get(str(ecosystem or "").split(":", 1)[0].strip().lower(), "")


def release_of(ecosystem: str) -> str:
    """The release part an advisory is filed for, without the ``:LTS`` marker or a ``::repository`` suffix:
    ``Ubuntu:22.04:LTS`` -> ``22.04``, ``Red Hat:enterprise_linux:9::appstream`` -> ``enterprise_linux:9``."""
    rel = str(ecosystem or "").partition(":")[2].strip()
    rel = rel.split("::", 1)[0]
    return re.sub(r":LTS$", "", rel, flags=re.I).lower()


def same_release(a: str, b: str) -> bool:
    """Do two ecosystem strings name the same distribution release?  An unqualified side matches any release."""
    base_a, base_b = str(a or "").partition(":")[0].lower(), str(b or "").partition(":")[0].lower()
    if base_a != base_b:
        return False
    ra, rb = release_of(a), release_of(b)
    return not ra or not rb or ra == rb


def rpmvercmp(a: str, b: str) -> int:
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


def rpm_split(v: str) -> Tuple[int, str, str]:
    """``[epoch:]version[-release]``; a missing epoch is 0."""
    head, colon, rest = str(v or "").partition(":")
    epoch = 0
    if colon and head.isdigit():
        epoch, v = int(head), rest
    version, dash, release = str(v or "").rpartition("-")
    return (epoch, version, release) if dash else (epoch, release, "")


def compare_rpm(a: str, b: str) -> int:
    ea, va, ra = rpm_split(a)
    eb, vb, rb = rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = rpmvercmp(va, vb)
    if c or not ra or not rb:                       # a bound without a release matches every release of that version
        return c
    return rpmvercmp(ra, rb)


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


def dpkg_split(v: str) -> Tuple[int, str, str]:
    s = str(v or "").strip()
    epoch, sep, rest = s.partition(":")
    if not (sep and epoch.isdigit()):
        epoch, rest = "0", s
    upstream, sep, revision = rest.rpartition("-")
    if not sep:
        upstream, revision = rest, ""
    return int(epoch), upstream, revision


def compare_dpkg(a: str, b: str) -> int:
    ea, ua, ra = dpkg_split(a)
    eb, ub, rb = dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


_APK = re.compile(r"^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$")
_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _cmp(x, y) -> int:
    return (x > y) - (x < y)


def compare_apk(a: str, b: str) -> Optional[int]:
    """apk-tools ordering: numbers, then the letter, then ``_suffix`` (pre-release below none), then ``-rN``.
    None when either side is not an apk version (the caller then uses its generic rules)."""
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


def compare(a: str, b: str, scheme: str) -> Optional[int]:
    """-1 / 0 / 1 under ``scheme``; None when the scheme (or an apk version) cannot be applied."""
    if scheme == "dpkg":
        return compare_dpkg(a, b)
    if scheme == "rpm":
        return compare_rpm(a, b)
    if scheme == "apk":
        return compare_apk(a, b)
    return None


__all__ = ["compare", "compare_apk", "compare_dpkg", "compare_rpm", "dpkg_split", "release_of", "rpm_split",
           "rpmvercmp", "same_release", "scheme_of"]
