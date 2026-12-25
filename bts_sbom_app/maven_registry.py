"""Maven Central facts for the patch planner: which versions of a coordinate are PUBLISHED, and is the coordinate relocated.

Why (2026-12-12 finance-Java demo, defect T2): an advisory's "fixed in X" is a statement about the upstream project, not about
the registry.  The planner proposed ``log4j:log4j`` 2.0 and ``bcprov-jdk15on`` 1.78 as "verified clean" although neither version
is on Maven Central - OSV merely knows no advisory for a version that does not exist.  The registry itself is asked here:

  listing(name)      the artifact's ``maven-metadata.xml``  ->  every published version (+ latest / release)
  relocation(name)   ``<distributionManagement><relocation>`` of the LAST published POM  ->  the successor coordinate

Honesty (the answer is tri-state, never a guess):
  * "published" / "not published" are claimed only when Central's index was READ IN FULL (not truncated, not an error page,
    describing the very coordinate that was asked for);
  * unreachable / truncated / odd answers are ``state="unreadable"`` -> the caller records "could not check" (``exists = None``),
    which is neither "exists" nor "missing";
  * a coordinate Central has no listing for at all (HTTP 404) is ``state="not_found"`` - the artifact may live in a private
    repository, so the planner treats it as UNVERIFIABLE rather than as missing;
  * nothing is invented: a successor artifact is reported only when a published POM declares it.

All traffic goes through the app's guarded ``net`` (egress allowlist, retries, circuit breaker, ``net.TRANSPORT`` test hook);
coordinates that are not plain ``[A-Za-z0-9_.-]`` never become URLs.  Only public coordinates leave the machine.
"""
from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from bts_sbom._internal import maven_pom, safe_xml

from . import net, resilience, versions

BASE = "https://repo1.maven.org/maven2"
MAX_METADATA_BYTES = 1_500_000
MAX_POM_BYTES = 400_000

OK, NOT_FOUND, UNREADABLE = "ok", "not_found", "unreadable"


@dataclass
class Listing:
    name: str
    state: str = UNREADABLE
    versions: List[str] = field(default_factory=list)
    latest: str = ""
    release: str = ""
    reason: str = ""
    url: str = ""

    def has(self, version: str) -> Optional[bool]:
        """True / False when Central's index was read; None when it could not be (never a guess)."""
        return (version in self.versions) if self.state == OK else None

    def last(self) -> str:
        """The last published version: <release>, else <latest>, else the highest listed."""
        return self.release or self.latest or (versions.max_version(self.versions) or "")


_LOCK = threading.Lock()
_LISTINGS: Dict[str, Listing] = {}
_RELOCATIONS: Dict[str, Optional[Dict[str, str]]] = {}


def clear_cache() -> None:
    with _LOCK:
        _LISTINGS.clear()
        _RELOCATIONS.clear()


def _split(name: str):
    g, _, a = (name or "").partition(":")
    return (g, a) if g and a and maven_pom.plain_coordinate(g, a) else None


def metadata_url(name: str) -> str:
    ga = _split(name)
    if ga is None:
        raise ValueError("not a plain Maven coordinate: %r" % (name,))
    return "%s/%s/%s/maven-metadata.xml" % (BASE, ga[0].replace(".", "/"), ga[1])


def _text(el, tag: str) -> str:
    for c in el:
        if c.tag == tag:
            return (c.text or "").strip()
    return ""


def parse_metadata(name: str, text: str) -> Listing:
    """Parse one maven-metadata.xml (DOCTYPE/ENTITY refused).  Anything that is not that coordinate's listing is UNREADABLE."""
    ga = _split(name)
    out = Listing(name=name, state=UNREADABLE)
    if ga is None:
        out.reason = "not a plain Maven coordinate"
        return out
    try:
        root = safe_xml.fromstring(text)
    except Exception as exc:                                            # noqa: BLE001 - DOCTYPE, broken XML, anything
        out.reason = "maven-metadata.xml is not usable (%s)" % type(exc).__name__
        return out
    if root.tag != "metadata":
        out.reason = "not a maven-metadata.xml document"
        return out
    if _text(root, "groupId") != ga[0] or _text(root, "artifactId") != ga[1]:
        out.reason = "maven-metadata.xml describes another coordinate (%s:%s)" % (_text(root, "groupId")[:60], _text(root, "artifactId")[:60])
        return out
    vers = next((c for c in root if c.tag == "versioning"), None)
    listed: List[str] = []
    if vers is not None:
        for c in vers:
            if c.tag == "versions":
                listed = [(v.text or "").strip() for v in c if v.tag == "version" and (v.text or "").strip()]
        out.latest, out.release = _text(vers, "latest"), _text(vers, "release")
    out.versions = [v for v in dict.fromkeys(listed) if maven_pom.plain_coordinate("x", "x", v)]
    out.state = OK
    return out


def listing(name: str) -> Listing:
    """Published versions of ``group:artifact`` (cached per process for definite answers; an unreadable one is retried)."""
    with _LOCK:
        hit = _LISTINGS.get(name)
    if hit is not None:
        return hit
    ga = _split(name)
    if ga is None:
        return Listing(name=name, state=UNREADABLE, reason="not a plain Maven coordinate")
    url = metadata_url(name)
    oc = net.fetch_text(url, timeout=15.0, retries=1, limit=MAX_METADATA_BYTES)
    if oc.state == resilience.SUCCESS and isinstance(oc.data, str):
        res = parse_metadata(name, oc.data)
    elif oc.state == resilience.EMPTY_RESULT:
        res = Listing(name=name, state=NOT_FOUND, reason="no maven-metadata.xml on Maven Central (a private repository?)")
    elif oc.state == resilience.PARTIAL_RESULT:
        res = Listing(name=name, state=UNREADABLE, reason="maven-metadata.xml larger than %d bytes - not trusted as complete" % MAX_METADATA_BYTES)
    else:
        res = Listing(name=name, state=UNREADABLE, reason="Maven Central unreachable (%s)" % (oc.reason or "no answer"))
    res.url = url
    if res.state in (OK, NOT_FOUND):
        with _LOCK:
            _LISTINGS[name] = res
    return res


def pom_url(name: str, version: str) -> str:
    ga = _split(name)
    if ga is None or not maven_pom.plain_coordinate("x", "x", version):
        raise ValueError("not a plain Maven coordinate: %r %r" % (name, version))
    return "%s/%s/%s/%s/%s-%s.pom" % (BASE, ga[0].replace(".", "/"), ga[1], version, ga[1], version)


def pom_exists(name: str, version: str) -> Optional[bool]:
    """Second opinion before a version is called "not published": does the POM of exactly this version exist on Central?
    True / False when Central answered (200 / 404), None when it could not be asked (never read as "missing")."""
    try:
        url = pom_url(name, version)
    except ValueError:
        return None
    oc = net.fetch_text(url, timeout=15.0, retries=1, limit=4096)            # only the status matters, not the body
    if oc.state in (resilience.SUCCESS, resilience.PARTIAL_RESULT):
        return True
    if oc.state == resilience.EMPTY_RESULT:
        return False
    return None


def listings(names: Iterable[str], workers: int = 8) -> Dict[str, Listing]:
    """``listing`` for several coordinates, in parallel (one request each)."""
    uniq = list(dict.fromkeys(names))
    if not uniq:
        return {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(uniq)))) as pool:
        return dict(zip(uniq, pool.map(listing, uniq)))


def next_published(lst: Listing, above: str, *, prerelease: bool = False) -> Optional[str]:
    """The smallest PUBLISHED version strictly above ``above`` (pre-releases skipped unless asked for); None when there is none."""
    if lst.state != OK:
        return None
    best: Optional[str] = None
    for v in lst.versions:
        if versions.compare(v, above) <= 0 or (not prerelease and versions.is_prerelease(v)):
            continue
        if best is None or versions.compare(v, best) < 0:
            best = v
    return best


# ------------------------------------------------------------------------------------------------------------ relocation
def _clean(s: str, limit: int = 200) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", s or "").strip()[:limit]


def parse_relocation(name: str, pom_text: str) -> Optional[Dict[str, str]]:
    """``<distributionManagement><relocation>`` of one POM -> {"to": "g:a", "version": ..., "message": ...} (None = none declared).

    The target coordinate must itself be plain (a hostile POM cannot smuggle a path or a placeholder into the report)."""
    ga = _split(name)
    if ga is None:
        return None
    try:
        root = safe_xml.fromstring(pom_text)
    except Exception:                                                   # noqa: BLE001
        return None
    dm = next((c for c in root if c.tag.rsplit("}", 1)[-1] == "distributionManagement"), None)
    rel = next((c for c in (dm if dm is not None else []) if c.tag.rsplit("}", 1)[-1] == "relocation"), None)
    if rel is None:
        return None
    kids = {c.tag.rsplit("}", 1)[-1]: (c.text or "").strip() for c in rel}
    g, a = kids.get("groupId") or ga[0], kids.get("artifactId") or ga[1]
    if (g, a) == ga or not maven_pom.plain_coordinate(g, a):
        return None
    out = {"to": "%s:%s" % (g, a), "message": _clean(kids.get("message", ""))}
    if kids.get("version") and maven_pom.plain_coordinate("x", "x", kids["version"]):
        out["version"] = kids["version"]
    return out


def relocation(name: str, lst: Optional[Listing] = None) -> Optional[Dict[str, str]]:
    """The successor coordinate declared by the LAST published POM of ``name`` (None = none declared OR could not be read).

    The caller learns nothing about "could not read" from the None - that is deliberate: a relocation is recorded only when a
    published POM says so, and its absence is never reported as a fact."""
    with _LOCK:
        if name in _RELOCATIONS:
            return _RELOCATIONS[name]
    lst = lst if lst is not None else listing(name)
    last = lst.last() if lst.state == OK else ""
    ga = _split(name)
    if ga is None or not last or not maven_pom.plain_coordinate("x", "x", last):
        return None
    url = "%s/%s/%s/%s/%s-%s.pom" % (BASE, ga[0].replace(".", "/"), ga[1], last, ga[1], last)
    oc = net.fetch_text(url, timeout=15.0, retries=1, limit=MAX_POM_BYTES)
    if oc.state not in (resilience.SUCCESS, resilience.EMPTY_RESULT) or (oc.state == resilience.SUCCESS and not isinstance(oc.data, str)):
        return None                                                     # unreadable: not cached, not a fact
    res = parse_relocation(name, oc.data) if oc.state == resilience.SUCCESS else None
    if res is not None:
        res["from_version"] = last
    with _LOCK:
        _RELOCATIONS[name] = res
    return res


__all__ = ["Listing", "OK", "NOT_FOUND", "UNREADABLE", "listing", "listings", "metadata_url", "parse_metadata", "next_published",
           "pom_url", "pom_exists", "relocation", "parse_relocation", "clear_cache"]
