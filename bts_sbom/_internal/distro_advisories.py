"""Which OSV ecosystem(s), package name(s) and version answer for one operating-system package.

The single source of truth for the image reader (os-release + package database), the SBOM reader (``pkg:deb`` /
``pkg:apk`` / ``pkg:rpm`` purls with ``distro=`` / ``upstream=`` qualifiers, the Syft/Trivy convention) and SBOM
import. Ecosystem spellings and naming conventions were measured against api.osv.dev on 2026-12-26:

* Debian / Ubuntu file advisories under the SOURCE package and its version; Alpine / Wolfi / Chainguard under the
  apk ORIGIN package.
* The rpm family is not uniform - Rocky Linux lists source names, AlmaLinux binary names, Red Hat both - so both
  names are asked and the answers are united by advisory id. Red Hat is split into BaseOS and AppStream
  repositories from 8; 2.1 to 4 are under ``::as``, 5 under ``::server`` and ``::client``, 6 and 7 ``::server``.
* Fedora, Amazon Linux, Oracle Linux, Photon OS, CentOS Stream and SUSE Linux Enterprise (advisories filed per
  module) are NOT answerable here: each is a named gap, never "0 findings".
* A release api.osv.dev held no data for when measured (2026-12-27) is a named gap too: an empty answer for it says
  nothing about the packages (:func:`no_data_reason`).
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

Query = Tuple[str, str, str]                       # (OSV ecosystem, package name, version)

_DPKG = ("debian", "ubuntu")
_APK = ("alpine", "wolfi", "chainguard")
_NO_DATABASE = {
    "fedora": "Fedora advisories are not published to OSV",
    "amzn": "Amazon Linux advisories are not published to OSV",
    "ol": "Oracle Linux advisories are not published to OSV",
    "photon": "Photon OS has no usable OSV advisory data",
    "sles": "SUSE Linux Enterprise advisories are filed per module in OSV and are not queried",
    "sled": "SUSE Linux Enterprise advisories are filed per module in OSV and are not queried",
    "sle_bci": "SUSE Linux Enterprise advisories are filed per module in OSV and are not queried",
    "centos-stream": "CentOS Stream has no OSV advisory data",
}
_LABEL_GAP = {"fedora": "Fedora", "amzn": "Amazon Linux", "ol": "Oracle Linux", "photon": "Photon OS",
              "sles": "SLES", "sled": "SLES", "sle_bci": "SLES", "centos-stream": "CentOS Stream"}


_CVE_IN = re.compile(r"(?<![0-9A-Z])CVE-\d{4}-\d{4,}(?!\d)")


def cves_of(record: Dict[str, Any]) -> List[str]:
    """Every CVE one advisory record names: its id (DEBIAN-CVE-..., ALPINE-CVE-... embed it), its ``aliases``, and
    ``upstream`` - where distribution advisories list the CVEs they fix.  Order kept, no duplicates."""
    found: List[str] = []
    for text in [record.get("id")] + list(record.get("aliases") or []) + list(record.get("upstream") or []):
        for hit in _CVE_IN.findall(str(text or "").upper()):
            if hit not in found:
                found.append(hit)
    return found


def _major(version_id: str) -> str:
    m = re.match(r"\s*(\d+)", version_id or "")
    return m.group(1) if m else ""


def _minor(version_id: str) -> str:
    m = re.match(r"\s*(\d+)\.(\d+)", version_id or "")
    return "%s.%s" % (m.group(1), m.group(2)) if m else ""


def is_prerelease(version_id: str) -> bool:
    """A development snapshot, not a release line: Alpine edge reports ``VERSION_ID`` as ``3.x.0_alphaYYYYMMDD``.
    Matching it against the ``3.x`` release database (which may not exist yet, where OSV answers 0) would read as clean."""
    return bool(re.search(r"_(?:alpha|pre)\d*|\bedge\b", version_id or "", re.I))


#: releases api.osv.dev held 0 records for, measured 2026-12-27 over 28-60 packages each.  A release with any records,
#: however few (Ubuntu 23.10, 24.10 and 25.04, Mageia 2), is queried: its end of support already keeps a clean answer
#: from counting.  Ubuntu keeps the LTS releases from 14.04 on and every release from 23.10.
_NO_DATA = {
    "debian": lambda major, minor: major <= 6,
    "ubuntu": lambda major, minor: (major, minor) < (23, 10) and not (minor == 4 and major % 2 == 0 and major >= 14),
    "alpine": lambda major, minor: (major, minor) < (3, 2),
    "rhel": lambda major, minor: major <= 1,
    "centos": lambda major, minor: major <= 1,
    "opensuse-leap": lambda major, minor: major == 42,
    "azurelinux": lambda major, minor: major <= 1,
    "mariner": lambda major, minor: major <= 1,
    "mageia": lambda major, minor: major <= 1,
}


def no_data_reason(distro_id: str, version_id: str) -> str:
    """Why an advisory answer for this release would mean nothing; "" for a release with data or one not measured."""
    m = re.match(r"\s*(\d+)(?:\.(\d+))?", version_id or "")
    rule = _NO_DATA.get(distro_id)
    if not m or not rule or (m.group(2) is None and distro_id in ("ubuntu", "alpine")):
        return ""
    if not rule(int(m.group(1)), int(m.group(2) or 0)):
        return ""
    return "the advisory database holds no data for %s %s" % (distro_id, version_id.strip())


def normalize_id(distro_id: str, os_name: str = "") -> str:
    """os-release ``ID`` (or a purl namespace / distro prefix) -> the id this module keys on."""
    d = (distro_id or "").strip().lower()
    d = {"redhat": "rhel", "oracle": "ol", "oraclelinux": "ol", "amazon": "amzn", "amazonlinux": "amzn",
         "opensuse": "opensuse-leap", "cbl-mariner": "mariner"}.get(d, d)
    if d == "centos" and "stream" in (os_name or "").lower():
        return "centos-stream"
    return d


def ecosystems_for(distro_id: str, version_id: str, *, os_name: str = "") -> Dict[str, Any]:
    """``{"label", "ecosystems", "gap", "note"}`` for one distribution release; ``ecosystems`` empty means ``gap``."""
    d, v = normalize_id(distro_id, os_name), (version_id or "").strip()
    out: Dict[str, Any] = {"label": "", "ecosystems": [], "gap": "", "note": "", "distro": d, "version": v}

    def gap(label: str, why: str) -> Dict[str, Any]:
        out.update(label=label, gap=why)
        return out

    def done(label: str, ecosystems: List[str], note: str = "") -> Dict[str, Any]:
        why = no_data_reason(d, v)
        if why:
            return gap(label, why)
        out.update(label=label, ecosystems=ecosystems, note=note)
        return out

    if d == "debian":
        eco = "Debian:%s" % _major(v) if _major(v) else "Debian"
        return done(eco, [eco])
    if d == "ubuntu":
        eco = "Ubuntu:%s" % _minor(v) if _minor(v) else "Ubuntu"
        return done(eco, [eco])
    if d == "alpine":
        if is_prerelease(v):
            return gap("Alpine", "Alpine edge (%s) tracks no fixed release branch" % v)
        if not _minor(v):                            # OSV answers 0 for a release-less "Alpine": that is not "clean"
            return gap("Alpine", "Alpine release number missing (edge or unknown)")
        return done("Alpine:v%s" % _minor(v), ["Alpine:v%s" % _minor(v)])
    if d in ("wolfi", "chainguard"):
        eco = "Wolfi" if d == "wolfi" else "Chainguard"
        return done(eco, [eco])
    if d in ("rocky", "almalinux"):
        base = "Rocky Linux" if d == "rocky" else "AlmaLinux"
        if not _major(v):
            return gap(base, "%s release number missing" % base)
        return done("%s:%s" % (base, _major(v)), ["%s:%s" % (base, _major(v))])
    if d in ("rhel", "centos"):
        major = _major(v)
        if not major:
            return gap("Red Hat", "release number missing")
        if d == "centos" and int(major) >= 9:
            return gap("CentOS Stream", _NO_DATABASE["centos-stream"])
        # measured 2026-12-27: RHEL 2.1 (the only 2.x, filed as "2.1"), 3 and 4 advisories sit under ::as (es, ws and
        # desktop hold the same set), RHEL 5 ::client adds to ::server, 6 and 7 ::server holds all of theirs
        label = "Red Hat:enterprise_linux:%s" % ("2.1" if major == "2" else major)
        suffixes = (("as",) if int(major) <= 4 else ("server", "client") if major == "5"
                    else ("server",) if int(major) <= 7 else ("baseos", "appstream"))
        ecos = [label + "::" + s for s in suffixes]
        note = "CentOS Linux %s is matched against Red Hat Enterprise Linux %s advisories (approximate)" % (major, major) \
            if d == "centos" else ""
        return done(label, ecos, note)
    if d == "opensuse-leap":
        if _major(v) in ("10", "11", "12", "13", "14"):    # ``ID=opensuse`` before Leap 42.1 (2015): 13.2 is not "Leap 13.2"
            return gap("openSUSE", "openSUSE %s predates Leap: no advisory database covers it" % v)
        if not _minor(v):
            return gap("openSUSE", "openSUSE Leap release number missing")
        return done("openSUSE:Leap %s" % _minor(v), ["openSUSE:Leap %s" % _minor(v)])
    if d == "opensuse-tumbleweed":
        return done("openSUSE:Tumbleweed", ["openSUSE:Tumbleweed"])
    if d in ("azurelinux", "mariner"):
        if not _major(v):
            return gap("Azure Linux", "Azure Linux release number missing")
        return done("Azure Linux:%s" % _major(v), ["Azure Linux:%s" % _major(v)])
    if d == "mageia":
        if not _major(v):
            return gap("Mageia", "Mageia release number missing")
        return done("Mageia:%s" % _major(v), ["Mageia:%s" % _major(v)])
    label = _LABEL_GAP.get(d, d or "unknown distribution")
    if _major(v):
        label = "%s:%s" % (label, v)
    return gap(label, _NO_DATABASE.get(d, "no advisory database for distribution %r" % (d or "unknown")))


def advisory_queries(distro_id: str, version_id: str, name: str, version: str, *, source: str = "",
                     source_version: str = "", os_name: str = "") -> Dict[str, Any]:
    """The queries that answer for one installed package. Returns :func:`ecosystems_for`'s dict plus ``queries``
    (the first one is the primary; the others are united with it by advisory id)."""
    info = ecosystems_for(distro_id, version_id, os_name=os_name)
    queries: List[Query] = []
    if info["ecosystems"] and name and version:
        d = info["distro"]
        src, src_ver = source or name, source_version or version
        if d in _DPKG:
            pairs = [(src, src_ver)]
        elif d in _APK:
            pairs = [(src, version)]
        else:
            pairs = [(name, version), (src, src_ver)] if d == "almalinux" else [(src, src_ver), (name, version)]
        for eco in info["ecosystems"]:
            for n, ver in dict.fromkeys(pairs):
                queries.append((eco, n, ver))
    info["queries"] = queries
    return info


def split_sourcerpm(filename: str) -> Tuple[str, str]:
    """``openssl-3.0.7-24.el9.src.rpm`` -> (``openssl``, ``3.0.7-24.el9``); ("", "") when it is not that shape."""
    base = re.sub(r"\.(no)?src\.rpm$", "", (filename or "").strip())
    if base == (filename or "").strip():
        return "", ""
    parts = base.rsplit("-", 2)
    if len(parts) != 3 or not parts[0]:
        return "", ""
    return parts[0], "%s-%s" % (parts[1], parts[2])


def parse_purl(purl: str) -> Optional[Dict[str, str]]:
    """A distro purl (deb / apk / rpm) into its parts, or None."""
    m = re.match(r"^pkg:(deb|apk|rpm)/(?:([^/@?#]+)/)?([^/@?#]+)(?:@([^?#]*))?(?:\?([^#]*))?", str(purl or ""))
    if not m:
        return None
    ptype, ns, name, version, query = m.groups()
    quals = {k: urllib.parse.unquote(v) for k, _, v in (q.partition("=") for q in (query or "").split("&")) if k}
    version = urllib.parse.unquote(version or "")
    epoch = quals.get("epoch", "")
    if ptype == "rpm" and epoch.isdigit() and int(epoch) and ":" not in version:
        version = "%d:%s" % (int(epoch), version)
    return {"type": ptype, "namespace": urllib.parse.unquote(ns or "").lower(), "name": urllib.parse.unquote(name),
            "version": version, "distro": quals.get("distro", ""), "upstream": quals.get("upstream", "")}


def queries_from_purl(purl: str, *, source: str = "", source_version: str = "") -> Optional[Dict[str, Any]]:
    """:func:`advisory_queries` for a distro purl, read the way Syft / Trivy / this tool write it: ``distro=`` names
    the release (``debian-12``, ``rocky-9.3``), ``upstream=`` the source package (``openssl``, ``openssl@3.0.11`` or
    a source rpm file name); ``source``/``source_version`` are what the document states beside a purl without
    ``upstream=``. None for a purl that is not an operating-system package."""
    p = parse_purl(purl)
    if p is None:
        return None
    distro_id, version_id = p["distro"], ""
    head, dash, tail = p["distro"].rpartition("-")
    if dash and tail[:1].isdigit():
        distro_id, version_id = head, tail
    distro_id = distro_id or p["namespace"]
    if p["upstream"]:
        source, source_version = split_sourcerpm(p["upstream"])
        if not source:
            source, _, source_version = p["upstream"].partition("@")
    epoch = p["version"].partition(":")[0] if ":" in p["version"] else ""
    if p["type"] == "rpm" and source_version and epoch.isdigit() and ":" not in source_version:
        source_version = "%s:%s" % (epoch, source_version)
    return advisory_queries(distro_id, version_id, p["name"], p["version"], source=source,
                            source_version=source_version)


__all__ = ["advisory_queries", "ecosystems_for", "is_prerelease", "no_data_reason", "normalize_id", "parse_purl",
           "queries_from_purl", "split_sourcerpm"]
