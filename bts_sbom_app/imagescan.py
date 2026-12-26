"""Container image analysis: components, OS release and language packages found in the layers of a `docker save`
tar or an OCI image layout (a directory, or that same layout packed into a tar) -- no Docker/Podman daemon, nothing
in the image is ever executed, and nothing is extracted to disk (every read happens in memory, bounded).

Format, verified by reading the real outputs, not assumed:
  * ``docker save`` writes an UNCOMPRESSED tar with ``manifest.json`` (``Config``, ``Layers`` - plain ``<id>/layer.tar``
    paths, already bottom-to-top) at the top level, plus the image config blob as its own ``<digest>.json`` file.
  * An OCI layout (``skopeo``/``buildah``/``docker save --format oci``/``crane``) has ``oci-layout`` + ``index.json``
    at the top, and every blob (manifest, config, layer) content-addressed under ``blobs/sha256/<hex>``; a layer
    blob may itself be gzip-compressed per its ``mediaType``.
  * An overlay filesystem's "whiteout" convention (used by both) is honoured: a layer entry named ``.wh.<name>``
    deletes ``<name>`` as of that layer, ``.wh..wh..opq`` makes a directory opaque (every older entry beneath it is
    hidden). Only a bounded, named set of paths is tracked through this overlay (not a full filesystem): OS release,
    the three native package databases, language-package shapes (dist-info, package.json, jar, .deps.json) and
    executables. An executable's bytes are read once, one at a time, for the build metadata embedded in it
    (``binmeta.py``: Go modules and standard library, cargo-auditable) and then dropped; only the result is kept.
    Everything else in a layer is skipped without being read.

Hostile-input posture (archive is read-only evidence, never trusted): every read is size-bounded BEFORE and DURING
decompression (lazy ``.read(limit+1)``, which is bomb-safe for both ``zipfile`` and ``tarfile`` regardless of what a
header claims), path-traversal names (``..``, absolute, NUL) are rejected, the outer file has a hard size gate, and
a single cumulative byte budget stops the whole scan rather than one hostile member. A member or layer that cannot
be read is named in ``errors``; analysis continues with whatever the rest of the image gives up.

RPM is the two-tier honesty case this file states explicitly: the modern sqlite backend
(``var/lib/rpm/rpmdb.sqlite`` or ``usr/lib/sysimage/rpm/rpmdb.sqlite``) is parsed, including the binary RPM header
tag format inside its ``blob`` column (``NAME``/``VERSION``/``RELEASE``/``EPOCH``/``ARCH``/``SOURCERPM``). The legacy
Berkeley DB (``Packages``) and the NDB (``Packages.db``) backends are detected but NOT decoded: that is reported as
a named gap, never as "0 rpm packages" - and so is an image that names a distribution but has no package database
this module reads.

Which OSV ecosystem, name and version answer for a distribution package is decided in one place,
``bts_sbom/_internal/distro_advisories.py`` (release-qualified; rpm packages asked under source and binary name).
Every package found is listed in the SBOM (``full_sbom``); the ones no advisory database answers for carry a mark
and are counted, never read as clean. An operating-system release past the end of its free security support is a
finding (``os_eol.py``).
AC: BSA-AC-1370, BSA-AC-1371, BSA-AC-1372, BSA-AC-1373, BSA-AC-1374, BSA-AC-1461, BSA-AC-1462, BSA-AC-1463, BSA-AC-1464,
BSA-AC-1465.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import sqlite3
import struct
import tarfile
import tempfile
import zipfile
import urllib.parse
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from bts_sbom._internal import distro_advisories

from . import binmeta, os_eol

SCHEMA = "bts-sbom-app-image/1"

MAX_OUTER_FILE = 2 * 1024 * 1024 * 1024        # the container tar/oci-tar itself
MAX_MANIFEST_BYTES = 16 * 1024 * 1024          # index.json / manifest.json / a config blob
MAX_LAYER_RAW = 300 * 1024 * 1024              # a layer blob as stored (possibly gzip-compressed)
MAX_LAYER_INFLATED = 768 * 1024 * 1024         # that layer once decompressed
MAX_TOTAL_INFLATED = 6 * 1024 * 1024 * 1024    # everything decompressed for one image, rejected layers included (CPU bound)
MAX_ENTRIES_PER_LAYER = 200_000
MAX_OUTER_ENTRIES = 200_000                    # files in the container tar / OCI layout itself
MAX_LAYERS = 1000
MAX_MEMBER = 16 * 1024 * 1024                  # one watched file (os-release, dpkg status, a dist-info METADATA, ...)
MAX_RPMDB_BYTES = 64 * 1024 * 1024
MAX_JAR_BYTES = 64 * 1024 * 1024
MAX_JARS_SCANNED = 200
MAX_BINARIES = 5000                             # executables examined per image
MAX_BINARY_TOTAL = 4 * 1024 * 1024 * 1024       # bytes of executables read per image (none are kept)
MAX_TOTAL = 1024 * 1024 * 1024                 # cumulative bytes actually read across the whole image
# Language ecosystems are queried as they are; a distribution package is queryable when
# ``distro_advisories`` knows a database for its release (see ``_advisory_info``).
LANGUAGE_ECOSYSTEMS = ("pypi", "npm", "maven", "golang", "cargo", "nuget")
QUERYABLE = LANGUAGE_ECOSYSTEMS + ("debian", "ubuntu", "alpine", "wolfi", "chainguard", "rocky linux", "almalinux",
                                   "red hat", "centos", "opensuse", "azure linux", "mageia")
_VERSION = re.compile(r"^\d+(\.\d+)*([.\-+:][A-Za-z0-9.\-+:~]*)?$")


# ------------------------------------------------------------------------------------------------ safe paths
def _safe_member_name(name: str) -> Optional[str]:
    """Normalised posix-relative path, or None for an absolute path, `..`, a NUL, or an empty name."""
    n = name.replace("\\", "/")
    if "\0" in n:
        return None
    if n.startswith("/"):
        n = n[1:]
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


# ------------------------------------------------------------------------------------------------ bounded sources (dir or tar)
class _DirSource:
    """An already-laid-out directory (an extracted OCI layout, or an extracted docker-save tar)."""

    def __init__(self, root: str) -> None:
        self.root = os.path.abspath(root)

    def _resolve(self, name: str) -> Optional[str]:
        safe = _safe_member_name(name)
        if safe is None:
            return None
        full = os.path.join(self.root, *safe.split("/"))
        real, base = os.path.realpath(full), os.path.realpath(self.root)
        if real != base and not real.startswith(base + os.sep):
            return None
        return full

    def exists(self, name: str) -> bool:
        p = self._resolve(name)
        return bool(p and os.path.isfile(p) and not os.path.islink(p))

    def read(self, name: str, limit: int) -> Optional[bytes]:
        p = self._resolve(name)
        if p is None or not os.path.isfile(p) or os.path.islink(p):
            return None
        try:
            if os.path.getsize(p) > limit:
                return None
            with open(p, "rb") as fh:
                data = fh.read(limit + 1)
        except OSError:
            return None
        return None if len(data) > limit else data


class _TarSource:
    """A `docker save` tar, or an OCI layout packed into a tar: read without ever extracting to disk."""

    def __init__(self, tf: tarfile.TarFile) -> None:
        self.tf = tf
        self._by_name: Dict[str, tarfile.TarInfo] = {}
        for n, m in enumerate(tf):                        # one by one, and refused (not cut) past the limit
            if n >= MAX_OUTER_ENTRIES:
                raise ValueError("image archive has more than %d entries" % MAX_OUTER_ENTRIES)
            if not m.isfile() or m.issym() or m.islnk():
                continue
            nm = _safe_member_name(m.name)
            if nm:
                self._by_name[nm] = m

    def exists(self, name: str) -> bool:
        return name in self._by_name

    def read(self, name: str, limit: int) -> Optional[bytes]:
        m = self._by_name.get(name)
        if m is None or m.size > limit:
            return None
        try:
            fh = self.tf.extractfile(m)
            if fh is None:
                return None
            data = fh.read(limit + 1)
        except (tarfile.TarError, OSError):
            return None
        return None if len(data) > limit else data


def _open_source(path: str) -> Tuple[Any, Any]:
    if os.path.isdir(path):
        return _DirSource(path), (lambda: None)
    if os.path.isfile(path):
        size = os.path.getsize(path)
        if size > MAX_OUTER_FILE:
            raise ValueError("image archive is %d bytes, over the %d byte limit" % (size, MAX_OUTER_FILE))
        if not tarfile.is_tarfile(path):
            raise ValueError("not a directory or a readable tar file: %s" % path)
        tf = tarfile.open(path, mode="r:*")
        return _TarSource(tf), tf.close
    raise ValueError("path does not exist: %s" % path)


def kind_of(path: str) -> str:
    """``docker-save`` | ``oci-layout`` | ``""`` (neither)."""
    try:
        src, closer = _open_source(path)
    except ValueError:
        return ""
    try:
        if src.exists("index.json") and src.exists("oci-layout"):
            return "oci-layout"
        if src.exists("manifest.json"):
            return "docker-save"
        return ""
    finally:
        closer()


# ------------------------------------------------------------------------------------------------ bounded decompression
def _bounded_inflate(data: bytes, cap: int, spent: Optional[List[int]] = None) -> bytes:
    """gzip -> bytes, never producing more than `cap` bytes regardless of what the stream claims. Every member is
    read (eStargz layers are many gzip members; stopping at the first one silently loses files). ``spent[0]``
    accumulates what was produced, rejected or not."""
    view, pos, pending, parts, size = memoryview(data), 0, b"", [], 0
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    while True:
        if not pending:
            if pos >= len(view):
                break
            pending = bytes(view[pos:pos + 65536])
            pos += len(pending)
        chunk = d.decompress(pending, min(1 << 23, cap + 1 - size))
        parts.append(chunk)
        size += len(chunk)
        if spent is not None:
            spent[0] += len(chunk)
            if spent[0] > MAX_TOTAL_INFLATED:
                raise ValueError("image decompression budget of %d bytes exceeded" % MAX_TOTAL_INFLATED)
        if size > cap:
            raise ValueError("decompresses past the %d byte cap" % cap)
        pending = d.unconsumed_tail
        if d.eof:
            pending = d.unused_data
            if len(pending) < 2 and pos < len(view):
                more = bytes(view[pos:pos + 65536])
                pending, pos = pending + more, pos + len(more)
            if pending[:2] != b"\x1f\x8b":
                return b"".join(parts)                         # the end (or trailing padding)
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    if not d.eof:
        raise ValueError("truncated gzip stream")
    return b"".join(parts)


def _open_layer_tar(raw: bytes, spent: Optional[List[int]] = None) -> tarfile.TarFile:
    if raw[:2] == b"\x1f\x8b":
        raw = _bounded_inflate(raw, MAX_LAYER_INFLATED, spent)
    elif raw[:3] == b"BZh" or raw[:6] == b"\xfd7zXZ\x00" or raw[:4] == b"\x28\xb5\x2f\xfd":
        raise ValueError("unsupported layer compression (bzip2/xz/zstd)")
    return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")


def _read_json(src: Any, name: str, limit: int = MAX_MANIFEST_BYTES) -> Any:
    data = src.read(name, limit)
    if data is None:
        raise ValueError("%s: missing or over the %d byte limit" % (name, limit))
    try:
        return json.loads(data.decode("utf-8", "replace"))
    except RecursionError:
        # a byte-size limit does not bound nesting depth: "[[[...]]]" is tiny and still blows the recursion
        # limit - a hostile manifest must not crash the scan, so this is the same "cannot be read" ValueError
        # every other unreadable manifest already raises here.
        raise ValueError("%s: too deeply nested to parse" % name) from None


# ------------------------------------------------------------------------------------------------ manifest readers
def _read_docker_save(src: Any, errors: List[str]) -> Tuple[Dict[str, Any], List[str]]:
    manifest = _read_json(src, "manifest.json")
    if not isinstance(manifest, list) or not manifest:
        raise ValueError("manifest.json: empty or not a list")
    if len(manifest) > 1:
        errors.append("manifest.json: %d images in this tar, analysing the first only" % len(manifest))
    m0 = manifest[0]
    config: Dict[str, Any] = {}
    cfg_path = str(m0.get("Config") or "")
    if cfg_path:
        try:
            config = _read_json(src, cfg_path)
        except ValueError as exc:
            errors.append("config %s: %s" % (cfg_path, exc))
    layers = [str(p) for p in (m0.get("Layers") or [])]
    return config if isinstance(config, dict) else {}, layers


def _oci_manifest(src: Any, index: Any, errors: List[str], depth: int) -> Dict[str, Any]:
    """The image manifest behind an index.  Docker's containerd store saves an index that points at a platform index,
    and lists platforms whose blobs are not in the archive: take linux/amd64 first, else the first one present."""
    entries = (index or {}).get("manifests") if isinstance(index, dict) else None
    if not entries or depth > 3:
        raise ValueError("index.json: no usable manifests entry")

    def rank(m: Dict[str, Any]) -> int:
        plat = m.get("platform") or {}
        if plat.get("os") == "unknown":                      # build attestations are not images
            return 3
        return 0 if (plat.get("os"), plat.get("architecture")) == ("linux", "amd64") else 1

    for entry in sorted((m for m in entries if isinstance(m, dict)), key=rank):
        digest = str(entry.get("digest") or "")
        if rank(entry) == 3 or not digest.startswith("sha256:") or not src.exists("blobs/sha256/" + digest[7:]):
            continue
        doc = _read_json(src, "blobs/sha256/" + digest[7:])
        if isinstance(doc, dict) and "manifests" in doc:
            return _oci_manifest(src, doc, errors, depth + 1)
        if len(entries) > 1:
            plat = entry.get("platform") or {}
            errors.append("%d image entries listed, analysed %s/%s only" % (len(entries), plat.get("os", "?"), plat.get("architecture", "?")))
        return doc if isinstance(doc, dict) else {}
    raise ValueError("index.json: none of the listed manifests is in the archive")


def _read_oci(src: Any, errors: List[str]) -> Tuple[Dict[str, Any], List[str]]:
    manifest = _oci_manifest(src, _read_json(src, "index.json"), errors, 0)
    config: Dict[str, Any] = {}
    cfg_digest = str((manifest.get("config") or {}).get("digest") or "")
    if cfg_digest.startswith("sha256:"):
        try:
            config = _read_json(src, "blobs/sha256/" + cfg_digest[len("sha256:"):])
        except ValueError as exc:
            errors.append("image config %s: %s" % (cfg_digest, exc))
    layers = []
    for layer in manifest.get("layers") or []:
        ld = str(layer.get("digest") or "")
        if ld.startswith("sha256:"):
            layers.append("blobs/sha256/" + ld[len("sha256:"):])
        else:
            errors.append("a layer entry has no sha256 digest, skipped")
    return config if isinstance(config, dict) else {}, layers


# ------------------------------------------------------------------------------------------------ whiteouts + the watch list
_DIST_INFO = re.compile(r"(?:^|.*/)[^/]+\.dist-info/METADATA$")
_NODE_PKG = re.compile(r"(?:^|.*/)node_modules/(?:@[^/]+/)?[^/@][^/]*/package\.json$")
_RPM_SQLITE = ("var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite")
_RPM_SQLITE_WAL = tuple(p + "-wal" for p in _RPM_SQLITE)   # rows committed but not yet checkpointed live here
_RPM_LEGACY = ("var/lib/rpm/Packages", "var/lib/rpm/Packages.db", "var/lib/rpm/Packages.db.001", "usr/lib/sysimage/rpm/Packages",
               "usr/lib/sysimage/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages.db.001")
_DPKG_D = "var/lib/dpkg/status.d/"                        # distroless: one stanza per file, no status database
_APK_DBS = ("lib/apk/db/installed", "usr/lib/apk/db/installed", "var/lib/apk/db/installed")   # usr-merged Wolfi: usr/lib
_WATCH_LIMIT = {"os-release": 65536, "dpkg": 64 * 1024 * 1024, "dpkg-d": MAX_MEMBER, "apk": 32 * 1024 * 1024,
                "rpm-sqlite": MAX_RPMDB_BYTES, "rpm-wal": MAX_RPMDB_BYTES, "rpm-legacy": 4096, "dist-info": MAX_MEMBER,
                "node-package": MAX_MEMBER, "jar": MAX_JAR_BYTES, "deps-json": MAX_MEMBER}


def _watch_kind(path: str) -> str:
    if path in ("etc/os-release", "usr/lib/os-release"):
        return "os-release"
    if path == "var/lib/dpkg/status":
        return "dpkg"
    if path.startswith(_DPKG_D) and not path.endswith(".md5sums"):
        return "dpkg-d"
    if path in _APK_DBS:
        return "apk"
    if path in _RPM_SQLITE:
        return "rpm-sqlite"
    if path in _RPM_SQLITE_WAL:
        return "rpm-wal"
    if path in _RPM_LEGACY:
        return "rpm-legacy"
    if _DIST_INFO.match(path):
        return "dist-info"
    if _NODE_PKG.match(path):
        return "node-package"
    if path.lower().endswith(".jar"):
        return "jar"
    if path.endswith(".deps.json"):
        return "deps-json"
    return ""


def _whiteout(name: str) -> Tuple[bool, bool, str]:
    """-> (is_whiteout, is_opaque, the path it deletes or makes opaque)."""
    base = name.rsplit("/", 1)[-1]
    directory = name[: -len(base)].rstrip("/")
    if base == ".wh..wh..opq":
        return True, True, directory
    if base.startswith(".wh."):
        real = base[len(".wh."):]
        return True, False, (directory + "/" + real) if directory else real
    return False, False, ""


def _scan_layers(src: Any, layer_names: List[str]) -> Tuple[Dict[str, bytes], Dict[str, int], List[str], Dict[str, Any]]:
    """Whiteout-aware overlay of ONLY the watched paths across all layers (bottom to top); returns their final
    surviving content, which layer index last provided it, every error met along the way, and what the surviving
    executables' embedded build metadata says (``{"found": {path: (layer, metadata)}, "examined": n}``)."""
    contents: Dict[str, bytes] = {}
    provenance: Dict[str, int] = {}
    errors: List[str] = []
    budget = [0]
    inflated = [0]
    jars_seen = [0]
    binaries: Dict[str, Tuple[int, Dict[str, Any]]] = {}
    examined, binary_bytes = [0], [0]
    unexamined: List[str] = []

    def spend(n: int) -> None:
        budget[0] += n
        if budget[0] > MAX_TOTAL:
            raise ValueError("image read budget of %d bytes exceeded" % MAX_TOTAL)

    for i, lname in enumerate(layer_names[:MAX_LAYERS]):
        if inflated[0] > MAX_TOTAL_INFLATED:
            errors.append("decompression budget used up: the last %d layer(s) were not read" % (len(layer_names[:MAX_LAYERS]) - i))
            break
        raw = src.read(lname, MAX_LAYER_RAW)
        if raw is None:
            errors.append("%s: missing or over the %d byte layer limit, not read" % (lname, MAX_LAYER_RAW))
            continue
        try:
            tf = _open_layer_tar(raw, inflated)
            members = []
            for m in tf:                                  # one by one: never more entries in memory than the limit
                if len(members) >= MAX_ENTRIES_PER_LAYER:
                    errors.append("%s: more than %d entries, the rest of the layer was not read" % (lname, MAX_ENTRIES_PER_LAYER))
                    break
                members.append(m)
        except (tarfile.TarError, ValueError, EOFError, OSError, zlib.error) as exc:
            errors.append("%s: %s: %s" % (lname, type(exc).__name__, exc))
            continue
        deletions: List[Tuple[bool, str]] = []
        additions: List[Tuple[str, tarfile.TarInfo, str]] = []
        replaced: List[str] = []
        for m in members:
            nm = _safe_member_name(m.name)
            if nm is None:
                continue
            is_wh, opaque, affected = _whiteout(nm)
            if is_wh:
                deletions.append((opaque, affected))
                continue
            if not m.isdir():
                replaced.append(nm)          # a later file or link at this path replaces what an earlier layer put there
            if not m.isfile() or m.issym() or m.islnk():
                continue
            kind = _watch_kind(nm)
            if not kind and m.mode & 0o111 and m.size >= 64:
                kind = "binary"
            if kind:
                additions.append((nm, m, kind))
        for _opaque, affected in deletions:
            # a whiteout of a directory (opaque or not) removes everything beneath it, not only an entry of that name
            prefix = affected + "/"
            for key in [k for k in contents if k == affected or k.startswith(prefix)]:
                contents.pop(key, None)
                provenance.pop(key, None)
            for key in [k for k in binaries if k == affected or k.startswith(prefix)]:
                binaries.pop(key, None)
        for nm in replaced:
            binaries.pop(nm, None)
        for nm, m, kind in additions:
            if kind == "binary":
                try:
                    fh = tf.extractfile(m)
                    head = fh.read(64) if fh is not None else b""
                    if not binmeta.is_candidate(head):
                        continue                          # a script or other non-executable format
                    if (m.size > binmeta.MAX_BINARY_BYTES or examined[0] >= MAX_BINARIES
                            or binary_bytes[0] + m.size > MAX_BINARY_TOTAL):
                        unexamined.append(nm)
                        continue
                    data = head + fh.read(m.size - len(head))
                except (tarfile.TarError, OSError) as exc:
                    errors.append("%s: unreadable (%s)" % (nm, type(exc).__name__))
                    continue
                examined[0] += 1
                binary_bytes[0] += len(data)
                meta = binmeta.packages_from_bytes(data, nm)
                if meta["packages"] or meta["errors"]:
                    binaries[nm] = (i, meta)
                continue
            limit = _WATCH_LIMIT.get(kind, MAX_MEMBER)
            if kind == "jar":
                if jars_seen[0] >= MAX_JARS_SCANNED:
                    continue
                jars_seen[0] += 1
            if m.size > limit:
                errors.append("%s: %d bytes, over the %d byte limit, not read" % (nm, m.size, limit))
                continue
            try:
                fh = tf.extractfile(m)
                data = fh.read(limit + 1) if fh is not None else None
            except (tarfile.TarError, OSError) as exc:
                errors.append("%s: unreadable (%s)" % (nm, type(exc).__name__))
                continue
            if data is None or len(data) > limit:
                errors.append("%s: larger than declared or unreadable, not used" % nm)
                continue
            spend(len(data))
            contents[nm] = data
            provenance[nm] = i
        tf.close()
    if unexamined:
        errors.append("%d executable(s) over the size or count limit were not analysed, e.g. %s" % (len(unexamined), unexamined[0]))
    return contents, provenance, errors, {"found": binaries, "examined": examined[0]}


# ------------------------------------------------------------------------------------------------ OS release
def _parse_os_release(data: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def _alpine_qualifier(version_id: str) -> str:
    if distro_advisories.is_prerelease(version_id):       # edge: no release line, so no release in the component tag
        return ""
    m = re.match(r"^(\d+)\.(\d+)", version_id)
    return "v%s.%s" % (m.group(1), m.group(2)) if m else ""


# rpm distributions: os-release ID -> (component tag, how many parts of VERSION_ID name the release)
_RPM_TAGS = {"rocky": ("rocky linux", 1), "almalinux": ("almalinux", 1), "rhel": ("red hat", 1), "centos": ("centos", 1),
             "centos-stream": ("centos stream", 1), "fedora": ("fedora", 1), "amzn": ("amazon linux", 1),
             "ol": ("oracle linux", 1), "photon": ("photon os", 2), "opensuse-leap": ("opensuse", 2),
             "sles": ("sles", 2), "azurelinux": ("azure linux", 1), "mariner": ("azure linux", 1), "mageia": ("mageia", 1)}


def _release_part(version_id: str, parts: int) -> str:
    m = re.match(r"\s*(\d+)(?:\.(\d+))?", version_id or "")
    if not m:
        return ""
    return "%s.%s" % (m.group(1), m.group(2)) if parts > 1 and m.group(2) is not None else m.group(1)


def _distro_ecosystem(family: str, os_release: Dict[str, str]) -> Tuple[str, bool]:
    """-> (component ecosystem tag, confident): the distribution and, when os-release states it, its release."""
    osid = distro_advisories.normalize_id(os_release.get("ID") or "", os_release.get("NAME") or "")
    if family == "dpkg":
        if osid == "debian":
            major = (os_release.get("VERSION_ID") or "").split(".")[0]
            return ("debian:%s" % major if major else "debian"), True
        if osid == "ubuntu":
            vid = os_release.get("VERSION_ID") or ""
            return ("ubuntu:%s" % vid if vid else "ubuntu"), True
        if osid:                                      # a debian derivative (devuan, linuxmint, ...): family, not the exact distro
            return "debian", False
        return "dpkg", False
    if family == "apk":
        if osid == "alpine":
            q = _alpine_qualifier(os_release.get("VERSION_ID") or "")
            return ("alpine:%s" % q if q else "alpine"), True
        if osid in ("wolfi", "chainguard"):
            return osid, True
        return "apk", False
    if family == "rpm":
        if osid == "opensuse-tumbleweed":
            return "opensuse:tumbleweed", True
        if osid not in _RPM_TAGS:
            return "rpm", False
        tag, parts = _RPM_TAGS[osid]
        release = _release_part(os_release.get("VERSION_ID") or "", parts)
        if osid == "opensuse-leap":
            release = "leap %s" % release if release else ""
        return ("%s:%s" % (tag, release) if release else tag), True
    return family, False


# component tag base -> distribution id, for a component that carries only its tag (no os-release at hand)
_TAG_IDS = dict({tag: osid for osid, (tag, _parts) in _RPM_TAGS.items() if osid != "mariner"},
                debian="debian", ubuntu="ubuntu", alpine="alpine", wolfi="wolfi", chainguard="chainguard")


def _advisory_info(c: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """What ``distro_advisories`` says about one distribution component (None: not a distribution package): the
    info the image reader attached, else derived from its tag (``debian:12``, ``opensuse:leap 15.6``)."""
    if isinstance(c.get("advisory"), dict):
        return c["advisory"]
    base, _, release = str(c.get("ecosystem") or "").partition(":")
    osid = _TAG_IDS.get(base)
    if osid is None:
        return None
    if base == "opensuse":
        osid = "opensuse-tumbleweed" if release == "tumbleweed" else "opensuse-leap"
        release = release.replace("leap", "").strip() if osid == "opensuse-leap" else ""
    name, version = str(c.get("name") or ""), str(c.get("version") or "")
    return distro_advisories.advisory_queries(osid, release.lstrip("v"), name, version, source=c.get("source") or "",
                                              source_version=c.get("source_version") or "")


# ------------------------------------------------------------------------------------------------ dpkg / apk
def _dpkg_packages(data: bytes, require_status: bool = True) -> List[Dict[str, str]]:
    out = []
    for stanza in data.decode("utf-8", "replace").split("\n\n"):
        fields: Dict[str, str] = {}
        last = ""
        for line in stanza.splitlines():
            if line[:1] in (" ", "\t") and last:        # RFC822 continuation line
                fields[last] += " " + line.strip()
                continue
            key, sep, value = line.partition(":")
            if sep:
                key = key.strip()
                fields[key] = value.strip()
                last = key
        # "Status: <want> <flag> <state>": only not-installed and config-files mean no files are on disk. A status.d
        # stanza (distroless) has no Status line at all - the file existing is what records the installation.
        status = fields.get("Status", "").lower().split()
        present = status[-1] not in ("not-installed", "config-files") if status else not require_status
        if fields.get("Package") and present:
            src = fields.get("Source", "").split()                   # "name" or "name (version)": advisories name the source
            out.append({"name": fields["Package"], "version": fields.get("Version", ""), "arch": fields.get("Architecture", ""),
                        "source": src[0] if src else fields["Package"],
                        "source_version": src[1].strip("()") if len(src) > 1 else fields.get("Version", "")})
    return out


def _apk_packages(data: bytes) -> List[Dict[str, str]]:
    out = []
    cur: Dict[str, str] = {}
    for line in data.decode("utf-8", "replace").splitlines():
        if not line.strip():
            if cur.get("name"):
                out.append(cur)
            cur = {}
            continue
        if len(line) >= 2 and line[1] == ":":
            tag, value = line[0], line[2:]
            if tag == "P":
                cur["name"] = value
            elif tag == "V":
                cur["version"] = value
            elif tag == "A":
                cur["arch"] = value
            elif tag == "o":
                cur["source"] = value
    if cur.get("name"):
        out.append(cur)
    return out


# ------------------------------------------------------------------------------------------------ rpm (sqlite backend only)
_RPM_NAME, _RPM_VERSION, _RPM_RELEASE, _RPM_EPOCH, _RPM_ARCH, _RPM_SOURCERPM = 1000, 1001, 1002, 1003, 1022, 1044
_RPM_STRING_TYPES = (6, 8, 9)                           # STRING, STRING_ARRAY (first element only), I18NSTRING
_RPM_INT32_TYPE = 4


def rpm_header(blob: bytes) -> Dict[int, Any]:
    """The RPM header tag format used by every rpmdb backend (bin header region: il, dl, il*16-byte index
    entries, then the data store) - decodes STRING / STRING_ARRAY / I18NSTRING / INT32 tags only, which is
    everything NAME/VERSION/RELEASE/EPOCH/ARCH/SOURCERPM need."""
    if len(blob) < 8:
        raise ValueError("short rpm header blob")
    il, dl = struct.unpack_from(">II", blob, 0)
    if il < 0 or il > 100_000 or dl < 0 or dl > len(blob):
        raise ValueError("implausible rpm header index/data sizes")
    entries_end = 8 + il * 16
    if entries_end + dl > len(blob):
        raise ValueError("rpm header index runs past the blob")
    store = blob[entries_end:entries_end + dl]
    out: Dict[int, Any] = {}
    for i in range(il):
        tag, typ, off, _count = struct.unpack_from(">iIII", blob, 8 + i * 16)
        if tag <= 0 or off < 0 or off > len(store):
            continue
        if typ in _RPM_STRING_TYPES:
            end = store.find(b"\x00", off)
            if end >= 0:
                out[tag] = store[off:end].decode("utf-8", "replace")
        elif typ == _RPM_INT32_TYPE and off + 4 <= len(store):
            out[tag] = struct.unpack_from(">I", store, off)[0]
    return out


def _rpm_packages_from_sqlite(data: bytes, wal: bytes = b"") -> List[Dict[str, str]]:
    """Writes the (already size-bounded) rpmdb.sqlite bytes, and its write-ahead log when the image has one, to a
    throw-away private folder - sqlite3 has no in-memory byte-buffer API - reads them, then always deletes them."""
    out: List[Dict[str, str]] = []
    folder = tempfile.mkdtemp(prefix="bts_rpmdb_")
    tmp = os.path.join(folder, "rpmdb.sqlite")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
        if wal:
            with open(tmp + "-wal", "wb") as fh:
                fh.write(wal)
        # "immutable" makes SQLite skip the log, so it is used only when there is no log to apply
        con = sqlite3.connect(Path(tmp).as_uri() + ("" if wal else "?mode=ro&immutable=1"), uri=True)
        try:
            for (blob,) in con.execute("SELECT blob FROM Packages"):
                if not isinstance(blob, (bytes, bytearray)) or len(blob) > 4_000_000:
                    continue
                try:
                    h = rpm_header(bytes(blob))
                except (ValueError, struct.error):
                    continue
                name = h.get(_RPM_NAME, "")
                if not name or name == "gpg-pubkey":           # an imported signing key, not software
                    continue
                version = str(h.get(_RPM_VERSION, ""))
                release = str(h.get(_RPM_RELEASE, ""))
                epoch = h.get(_RPM_EPOCH)
                ver = version + ("-" + release if release else "")
                source, source_version = distro_advisories.split_sourcerpm(str(h.get(_RPM_SOURCERPM, "")))
                if isinstance(epoch, int) and epoch:
                    ver = "%d:%s" % (epoch, ver)
                    if source_version:
                        source_version = "%d:%s" % (epoch, source_version)
                out.append({"name": name, "version": ver, "arch": str(h.get(_RPM_ARCH, "")),
                            "source": source or name, "source_version": source_version or ver})
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise ValueError("rpmdb.sqlite: %s" % exc) from exc
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return out


# ------------------------------------------------------------------------------------------------ language packages
def _dist_info_package(data: bytes) -> Optional[Tuple[str, str]]:
    name = version = ""
    for line in data.decode("utf-8", "replace").splitlines():
        if line.startswith("Name:") and not name:
            name = line[len("Name:"):].strip()
        elif line.startswith("Version:") and not version:
            version = line[len("Version:"):].strip()
        if name and version:
            break
    return (name, version) if name and version else None


def _node_package(data: bytes) -> Optional[Tuple[str, str]]:
    try:
        meta = json.loads(data.decode("utf-8-sig", "replace"))
    except (ValueError, RecursionError):           # a deeply nested package.json is tiny bytes but blows the recursion limit
        return None
    name, version = meta.get("name"), meta.get("version") if isinstance(meta, dict) else (None, None)
    if isinstance(name, str) and isinstance(version, str) and _VERSION.match(version):
        return name, version
    return None


def _jar_maven_components(data: bytes) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist()[:5000]:
                n = info.filename
                if n.startswith("META-INF/maven/") and n.endswith("/pom.properties") and info.file_size <= 65536:
                    try:
                        body = zf.read(info)
                    except (zipfile.BadZipFile, OSError):
                        continue
                    props: Dict[str, str] = {}
                    for line in body.decode("utf-8", "replace").splitlines():
                        k, sep, v = line.partition("=")
                        if sep and not k.lstrip().startswith("#"):
                            props[k.strip()] = v.strip()
                    if props.get("groupId") and props.get("artifactId") and props.get("version"):
                        out.append((props["groupId"] + ":" + props["artifactId"], props["version"]))
    except (zipfile.BadZipFile, OSError, EOFError):
        pass
    return out


# ------------------------------------------------------------------------------------------------ purl + component collection
# component tag base -> purl namespace of the rpm distributions
_RPM_NAMESPACE = {"rpm": "", "rocky linux": "rocky", "almalinux": "almalinux", "red hat": "redhat", "centos": "centos",
                  "centos stream": "centos", "fedora": "fedora", "amazon linux": "amzn", "oracle linux": "oracle",
                  "photon os": "photon", "opensuse": "opensuse", "sles": "sles", "azure linux": "azurelinux", "mageia": "mageia"}


def _purl(ecosystem: str, name: str, version: str) -> str:
    base_eco = ecosystem.split(":", 1)[0]
    if base_eco == "maven" and ":" in name:
        base = "pkg:maven/%s/%s" % tuple(name.split(":", 1))
    elif base_eco == "npm":
        base = "pkg:npm/" + name.replace("@", "%40", 1)
    elif base_eco == "pypi":
        base = "pkg:pypi/" + name.lower()
    elif base_eco == "golang":
        base = "pkg:golang/" + urllib.parse.quote(name, safe="/")
    elif base_eco in ("cargo", "nuget"):
        base = "pkg:%s/%s" % (base_eco, urllib.parse.quote(name, safe=""))
    elif base_eco in ("debian", "dpkg"):
        base = "pkg:deb/debian/" + name
    elif base_eco == "ubuntu":
        base = "pkg:deb/ubuntu/" + name
    elif base_eco in ("alpine", "apk"):
        base = "pkg:apk/alpine/" + name
    elif base_eco in ("wolfi", "chainguard"):
        base = "pkg:apk/%s/%s" % (base_eco, name)
    elif base_eco in _RPM_NAMESPACE:
        namespace = _RPM_NAMESPACE[base_eco]
        base = "pkg:rpm/%s%s" % (namespace + "/" if namespace else "", name.replace(" ", "%20"))
        version = version.partition(":")[2] if ":" in version else version     # the epoch is a qualifier in rpm purls
    else:
        base = "pkg:generic/" + name.replace("@", "%40").replace(" ", "%20")
    return base + ("@" + version if version else "")


def _distro_qualifiers(ecosystem: str, name: str, version: str, source: str, source_version: str,
                       arch: str = "", distro: str = "") -> str:
    """``?distro=debian-12&upstream=openssl`` - what a reader of the SBOM needs to look the package up: the release
    and, when it differs, the SOURCE package advisories are filed under (the Syft / purl convention; rpm names the
    source rpm file and carries arch and epoch)."""
    base, _, release = ecosystem.partition(":")
    quals: List[str] = []
    if base in ("debian", "ubuntu", "alpine"):
        if release:
            quals.append("distro=%s-%s" % (base, release.lstrip("v")))
        if source and (source != name or (source_version and source_version != version)):
            upstream = source + ("@" + source_version if source_version and source_version != version else "")
            quals.append("upstream=" + urllib.parse.quote(upstream, safe=".-_~"))
    elif base in ("wolfi", "chainguard"):
        quals.append("distro=" + urllib.parse.quote(distro or base, safe=".-_~"))
        if source and source != name:
            quals.append("upstream=" + urllib.parse.quote(source, safe=".-_~"))
    elif base in _RPM_NAMESPACE:
        epoch = version.partition(":")[0] if ":" in version else ""
        if arch:
            quals.append("arch=" + urllib.parse.quote(arch, safe=".-_~"))
        if distro:
            quals.append("distro=" + urllib.parse.quote(distro, safe=".-_~"))
        if epoch:
            quals.append("epoch=" + epoch)
        if source and (source != name or (source_version and source_version != version)):
            plain = (source_version or version).rpartition(":")[2]
            quals.append("upstream=" + urllib.parse.quote("%s-%s.src.rpm" % (source, plain), safe=".-_~"))
    return "?" + "&".join(quals) if quals else ""


class _Components:
    def __init__(self) -> None:
        self._rows: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def add(self, name: str, version: str, ecosystem: str, found_in: str, confidence: str, layer: Optional[int], **extra: Any) -> None:
        key = (ecosystem, name)
        old = self._rows.get(key)
        if old and (old["version"] or not version):
            if version and old["version"] != version:
                key = (ecosystem, name + "@" + version)
                if key in self._rows:
                    return
            else:
                return
        purl = _purl(ecosystem, name, version) + _distro_qualifiers(ecosystem, name, version, extra.get("source", ""),
                                                                   extra.get("source_version", ""), extra.get("arch", ""),
                                                                   extra.get("distro", ""))
        row = dict({"name": name, "version": version, "ecosystem": ecosystem, "purl": purl,
                    "found_in": found_in, "confidence": confidence, "layer": layer}, **extra)
        self._rows[key] = row

    def values(self) -> List[Dict[str, Any]]:
        return sorted(self._rows.values(), key=lambda c: (c["ecosystem"], c["name"], c["version"]))


def _deps_json_packages(data: bytes) -> List[Tuple[str, str]]:
    """NuGet packages a .NET application's *.deps.json records (its own project entries are not packages)."""
    try:
        doc = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):   # deep nesting is tiny bytes but blows the recursion limit
        return []
    libs = doc.get("libraries") if isinstance(doc, dict) else None
    out: List[Tuple[str, str]] = []
    for key, meta in (libs.items() if isinstance(libs, dict) else ()):
        if isinstance(meta, dict) and meta.get("type") in ("package", "runtimepack"):
            name, _, version = str(key).rpartition("/")
            if name.startswith("runtimepack."):
                name = name[len("runtimepack."):]
            if name and version:
                out.append((name, version))
    return out


# ------------------------------------------------------------------------------------------------ public
def inspect(path: str) -> Dict[str, Any]:
    """Analyse one container image. ValueError for a path that is not a recognised image layout, or that cannot be
    opened; errors inside an otherwise-readable image are recorded in ``errors`` and analysis continues."""
    src, closer = _open_source(path)
    try:
        errors: List[str] = []
        if src.exists("index.json") and src.exists("oci-layout"):
            kind = "oci-layout"
            config, layer_names = _read_oci(src, errors)
        elif src.exists("manifest.json"):
            kind = "docker-save"
            config, layer_names = _read_docker_save(src, errors)
        else:
            raise ValueError("not a recognised container image layout (need index.json+oci-layout, or manifest.json): %s" % path)
        if not layer_names:        # nothing to read is a failure, never an empty inventory
            raise ValueError("no layers found in the image: %s" % path)
        contents, provenance, layer_errors, binaries = _scan_layers(src, layer_names)
        errors += layer_errors
        return _build_result(kind, config, layer_names, contents, provenance, errors, binaries)
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, UnicodeDecodeError, OSError, struct.error) as exc:
        raise ValueError("cannot read the image: %s: %s" % (type(exc).__name__, exc)) from exc
    finally:
        closer()


def _history_commands(config: Dict[str, Any], n_layers: int) -> List[str]:
    """Best-effort: the image config's ``history`` interleaves metadata-only steps (``empty_layer``) with the
    real layers, in the same order - so the Nth non-empty history entry SHOULD be layer N. Not attested; a
    mismatched count is reported as a note, not trusted silently."""
    real = [str(h.get("created_by") or "") for h in (config.get("history") or []) if not h.get("empty_layer")]
    return real[:n_layers] + [""] * max(0, n_layers - len(real))


def _build_result(kind: str, config: Dict[str, Any], layer_names: List[str], contents: Dict[str, bytes],
                  provenance: Dict[str, int], errors: List[str], binaries: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    comps = _Components()
    findings: List[Dict[str, str]] = []
    os_release: Dict[str, str] = {}
    for key in ("etc/os-release", "usr/lib/os-release"):
        if key in contents:
            os_release = _parse_os_release(contents[key])
            break

    osid = distro_advisories.normalize_id(os_release.get("ID") or "", os_release.get("NAME") or "")
    version_id = (os_release.get("VERSION_ID") or "").strip()
    distro = "%s-%s" % (osid, version_id) if version_id else osid
    os_databases = 0                                          # package databases read (or recognised) in this image

    dpkg_paths = [p for p in ["var/lib/dpkg/status"] if p in contents] + sorted(p for p in contents if _watch_kind(p) == "dpkg-d")
    if dpkg_paths:
        eco, _conf = _distro_ecosystem("dpkg", os_release)
        os_databases += 1
        for path in dpkg_paths:
            for p in _dpkg_packages(contents[path], require_status=not path.startswith(_DPKG_D)):
                comps.add(p["name"], p["version"], eco, path, "declared", provenance.get(path), arch=p.get("arch", ""),
                          source=p["source"], source_version=p["source_version"])

    for apk_path in _APK_DBS:
        if apk_path in contents:
            eco, _conf = _distro_ecosystem("apk", os_release)
            os_databases += 1
            for p in _apk_packages(contents[apk_path]):
                comps.add(p["name"], p["version"], eco, apk_path, "declared", provenance.get(apk_path), arch=p.get("arch", ""),
                          source=p.get("source") or p["name"], distro=distro if eco in ("wolfi", "chainguard") else "")
            break

    rpm_sqlite_path = next((p for p in _RPM_SQLITE if p in contents), None)
    if rpm_sqlite_path:
        os_databases += 1
        eco, _conf = _distro_ecosystem("rpm", os_release)
        log_path = rpm_sqlite_path + "-wal"
        log = contents.get(log_path, b"")
        if log and provenance.get(log_path, 0) < provenance.get(rpm_sqlite_path, 0):
            # SQLite would replay it onto a database it was not written for and report older packages
            errors.append("%s: the write-ahead log is from an earlier layer than the database and was not applied" % log_path)
            log = b""
        try:
            for p in _rpm_packages_from_sqlite(contents[rpm_sqlite_path], log):
                comps.add(p["name"], p["version"], eco, rpm_sqlite_path, "declared", provenance.get(rpm_sqlite_path), arch=p.get("arch", ""),
                          source=p["source"], source_version=p["source_version"], distro=distro)
        except ValueError as exc:
            errors.append(str(exc))
    elif any(p in contents for p in _RPM_LEGACY):
        legacy = next(p for p in _RPM_LEGACY if p in contents)
        os_databases += 1
        errors.append("%s: a Berkeley DB/NDB rpm database, its packages were not read" % legacy)
        findings.append({"id": "IMG-RPM-UNSUPPORTED", "severity": "INFO",
                         "title": "rpm 데이터베이스가 있지만 Berkeley DB/NDB 형식은 해석하지 않는다 (sqlite 백엔드만 지원)",
                         "evidence": legacy, "cwe": ""})

    for name, data in list(contents.items()):
        kind_tag = _watch_kind(name)
        if kind_tag == "dist-info":
            got = _dist_info_package(data)
            if got:
                comps.add(got[0], got[1], "pypi", name, "declared", provenance.get(name))
        elif kind_tag == "node-package":
            got = _node_package(data)
            if got:
                comps.add(got[0], got[1], "npm", name, "declared", provenance.get(name))
        elif kind_tag == "jar":
            for pkg_name, version in _jar_maven_components(data):
                comps.add(pkg_name, version, "maven", name, "declared", provenance.get(name))
        elif kind_tag == "deps-json":
            for pkg_name, version in _deps_json_packages(data):
                comps.add(pkg_name, version, "nuget", name, "declared", provenance.get(name))

    found = (binaries or {}).get("found") or {}
    binary_notes: List[str] = []
    for path, (layer, meta) in sorted(found.items()):
        for p in meta["packages"]:
            comps.add(p["name"], p["version"], p["ecosystem"], path, "declared", layer)
        if meta["errors"]:            # an unread module list is a gap; a (devel) main module is only worth a note
            (binary_notes if meta["packages"] else errors).extend(str(e) for e in meta["errors"])

    layers = [{"index": i, "path": p, "command": c}
             for i, (p, c) in enumerate(zip(layer_names, _history_commands(config, len(layer_names))))]
    not_measured = ["레지스트리나 docker 데몬에 연결하지 않았다 (정적 분석 전용)",
                    "레이어 내 서명(코사인 등)의 유효성은 검증하지 않았다",
                    "RPM Berkeley DB/NDB 백엔드는 지원하지 않는다 (감지만 한다)",
                    "레이어 메타데이터(history)와 실제 레이어의 1:1 대응은 확정이 아니라 최선 추정이다"]
    examined = (binaries or {}).get("examined") or 0
    if examined:
        with_modules = sum(1 for _layer, meta in found.values() if meta["packages"])
        not_measured.append("실행 파일 %d개를 검사해 %d개에서 빌드 메타데이터(Go·cargo-auditable)를 읽었다; 메타데이터가 없는 "
                            "바이너리(C/C++ 등)의 구성요소는 식별하지 않았다" % (examined, with_modules))
        if with_modules:
            not_measured.append("배포판 패키지가 설치한 바이너리도 모듈 버전으로 대조한다 (배포판의 백포트 패치는 반영되지 않을 수 있다)")
    not_measured += binary_notes[:5]

    rows = comps.values()
    derivative = False
    for c in rows:
        base = c["ecosystem"].partition(":")[0]
        if base not in _TAG_IDS and base not in _RPM_NAMESPACE and base not in ("apk", "dpkg"):
            continue                                                      # a language package
        if base == "debian" and osid != "debian":
            derivative = True                                             # matched against Debian as a whole (tag only)
            continue
        c["advisory"] = distro_advisories.advisory_queries(osid, version_id, c["name"], c["version"], source=c.get("source", ""),
                                                           source_version=c.get("source_version", ""),
                                                           os_name=os_release.get("NAME") or "")
    if derivative:
        not_measured.append("파생 배포판(%s)은 Debian 전체 릴리스 권고로 대조했다 (근사값)" % osid)
    gapped: Dict[str, int] = {}
    for c in rows:
        why = (c.get("advisory") or {}).get("gap")
        if why:
            gapped[why] = gapped.get(why, 0) + 1
    not_measured += ["%d개 패키지는 취약점을 대조하지 않았다: %s" % (n, why) for why, n in sorted(gapped.items())]

    if osid and not os_databases:          # a distribution with no package database read is a gap, never "0 packages"
        errors.append("%s: no package database found, operating-system packages were not inventoried" % (osid + (" " + version_id if version_id else "")))
    support = os_eol.support_status(osid, version_id, support_end=os_release.get("SUPPORT_END") or "") if osid else None
    if support and support["state"] == "end_of_life":
        findings.append({"id": "IMG-OS-EOL", "severity": "HIGH",
                         "title": "운영체제 %s %s 의 보안 지원이 %s 에 끝났다 - 새 취약점은 권고도 수정도 나오지 않는다"
                                  % (osid, version_id, support["date"]),
                         "evidence": "os-release; %s" % support["source"], "cwe": "CWE-1104"})
    elif support and support["state"] == "unverified":
        not_measured.append("운영체제 %s %s 의 지원 종료 여부는 확인하지 못했다 (표에 없는 릴리스)" % (osid, version_id or "(버전 없음)"))
    return {"schema": SCHEMA, "kind": kind, "os": os_release, "os_support": support, "layers": layers, "components": rows,
            "findings": findings, "errors": errors, "not_measured": not_measured}


def queryable(component: Dict[str, Any]) -> bool:
    """Can an advisory database answer for this component?  A language package with a version can; a distribution
    package only when ``distro_advisories`` knows a database for its release."""
    if not component.get("version"):
        return False
    if str(component.get("ecosystem") or "").partition(":")[0] in LANGUAGE_ECOSYSTEMS:
        return True
    info = _advisory_info(component)
    return bool(info and info.get("ecosystems"))


def engine_sbom(inv: Dict[str, Any]) -> Dict[str, Any]:
    """The part the advisory lookup can answer, as the CycloneDX input the scan engine reads (same shape as
    ``bts_sbom_app.apppkg.engine_sbom``)."""
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": [_engine_component(c) for c in inv["components"] if queryable(c)]}


def _engine_component(c: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"type": "library", "name": c["name"], "version": c["version"], "purl": c["purl"]}
    info = _advisory_info(c)
    if info and info.get("queries"):                # every (ecosystem, name, version) to ask; the listed version stays installed
        out.update(osv_queries=[list(q) for q in info["queries"]], osv_label=info["label"], osv_name=info["queries"][0][1])
        if info.get("note"):
            out["osv_note"] = info["note"]
    return out


def full_sbom(inv: Dict[str, Any], name: str) -> Dict[str, Any]:
    """CycloneDX of EVERY package found (AC-1461). Packages no advisory database answers for carry a property that
    says so, and the document says no advisory lookup was run - it lists, it does not clear."""
    from . import sbom

    rows = [record_component(c) for c in inv["components"]]
    doc = sbom.cyclonedx(name, rows, [], lifecycle="post-build")
    doc.pop("vulnerabilities", None)                # an empty list would read as "checked, none found"
    unanswerable = {sbom._ref(r): (c.get("advisory") or {}).get("gap") or "no advisory database for this package"
                    for r, c in zip(rows, inv["components"]) if not queryable(c)}
    for item in doc["components"]:
        why = unanswerable.get(item["bom-ref"])
        if why:
            item["properties"].append({"name": "bts-sbom:advisory-database", "value": "none"})
            item["properties"].append({"name": "bts-sbom:advisory-gap", "value": why})
    props = doc["metadata"].setdefault("properties", [])
    props.append({"name": "bts-sbom:advisory-lookup", "value": "not-performed"})
    props.append({"name": "bts-sbom:packages-without-advisory-database", "value": str(len(unanswerable))})
    os_release = inv.get("os") or {}
    if os_release.get("ID"):
        props.append({"name": "bts-sbom:os", "value": " ".join(x for x in (os_release.get("ID"), os_release.get("VERSION_ID")) if x)})
    support = inv.get("os_support") or {}
    if support:
        props.append({"name": "bts-sbom:os-support", "value": " ".join(x for x in (support.get("state"), support.get("date")) if x)})
    for line in (inv.get("errors") or [])[:20]:
        props.append({"name": "bts-sbom:not-read", "value": str(line)[:300]})
    return doc


def record_component(c: Dict[str, Any]) -> Dict[str, Any]:
    """A component without advisory data, in the shape of the project record's component list (listed in the
    SBOM, not looked up) - same shape as ``bts_sbom_app.apppkg.record_component``."""
    return {"name": c["name"], "version": c["version"], "ecosystem": c["ecosystem"], "purl": c["purl"], "relationship": "unknown",
            "depth": 0, "files": [c["found_in"]], "license": "", "license_raw": "", "license_source": "", "license_category": "unknown",
            "query_status": "not_queried", "scope": None, "vulns": 0}


def summary(inv: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in inv.items() if k != "components"}
    out["component_count"] = len(inv["components"])
    out["unchecked"] = sum(1 for c in inv["components"] if not queryable(c))
    return out


def _cell(v: Any) -> str:
    return " ".join(str(v).split()).replace("|", "\\|")


def render_md(data: Dict[str, Any]) -> str:
    os_r = data.get("os") or {}
    lines = ["# 컨테이너 이미지 분석 (%s)" % data.get("kind", ""), "",
             "- OS: %s (%s)" % (_cell(os_r.get("PRETTY_NAME") or os_r.get("ID") or "미상"), _cell(os_r.get("VERSION_ID") or "미상")),
             "- 레이어: %d개" % len(data.get("layers") or [])]
    count = data.get("component_count", len(data.get("components") or []))
    unchecked = data.get("unchecked", sum(1 for c in data.get("components") or [] if not queryable(c)))
    lines.append("- 구성요소: %d개 (권고 조회 대상 아님 %d개)" % (count, unchecked))
    lines += ["", "## 점검 결과", ""]
    if data.get("findings"):
        lines += ["| 심각도 | 코드 | 내용 | 근거 |", "|---|---|---|---|"]
        lines += ["| %s |" % " | ".join(_cell(f[k]) for k in ("severity", "id", "title", "evidence")) for f in data["findings"]]
    else:
        lines.append("점검 규칙에 걸린 항목이 없다 (규칙 범위 안에서의 결과이며 안전을 뜻하지 않는다).")
    lines += ["", "## 미측정", ""] + ["- %s" % _cell(x) for x in data.get("not_measured") or []]
    if data.get("errors"):
        lines += ["", "## 읽지 못한 부분", ""] + ["- %s" % _cell(x) for x in data["errors"][:40]]
    return "\n".join(lines) + "\n"


__all__ = ["kind_of", "inspect", "rpm_header", "queryable", "engine_sbom", "full_sbom", "record_component", "summary", "render_md",
           "SCHEMA", "QUERYABLE"]
