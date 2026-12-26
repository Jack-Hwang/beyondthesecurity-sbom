"""Application packages -> components, declared surface and posture findings: Android APK, Windows MSIX/APPX (and bundles),
Electron ASAR, macOS ``.app`` bundle.

Static and read-only: nothing is executed or unpacked to disk, every read is bounded, and a malformed part is recorded in
``errors`` instead of stopping the analysis.  Only what the package itself declares or contains is reported - run-time
behaviour, obfuscated libraries and versions that are not written down are listed as not measured, never guessed.
AC: BSA-AC-1350, BSA-AC-1351, BSA-AC-1352.
"""
from __future__ import annotations

import hashlib
import io
import json
import mmap
import os
import plistlib
import re
import struct
import urllib.parse
import zipfile
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from xml.etree import ElementTree

from . import binmeta, secretscan

SCHEMA = "bts-sbom-app-package/1"
MAX_ENTRIES = 200_000                    # archive members
MAX_MEMBER = 64 * 1024 * 1024            # one member read into memory
MAX_TOTAL = 1536 * 1024 * 1024           # decompressed bytes read per package
MAX_INNER = 512 * 1024 * 1024            # an inner .msix of a bundle
MAX_ASAR_HEADER = 32 * 1024 * 1024
MAX_JS_BYTES = 40 * 1024 * 1024          # application script text read for the Electron checks
QUERYABLE = ("maven", "npm", "golang", "cargo")   # ecosystems with advisory data for the components found here
_EXACT_SECRETS = ("aws-access-key", "private-key-block", "anthropic-api-key", "openai-style-key",
                  "azure-storage-account-key", "password-in-url")     # forms that are rarely anything else
_VERSION = re.compile(r"^v?\d+(\.\d+)*([.\-+][A-Za-z0-9.\-+]*)?$")
_URL = re.compile(rb"(https?)://([A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}\.)+[A-Za-z]{2,24})(?![A-Za-z0-9\-])")
_NAMESPACE_HOSTS = ("schemas.android.com", "www.w3.org", "ns.adobe.com", "schemas.microsoft.com", "schemas.xmlsoap.org",
                    "schema.org", "www.apple.com", "xmlpull.org", "apache.org", "www.apache.org")
_TEXT_EXT = (".json", ".properties", ".txt", ".js", ".cjs", ".mjs", ".env", ".cfg", ".yaml", ".yml", ".ini", ".conf", ".xml")


# ------------------------------------------------------------------------------------------------ detection
def kind_of(path: str) -> str:
    """``apk`` | ``msix`` | ``asar`` | ``macapp`` | ``""`` (not an application package)."""
    if os.path.isdir(path):
        app = os.path.normpath(path).lower().endswith(".app")
        return "macapp" if app and os.path.isfile(os.path.join(path, "Contents", "Info.plist")) else ""
    if not os.path.isfile(path):
        return ""
    ext = os.path.splitext(path)[1].lower()
    return {".apk": "apk", ".msix": "msix", ".appx": "msix", ".msixbundle": "msix", ".appxbundle": "msix", ".asar": "asar"}.get(ext, "")


class _Inventory:
    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.app: Dict[str, Any] = {}
        self.permissions: List[str] = []
        self.deep_links: List[str] = []
        self.autostart: List[str] = []
        self.update: Dict[str, Any] = {}
        self.signing: Dict[str, Any] = {}
        self.findings: List[Dict[str, str]] = []
        self.errors: List[str] = []
        self.not_measured: List[str] = ["실행 시 동작과 네트워크 트래픽은 분석하지 않았다 (정적 분석)"]
        self.hosts: Dict[str, set] = {"https": set(), "http": set()}
        self.secrets: List[Dict[str, Any]] = []
        self._components: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._read = 0

    def component(self, name: str, version: str, ecosystem: str, found_in: str, confidence: str, **extra: Any) -> None:
        """One component per (ecosystem, name): a written-down version wins over a mere detection."""
        key = (ecosystem, name)
        old = self._components.get(key)
        if old and (old["version"] or not version):
            if version and old["version"] != version:            # two real copies of one library are both components
                key = (ecosystem, name + "@" + version)
                if key in self._components:
                    return
            else:
                return
        purl = _purl(ecosystem, name, version)
        self._components[key] = dict({"name": name, "version": version, "ecosystem": ecosystem, "purl": purl,
                                      "found_in": found_in, "confidence": confidence}, **extra)

    def finding(self, fid: str, severity: str, title: str, evidence: str, cwe: str) -> None:
        if not any(f["id"] == fid and f["evidence"] == evidence for f in self.findings):
            self.findings.append({"id": fid, "severity": severity, "title": title, "evidence": evidence[:300], "cwe": cwe})

    def budget(self, n: int) -> None:
        self._read += n
        if self._read > MAX_TOTAL:
            raise ValueError("read budget of %d bytes exceeded" % MAX_TOTAL)

    def hosts_in(self, data: bytes) -> None:
        for scheme, host in _URL.findall(data):
            h = host.decode("ascii", "replace").lower()
            if h not in _NAMESPACE_HOSTS and len(self.hosts[scheme.decode()]) < 500:
                self.hosts[scheme.decode()].add(h)

    def text(self, where: str, data: bytes) -> None:
        """Endpoints and secret-shaped strings of a text member; the matched value itself is never kept."""
        self.hosts_in(data)
        if b"\0" in data[:4096]:
            return
        for line, kind in secretscan.scan_text(data.decode("utf-8", "replace")):
            if len(self.secrets) < 200:
                self.secrets.append({"file": where, "line": line, "kind": kind})

    def result(self, path: str) -> Dict[str, Any]:
        for exact, fid, severity, title in ((True, "PKG-SECRET", "HIGH", "패키지 안에 키·토큰 형태의 문자열이 있다"),
                                            (False, "PKG-SECRET-REVIEW", "INFO", "비밀번호 대입 형태의 문자열 (난독화 코드에서는 오탐일 수 있어 사람 확인 필요)")):
            hits = [s for s in self.secrets if (s["kind"] in _EXACT_SECRETS) is exact]
            if hits:
                self.finding(fid, severity, "%s (%d곳)" % (title, len(hits)), ", ".join(sorted({s["file"] for s in hits})[:5]), "CWE-798")
        comps = sorted(self._components.values(), key=lambda c: (c["ecosystem"], c["name"], c["version"]))
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
        digest, size = ("", 0) if os.path.isdir(path) else _digest(path)
        return {"schema": SCHEMA, "kind": self.kind, "file": os.path.basename(os.path.normpath(path)), "sha256": digest, "size": size,
                "app": self.app, "permissions": sorted(set(self.permissions)), "deep_links": sorted(set(self.deep_links)),
                "autostart": sorted(set(self.autostart)), "update": self.update, "signing": self.signing,
                "endpoints": {k: sorted(v) for k, v in self.hosts.items()}, "components": comps,
                "findings": sorted(self.findings, key=lambda f: (order.get(f["severity"], 9), f["id"], f["evidence"])),
                "not_measured": self.not_measured, "errors": self.errors}


def _digest(path: str) -> Tuple[str, int]:
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
            size += len(block)
    return h.hexdigest(), size


def _purl(ecosystem: str, name: str, version: str) -> str:
    if ecosystem == "maven" and ":" in name:
        base = "pkg:maven/%s/%s" % tuple(name.split(":", 1))
    elif ecosystem == "npm":
        base = "pkg:npm/" + name.replace("@", "%40", 1)
    elif ecosystem == "golang":
        base = "pkg:golang/" + urllib.parse.quote(name, safe="/")
    elif ecosystem == "cargo":
        base = "pkg:cargo/" + urllib.parse.quote(name, safe="")
    else:
        base = "pkg:generic/" + name.replace("@", "%40").replace(" ", "%20")
    return base + ("@" + version if version else "")


def _apply_binmeta(inv: _Inventory, data: bytes, found_in: str) -> None:
    """A native binary found inside the package (an ELF .so, a PE .dll/.exe): read straight out of its own
    bytes any embedded Go/Rust build metadata, and add it to the component list with an exact version and
    purl - no 200 KB text-scan cap, no sibling file on disk (AC-1465)."""
    if not binmeta.is_candidate(data[:64]):
        return
    meta = binmeta.packages_from_bytes(data, path=found_in)
    for pkg in meta.get("packages") or []:
        if not pkg.get("name"):
            continue
        inv.component(pkg["name"], pkg.get("version", ""), pkg["ecosystem"], found_in, "declared",
                      relationship=pkg.get("relationship", "unknown"))
    # a binmeta note (an undecodable section, an unsupported container, a non-queryable module) is an expected,
    # bounded gap - not_measured, like imagescan's treatment of the same notes, never inv.errors ("could not be
    # read"): the bytes WERE read, this is honest scope, not a failure. packages_from_bytes(path=found_in)
    # already prefixes every note with found_in, so these are used as-is.
    inv.not_measured.extend(meta.get("errors") or [])


def _apply_binmeta_from_path(inv: _Inventory, abspath: str, found_in: str) -> None:
    """Like :func:`_apply_binmeta`, for a binary that sits directly on disk (a macOS .app's main executable)
    rather than one already read out of an archive member - bounded the same way (AC-1465)."""
    try:
        size = os.path.getsize(abspath)
    except OSError:
        return
    if size <= 0:
        return
    if size > binmeta.MAX_BINARY_BYTES:
        inv.errors.append("%s: %d bytes, over the %d byte embedded-build-metadata limit, not read" %
                          (found_in, size, binmeta.MAX_BINARY_BYTES))
        return
    try:
        with open(abspath, "rb") as fh:
            data = fh.read(binmeta.MAX_BINARY_BYTES + 1)
    except OSError as exc:                                            # noqa: BLE001 - name it, do not stop the scan
        inv.errors.append("%s: %s" % (found_in, type(exc).__name__))
        return
    _apply_binmeta(inv, data, found_in)


# ------------------------------------------------------------------------------------------------ archives
def _names(zf: zipfile.ZipFile) -> List[zipfile.ZipInfo]:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise ValueError("archive has %d entries (limit %d)" % (len(infos), MAX_ENTRIES))
    return infos


def _member(inv: _Inventory, zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int = MAX_MEMBER) -> Optional[bytes]:
    if info.file_size > limit:
        inv.errors.append("%s: %d bytes, over the %d byte limit, not read" % (info.filename, info.file_size, limit))
        return None
    try:
        with zf.open(info) as fh:
            data = fh.read(limit + 1)
    except Exception as exc:                                  # noqa: BLE001 - corrupt member: name it, go on
        inv.errors.append("%s: unreadable (%s)" % (info.filename, type(exc).__name__))
        return None
    if len(data) > limit:
        inv.errors.append("%s: larger than declared, not used" % info.filename)
        return None
    inv.budget(len(data))
    return data


# ------------------------------------------------------------------------------------------------ Android
_RES_ATTR = {0x01010003: "name", 0x01010006: "permission", 0x0101000f: "debuggable", 0x01010010: "exported",
             0x01010027: "scheme", 0x01010028: "host", 0x0101020c: "minSdkVersion", 0x0101021b: "versionCode",
             0x0101021c: "versionName", 0x01010270: "targetSdkVersion", 0x01010280: "allowBackup",
             0x010104ec: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig"}
_DANGEROUS = ("ACCESS_BACKGROUND_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "ACTIVITY_RECOGNITION",
              "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "BODY_SENSORS", "CALL_PHONE", "CAMERA", "GET_ACCOUNTS",
              "MANAGE_EXTERNAL_STORAGE", "POST_NOTIFICATIONS", "QUERY_ALL_PACKAGES", "READ_CALENDAR", "READ_CALL_LOG",
              "READ_CONTACTS", "READ_EXTERNAL_STORAGE", "READ_MEDIA_AUDIO", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
              "READ_PHONE_NUMBERS", "READ_PHONE_STATE", "READ_SMS", "RECEIVE_SMS", "RECORD_AUDIO", "REQUEST_INSTALL_PACKAGES",
              "SEND_SMS", "SYSTEM_ALERT_WINDOW", "WRITE_CALENDAR", "WRITE_CALL_LOG", "WRITE_CONTACTS", "WRITE_EXTERNAL_STORAGE")
# class-name prefix -> (component, ecosystem, tracker?) : presence only; the version is not written in the classes
_SDKS = {b"Lokhttp3/": ("com.squareup.okhttp3:okhttp", "maven", False), b"Lretrofit2/": ("com.squareup.retrofit2:retrofit", "maven", False),
         b"Lcom/google/gson/": ("com.google.code.gson:gson", "maven", False), b"Lcom/squareup/moshi/": ("com.squareup.moshi:moshi", "maven", False),
         b"Lcom/bumptech/glide/": ("com.github.bumptech.glide:glide", "maven", False), b"Lcom/airbnb/lottie/": ("com.airbnb.android:lottie", "maven", False),
         b"Lio/netty/": ("io.netty:netty-common", "maven", False), b"Lcom/google/protobuf/": ("com.google.protobuf:protobuf-javalite", "maven", False),
         b"Lorg/bouncycastle/": ("org.bouncycastle:bcprov-jdk18on", "maven", False), b"Lorg/webrtc/": ("WebRTC", "generic", False),
         b"Lcom/facebook/react/": ("React Native", "generic", False), b"Lio/flutter/": ("Flutter", "generic", False),
         b"Lcom/google/firebase/analytics/": ("Firebase Analytics", "generic", True), b"Lcom/appsflyer/": ("AppsFlyer SDK", "generic", True),
         b"Lcom/adjust/sdk/": ("Adjust SDK", "generic", True), b"Lcom/facebook/appevents/": ("Facebook App Events", "generic", True),
         b"Lcom/google/android/gms/ads/": ("Google Mobile Ads", "generic", True), b"Lio/sentry/": ("Sentry SDK", "generic", True),
         b"Lcom/datadog/": ("Datadog SDK", "generic", True), b"Lcom/newrelic/": ("New Relic SDK", "generic", True),
         b"Lcom/amplitude/": ("Amplitude SDK", "generic", True), b"Lcom/mixpanel/": ("Mixpanel SDK", "generic", True),
         b"Lcom/segment/analytics/": ("Segment SDK", "generic", True), b"Lcom/braze/": ("Braze SDK", "generic", True)}


def _string_pool(data: bytes, off: int) -> List[str]:
    _, hsize, _, count, _, flags, start, _ = struct.unpack_from("<HHIIIIII", data, off)
    if count > 500_000:
        raise ValueError("string pool too large")
    utf8 = bool(flags & 0x100)
    out = []
    for rel in struct.unpack_from("<%dI" % count, data, off + hsize):
        p = off + start + rel
        if utf8:
            p += 2 if data[p] & 0x80 else 1                       # UTF-16 length (not needed)
            n = data[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p]
                p += 1
            out.append(data[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def parse_axml(data: bytes) -> List[Tuple[int, str, Dict[str, Any]]]:
    """Android binary XML -> [(depth, tag, {attribute: str | int | bool})] in document order."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ValueError("not Android binary XML")
    off = struct.unpack_from("<H", data, 2)[0]
    strings: List[str] = []
    res_ids: Tuple[int, ...] = ()
    out: List[Tuple[int, str, Dict[str, Any]]] = []
    depth = 0

    def text(i: int) -> str:
        return strings[i] if 0 <= i < len(strings) else ""

    while off + 8 <= len(data):
        ctype, hsize, size = struct.unpack_from("<HHI", data, off)
        if size < 8 or off + size > len(data):
            raise ValueError("broken chunk at %d" % off)
        if ctype == 0x0001:
            strings = _string_pool(data, off)
        elif ctype == 0x0180:
            res_ids = struct.unpack_from("<%dI" % ((size - hsize) // 4), data, off + hsize)
        elif ctype == 0x0102:
            base = off + hsize
            _, name, start, step, count = struct.unpack_from("<IIHHH", data, base)
            attrs: Dict[str, Any] = {}
            p = base + start
            for _i in range(count):
                _, key, raw, _, _, vtype, value = struct.unpack_from("<IIIHBBI", data, p)
                label = (_RES_ATTR.get(res_ids[key]) if key < len(res_ids) else None) or text(key)
                if vtype == 0x03:
                    attrs[label] = text(value)
                elif vtype == 0x12:
                    attrs[label] = bool(value)
                elif vtype in (0x10, 0x11):
                    attrs[label] = value
                else:
                    attrs[label] = text(raw) if raw != 0xFFFFFFFF else "@0x%08x" % value
                p += step
            out.append((depth, text(name), attrs))
            depth += 1
        elif ctype == 0x0103:
            depth -= 1
        off += size
    return out


def dex_types(data: bytes, wanted: Iterable[bytes]) -> set:
    """Which of the ``wanted`` class-name prefixes occur in the type table of a DEX file."""
    if data[:4] != b"dex\n" or len(data) < 0x70:
        raise ValueError("not a DEX file")
    n_str, str_off, n_type, type_off = struct.unpack_from("<IIII", data, 0x38)
    if n_type > 1_000_000 or type_off + 4 * n_type > len(data) or str_off + 4 * n_str > len(data):
        raise ValueError("broken DEX header")
    prefixes = tuple(wanted)
    found: set = set()
    for idx in struct.unpack_from("<%dI" % n_type, data, type_off):
        if idx >= n_str:
            continue
        p = struct.unpack_from("<I", data, str_off + 4 * idx)[0]
        while p < len(data) and data[p] & 0x80:                  # uleb128 length
            p += 1
        p += 1
        if data.startswith(prefixes, p):
            found.add(next(x for x in prefixes if data.startswith(x, p)))
    return found


def _length_prefixed(buf: bytes, off: int) -> Tuple[bytes, int]:
    n = struct.unpack_from("<I", buf, off)[0]
    if off + 4 + n > len(buf):
        raise ValueError("length past the end")
    return buf[off + 4:off + 4 + n], off + 4 + n


def apk_signing(path: str) -> Dict[str, Any]:
    """APK signature schemes v2/v3 of the signing block and the SHA-256 of the first signer certificate."""
    out: Dict[str, Any] = {"v2": False, "v3": False, "cert_sha256": ""}
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        tail_len = min(size, 65557)
        fh.seek(size - tail_len)
        tail = fh.read(tail_len)
        end = tail.rfind(b"PK\x05\x06")
        if end < 0 or end + 20 > len(tail):
            return out
        cd = struct.unpack_from("<I", tail, end + 16)[0]
        if cd < 32 or cd > size:
            return out
        fh.seek(cd - 24)
        foot = fh.read(24)
        if foot[8:] != b"APK Sig Block 42":
            return out
        length = struct.unpack_from("<Q", foot)[0]
        start = cd - length - 8
        if start < 0 or length > MAX_MEMBER:
            raise ValueError("broken APK signing block")
        fh.seek(start)
        block = fh.read(length + 8)
    p, stop, values = 8, len(block) - 24, {}
    while p + 12 <= stop:
        n = struct.unpack_from("<Q", block, p)[0]
        if n < 4 or p + 8 + n > len(block):
            raise ValueError("broken APK signing block entry")
        values[struct.unpack_from("<I", block, p + 8)[0]] = block[p + 12:p + 8 + n]
        p += 8 + n
    out["v2"], out["v3"] = 0x7109871A in values, 0xF05368C0 in values or 0x1B93AD61 in values
    value = values.get(0x7109871A) or values.get(0xF05368C0)
    if value:
        signers, _ = _length_prefixed(value, 0)
        signer, _ = _length_prefixed(signers, 0)
        signed, _ = _length_prefixed(signer, 0)
        _, after = _length_prefixed(signed, 0)
        certs, _ = _length_prefixed(signed, after)
        cert, _ = _length_prefixed(certs, 0)
        out["cert_sha256"] = hashlib.sha256(cert).hexdigest()
    return out


def _apk(inv: _Inventory, path: str) -> None:
    with zipfile.ZipFile(path) as zf:
        infos = _names(zf)
        by_name = {i.filename: i for i in infos}
        manifest = by_name.get("AndroidManifest.xml")
        data = _member(inv, zf, manifest) if manifest else None
        if data is None:
            inv.errors.append("AndroidManifest.xml: missing or unreadable")
        else:
            try:
                _apk_manifest(inv, parse_axml(data))
            except (ValueError, struct.error, IndexError) as exc:
                inv.errors.append("AndroidManifest.xml: %s" % exc)
        v1 = any(re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n) for n in by_name)
        libs: Dict[str, List[Tuple[str, zipfile.ZipInfo]]] = {}
        sdks: set = set()
        for info in infos:
            n = info.filename
            if re.match(r"META-INF/[^/]+_[^/]+\.version$", n):
                group, artifact = n[len("META-INF/"):-len(".version")].split("_", 1)
                body = (_member(inv, zf, info, 4096) or b"").decode("utf-8", "replace").strip()
                if "." in group and _VERSION.match(body):
                    inv.component(group + ":" + artifact, body, "maven", n, "declared")
            elif n.startswith("META-INF/maven/") and n.endswith("/pom.properties"):
                props = _properties(_member(inv, zf, info, 65536))
                if props.get("groupId") and props.get("artifactId") and props.get("version"):
                    inv.component(props["groupId"] + ":" + props["artifactId"], props["version"], "maven", n, "declared")
            elif re.match(r"(play-services-|firebase-|billing)[^/]*\.properties$", n):
                props = _properties(_member(inv, zf, info, 65536))
                artifact = props.get("client") or n[:-len(".properties")]
                group = ("com.google.android.gms" if artifact.startswith("play-services-") else
                         "com.google.firebase" if artifact.startswith("firebase-") else "com.android.billingclient")
                if _VERSION.match(props.get("version", "")):
                    inv.component(group + ":" + artifact, props["version"], "maven", n, "inferred")
            elif re.match(r"lib/[^/]+/[^/]+\.so$", n):
                _, abi, lib = n.split("/")
                libs.setdefault(lib, []).append((abi, info))
            elif re.match(r"classes\d*\.dex$", n):
                dex = _member(inv, zf, info)
                if dex is not None:
                    try:
                        sdks |= dex_types(dex, _SDKS)
                    except (ValueError, struct.error, IndexError) as exc:
                        inv.errors.append("%s: %s" % (n, exc))
                    inv.hosts_in(dex)
            elif n.startswith(("assets/", "res/raw/")) and n.lower().endswith(_TEXT_EXT) and info.file_size <= 2_000_000:
                body = _member(inv, zf, info, 2_000_000)
                if body is not None:
                    inv.text(n, body)
        for lib, found in sorted(libs.items()):
            data = _member(inv, zf, found[0][1])
            inv.component(lib, "", "generic", found[0][1].filename, "declared", abis=sorted(a for a, _ in found),
                          sha256=hashlib.sha256(data).hexdigest() if data is not None else "")
            if data is not None:
                _apply_binmeta(inv, data, found[0][1].filename)
    trackers = []
    for prefix in sorted(sdks):
        name, ecosystem, tracker = _SDKS[prefix]
        inv.component(name, "", ecosystem, "classes*.dex: " + prefix.decode()[1:], "detected")
        if tracker:
            trackers.append(name)
    if trackers:
        inv.finding("APK-TRACKER", "INFO", "분석·광고 SDK가 포함돼 있다 (개인정보 고지 대조 필요)", ", ".join(trackers), "CWE-359")
    try:
        sign = apk_signing(path)
    except (ValueError, struct.error, OSError) as exc:
        inv.errors.append("signing block: %s" % exc)
        sign = {"v2": None, "v3": None, "cert_sha256": ""}
    inv.signing = dict(sign, v1=v1)
    if sign["v2"] is False and sign["v3"] is False:
        if v1:
            inv.finding("APK-V1-ONLY", "MEDIUM", "v1(JAR) 서명만 있다: Android 7.0 미만에서 내용 변조(Janus) 위험", "META-INF", "CWE-347")
        else:
            inv.finding("APK-UNSIGNED", "HIGH", "서명이 없다", inv.kind, "CWE-347")
    inv.not_measured += ["난독화(R8/ProGuard)로 이름이 바뀐 라이브러리는 탐지되지 않을 수 있다", "네이티브 라이브러리(.so)의 버전은 판정하지 않았다",
                         "서명 인증서의 유효성·신뢰 체인은 검증하지 않았다 (지문만 기록)"]


def _properties(data: Optional[bytes]) -> Dict[str, str]:
    out = {}
    for line in (data or b"").decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition("=")
        if sep and not key.lstrip().startswith("#"):
            out[key.strip()] = value.strip()
    return out


def _apk_manifest(inv: _Inventory, elements: List[Tuple[int, str, Dict[str, Any]]]) -> None:
    application: Dict[str, Any] = {}
    target = 0
    components: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for depth, tag, attrs in elements:
        if tag == "manifest":
            inv.app = {"id": str(attrs.get("package", "")), "version": str(attrs.get("versionName", "")),
                       "version_code": attrs.get("versionCode", "")}
        elif tag == "uses-sdk":
            target = int(attrs.get("targetSdkVersion") or 0) if str(attrs.get("targetSdkVersion", "0")).isdigit() else 0
            inv.app.update(min_sdk=attrs.get("minSdkVersion", ""), target_sdk=attrs.get("targetSdkVersion", ""))
        elif tag == "uses-permission" and attrs.get("name"):
            inv.permissions.append(str(attrs["name"]))
        elif tag == "application":
            application = attrs
        elif tag in ("activity", "activity-alias", "service", "receiver", "provider") and depth == 2:
            current = {"tag": tag, "attrs": attrs, "filter": False, "launcher": False}
            components.append(current)
        elif current is not None and depth == 3 and tag == "intent-filter":
            current["filter"] = True
        elif current is not None and depth == 4 and tag == "category" and attrs.get("name") == "android.intent.category.LAUNCHER":
            current["launcher"] = True
        elif current is not None and depth == 4 and tag == "data" and attrs.get("scheme"):
            scheme = str(attrs["scheme"])
            inv.deep_links.append(scheme + "://" + str(attrs.get("host", "")) if attrs.get("host") else scheme + "://")
    if application.get("debuggable") is True:
        inv.finding("APK-DEBUGGABLE", "HIGH", "디버그 가능 빌드로 배포됐다", "application android:debuggable=true", "CWE-489")
    if application.get("allowBackup") is not False:
        inv.finding("APK-BACKUP", "MEDIUM", "앱 데이터 백업이 허용된다 (기본값 포함)",
                    "application android:allowBackup=%s" % application.get("allowBackup", "(기본값 true)"), "CWE-530")
    if application.get("usesCleartextTraffic") is True:
        inv.finding("APK-CLEARTEXT", "MEDIUM", "평문 HTTP 통신을 허용한다", "application android:usesCleartextTraffic=true", "CWE-319")
    exposed, access = [], []
    for c in components:
        a = c["attrs"]
        name = str(a.get("name", "?"))
        exported = a.get("exported") if isinstance(a.get("exported"), bool) else (c["filter"] and target < 31)
        if exported and not a.get("permission") and not c["launcher"]:
            exposed.append("%s %s" % (c["tag"], name))
        if str(a.get("permission", "")).endswith("BIND_ACCESSIBILITY_SERVICE"):
            access.append(name)
    if exposed:
        inv.finding("APK-EXPORTED", "MEDIUM", "권한 검사 없이 외부에 공개된 컴포넌트 %d개" % len(exposed), ", ".join(exposed[:8]), "CWE-926")
    if access:
        inv.finding("APK-ACCESSIBILITY", "MEDIUM", "접근성 서비스를 제공한다: 다른 앱의 화면을 읽고 조작할 수 있는 권한", ", ".join(access), "CWE-250")
    risky = sorted(p.rsplit(".", 1)[-1] for p in set(inv.permissions) if p.startswith("android.permission.") and p.rsplit(".", 1)[-1] in _DANGEROUS)
    if risky:
        inv.finding("APK-DANGEROUS-PERMS", "INFO", "위험·특수 권한 %d개를 요청한다" % len(risky), ", ".join(risky), "CWE-250")


# ------------------------------------------------------------------------------------------------ Electron ASAR
def _asar_files(node: Any, prefix: str = "", depth: int = 0) -> Iterable[Tuple[str, Dict[str, Any]]]:
    if depth > 64 or not isinstance(node, dict):
        return
    for name, entry in (node.get("files") or {}).items():
        if isinstance(entry, dict) and "files" in entry:
            yield from _asar_files(entry, prefix + name + "/", depth + 1)
        elif isinstance(entry, dict):
            yield prefix + name, entry


_PKG_JSON = re.compile(r"(?:^|.*/)node_modules/(?:@[^/]+/)?[^/@][^/]*/package\.json$")
_ELECTRON_FLAGS = (("nodeIntegration", r"(?:!0|true)", "ELECTRON-NODE-INTEGRATION", "HIGH", "화면(renderer)에서 Node 기능을 쓸 수 있다", "CWE-94"),
                   ("contextIsolation", r"(?:!1|false)", "ELECTRON-NO-ISOLATION", "HIGH", "contextIsolation이 꺼져 있다", "CWE-653"),
                   ("webSecurity", r"(?:!1|false)", "ELECTRON-NO-WEBSECURITY", "HIGH", "webSecurity(동일 출처 검사)가 꺼져 있다", "CWE-346"),
                   ("allowRunningInsecureContent", r"(?:!0|true)", "ELECTRON-INSECURE-CONTENT", "MEDIUM", "HTTPS 화면에서 평문 콘텐츠를 허용한다", "CWE-319"),
                   ("sandbox", r"(?:!1|false)", "ELECTRON-NO-SANDBOX", "LOW", "renderer 샌드박스를 끈 창이 있다", "CWE-693"))


def _asar(inv: _Inventory, read_at: Callable[[int, int], bytes], where: str) -> None:
    head = read_at(0, 16)
    if len(head) < 16:
        raise ValueError("truncated archive")
    magic, header_size, _, json_len = struct.unpack("<IIII", head)
    if magic != 4 or json_len > MAX_ASAR_HEADER or json_len > header_size:
        raise ValueError("not an ASAR archive")
    header = json.loads(read_at(16, json_len).decode("utf-8", "replace"))
    base = 8 + header_size
    wanted, scripts, unpacked, budget = [], 0, 0, MAX_JS_BYTES
    for name, entry in _asar_files(header):
        if entry.get("unpacked"):
            unpacked += 1
            continue
        try:
            offset, size = int(entry.get("offset", "")), int(entry.get("size", 0))
        except (TypeError, ValueError):
            continue
        if offset < 0 or size < 0 or size > MAX_MEMBER:
            continue
        if name == "package.json" or _PKG_JSON.match(name):
            wanted.append((offset, size, name))
        elif "node_modules/" not in name and name.lower().endswith(_TEXT_EXT) and size <= min(budget, 8_000_000):
            budget -= size
            scripts += 1
            wanted.append((offset, size, name))
    flags: Dict[str, str] = {}
    for offset, size, name in sorted(wanted):                      # increasing offsets: one forward pass over a stream
        data = read_at(base + offset, size)
        inv.budget(len(data))
        if len(data) != size:
            inv.errors.append("%s/%s: truncated" % (where, name))
            continue
        if name.endswith("package.json"):
            try:
                meta = json.loads(data.decode("utf-8-sig", "replace"))
            except ValueError:
                inv.errors.append("%s/%s: not JSON" % (where, name))
                continue
            if not isinstance(meta, dict):
                continue
            if name == "package.json":
                inv.app.setdefault("id", str(meta.get("name", "")))
                inv.app.setdefault("version", str(meta.get("version", "")))
            elif isinstance(meta.get("name"), str) and isinstance(meta.get("version"), str) and _VERSION.match(meta["version"]):
                inv.component(meta["name"], meta["version"], "npm", "%s/%s" % (where, name), "declared")
        else:
            inv.text("%s/%s" % (where, name), data)
            if name.lower().endswith((".js", ".cjs", ".mjs")):
                text = data.decode("utf-8", "replace")
                for key, value, fid, *_ in _ELECTRON_FLAGS:
                    if fid not in flags and re.search(r"\b%s\s*:\s*%s\b" % (key, value), text):
                        flags[fid] = "%s/%s: %s" % (where, name, key)
    for _, _, fid, severity, title, cwe in _ELECTRON_FLAGS:
        if fid in flags:
            inv.finding(fid, severity, title, flags[fid], cwe)
    if unpacked:
        inv.not_measured.append("%s 밖으로 풀린 파일(app.asar.unpacked) %d개는 읽지 않았다" % (where, unpacked))
    inv.not_measured.append("Electron 설정은 코드의 문자열로만 확인했다: 실제 창에 적용되는지는 판정하지 않았다 (스크립트 %d개 검사)" % scripts)


def _file_reader(fh: Any) -> Callable[[int, int], bytes]:
    def read_at(offset: int, size: int) -> bytes:
        fh.seek(offset)
        return fh.read(size)
    return read_at


def _electron_version(inv: _Inventory, text: str, found_in: str, confidence: str) -> None:
    value = text.strip().lstrip("v")
    if re.match(r"^\d+\.\d+\.\d+([.\-][A-Za-z0-9.\-]+)?$", value):
        inv.component("electron", value, "npm", found_in, confidence)


# ------------------------------------------------------------------------------------------------ Windows MSIX / APPX
def _xml(data: bytes) -> ElementTree.Element:
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("a manifest with a DTD is refused")
    root = ElementTree.fromstring(data)
    for el in root.iter():
        el.tag = el.tag.rsplit("}", 1)[-1]
        el.attrib = {k.rsplit("}", 1)[-1]: v for k, v in el.attrib.items()}
    return root


def _msix_zip(inv: _Inventory, zf: zipfile.ZipFile, label: str) -> None:
    infos = _names(zf)
    by_name = {i.filename: i for i in infos}
    manifest = by_name.get("AppxManifest.xml")
    data = _member(inv, zf, manifest, 4_000_000) if manifest else None
    if data is None:
        raise ValueError("%s: AppxManifest.xml missing" % label)
    root = _xml(data)
    for el in root.iter():
        if el.tag == "Identity":
            inv.app = {"id": el.get("Name", ""), "version": el.get("Version", ""), "publisher": el.get("Publisher", ""),
                       "architecture": el.get("ProcessorArchitecture", "")}
        elif el.tag in ("Capability", "DeviceCapability") and el.get("Name"):
            inv.permissions.append(el.get("Name", ""))
        elif el.tag == "Protocol" and el.get("Name"):
            inv.deep_links.append(el.get("Name", "") + "://")
        elif el.tag == "StartupTask":
            inv.autostart.append("StartupTask %s (enabled=%s)" % (el.get("TaskId", ""), el.get("Enabled", "")))
        elif el.tag == "Service" and el.get("Name"):
            inv.autostart.append("Service %s (%s)" % (el.get("Name", ""), el.get("StartupType", "")))
        elif el.tag == "Rule" and el.get("Direction") == "in":
            inv.finding("MSIX-FIREWALL-IN", "MEDIUM", "수신(inbound) 방화벽 규칙을 설치한다",
                        "%s %s" % (el.get("IPProtocol", ""), el.get("LocalPortMin", "")), "CWE-284")
        elif el.tag == "TargetDeviceFamily":
            inv.app["min_os"] = el.get("MinVersion", "")
        elif el.tag == "PackageDependency" and el.get("Name"):
            inv.component(el.get("Name", ""), "", "generic", "AppxManifest.xml (최소 %s)" % el.get("MinVersion", "?"), "declared")
    if "runFullTrust" in inv.permissions:
        inv.finding("MSIX-FULL-TRUST", "INFO", "runFullTrust: 샌드박스 밖에서 사용자 권한 전체로 실행된다", "AppxManifest.xml", "CWE-250")
    inv.signing = {"signature_file": "AppxSignature.p7x" in by_name, "block_map": "AppxBlockMap.xml" in by_name}
    if "AppxSignature.p7x" not in by_name:
        inv.finding("MSIX-UNSIGNED", "HIGH", "패키지 서명 파일이 없다", label, "CWE-347")
    for info in infos:
        n = info.filename
        low = n.lower()
        if low.endswith("/app.asar") or low == "app.asar":
            with zf.open(info) as fh:                              # streamed: offsets are read in increasing order
                try:
                    _asar(inv, _file_reader(fh), n)
                except Exception as exc:                           # noqa: BLE001 - one broken archive must not stop the rest
                    inv.errors.append("%s: %s" % (n, exc))
        elif low in ("version", "app/version") and info.file_size < 100:
            if any(x.filename.lower().endswith("resources/app.asar") for x in infos):
                _electron_version(inv, (_member(inv, zf, info, 100) or b"").decode("ascii", "replace"), n, "inferred")
        elif low.endswith("package.json") and "resources/app/node_modules/" in low and _PKG_JSON.match(n):
            try:
                meta = json.loads((_member(inv, zf, info, 1_000_000) or b"{}").decode("utf-8-sig", "replace"))
                if _VERSION.match(str(meta.get("version", ""))) and meta.get("name"):
                    inv.component(str(meta["name"]), str(meta["version"]), "npm", n, "declared")
            except (ValueError, AttributeError):
                inv.errors.append("%s: not JSON" % n)
        elif low.endswith((".dll", ".exe")):
            inv.component(n.rsplit("/", 1)[-1], "", "generic", n, "declared")
            data = _member(inv, zf, info)
            if data is not None:
                _apply_binmeta(inv, data, n)
        elif re.match(r"\d+\.\d+\.\d+\.\d+\.manifest$", n.rsplit("/", 1)[-1]):
            folder = n[:len(n) - len(n.rsplit("/", 1)[-1])]
            if folder + "chrome.dll" in by_name or folder + "chrome_elf.dll" in by_name:     # the Chromium install layout
                inv.component("Chromium", n.rsplit("/", 1)[-1][:-len(".manifest")], "generic", n, "inferred")


def _msix(inv: _Inventory, path: str) -> None:
    with zipfile.ZipFile(path) as zf:
        names = {i.filename for i in _names(zf)}
        if "AppxMetadata/AppxBundleManifest.xml" in names:
            inner = [i for i in zf.infolist() if i.filename.lower().endswith((".msix", ".appx"))]
            done = 0
            for info in sorted(inner, key=lambda i: -i.file_size):
                if info.file_size > MAX_INNER:
                    inv.errors.append("%s: over the %d byte limit, not read" % (info.filename, MAX_INNER))
                    continue
                with zf.open(info) as fh:
                    blob = fh.read()
                with zipfile.ZipFile(io.BytesIO(blob)) as sub:
                    _msix_zip(inv, sub, info.filename)
                done = 1
                break                                              # the largest application package of the bundle
            if not done:
                raise ValueError("bundle without a readable application package")
            if len(inner) > 1:
                inv.not_measured.append("번들의 내부 패키지 %d개 중 가장 큰 1개만 분석했다" % len(inner))
            inv.signing["bundle_signature_file"] = "AppxSignature.p7x" in names
        else:
            _msix_zip(inv, zf, os.path.basename(path))
    inv.not_measured += ["서명의 유효성·인증서 신뢰 체인은 검증하지 않았다 (존재만 확인)",
                         "실행 파일(.exe/.dll) 자체의 제품 버전과, Go/Rust 빌드 메타데이터가 없는 내장 라이브러리는 판정하지 않았다 "
                         "(Go buildinfo·cargo-auditable이 있는 경우에만 구성요소로 측정된다)"]


# ------------------------------------------------------------------------------------------------ macOS .app
def _inside(root: str, path: str) -> bool:
    real, base = os.path.realpath(path), os.path.realpath(root)
    return real == base or real.startswith(base + os.sep)


def _plist(inv: _Inventory, root: str, path: str) -> Dict[str, Any]:
    if not os.path.isfile(path) or not _inside(root, path):
        return {}
    try:
        if os.path.getsize(path) > 4_000_000:
            raise ValueError("too large")
        with open(path, "rb") as fh:
            value = plistlib.load(fh)
        return value if isinstance(value, dict) else {}
    except Exception as exc:                                       # noqa: BLE001 - plistlib raises many types
        inv.errors.append("%s: %s" % (os.path.relpath(path, root), type(exc).__name__))
        return {}


def macho_entitlements(path: str) -> Optional[Dict[str, Any]]:
    """The entitlements XML embedded in a code signature (blob magic 0xfade7171), or None."""
    with open(path, "rb") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            return None
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as view:
            at = view.find(b"\xfa\xde\x71\x71")
            while at >= 0 and at + 8 <= len(view):
                length = struct.unpack(">I", view[at + 4:at + 8])[0]
                body = view[at + 8:at + length] if 8 < length <= 1_000_000 else b""
                if body.lstrip().startswith(b"<?xml"):
                    try:
                        value = plistlib.loads(bytes(body))
                        return value if isinstance(value, dict) else None
                    except Exception:                              # noqa: BLE001
                        return None
                at = view.find(b"\xfa\xde\x71\x71", at + 4)
    return None


_ENTITLEMENTS = {"com.apple.security.get-task-allow": ("MAC-DEBUG", "HIGH", "디버거 부착이 허용된 빌드다", "CWE-489"),
                 "com.apple.security.cs.disable-library-validation": ("MAC-NO-LIBRARY-VALIDATION", "MEDIUM", "서명이 다른 라이브러리를 적재할 수 있다", "CWE-427"),
                 "com.apple.security.cs.allow-dyld-environment-variables": ("MAC-DYLD-ENV", "MEDIUM", "환경 변수로 라이브러리 주입이 가능하다", "CWE-427"),
                 "com.apple.security.cs.allow-unsigned-executable-memory": ("MAC-UNSIGNED-MEMORY", "MEDIUM", "서명 없는 실행 메모리를 허용한다", "CWE-693"),
                 "com.apple.security.automation.apple-events": ("MAC-APPLE-EVENTS", "INFO", "다른 앱을 자동 조작(Apple Events)할 수 있다", "CWE-250")}


def _macapp(inv: _Inventory, path: str) -> None:
    contents = os.path.join(path, "Contents")
    info = _plist(inv, path, os.path.join(contents, "Info.plist"))
    inv.app = {"id": str(info.get("CFBundleIdentifier", "")), "version": str(info.get("CFBundleShortVersionString", "")),
               "version_code": str(info.get("CFBundleVersion", "")), "min_os": str(info.get("LSMinimumSystemVersion", ""))}
    inv.permissions += [k for k in info if k.endswith("UsageDescription")]
    for url in info.get("CFBundleURLTypes") or []:
        inv.deep_links += ["%s://" % s for s in (url.get("CFBundleURLSchemes") or [])] if isinstance(url, dict) else []
    ats = info.get("NSAppTransportSecurity") or {}
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
        inv.finding("MAC-ATS-OFF", "MEDIUM", "App Transport Security가 평문·임의 서버 연결을 허용한다", "Info.plist NSAllowsArbitraryLoads=true", "CWE-319")
    frameworks = os.path.join(contents, "Frameworks")
    sparkle = False
    for name in sorted(os.listdir(frameworks)) if os.path.isdir(frameworks) and _inside(path, frameworks) else []:
        if not name.endswith(".framework"):
            continue
        base = os.path.join(frameworks, name)
        meta = {}
        for rel in ("Resources/Info.plist", "Versions/A/Resources/Info.plist", "Versions/Current/Resources/Info.plist"):
            meta = _plist(inv, path, os.path.join(base, *rel.split("/")))
            if meta:
                break
        short = name[:-len(".framework")]
        version = str(meta.get("CFBundleShortVersionString") or meta.get("CFBundleVersion") or "")
        if short == "Electron Framework":
            _electron_version(inv, str(meta.get("CFBundleVersion") or version), "Contents/Frameworks/" + name, "declared")
        else:
            sparkle = sparkle or short == "Sparkle"
            inv.component(short, version, "generic", "Contents/Frameworks/" + name, "declared")
    feed, key = str(info.get("SUFeedURL", "")), bool(info.get("SUPublicEDKey") or info.get("SUPublicDSAKeyFile"))
    if sparkle or feed:
        inv.update = {"feed": feed, "public_key": key}
        if feed.lower().startswith("http://"):
            inv.finding("MAC-UPDATE-HTTP", "HIGH", "업데이트 피드를 평문 HTTP로 받는다", "SUFeedURL", "CWE-319")
        if not key:
            inv.finding("MAC-UPDATE-UNSIGNED", "HIGH", "업데이트 서명 검증 키가 선언돼 있지 않다", "Info.plist SUPublicEDKey 없음", "CWE-347")
    for folder in ("Library/LaunchAgents", "Library/LaunchDaemons"):
        base = os.path.join(contents, *folder.split("/"))
        for name in sorted(os.listdir(base)) if os.path.isdir(base) and _inside(path, base) else []:
            inv.autostart.append("%s/%s" % (folder, name))
    exe = os.path.join(contents, "MacOS", str(info.get("CFBundleExecutable", "")))
    ents = None
    if info.get("CFBundleExecutable") and os.path.isfile(exe) and _inside(path, exe):
        ents = macho_entitlements(exe)
        _apply_binmeta_from_path(inv, exe, "Contents/MacOS/" + str(info.get("CFBundleExecutable", "")))
    if ents is None:
        inv.not_measured.append("entitlements를 읽지 못했다 (서명 블록 없음 또는 형식 미지원)")
    else:
        inv.signing["entitlements"] = sorted(ents)
        for k, (fid, severity, title, cwe) in _ENTITLEMENTS.items():
            if ents.get(k):
                inv.finding(fid, severity, title, k, cwe)
    inv.signing["code_resources"] = os.path.isfile(os.path.join(contents, "_CodeSignature", "CodeResources"))
    if not inv.signing["code_resources"]:
        inv.finding("MAC-UNSIGNED", "HIGH", "번들 서명(_CodeSignature)이 없다", "Contents/_CodeSignature", "CWE-347")
    archive = os.path.join(contents, "Resources", "app.asar")
    if os.path.isfile(archive) and _inside(path, archive):
        with open(archive, "rb") as fh:
            try:
                _asar(inv, _file_reader(fh), "Contents/Resources/app.asar")
            except Exception as exc:                               # noqa: BLE001
                inv.errors.append("app.asar: %s" % exc)
    inv.not_measured += ["서명·공증의 유효성은 검증하지 않았다 (존재만 확인)",
                         "메인 실행 파일의 Go/Rust 빌드 메타데이터만 측정했다: Frameworks 안의 개별 바이너리(.framework/.dylib)와, "
                         "Go/Rust가 아닌 정적 링크 라이브러리는 판정하지 않았다"]


# ------------------------------------------------------------------------------------------------ public
def inspect(path: str) -> Dict[str, Any]:
    """Analyse one application package.  ValueError for a path that is not one, or an archive that cannot be opened."""
    kind = kind_of(path)
    if not kind:
        raise ValueError("not an application package (.apk, .msix, .appx, .asar or a .app folder): %s" % os.path.basename(path))
    inv = _Inventory(kind)
    try:
        if kind == "apk":
            _apk(inv, path)
        elif kind == "msix":
            _msix(inv, path)
        elif kind == "macapp":
            _macapp(inv, path)
        else:
            with open(path, "rb") as fh:
                _asar(inv, _file_reader(fh), os.path.basename(path))
    except (zipfile.BadZipFile, ElementTree.ParseError, struct.error, UnicodeDecodeError, OSError, RecursionError) as exc:
        raise ValueError("cannot read the package: %s: %s" % (type(exc).__name__, exc)) from exc
    return inv.result(path)


def queryable(component: Dict[str, Any]) -> bool:
    return component["ecosystem"] in QUERYABLE and bool(component["version"])


def engine_sbom(inv: Dict[str, Any]) -> Dict[str, Any]:
    """The part the advisory lookup can answer, as the CycloneDX input the scan engine reads."""
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": [{"type": "library", "name": c["name"], "version": c["version"], "purl": c["purl"]}
                           for c in inv["components"] if queryable(c)]}


def record_component(c: Dict[str, Any]) -> Dict[str, Any]:
    """A component without advisory data, in the shape of the record's components (listed in the SBOM, not looked up)."""
    return {"name": c["name"], "version": c["version"], "ecosystem": c["ecosystem"], "purl": c["purl"],
            "relationship": c.get("relationship") or "unknown",
            "depth": 0, "files": [c["found_in"]], "license": "", "license_raw": "", "license_source": "", "license_category": "unknown",
            "query_status": "not_queried", "scope": None, "vulns": 0}


def summary(inv: Dict[str, Any]) -> Dict[str, Any]:
    """What the project record keeps: everything except the component list (that lives in ``components``)."""
    out = {k: v for k, v in inv.items() if k != "components"}
    out["component_count"] = len(inv["components"])
    out["unchecked"] = sum(1 for c in inv["components"] if not queryable(c))
    return out


def _cell(v: Any) -> str:
    return " ".join(str(v).split()).replace("|", "\\|")


def render_md(data: Dict[str, Any]) -> str:
    """Reader-facing report of ``inspect`` (or of the record's summary)."""
    app = data.get("app") or {}
    lines = ["# 앱 패키지 분석 - %s" % _cell(data.get("file", "")), "",
             "- 종류: %s" % data.get("kind", ""), "- 식별자: %s · 버전: %s" % (_cell(app.get("id") or "미상"), _cell(app.get("version") or "미상"))]
    if data.get("sha256"):
        lines.append("- SHA-256: %s" % data["sha256"])
    count = data.get("component_count", len(data.get("components") or []))
    unchecked = data.get("unchecked", sum(1 for c in data.get("components") or [] if not queryable(c)))
    lines.append("- 구성요소: %d개 (권고 조회 대상 아님 %d개)" % (count, unchecked))
    lines += ["", "## 점검 결과", ""]
    if data.get("findings"):
        lines += ["| 심각도 | 코드 | 내용 | 근거 | CWE |", "|---|---|---|---|---|"]
        lines += ["| %s |" % " | ".join(_cell(f[k]) for k in ("severity", "id", "title", "evidence", "cwe")) for f in data["findings"]]
    else:
        lines.append("점검 규칙에 걸린 항목이 없다 (규칙 범위 안에서의 결과이며 안전을 뜻하지 않는다).")
    for title, key in (("요청 권한", "permissions"), ("딥링크·프로토콜", "deep_links"), ("자동 실행", "autostart")):
        if data.get(key):
            lines += ["", "## %s (%d)" % (title, len(data[key])), ""] + ["- %s" % _cell(x) for x in data[key][:80]]
    hosts = data.get("endpoints") or {}
    if hosts.get("https") or hosts.get("http"):
        lines += ["", "## 패키지에 적힌 접속 주소 (관측 트래픽 아님)", "",
                  "- HTTPS 호스트 %d개: %s" % (len(hosts.get("https", [])), _cell(", ".join(hosts.get("https", [])[:40]))),
                  "- 평문 HTTP 호스트 %d개: %s" % (len(hosts.get("http", [])), _cell(", ".join(hosts.get("http", [])[:40])))]
    lines += ["", "## 미측정", ""] + ["- %s" % _cell(x) for x in data.get("not_measured") or []]
    if data.get("errors"):
        lines += ["", "## 읽지 못한 부분", ""] + ["- %s" % _cell(x) for x in data["errors"][:40]]
    return "\n".join(lines) + "\n"


__all__ = ["kind_of", "inspect", "parse_axml", "dex_types", "apk_signing", "macho_entitlements", "queryable", "engine_sbom",
           "record_component", "summary", "render_md", "SCHEMA"]
