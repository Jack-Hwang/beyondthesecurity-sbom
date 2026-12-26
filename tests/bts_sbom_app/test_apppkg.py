"""Application package analysis (APK, MSIX, ASAR, macOS .app) on synthetic packages built here.  AC: BSA-AC-1350."""
from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import struct
import zipfile

import pytest

from bts_sbom_app import apppkg

AWS_LIKE = "AKIA" + "Q" * 16                       # assembled so that this file itself holds no key-shaped literal
CERT = b"not-a-real-certificate"


# ------------------------------------------------------------------------------------------------ fixture builders
def axml(elements):
    """[(depth, tag, {attribute: str | int | bool})] -> Android binary XML."""
    strings = []

    def sid(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    body, stack = bytearray(), []

    def close():
        return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, sid(stack.pop()))

    for depth, tag, attrs in elements:
        while len(stack) > depth:
            body += close()
        records = b""
        for key, value in attrs.items():
            if isinstance(value, bool):
                kind, data, raw = 0x12, 0xFFFFFFFF if value else 0, 0xFFFFFFFF
            elif isinstance(value, int):
                kind, data, raw = 0x10, value, 0xFFFFFFFF
            else:
                kind, data, raw = 0x03, sid(value), sid(value)
            records += struct.pack("<IIIHBBI", 0xFFFFFFFF, sid(key), raw, 8, 0, kind, data)
        body += struct.pack("<HHIII", 0x0102, 16, 36 + len(records), 1, 0xFFFFFFFF)
        body += struct.pack("<IIHHHHHH", 0xFFFFFFFF, sid(tag), 20, 20, len(attrs), 0, 0, 0) + records
        stack.append(tag)
    while stack:
        body += close()
    offsets, data = [], bytearray()
    for s in strings:
        raw = s.encode("utf-8")
        offsets.append(len(data))
        data += bytes([len(s), len(raw)]) + raw + b"\0"
    data += b"\0" * (-len(data) % 4)
    start = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, start + len(data), len(strings), 0, 0x100, start, 0)
    pool += struct.pack("<%dI" % len(strings), *offsets) + bytes(data)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(pool) + len(body)) + pool + bytes(body)


def dex(names):
    n = len(names)
    header = bytearray(0x70)
    header[:8] = b"dex\n035\0"
    data_off = 0x70 + 8 * n
    blobs, offsets = bytearray(), []
    for name in names:
        offsets.append(data_off + len(blobs))
        blobs += bytes([len(name)]) + name.encode() + b"\0"
    struct.pack_into("<IIII", header, 0x38, n, 0x70, n, 0x70 + 4 * n)
    return bytes(header) + struct.pack("<%dI" % n, *offsets) + struct.pack("<%dI" % n, *range(n)) + bytes(blobs)


def lp(b):
    return struct.pack("<I", len(b)) + b


def sign_v2(blob):
    """Insert a minimal APK signing block with one signer certificate in front of the central directory."""
    signed = lp(b"") + lp(lp(CERT)) + lp(b"")
    value = lp(lp(lp(signed) + lp(b"") + lp(b"")))
    pair = struct.pack("<QI", len(value) + 4, 0x7109871A) + value
    size = len(pair) + 24
    block = struct.pack("<Q", size) + pair + struct.pack("<Q", size) + b"APK Sig Block 42"
    end = blob.rfind(b"PK\x05\x06")
    cd = struct.unpack_from("<I", blob, end + 16)[0]
    out = bytearray(blob[:cd] + block + blob[cd:])
    struct.pack_into("<I", out, end + len(block) + 16, cd + len(block))
    return bytes(out)


def zipped(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in members.items():
            zf.writestr(name, body)
    return buf.getvalue()


def asar(files):
    tree, data = {"files": {}}, bytearray()
    for path, body in files.items():
        node, parts = tree, path.split("/")
        for part in parts[:-1]:
            node = node["files"].setdefault(part, {"files": {}})
        node["files"][parts[-1]] = {"offset": str(len(data)), "size": len(body)}
        data += body
    head = json.dumps(tree).encode()
    pad = -len(head) % 4
    size = 8 + len(head) + pad
    return struct.pack("<IIII", 4, size, size - 4, len(head)) + head + b"\0" * pad + bytes(data)


def pkg_json(name, version, **extra):
    return json.dumps(dict({"name": name, "version": version}, **extra)).encode()


def sample_apk(tmp_path, name="sample.apk", signed="v2", **app_attrs):
    manifest = [(0, "manifest", {"package": "com.example.shop", "versionName": "2.1.0", "versionCode": 21}),
                (1, "uses-sdk", {"minSdkVersion": 23, "targetSdkVersion": 34}),
                (1, "uses-permission", {"name": "android.permission.CAMERA"}),
                (1, "uses-permission", {"name": "android.permission.INTERNET"}),
                (1, "application", dict({"debuggable": True, "usesCleartextTraffic": True}, **app_attrs)),
                (2, "activity", {"name": ".Main", "exported": True}),
                (3, "intent-filter", {}),
                (4, "category", {"name": "android.intent.category.LAUNCHER"}),
                (2, "activity", {"name": ".Link", "exported": True}),
                (3, "intent-filter", {}),
                (4, "data", {"scheme": "shop", "host": "open"}),
                (2, "service", {"name": ".Hidden", "exported": True}),
                (2, "service", {"name": ".Reader", "exported": True, "permission": "android.permission.BIND_ACCESSIBILITY_SERVICE"})]
    members = {"AndroidManifest.xml": axml(manifest),
               "classes.dex": dex(["Lokhttp3/OkHttpClient;", "Lcom/appsflyer/AppsFlyerLib;", "Lcom/example/shop/Main;"]),
               "META-INF/androidx.core_core-ktx.version": "1.12.0\n",
               "META-INF/maven/com.google.guava/guava/pom.properties": "version=31.0-jre\ngroupId=com.google.guava\nartifactId=guava\n",
               "play-services-base.properties": "version=18.3.0\nclient=play-services-base\n",
               "lib/arm64-v8a/libcrypto_app.so": b"\x7fELF-fake",
               "assets/config.json": json.dumps({"api": "https://api.example-shop.com/v1", "key": AWS_LIKE,
                                                 "legacy": "http://files.example-shop.com/"})}
    if signed in ("v1", "v2"):
        members["META-INF/CERT.RSA"] = b"pkcs7"
    blob = zipped(members)
    if signed == "v2":
        blob = sign_v2(blob)
    path = tmp_path / name
    path.write_bytes(blob)
    return str(path)


MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
         xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
         xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10">
  <Identity Name="Example.Desk" Publisher="CN=Example" Version="3.0.0.0" ProcessorArchitecture="x64"/>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0"/>
    <PackageDependency Name="Microsoft.VCLibs.140.00" MinVersion="14.0.0.0"/></Dependencies>
  <Capabilities><Capability Name="internetClient"/><rescap:Capability Name="runFullTrust"/></Capabilities>
  <Applications><Application Id="App"><Extensions>
    <uap:Extension Category="windows.protocol"><uap:Protocol Name="desk"/></uap:Extension>
    <desktop:Extension Category="windows.startupTask"><desktop:StartupTask TaskId="Boot" Enabled="true"/></desktop:Extension>
    <desktop:Extension Category="windows.firewallRules"><desktop:Rule Direction="in" IPProtocol="TCP" LocalPortMin="8081"/></desktop:Extension>
  </Extensions></Application></Applications>
</Package>"""


def electron_asar():
    return asar({"package.json": pkg_json("desk-electron", "3.0.0", main="main.js"),
                 "main.js": b"new BrowserWindow({webPreferences:{nodeIntegration:!0,contextIsolation:!1,sandbox:true}})",
                 "node_modules/lodash/package.json": pkg_json("lodash", "4.17.15"),
                 "node_modules/@scope/tool/package.json": pkg_json("@scope/tool", "1.0.0"),
                 "node_modules/@scope/tool/test/package.json": pkg_json("not-a-package", "9.9.9")})


def sample_msix(tmp_path, signed=True, name="desk.msix"):
    members = {"AppxManifest.xml": MANIFEST_XML, "app/resources/app.asar": electron_asar(), "app/chrome.dll": b"MZ",
               "app/120.0.1.2.manifest": "<x/>", "AppxBlockMap.xml": "<x/>"}
    if signed:
        members["AppxSignature.p7x"] = b"sig"
    path = tmp_path / name
    path.write_bytes(zipped(members))
    return str(path)


def _go_uvarint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def go_exe(module, version, dep_name, dep_version, go_version="go1.21.5"):
    """A minimal PE (``MZ``) stub carrying an embedded Go 1.18+ buildinfo marker, so ``binmeta`` recognises it
    as a real Go binary even though the rest of the PE structure is not modelled."""
    head = bytearray(32)
    head[0:14] = b"\xff Go buildinf:"
    head[15] = 0x02
    mod = "mod\t%s\t%s\th1:a=\ndep\t%s\t%s\th1:b=\n" % (module, version, dep_name, dep_version)
    payload = _go_uvarint(len(go_version)) + go_version.encode() + _go_uvarint(len(mod)) + mod.encode()
    return b"MZ" + b"\x00" * 62 + bytes(head) + payload


def sample_app(tmp_path, name="Desk.app"):
    root = tmp_path / name / "Contents"

    def put(rel, data):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    put("Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.example.desk", "CFBundleShortVersionString": "3.0",
                                      "CFBundleExecutable": "Desk", "NSMicrophoneUsageDescription": "voice",
                                      "CFBundleURLTypes": [{"CFBundleURLSchemes": ["desk"]}],
                                      "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                                      "SUFeedURL": "http://updates.example-desk.com/appcast.xml"}, fmt=plistlib.FMT_BINARY))
    put("Frameworks/Sparkle.framework/Resources/Info.plist", plistlib.dumps({"CFBundleShortVersionString": "2.5.0"}))
    put("Frameworks/Electron Framework.framework/Versions/A/Resources/Info.plist", plistlib.dumps({"CFBundleVersion": "28.1.0"}))
    put("Library/LaunchAgents/com.example.desk.helper.plist", plistlib.dumps({"Label": "helper"}))
    xml = plistlib.dumps({"com.apple.security.get-task-allow": True})
    put("MacOS/Desk", b"\xcf\xfa\xed\xfe" + b"\0" * 64 + struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml + b"\0" * 16)
    put("Resources/app.asar", electron_asar())
    return str(tmp_path / name)


def by_id(inv):
    return {f["id"]: f for f in inv["findings"]}


def versions(inv):
    return {c["name"]: c["version"] for c in inv["components"]}


# ------------------------------------------------------------------------------------------------ tests
def test_apk_manifest_components_signing_and_findings(tmp_path):
    """AC: BSA-AC-1350 - identity, permissions, deep links, component versions, v2 certificate, findings; no secret value."""
    inv = apppkg.inspect(sample_apk(tmp_path))
    assert inv["kind"] == "apk" and inv["app"]["id"] == "com.example.shop" and inv["app"]["version"] == "2.1.0"
    assert inv["permissions"] == ["android.permission.CAMERA", "android.permission.INTERNET"] and inv["deep_links"] == ["shop://open"]
    found = versions(inv)
    assert found["androidx.core:core-ktx"] == "1.12.0" and found["com.google.guava:guava"] == "31.0-jre"
    assert found["com.google.android.gms:play-services-base"] == "18.3.0" and found["com.squareup.okhttp3:okhttp"] == ""
    assert found["libcrypto_app.so"] == ""
    assert sorted(c["name"] for c in inv["components"] if apppkg.queryable(c)) == [
        "androidx.core:core-ktx", "com.google.android.gms:play-services-base", "com.google.guava:guava"]
    assert inv["signing"] == {"v1": True, "v2": True, "v3": False, "cert_sha256": hashlib.sha256(CERT).hexdigest()}
    ids = by_id(inv)
    assert {"APK-DEBUGGABLE", "APK-BACKUP", "APK-CLEARTEXT", "APK-EXPORTED", "APK-ACCESSIBILITY", "APK-DANGEROUS-PERMS",
            "APK-TRACKER", "PKG-SECRET"} <= set(ids)
    assert "service .Hidden" in ids["APK-EXPORTED"]["evidence"] and ".Main" not in ids["APK-EXPORTED"]["evidence"]
    assert "files.example-shop.com" in inv["endpoints"]["http"] and "api.example-shop.com" in inv["endpoints"]["https"]
    assert AWS_LIKE not in json.dumps(inv) and inv["errors"] == []
    report = apppkg.render_md(inv)
    assert "APK-DEBUGGABLE" in report and "미측정" in report and AWS_LIKE not in report


@pytest.mark.parametrize("signed,expected", [("v1", "APK-V1-ONLY"), ("none", "APK-UNSIGNED")])
def test_apk_signature_findings(tmp_path, signed, expected):
    """AC: BSA-AC-1350 - a v1-only and an unsigned package are named; a safe backup setting is not."""
    inv = apppkg.inspect(sample_apk(tmp_path, signed=signed, allowBackup=False, debuggable=False, usesCleartextTraffic=False))
    ids = by_id(inv)
    assert expected in ids and not {"APK-BACKUP", "APK-DEBUGGABLE", "APK-CLEARTEXT"} & set(ids)


def test_msix_surface_electron_archive_and_browser_version(tmp_path):
    """AC: BSA-AC-1351 - capabilities, protocol, startup, firewall, npm components of app.asar, Electron flags, Chromium."""
    inv = apppkg.inspect(sample_msix(tmp_path))
    assert inv["app"]["id"] == "Example.Desk" and inv["app"]["min_os"] == "10.0.19041.0"
    assert inv["permissions"] == ["internetClient", "runFullTrust"] and inv["deep_links"] == ["desk://"]
    assert inv["autostart"] == ["StartupTask Boot (enabled=true)"]
    found = versions(inv)
    assert found["lodash"] == "4.17.15" and found["@scope/tool"] == "1.0.0" and "not-a-package" not in found
    assert found["Chromium"] == "120.0.1.2" and found["Microsoft.VCLibs.140.00"] == ""
    assert {c["purl"] for c in inv["components"] if c["ecosystem"] == "npm"} == {"pkg:npm/lodash@4.17.15", "pkg:npm/%40scope/tool@1.0.0"}
    ids = by_id(inv)
    assert {"ELECTRON-NODE-INTEGRATION", "ELECTRON-NO-ISOLATION", "MSIX-FIREWALL-IN", "MSIX-FULL-TRUST"} <= set(ids)
    assert "ELECTRON-NO-SANDBOX" not in ids and "MSIX-UNSIGNED" not in ids
    assert "MSIX-UNSIGNED" in by_id(apppkg.inspect(sample_msix(tmp_path, signed=False, name="unsigned.msix")))


def test_msix_embedded_go_exe_becomes_a_queryable_golang_component(tmp_path):
    """AC: BSA-AC-1465 - a Go-built .exe shipped inside an application package has its embedded build info
    decoded straight from its own bytes (no sibling file, no 200 KB cap) and becomes a golang component with
    an exact version and purl, queryable by the OSV engine - "binaries inside packages" end up in the SBOM."""
    members = {"AppxManifest.xml": MANIFEST_XML, "app/resources/app.asar": electron_asar(),
               "app/helper.exe": go_exe("example.com/helper", "v1.4.0", "example.com/toolkit", "v0.3.2"),
               "AppxBlockMap.xml": "<x/>", "AppxSignature.p7x": b"sig"}
    path = tmp_path / "goapp.msix"
    path.write_bytes(zipped(members))
    inv = apppkg.inspect(str(path))
    found = {c["name"]: c for c in inv["components"]}
    assert found["example.com/helper"]["version"] == "v1.4.0" and found["example.com/helper"]["ecosystem"] == "golang"
    assert found["example.com/helper"]["purl"] == "pkg:golang/example.com/helper@v1.4.0"
    assert found["example.com/toolkit"]["version"] == "v0.3.2"
    assert found["stdlib"]["version"] == "1.21.5"
    for name in ("example.com/helper", "example.com/toolkit", "stdlib"):
        assert apppkg.queryable(found[name]) is True
    sbom_names = {c["name"] for c in apppkg.engine_sbom(inv)["components"]}
    assert {"example.com/helper", "example.com/toolkit", "stdlib"} <= sbom_names


def test_standalone_asar_and_bundle(tmp_path):
    """AC: BSA-AC-1351 - a bare app.asar and an msixbundle are read."""
    path = tmp_path / "app.asar"
    path.write_bytes(electron_asar())
    inv = apppkg.inspect(str(path))
    assert inv["kind"] == "asar" and inv["app"] == {"id": "desk-electron", "version": "3.0.0"} and versions(inv)["lodash"] == "4.17.15"
    inner = tmp_path / "inner.msix"
    bundle = tmp_path / "desk.msixbundle"
    bundle.write_bytes(zipped({"AppxMetadata/AppxBundleManifest.xml": "<Bundle/>",
                               "Desk_x64.msix": open(sample_msix(tmp_path, name=inner.name), "rb").read()}))
    assert apppkg.inspect(str(bundle))["app"]["id"] == "Example.Desk"


def test_macos_bundle_plists_entitlements_and_update_channel(tmp_path):
    """AC: BSA-AC-1352 - binary Info.plist, frameworks, LaunchAgent, entitlements, plain-HTTP unsigned update feed."""
    inv = apppkg.inspect(sample_app(tmp_path))
    assert inv["kind"] == "macapp" and inv["app"]["id"] == "com.example.desk"
    assert inv["permissions"] == ["NSMicrophoneUsageDescription"] and inv["deep_links"] == ["desk://"]
    assert inv["autostart"] == ["Library/LaunchAgents/com.example.desk.helper.plist"]
    assert inv["update"] == {"feed": "http://updates.example-desk.com/appcast.xml", "public_key": False}
    found = versions(inv)
    assert found["Sparkle"] == "2.5.0" and found["electron"] == "28.1.0" and found["lodash"] == "4.17.15"
    assert {"MAC-ATS-OFF", "MAC-UPDATE-HTTP", "MAC-UPDATE-UNSIGNED", "MAC-DEBUG", "MAC-UNSIGNED"} <= set(by_id(inv))
    assert inv["signing"]["entitlements"] == ["com.apple.security.get-task-allow"]


def test_macapp_main_executable_go_binary_becomes_a_queryable_component(tmp_path):
    """AC: BSA-AC-1465 - a macOS .app's MAIN EXECUTABLE is itself a binary "inside a package": a Go-built one
    must be analysed for embedded build info exactly like a Windows .exe or an Android .so is, not skipped
    just because the package format is macOS (no binary below 200 MiB is size-skipped, and no CONTAINER
    format is skipped either)."""
    root = tmp_path / "GoApp.app" / "Contents"
    (root / "MacOS").mkdir(parents=True)
    (root / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.goapp",
                                                       "CFBundleShortVersionString": "1.0", "CFBundleExecutable": "GoApp"}))
    (root / "MacOS" / "GoApp").write_bytes(go_exe("example.com/goapp", "v9.0.0", "example.com/libx", "v1.1.1"))
    inv = apppkg.inspect(str(tmp_path / "GoApp.app"))
    found = {c["name"]: c for c in inv["components"]}
    assert found["example.com/goapp"]["version"] == "v9.0.0" and found["example.com/goapp"]["ecosystem"] == "golang"
    assert found["example.com/libx"]["version"] == "v1.1.1"
    assert found["stdlib"]["version"] == "1.21.5"
    assert apppkg.queryable(found["example.com/goapp"]) is True


def test_macapp_non_go_mach_o_executable_gets_a_named_gap_not_silence(tmp_path):
    """AC: BSA-AC-1465 - cargo-auditable also ships on Mach-O, which this module does not decode; that must be
    a NAMED gap (not_measured, not evidence the binary carries nothing), honoring the honesty contract."""
    inv = apppkg.inspect(sample_app(tmp_path))
    assert any("Mach-O" in e and "not decoded" in e for e in inv["not_measured"])
    assert not any("Mach-O" in e for e in inv["errors"])            # the bytes were read; this is scope, not a read failure


def test_hostile_input_is_refused_or_recorded_never_crashes(tmp_path):
    """AC: BSA-AC-1350 - truncated, forged and DTD-carrying input ends in ValueError or a recorded error."""
    good = open(sample_apk(tmp_path), "rb").read()
    for name, body in (("cut.apk", good[:200]), ("noise.msix", os.urandom(512)), ("bad.asar", struct.pack("<IIII", 4, 8, 4, 0xFFFFFFF0)),
                       ("short.asar", b"abc")):
        (tmp_path / name).write_bytes(body)
        with pytest.raises(ValueError):
            apppkg.inspect(str(tmp_path / name))
    (tmp_path / "axml.apk").write_bytes(zipped({"AndroidManifest.xml": b"\x03\x00\x08\x00" + b"\xff" * 40, "classes.dex": b"dex\nbroken"}))
    inv = apppkg.inspect(str(tmp_path / "axml.apk"))
    assert len(inv["errors"]) == 2 and inv["app"] == {}
    bomb = '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><Package/>'
    (tmp_path / "dtd.msix").write_bytes(zipped({"AppxManifest.xml": bomb}))
    with pytest.raises(ValueError):
        apppkg.inspect(str(tmp_path / "dtd.msix"))
    for blob in (good[:1000] + os.urandom(64) + good[1064:], good[::-1]):
        (tmp_path / "fuzz.apk").write_bytes(blob)
        try:
            apppkg.inspect(str(tmp_path / "fuzz.apk"))
        except ValueError:
            pass
    with pytest.raises(ValueError):
        apppkg.inspect(str(tmp_path))


def test_scan_takes_a_package_and_the_record_says_what_was_not_checked(tmp_path, monkeypatch, capsys):
    """AC: BSA-AC-1353, BSA-AC-1354 - the pipeline analyses a package: declared components, the rest listed and named as a gap."""
    from bts_sbom._internal import osv_local_db
    from bts_sbom_app import chat, cli, consulting_pack, gaps, pipeline
    monkeypatch.setattr(osv_local_db, "DB_PATH", str(tmp_path / "osv.db"))
    apk = sample_apk(tmp_path)
    before = hashlib.sha256(open(apk, "rb").read()).hexdigest()
    ev = tmp_path / "evidence"
    rec = pipeline.run_project(apk, work_root=str(tmp_path / "work"), out_dir=str(ev), offline=True, use_llm=False)
    assert rec["error"] is None and hashlib.sha256(open(apk, "rb").read()).hexdigest() == before
    names = {c["name"]: c["version"] for c in rec["components"]}
    assert names["com.google.guava:guava"] == "31.0-jre" and names["libcrypto_app.so"] == ""
    assert rec["app_package"]["kind"] == "apk" and rec["app_package"]["unchecked"] == len(rec["components"]) - 3
    assert "app_components_unchecked" in [g["code"] for g in gaps.of(rec)]
    doc = json.loads((ev / rec["name"] / (rec["name"] + ".cdx.json")).read_text(encoding="utf-8"))
    assert doc["metadata"]["lifecycles"] == [{"phase": "post-build"}] and len(doc["components"]) == len(rec["components"])
    out = tmp_path / "pack"
    consulting_pack.build_pack(rec, str(ev / rec["name"]), str(out))
    assert "APK-DEBUGGABLE" in (out / "app_surface.md").read_text(encoding="utf-8")
    assert "앱 패키지 정적 점검" in (out / "executive_summary.md").read_text(encoding="utf-8")
    assert str(tmp_path) not in (out / "app_surface.md").read_text(encoding="utf-8")
    assert "Application package (apk) com.example.shop 2.1.0" in " ".join(chat._overview(rec))
    capsys.readouterr()
    assert cli.main(["app-inspect", apk, "--out", str(tmp_path / "inspect")]) == 0
    assert sorted(os.listdir(tmp_path / "inspect")) == ["app_package.json", "app_report.md", "sbom.cdx.json"]
    assert "APK-DEBUGGABLE" in capsys.readouterr().out
    assert cli.main(["app-inspect", str(tmp_path)]) == 2
