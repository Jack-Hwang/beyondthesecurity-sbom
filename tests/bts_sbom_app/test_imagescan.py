"""Container image analysis (docker-save tar, OCI layout dir/tar) on synthetic images built here - no real
docker daemon, no downloaded image.  AC: BSA-AC-1370, BSA-AC-1371, BSA-AC-1372, BSA-AC-1373, BSA-AC-1374."""
from __future__ import annotations

import gzip
import io
import json
import os
import sqlite3
import struct
import tarfile
import zipfile

import pytest

from bts_sbom_app import imagescan

OS_RELEASE_DEBIAN = b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
OS_RELEASE_ALPINE = b'ID=alpine\nVERSION_ID=3.20.1\nPRETTY_NAME="Alpine Linux v3.20"\n'
OS_RELEASE_ALMA = b'ID=almalinux\nVERSION_ID="9.3"\nPRETTY_NAME="AlmaLinux 9.3"\n'

DPKG_STATUS_V1 = (
    b"Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2+b2\nArchitecture: amd64\n\n"
    b"Package: coreutils\nStatus: install ok installed\nVersion: 9.1-1\nArchitecture: amd64\n\n"
    b"Package: not-installed-pkg\nStatus: purge ok not-installed\nVersion: 1.0\nArchitecture: amd64\n\n"
)
DPKG_STATUS_V2 = (
    b"Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2+b3\nArchitecture: amd64\n\n"
    b"Package: coreutils\nStatus: install ok installed\nVersion: 9.1-1\nArchitecture: amd64\n\n"
    b"Package: curl\nStatus: install ok installed\nVersion: 8.0.1-1\nArchitecture: amd64\n\n"
)

APK_INSTALLED = (
    b"P:musl\nV:1.2.5-r0\nA:x86_64\n\n"
    b"P:busybox\nV:1.36.1-r15\nA:x86_64\n\n"
)


# ------------------------------------------------------------------------------------------------ fixture helpers
def _tar_bytes(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _node_pkg(name: str, version: str) -> bytes:
    return json.dumps({"name": name, "version": version}).encode()


def _jar_with_pom(group: str, artifact: str, version: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/maven/%s/%s/pom.properties" % (group, artifact), "groupId=%s\nartifactId=%s\nversion=%s\n" % (group, artifact, version))
    return buf.getvalue()


def rpm_header_bytes(fields) -> bytes:
    """Encode the same tag format ``imagescan.rpm_header`` decodes: (il, dl) then il*16-byte big-endian index
    entries (tag, type, offset, count), then the data store.  ``fields``: [(tag, type, value)], type 6/8/9=string,
    4=uint32."""
    entries, store = [], bytearray()
    for tag, typ, value in fields:
        off = len(store)
        if typ in (6, 8, 9):
            store += value.encode() + b"\0"
        elif typ == 4:
            store += struct.pack(">I", value)
        else:
            raise ValueError("test helper: unsupported type")
        entries.append((tag, typ, off))
    out = struct.pack(">II", len(entries), len(store))
    for tag, typ, off in entries:
        out += struct.pack(">iIII", tag, typ, off, 1)
    return out + bytes(store)


def _rpmdb_sqlite_bytes(tmp_path, packages) -> bytes:
    db_path = os.path.join(str(tmp_path), "rpmdb.sqlite")
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
    for i, fields in enumerate(packages, 1):
        con.execute("INSERT INTO Packages (hnum, blob) VALUES (?, ?)", (i, rpm_header_bytes(fields)))
    con.commit()
    con.close()
    with open(db_path, "rb") as fh:
        return fh.read()


def _docker_save_tar(manifest, config, layers: dict) -> bytes:
    """``manifest``: the list that goes into manifest.json. ``config``: dict -> written to whatever path
    manifest[0]['Config'] names. ``layers``: {"<id>/layer.tar": {member_name: bytes}}."""
    members = {"manifest.json": json.dumps(manifest).encode()}
    cfg_path = manifest[0]["Config"]
    members[cfg_path] = json.dumps(config).encode()
    for lp, entries in layers.items():
        members[lp] = _tar_bytes(entries)
    return _tar_bytes(members)


# ------------------------------------------------------------------------------------------------ kind_of / basic errors
def test_kind_of_detects_docker_save_and_rejects_other(tmp_path):
    manifest = [{"Config": "cfg.json", "RepoTags": ["x:latest"], "Layers": ["l1/layer.tar"]}]
    data = _docker_save_tar(manifest, {"history": []}, {"l1/layer.tar": {"etc/os-release": OS_RELEASE_DEBIAN}})
    p = tmp_path / "image.tar"
    p.write_bytes(data)
    assert imagescan.kind_of(str(p)) == "docker-save"

    other = tmp_path / "plain.tar"
    other.write_bytes(_tar_bytes({"hello.txt": b"hi"}))
    assert imagescan.kind_of(str(other)) == ""
    with pytest.raises(ValueError):
        imagescan.inspect(str(other))

    missing = tmp_path / "nope.tar"
    with pytest.raises(ValueError):
        imagescan.inspect(str(missing))


# ------------------------------------------------------------------------------------------------ docker-save: dpkg + whiteouts + jar + node
def test_docker_save_two_layers_overwrite_and_whiteout_and_jar(tmp_path):
    layer0 = {
        "etc/os-release": OS_RELEASE_DEBIAN,
        "var/lib/dpkg/status": DPKG_STATUS_V1,
        "node_modules/leftpad/package.json": _node_pkg("leftpad", "1.0.0"),
        "node_modules/axios/package.json": _node_pkg("axios", "0.1.0"),
    }
    layer1 = {
        "var/lib/dpkg/status": DPKG_STATUS_V2,                       # overwrite: bash bumps, curl appears
        "node_modules/.wh..wh..opq": b"",                            # opaque: wipe everything node_modules had before
        "node_modules/axios/package.json": _node_pkg("axios", "1.6.0"),   # re-added fresh, in the SAME layer
        "app.jar": _jar_with_pom("org.example", "widget", "2.3.4"),
    }
    manifest = [{"Config": "cfg.json", "RepoTags": ["x:latest"], "Layers": ["l0/layer.tar", "l1/layer.tar"]}]
    config = {"history": [{"created_by": "FROM debian:12"}, {"created_by": "RUN apt-get ..."}, {"created_by": "COPY app.jar /", "empty_layer": False}]}
    data = _docker_save_tar(manifest, config, {"l0/layer.tar": layer0, "l1/layer.tar": layer1})
    p = tmp_path / "image.tar"
    p.write_bytes(data)

    inv = imagescan.inspect(str(p))
    assert inv["kind"] == "docker-save"
    assert inv["os"]["ID"] == "debian"
    by_key = {(c["ecosystem"], c["name"]): c for c in inv["components"]}

    bash = by_key[("debian:12", "bash")]
    assert bash["version"] == "5.2.15-2+b3"                          # layer1's status file won, not layer0's
    assert bash["layer"] == 1
    assert ("debian:12", "curl") in by_key                           # only appears from layer1
    assert ("debian:12", "not-installed-pkg") not in by_key          # Status: not-installed is excluded

    # leftpad was wiped by the opaque whiteout and never came back
    assert ("npm", "leftpad") not in by_key
    axios = by_key[("npm", "axios")]
    assert axios["version"] == "1.6.0"                                # the post-whiteout re-add, not the layer0 copy
    assert axios["layer"] == 1

    widget = by_key[("maven", "org.example:widget")]
    assert widget["version"] == "2.3.4"
    assert widget["purl"] == "pkg:maven/org.example/widget@2.3.4"

    assert len(inv["layers"]) == 2
    assert inv["layers"][0]["command"] == "FROM debian:12"
    assert inv["layers"][1]["command"] == "RUN apt-get ..."           # history[2] is dropped: only 2 real layers exist


def test_dpkg_ecosystem_is_version_qualified_and_queryable():
    eco, _ = imagescan._distro_ecosystem("dpkg", {"ID": "debian", "VERSION_ID": "12"})
    assert eco == "debian:12"
    comp = {"ecosystem": eco, "version": "1.0"}
    assert imagescan.queryable(comp)
    unknown_eco, confident = imagescan._distro_ecosystem("dpkg", {})
    assert unknown_eco == "dpkg" and confident is False
    assert not imagescan.queryable({"ecosystem": "dpkg", "version": "1.0"})


# ------------------------------------------------------------------------------------------------ OCI layout (dir and tar), gzip layer, alpine qualifier
def _build_oci_layout(root, os_release: bytes, apk_installed: bytes) -> None:
    layer_tar = _tar_bytes({"etc/os-release": os_release, "lib/apk/db/installed": apk_installed})
    layer_gz = gzip.compress(layer_tar)
    layer_digest = __import__("hashlib").sha256(layer_gz).hexdigest()
    config = {"history": [{"created_by": "FROM alpine:3.20"}]}
    config_bytes = json.dumps(config).encode()
    config_digest = __import__("hashlib").sha256(config_bytes).hexdigest()
    manifest = {"config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + config_digest},
               "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + layer_digest, "size": len(layer_gz)}]}
    manifest_bytes = json.dumps(manifest).encode()
    manifest_digest = __import__("hashlib").sha256(manifest_bytes).hexdigest()
    index = {"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + manifest_digest}]}

    blobs = os.path.join(root, "blobs", "sha256")
    os.makedirs(blobs, exist_ok=True)
    with open(os.path.join(root, "oci-layout"), "wb") as fh:
        fh.write(b'{"imageLayoutVersion": "1.0.0"}')
    with open(os.path.join(root, "index.json"), "wb") as fh:
        fh.write(json.dumps(index).encode())
    for digest, payload in ((config_digest, config_bytes), (manifest_digest, manifest_bytes), (layer_digest, layer_gz)):
        with open(os.path.join(blobs, digest), "wb") as fh:
            fh.write(payload)


def test_oci_layout_directory_gzip_layer_alpine(tmp_path):
    root = tmp_path / "oci"
    os.makedirs(root)
    _build_oci_layout(str(root), OS_RELEASE_ALPINE, APK_INSTALLED)
    assert imagescan.kind_of(str(root)) == "oci-layout"
    inv = imagescan.inspect(str(root))
    assert inv["kind"] == "oci-layout"
    assert inv["os"]["ID"] == "alpine"
    by_key = {(c["ecosystem"], c["name"]): c for c in inv["components"]}
    assert by_key[("alpine:v3.20", "musl")]["version"] == "1.2.5-r0"
    assert by_key[("alpine:v3.20", "busybox")]["version"] == "1.36.1-r15"
    assert imagescan.queryable(by_key[("alpine:v3.20", "musl")])


def test_oci_layout_packed_as_tar(tmp_path):
    root = tmp_path / "oci_src"
    os.makedirs(root)
    _build_oci_layout(str(root), OS_RELEASE_ALPINE, APK_INSTALLED)
    members = {}
    for dp, _dns, fns in os.walk(root):
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            with open(full, "rb") as fh:
                members[rel] = fh.read()
    tar_path = tmp_path / "oci.tar"
    tar_path.write_bytes(_tar_bytes(members))
    assert imagescan.kind_of(str(tar_path)) == "oci-layout"
    inv = imagescan.inspect(str(tar_path))
    assert any(c["name"] == "musl" for c in inv["components"])


# ------------------------------------------------------------------------------------------------ rpm: sqlite parsed, legacy named as a gap
def test_rpm_sqlite_backend_parsed(tmp_path):
    fields = [(1000, 6, "httpd"), (1001, 6, "2.4.57"), (1002, 6, "1.el9"), (1022, 6, "x86_64")]
    db_bytes = _rpmdb_sqlite_bytes(tmp_path, [fields])
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    layer = {"etc/os-release": OS_RELEASE_ALMA, "var/lib/rpm/rpmdb.sqlite": db_bytes}
    data = _docker_save_tar(manifest, {"history": []}, {"l0/layer.tar": layer})
    p = tmp_path / "image.tar"
    p.write_bytes(data)
    inv = imagescan.inspect(str(p))
    by_key = {(c["ecosystem"], c["name"]): c for c in inv["components"]}
    httpd = by_key[("almalinux:9", "httpd")]
    assert httpd["version"] == "2.4.57-1.el9"
    assert imagescan.queryable(httpd)                                # AlmaLinux 9 has its own OSV database (AC-1462)
    assert not inv["findings"]


def test_rpm_legacy_backend_is_a_named_gap_not_zero_packages(tmp_path):
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    layer = {"etc/os-release": OS_RELEASE_ALMA, "var/lib/rpm/Packages": b"berkeley-db-bytes-not-parsed"}
    data = _docker_save_tar(manifest, {"history": []}, {"l0/layer.tar": layer})
    p = tmp_path / "image.tar"
    p.write_bytes(data)
    inv = imagescan.inspect(str(p))
    assert not any(c["ecosystem"].split(":")[0] in ("rpm", "almalinux", "rocky linux") for c in inv["components"])
    ids = {f["id"] for f in inv["findings"]}
    assert "IMG-RPM-UNSUPPORTED" in ids


def test_rpm_header_round_trip():
    blob = rpm_header_bytes([(1000, 6, "zlib"), (1001, 6, "1.3"), (1003, 4, 2)])
    h = imagescan.rpm_header(blob)
    assert h[1000] == "zlib" and h[1001] == "1.3" and h[1003] == 2


# ------------------------------------------------------------------------------------------------ hostile input: traversal, size caps, bomb caps, bad compression
def test_path_traversal_member_is_rejected_not_crashed(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name="../../etc/passwd")
        data = b"root:x:0:0\n"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        good = b"Package: x\nStatus: install ok installed\nVersion: 1\n\n"
        info2 = tarfile.TarInfo(name="var/lib/dpkg/status")
        info2.size = len(good)
        tf.addfile(info2, io.BytesIO(good))
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    data = _docker_save_tar(manifest, {"history": []}, {})
    # splice in the hand-built layer tar (with the traversal member) instead of using the dict helper
    members = {"manifest.json": json.dumps(manifest).encode(), "cfg.json": json.dumps({"history": []}).encode(), "l0/layer.tar": buf.getvalue()}
    p = tmp_path / "image.tar"
    p.write_bytes(_tar_bytes(members))
    inv = imagescan.inspect(str(p))                                   # must not raise, must not escape the layer root
    assert any(c["name"] == "x" for c in inv["components"])


def test_oversized_layer_is_skipped_with_a_named_error(tmp_path, monkeypatch):
    monkeypatch.setattr(imagescan, "MAX_LAYER_RAW", 32)
    layer = _tar_bytes({"etc/os-release": OS_RELEASE_DEBIAN})
    assert len(layer) > 32
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    members = {"manifest.json": json.dumps(manifest).encode(), "cfg.json": json.dumps({"history": []}).encode(), "l0/layer.tar": layer}
    p = tmp_path / "image.tar"
    p.write_bytes(_tar_bytes(members))
    inv = imagescan.inspect(str(p))
    assert inv["os"] == {}
    assert any("over the 32 byte layer limit" in e for e in inv["errors"])


def test_gzip_bomb_cap_stops_inflation(tmp_path, monkeypatch):
    monkeypatch.setattr(imagescan, "MAX_LAYER_INFLATED", 64)
    inner = _tar_bytes({"etc/os-release": OS_RELEASE_DEBIAN * 50})    # well over 64 bytes once "decompressed" (it already is)
    gz = gzip.compress(inner)
    with pytest.raises(ValueError):
        imagescan._open_layer_tar(gz)


def test_unsupported_layer_compression_is_a_recorded_error(tmp_path):
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    xz_magic = b"\xfd7zXZ\x00" + b"\x00" * 32
    members = {"manifest.json": json.dumps(manifest).encode(), "cfg.json": json.dumps({"history": []}).encode(), "l0/layer.tar": xz_magic}
    p = tmp_path / "image.tar"
    p.write_bytes(_tar_bytes(members))
    inv = imagescan.inspect(str(p))
    assert any("unsupported layer compression" in e for e in inv["errors"])


def test_a_deeply_nested_manifest_or_config_json_is_refused_not_a_crash(tmp_path):
    """AC: BSA-AC-1373 - manifest.json/config.json are size-bounded but not depth-bounded: "[[[...]]]" is a few
    hundred KB and blows the json decoder's recursion limit, which used to crash inspect() outright (every
    package in the image lost with it) instead of the "cannot be read" ValueError every other bad manifest raises."""
    evil = b"[" * 200_000 + b"]" * 200_000
    layer = _tar_bytes({"etc/os-release": OS_RELEASE_DEBIAN})
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    p = tmp_path / "manifest.tar"
    p.write_bytes(_tar_bytes({"manifest.json": evil, "cfg.json": json.dumps({"history": []}).encode(), "l0/layer.tar": layer}))
    with pytest.raises(ValueError, match="too deeply nested"):
        imagescan.inspect(str(p))

    q = tmp_path / "config.tar"
    q.write_bytes(_tar_bytes({"manifest.json": json.dumps(manifest).encode(), "cfg.json": evil, "l0/layer.tar": layer}))
    inv = imagescan.inspect(str(q))                     # a bad config degrades to a gap, not a crash (history is best-effort)
    assert any("too deeply nested" in e for e in inv["errors"])
    assert inv["os"].get("ID") == "debian"              # the rest of the image is still read


def test_multiple_images_in_one_tar_notes_first_only(tmp_path):
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}, {"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    data = _docker_save_tar(manifest, {"history": []}, {"l0/layer.tar": {"etc/os-release": OS_RELEASE_DEBIAN}})
    p = tmp_path / "image.tar"
    p.write_bytes(data)
    inv = imagescan.inspect(str(p))
    assert any("2 images" in e for e in inv["errors"])


# ------------------------------------------------------------------------------------------------ output shape
def test_engine_sbom_record_component_and_render_md_shapes():
    manifest_json = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    comps = [
        {"name": "requests", "version": "2.31.0", "ecosystem": "pypi", "purl": "pkg:pypi/requests@2.31.0", "found_in": "x", "confidence": "declared", "layer": 0},
        {"name": "bash", "version": "5.2.15-2+b2", "ecosystem": "debian:12", "purl": "pkg:deb/debian/bash@5.2.15-2+b2", "found_in": "y", "confidence": "declared", "layer": 0},
    ]
    inv = {"schema": imagescan.SCHEMA, "kind": "docker-save", "os": {"ID": "debian", "VERSION_ID": "12"}, "layers": [{"index": 0, "path": "l0/layer.tar", "command": ""}],
           "components": comps, "findings": [], "errors": [], "not_measured": ["note"]}
    sbom = imagescan.engine_sbom(inv)
    assert [c["purl"] for c in sbom["components"]] == ["pkg:pypi/requests@2.31.0", "pkg:deb/debian/bash@5.2.15-2+b2"]
    rec = imagescan.record_component(comps[0])
    assert rec["ecosystem"] == "pypi" and rec["query_status"] == "not_queried" and rec["vulns"] == 0
    s = imagescan.summary(inv)
    assert s["component_count"] == 2
    md = imagescan.render_md(inv)
    assert "컨테이너 이미지 분석" in md and "requests" not in md            # render_md lists counts/findings, not every component by name
    del manifest_json                                                 # unused placeholder kept for readability of the fixture shape above


def test_nested_index_as_saved_by_docker_is_followed_and_no_layers_is_an_error(tmp_path):
    """AC: BSA-AC-1370 - measured on real `docker save` output (Docker 29): index -> platform index -> manifest; 0 layers never passes."""
    import hashlib

    def layer(files):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    blobs = {}

    def put(data):
        digest = hashlib.sha256(data).hexdigest()
        blobs["blobs/sha256/" + digest] = data
        return "sha256:" + digest

    lay = put(layer({"etc/os-release": b'ID=alpine\nVERSION_ID="3.20"\n', "lib/apk/db/installed": b"P:musl\nV:1.2.5-r0\nA:x86_64\n\n"}))
    manifest = put(json.dumps({"config": {"digest": put(b"{}")}, "layers": [{"digest": lay}]}).encode())
    inner = put(json.dumps({"manifests": [{"digest": "sha256:" + "0" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
                                          {"digest": manifest, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode())
    files = dict(blobs, **{"oci-layout": b"{}", "index.json": json.dumps({"manifests": [{"digest": inner}]}).encode()})
    path = tmp_path / "saved.tar"
    path.write_bytes(layer(files))
    assert [c["name"] for c in imagescan.inspect(str(path))["components"]] == ["musl"]
    empty = put(json.dumps({"layers": []}).encode())
    path.write_bytes(layer(dict(blobs, **{"oci-layout": b"{}", "index.json": json.dumps({"manifests": [{"digest": empty}]}).encode()})))
    with pytest.raises(ValueError, match="no layers"):
        imagescan.inspect(str(path))
