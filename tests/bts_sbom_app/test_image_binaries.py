"""Executables inside a container image become components: Go build info and .NET deps.json, honouring whiteouts and
replacement, with anything not analysed named.  AC: BSA-AC-1465."""
from __future__ import annotations

import io
import json
import tarfile

from bts_sbom_app import binmeta, imagescan

_START, _END = b"\x30" * 16, b"\x31" * 16                  # the 16-byte sentinels Go writes around the module text


def _uvarint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _go_binary(go: str = "go1.22.1", deps=(("golang.org/x/net", "v0.10.0"),)) -> bytes:
    """An ELF head followed by a modern (inline-string) Go buildinfo blob, laid out as the linker writes it."""
    mod = "path\texample.com/app\nmod\texample.com/app\t(devel)\t\n" + "".join("dep\t%s\t%s\th1:x=\n" % d for d in deps)
    blob = _START + mod.encode() + _END
    header = bytearray(32)
    header[0:14] = b"\xff Go buildinf:"
    header[14], header[15] = 8, 2
    return (b"\x7fELF" + b"\x00" * 60 + bytes(header)
            + _uvarint(len(go)) + go.encode() + _uvarint(len(blob)) + blob)


def _tar(members) -> bytes:
    """``members``: {name: bytes} or {name: (bytes, mode)}; a str value is a symlink target."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, value in members.items():
            info = tarfile.TarInfo(name=name)
            if isinstance(value, str):
                info.type, info.linkname = tarfile.SYMTYPE, value
                tf.addfile(info)
                continue
            data, mode = value if isinstance(value, tuple) else (value, 0o644)
            info.size, info.mode = len(data), mode
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _image(folder, *layers) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    names = ["l%d/layer.tar" % i for i in range(len(layers))]
    members = {"manifest.json": json.dumps([{"Config": "cfg.json", "Layers": names}]).encode(), "cfg.json": b'{"history": []}'}
    members.update({n: _tar(layer) for n, layer in zip(names, layers)})
    path = folder / "image.tar"
    path.write_bytes(_tar(members))
    return str(path)


DEPS_JSON = json.dumps({"libraries": {
    "App/1.0.0": {"type": "project"},
    "Newtonsoft.Json/12.0.1": {"type": "package"},
    "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.1": {"type": "runtimepack"},
}}).encode()


def _by_name(inv):
    return {c["name"]: c for c in inv["components"]}


def test_go_modules_and_deps_json_become_components(tmp_path):
    """AC: BSA-AC-1465 - a static Go image used to list no third-party component at all."""
    inv = imagescan.inspect(_image(tmp_path, {
        "usr/local/bin/app": (_go_binary(), 0o755),
        "usr/local/bin/run.sh": (b"#!/bin/sh\nexec app\n" + b"#" * 64, 0o755),      # executable, not a binary
        "srv/App.deps.json": DEPS_JSON,
    }))
    got = _by_name(inv)
    assert got["golang.org/x/net"]["purl"] == "pkg:golang/golang.org/x/net@v0.10.0"
    assert got["golang.org/x/net"]["found_in"] == "usr/local/bin/app"
    assert got["stdlib"]["version"] == "1.22.1" and got["stdlib"]["ecosystem"] == "golang"
    assert got["Newtonsoft.Json"]["purl"] == "pkg:nuget/Newtonsoft.Json@12.0.1"
    assert got["Microsoft.NETCore.App.Runtime.linux-x64"]["version"] == "8.0.1"
    assert "App" not in got and "example.com/app" not in got           # the application itself is not a dependency
    assert all(imagescan.queryable(c) for c in got.values())
    assert {c["name"] for c in imagescan.engine_sbom(inv)["components"]} == set(got)
    assert any("1개에서 빌드 메타데이터" in line for line in inv["not_measured"])
    assert not inv["errors"]                                           # a (devel) main module is a note, not a gap


def test_a_later_layer_that_replaces_or_deletes_the_binary_removes_its_modules(tmp_path):
    """AC: BSA-AC-1465 - whiteouts and replacement apply to what was read out of a binary."""
    base = {"bin/a": (_go_binary(deps=(("example.org/a", "v1.0.0"),)), 0o755),
            "bin/b": (_go_binary(deps=(("example.org/b", "v1.0.0"),)), 0o755),
            "bin/c": (_go_binary(deps=(("example.org/c", "v1.0.0"),)), 0o755)}
    top = {"bin/.wh.a": b"", "bin/b": (b"#!/bin/sh\n" + b"#" * 80, 0o755), "bin/c": "/usr/bin/true"}
    inv = imagescan.inspect(_image(tmp_path, base, top))
    assert not [c for c in inv["components"] if c["name"].startswith("example.org/")]


def test_a_binary_that_is_not_analysed_is_named_not_dropped(tmp_path, monkeypatch):
    """AC: BSA-AC-1465"""
    monkeypatch.setattr(binmeta, "MAX_BINARY_BYTES", 100)
    inv = imagescan.inspect(_image(tmp_path, {"bin/app": (_go_binary(), 0o755)}))
    assert not inv["components"]
    assert any("not analysed" in e and "bin/app" in e for e in inv["errors"])


def test_a_deeply_nested_deps_json_is_a_gap_not_a_crash(tmp_path):
    """AC: BSA-AC-1465 - a *.deps.json a few hundred KB of "[[[...]]]" blew the JSON decoder's recursion limit
    and crashed the whole image scan (every other package in the image lost with it), never read as a gap."""
    evil = b"[" * 200_000 + b"]" * 200_000
    inv = imagescan.inspect(_image(tmp_path, {"srv/App.deps.json": evil, "srv/ok.deps.json": DEPS_JSON}))
    got_names = {c["name"] for c in inv["components"]}
    assert "Newtonsoft.Json" in got_names                 # the one well-formed deps.json is still read
