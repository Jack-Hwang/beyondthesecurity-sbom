"""Round 6: the OCI-registry pull (AC-1450) and the last two recognizers (AC-1451).
The registry test serves a full v2 flow (token, manifest, config, layer blobs) through
net's transport hook with REAL digest-verified bytes, and the pull must land in the same
imagescan analyzer the docker-save path uses.
AC: BSA-AC-1450, BSA-AC-1451.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile

import pytest

from bts_sbom_app.registry_scan import parse_ref, pull
from bts_sbom_app.sblo.patterns import detect_path


def test_parse_ref_defaults_and_library_prefix():
    assert parse_ref("ubuntu:22.04") == ("index.docker.io", "library/ubuntu", "22.04")
    assert parse_ref("ghcr.io/owner/img") == ("ghcr.io", "owner/img", "latest")
    assert parse_ref("registry.example.com:5000/a/b:v1") == ("registry.example.com:5000", "a/b", "v1")
    with pytest.raises(ValueError):
        parse_ref("")


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _layer_tar_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b'{"apk": []}'
        ti = tarfile.TarInfo("lib/apk/db")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    return gzip.compress(buf.getvalue())


def _serve(handler_refs):
    """Install a fake transport serving one registry's endpoints; returns (transport, requests)."""
    import bts_sbom_app.net as net_mod
    requests = []

    def transport(url, headers, body):
        requests.append(url)
        return handler_refs(url, headers)

    return transport, requests


def test_registry_pull_full_flow(tmp_path, monkeypatch):
    cfg_core = {"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}, "history": []}
    cfg_raw = json.dumps(cfg_core).encode("utf-8")
    layer_raw = _layer_tar_bytes()
    manifest = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": _digest(cfg_raw), "size": len(cfg_raw)},
                "layers": [{"digest": _digest(layer_raw), "size": len(layer_raw),
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]}
    manifest_raw = json.dumps(manifest).encode("utf-8")

    transport, requests = _serve(lambda url, headers: _serve_url(url, headers, manifest_raw, cfg_raw, layer_raw))
    import bts_sbom_app.net as net_mod
    monkeypatch.setattr(net_mod, "TRANSPORT", transport)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")

    from bts_sbom_app.registry_scan import run
    inv = run("index.docker.io/app/tiny:1.0", str(tmp_path / "out"), max_layer_mb=16)
    reg = inv["registry"]
    assert reg["gaps"] == []                                           # every blob fetched and digest-verified
    assert reg["layers_fetched"] == 1 and reg["layers_total"] == 1
    assert os.path.isfile(tmp_path / "out" / "oci-layout" / "oci-layout")
    assert os.path.isfile(tmp_path / "out" / "sbom.cdx.json")
    assert any("/token?" in u for u in requests)                        # the known-host token flow ran
    assert any("/manifests/1.0" in u for u in requests)


def test_cli_registry_scan_threads_the_platform_flag(tmp_path, monkeypatch):
    """AC: BSA-AC-1450, BSA-AC-1460 - cli_ext.py wiring (the --platform flag added alongside the max-layers
    default bump to 127): a CLI invocation naming a non-default platform must reach registry_scan.pull's own
    platform selection, not just the direct function call existing tests already cover."""
    amd_raw, arm_raw = _layer_tar_bytes(), _layer_tar_bytes()
    cfg_amd = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}}).encode("utf-8")
    cfg_arm = json.dumps({"architecture": "arm64", "os": "linux", "rootfs": {"diff_ids": []}}).encode("utf-8")
    man_amd = json.dumps({"schemaVersion": 2, "config": {"digest": _digest(cfg_amd), "size": len(cfg_amd)},
                          "layers": [{"digest": _digest(amd_raw), "size": len(amd_raw)}]}).encode("utf-8")
    man_arm = json.dumps({"schemaVersion": 2, "config": {"digest": _digest(cfg_arm), "size": len(cfg_arm)},
                          "layers": [{"digest": _digest(arm_raw), "size": len(arm_raw)}]}).encode("utf-8")
    index = json.dumps({"schemaVersion": 2, "manifests": [
        {"digest": _digest(man_amd), "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": _digest(man_arm), "platform": {"os": "linux", "architecture": "arm64"}}]}).encode("utf-8")
    blobs = {_digest(cfg_amd): cfg_amd, _digest(cfg_arm): cfg_arm, _digest(amd_raw): amd_raw, _digest(arm_raw): arm_raw,
             _digest(man_amd): man_amd, _digest(man_arm): man_arm}

    def handler(url, headers):
        if "/token?" in url:
            return 200, {"token": "t0k"}
        if url.endswith("/manifests/1.0"):
            return 200, index
        if "/manifests/" in url or "/blobs/" in url:
            digest = url.rsplit("/", 1)[-1]
            if digest in blobs:
                return 200, blobs[digest]
        return 404, None

    transport, _requests = _serve(handler)
    import bts_sbom_app.net as net_mod
    monkeypatch.setattr(net_mod, "TRANSPORT", transport)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")

    from bts_sbom_app.cli import main
    out = tmp_path / "out"
    rc = main(["registry-scan", "index.docker.io/app/tiny:1.0", "--out", str(out), "--platform", "linux/arm64", "--json"])
    assert rc == 0
    pkg = json.load(open(out / "app_package.json", encoding="utf-8"))
    assert pkg["registry"]["platform"] == "linux/arm64" and pkg["registry"]["layers_fetched"] == 1


def _serve_url(url, headers, manifest_raw, cfg_raw, layer_raw):
    code = 200
    if "/token?" in url:
        return code, {"token": "t0k"}
    if url.endswith("/manifests/1.0") or "/manifests/sha256:" in url:
        return code, manifest_raw                   # served as bytes: the pull digest-verifies what it received
    if "/blobs/" in url:
        digest = url.rsplit("/", 1)[-1]
        want = {"sha256:" + hashlib.sha256(x).hexdigest(): x for x in (cfg_raw, layer_raw)}
        if digest in want:
            return code, want[digest]
    return 404, None


def test_registry_oversize_layer_is_a_named_gap(tmp_path, monkeypatch):
    """AC: BSA-AC-1450 - one of SEVERAL layers is over the cap: the rest are still fetched and the skip is
    named ("analysis continuing on the rest" - a partial pull, not a failed one)."""
    cfg_raw = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}}).encode("utf-8")
    big_raw = os.urandom(2 * 1000 * 1000)                              # incompressible: over the 1 MB test cap
    small_raw = _layer_tar_bytes()
    manifest = {"schemaVersion": 2,
                "config": {"digest": _digest(cfg_raw), "size": len(cfg_raw)},
                "layers": [{"digest": _digest(big_raw), "size": len(big_raw)},
                           {"digest": _digest(small_raw), "size": len(small_raw)}]}
    manifest_raw = json.dumps(manifest).encode("utf-8")

    def _serve_two(url, headers):
        code = 200
        if "/token?" in url:
            return code, {"token": "t0k"}
        if url.endswith("/manifests/1.0") or "/manifests/sha256:" in url:
            return code, manifest_raw
        if "/blobs/" in url:
            digest = url.rsplit("/", 1)[-1]
            want = {_digest(cfg_raw): cfg_raw, _digest(big_raw): big_raw, _digest(small_raw): small_raw}
            if digest in want:
                return code, want[digest]
        return 404, None

    transport, _ = _serve(_serve_two)
    import bts_sbom_app.net as net_mod
    monkeypatch.setattr(net_mod, "TRANSPORT", transport)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    inv, layout, gaps = pull("example.test/app/big:1.0", str(tmp_path / "out"), max_layer_mb=1)
    assert inv["registry"]["layers_fetched"] == 1 and inv["registry"]["layers_total"] == 2
    assert any("cap" in g for g in gaps)                                # the skip is NAMED, not silent


def test_registry_pull_raises_when_every_layer_is_over_the_cap(tmp_path, monkeypatch):
    """AC: BSA-AC-1450, BSA-AC-1460 - a cap-skip that leaves NO layer fetched must raise, exactly like a digest
    mismatch does - never a quiet 0-package scan. (Regression: the byte-cap skip used to bypass the "no layer
    fetched" check because it appended straight to ``gaps`` instead of going through ``_fail``.)"""
    cfg_raw = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}}).encode("utf-8")
    big_raw = os.urandom(2 * 1000 * 1000)                              # incompressible: over the 1 MB test cap
    manifest = {"schemaVersion": 2,
                "config": {"digest": _digest(cfg_raw), "size": len(cfg_raw)},
                "layers": [{"digest": _digest(big_raw), "size": len(big_raw)}]}
    manifest_raw = json.dumps(manifest).encode("utf-8")
    transport, _ = _serve(lambda url, headers: _serve_url(url, headers, manifest_raw, cfg_raw, big_raw))
    import bts_sbom_app.net as net_mod
    monkeypatch.setattr(net_mod, "TRANSPORT", transport)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    with pytest.raises(ValueError, match="no layer .* could be fetched"):
        pull("example.test/app/big:1.0", str(tmp_path / "out"), max_layer_mb=1)


# ---- flyweight + abstract factory --------------------------------------------------

FIXTURE = {
    "flyweight.py": '''
class GlyphFactory:
    def __init__(self):
        self.cache = {}
    def get(self, key):
        return self.cache[key]
''',
    "abstract_factory.py": '''
class WinButton:
    pass
class WinMenu:
    pass

class WinFactory:
    def create_button(self):
        return WinButton()
    def create_menu(self):
        return WinMenu()
''',
    "plain.py": '''
class Utils:
    def add(self, a, b):
        return a + b
''',
}


def _detect(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    for name, src in FIXTURE.items():
        (root / name).write_text(src, encoding="utf-8")
    return detect_path(str(root), str(tmp_path / "db.sqlite"))


def test_flyweight_needs_cache_and_cache_read(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["flyweight"]
    assert len(rows) == 1 and rows[0]["class"].endswith("GlyphFactory")


def test_abstract_factory_needs_two_product_classes(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["abstract_factory"]
    assert len(rows) == 1 and rows[0]["class"].endswith("WinFactory")
    assert "WinButton" in rows[0]["signals"][0]


def test_plain_yields_no_round6_claim(tmp_path):
    res = _detect(tmp_path)
    for p, cands in res["patterns"].items():
        assert not any(c["class"].endswith("Utils") for c in cands)
