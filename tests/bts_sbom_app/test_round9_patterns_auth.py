"""Round 9 (AC-1458..1459): the last feasible recognizers - memento, mediator, bridge -
and the private-registry token file for the pull.
AC: BSA-AC-1458, BSA-AC-1459.
"""
from __future__ import annotations

import hashlib
import json
import os

from bts_sbom_app.sblo.patterns import detect_path

FIXTURE = {
    "memento.py": '''
import copy

class Editor:
    def __init__(self):
        self.text = ""
    def save_state(self):
        return copy.deepcopy(self._state)
    def restore_state(self, m):
        self._state = m._state
''',
    "mediator.py": '''
class Chat:
    def broadcast(self, msg):
        return msg

class UserA:
    def __init__(self):
        self.chat = Chat()
    def send(self, m):
        return self.chat.broadcast(m)

class UserB:
    def __init__(self):
        self.chat = Chat()
    def send(self, m):
        return self.chat.broadcast(m)
''',
    "bridge.py": '''
class Shape:
    pass

class Circle(Shape):
    def __init__(self):
        self.d = Draw1()
    def draw(self):
        return self.d.draw_circle()

class Square(Shape):
    def __init__(self):
        self.d = Draw2()
    def draw(self):
        return self.d.draw_square()

class DrawAPI:
    def draw_circle(self):
        return 0
    def draw_square(self):
        return 0

class Draw1(DrawAPI):
    def draw_circle(self):
        return 1

class Draw2(DrawAPI):
    def draw_square(self):
        return 2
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


def test_memento_needs_restore_and_snapshot(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["memento"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Editor")


def test_mediator_needs_two_colleagues_on_one_centre(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["mediator"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Chat")


def test_bridge_needs_two_families_and_delegation(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["bridge"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Shape")
    assert any("DrawAPI" in s for s in rows[0]["signals"])


def test_plain_yields_no_round9_claim(tmp_path):
    res = _detect(tmp_path)
    for p, cands in res["patterns"].items():
        assert not any(c["class"].endswith("Utils") for c in cands)


def test_recognizer_total_reaches_23():
    from bts_sbom_app.sblo.patterns import _COURSE
    assert len(_COURSE) == 23                                          # the GoF catalog, complete


# ---- private-registry token file ---------------------------------------------------

def test_token_file_authorization_is_sent(tmp_path, monkeypatch):
    import gzip
    from bts_sbom_app.registry_scan import pull
    import bts_sbom_app.net as net_mod
    seen_auth = []
    cfg_raw = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}}).encode("utf-8")
    layer_raw = gzip.compress(b"layer")
    manifest_raw = json.dumps({"schemaVersion": 2,
                               "config": {"digest": "sha256:" + hashlib.sha256(cfg_raw).hexdigest(),
                                          "size": len(cfg_raw)},
                               "layers": [{"digest": "sha256:" + hashlib.sha256(layer_raw).hexdigest(),
                                           "size": len(layer_raw)}]}).encode("utf-8")

    def transport(url, headers, body):
        seen_auth.append(headers.get("Authorization") or "")
        if url.endswith("/manifests/1.0"):
            return 200, manifest_raw
        if "/blobs/" in url:
            for raw in (cfg_raw, layer_raw):
                if "sha256:" + hashlib.sha256(raw).hexdigest() in url:
                    return 200, raw
            return 404, None
        return 404, None

    monkeypatch.setattr(net_mod, "TRANSPORT", transport)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    kf = tmp_path / "tok.txt"
    kf.write_text("PRIVATE-TOKEN", encoding="utf-8")
    from bts_sbom_app.registry_scan import read_token_file
    inv, layout, gaps = pull("registry.corp/app/img:1.0", str(tmp_path / "out"),
                             token=read_token_file(str(kf)))
    assert seen_auth and seen_auth[0] == "Bearer PRIVATE-TOKEN"
    assert gaps == []


def test_cli_registry_scan_private(tmp_path, monkeypatch):
    from bts_sbom_app.cli import main
    import gzip
    import bts_sbom_app.net as net_mod
    cfg_raw = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}}).encode("utf-8")
    layer_raw = gzip.compress(b"layer")
    manifest_raw = json.dumps({"schemaVersion": 2,
                               "config": {"digest": "sha256:" + hashlib.sha256(cfg_raw).hexdigest(),
                                          "size": len(cfg_raw)},
                               "layers": [{"digest": "sha256:" + hashlib.sha256(layer_raw).hexdigest(),
                                           "size": len(layer_raw)}]}).encode("utf-8")

    def transport(url, headers, body):
        if url.endswith("/manifests/2.0"):
            return 200, manifest_raw
        if "/blobs/" in url:
            for raw in (cfg_raw, layer_raw):
                if "sha256:" + hashlib.sha256(raw).hexdigest() in url:
                    return 200, raw
            return 404, None
        return 404, None

    monkeypatch.setattr(net_mod, "TRANSPORT", transport)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    kf = tmp_path / "tok.txt"
    kf.write_text("TKN", encoding="utf-8")
    rc = main(["registry-scan", "registry.corp/app/img:2.0", "--out", str(tmp_path / "out"),
               "--token-file", str(kf), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "sbom.cdx.json")
