"""The parity features through the real pipeline, CLI and HTTP server.  AC: BSA-AC-1400."""
from __future__ import annotations

import io
import json
import tarfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from bts_sbom._internal import osv_local_db
from bts_sbom_app import cli, pipeline, server


def _image(tmp_path):
    def tar(files):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    layer = tar({"etc/os-release": b'ID=debian\nVERSION_ID="12"\n',
                 "var/lib/dpkg/status": b"Package: zlib1g\nStatus: install ok installed\nVersion: 1:1.2.13-1\nArchitecture: amd64\n\n"})
    path = tmp_path / "img.tar"
    path.write_bytes(tar({"manifest.json": json.dumps([{"Config": "c.json", "Layers": ["l/layer.tar"]}]).encode(),
                          "c.json": b"{}", "l/layer.tar": layer}))
    return str(path)


def test_image_goes_through_pipeline_cli_and_server(tmp_path, monkeypatch, capsys):
    """AC: BSA-AC-1400 - an image is analysed, its project answers the 4 routes, a supplier SBOM is imported, SSO alone closes the door."""
    monkeypatch.setattr(osv_local_db, "DB_PATH", str(tmp_path / "osv.db"))
    for name in ("BTS_SBOM_ALLOWED_ROOTS", "BTS_SBOM_ACCESS_TOKEN", "BTS_SBOM_OIDC_ISSUER"):
        monkeypatch.delenv(name, raising=False)
    evidence = str(tmp_path / "evidence")
    rec = pipeline.run_project(_image(tmp_path), work_root=str(tmp_path / "work"), out_dir=evidence, name="img", offline=True, use_llm=False, run_arch=False)
    assert not rec["error"], rec["error"]
    assert rec["image"] and any(c["name"] == "zlib1g" for c in rec["components"]), rec["components"]
    for verb in ("csaf", "spdx3", "exploit", "cra14"):
        assert cli.main([verb, "img", "--evidence", evidence]) == 0, verb
    capsys.readouterr()

    st = server.State(str(tmp_path), evidence, None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % httpd.server_address[1]

    def call(path, body=None):
        data = None if body is None else json.dumps(body).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"}), timeout=60) as r:
                return r.status
        except urllib.error.HTTPError as exc:
            return exc.code

    try:
        for prefix in ("exploit", "csaf", "spdx3", "cra14"):
            assert call("/api/%s/img" % prefix) == 200, prefix
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}]}
        assert call("/api/sbom-import", {"document": bom, "name": "supplier"}) == 200
        assert call("/api/sbom-import", {"document": bom, "name": "supplier"}) == 409
        from bts_sbom_app import parity_api
        here = {"Host": "127.0.0.1:1", "Origin": "https://evil.example.com"}
        assert parity_api.route("POST", "/api/watch", {}, {}, st, here, ("127.0.0.1", 1))[0] == 403
        assert parity_api.route("POST", "/api/watch", {}, {}, st, {"Host": "app.example.com"}, ("0.0.0.0", 1))[0] == 403
        monkeypatch.setenv("BTS_SBOM_OIDC_ISSUER", "https://issuer.example.com")
        assert call("/api/exploit/img") == 401
    finally:
        httpd.shutdown()
        httpd.server_close()
