"""Application package upload of the web console.  AC: BSA-AC-1355."""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from bts_sbom._internal import osv_local_db
from bts_sbom_app import server
from tests.bts_sbom_app.test_apppkg import sample_apk


def test_upload_is_guarded_then_scanned_once(tmp_path, monkeypatch):
    """AC: BSA-AC-1355 - header, type and size are refused; an accepted package is scanned and then deleted."""
    monkeypatch.setattr(osv_local_db, "DB_PATH", str(tmp_path / "osv.db"))
    monkeypatch.delenv("BTS_SBOM_ALLOWED_ROOTS", raising=False)
    monkeypatch.delenv("BTS_SBOM_ACCESS_TOKEN", raising=False)
    st = server.State(str(tmp_path), str(tmp_path / "evidence"), None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % httpd.server_address[1]

    def post(path, data, **headers):
        try:
            with urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers=headers), timeout=60) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)

    try:
        blob = open(sample_apk(tmp_path), "rb").read()
        assert post("/api/upload?name=a.apk", blob)[0] == 403
        assert post("/api/upload?name=a.exe", blob, **{"X-BTS-Upload": "1"})[0] == 400
        monkeypatch.setenv("BTS_SBOM_UPLOAD_MAX_MB", "0")
        assert post("/api/upload?name=a.apk", blob, **{"X-BTS-Upload": "1"})[0] == 413
        monkeypatch.delenv("BTS_SBOM_UPLOAD_MAX_MB")
        code, got = post("/api/upload?name=..%2F..%2Fshop.apk", blob, **{"X-BTS-Upload": "1"})
        assert code == 200 and os.path.basename(got["source"]) == "shop.apk"
        assert os.path.dirname(os.path.dirname(got["source"])) == server._upload_root(st.evidence)
        code, job = post("/api/scan", json.dumps({"source": got["source"], "offline": True, "use_llm": False}).encode(),
                         **{"Content-Type": "application/json"})
        assert code in (200, 202), job
        for _ in range(600):
            if st.jobs[job["job"]]["state"] != "running" and not os.path.exists(got["source"]):
                break
            time.sleep(0.1)
        assert st.jobs[job["job"]]["state"] != "running" and not os.path.exists(os.path.dirname(got["source"]))
    finally:
        httpd.shutdown()
        httpd.server_close()
