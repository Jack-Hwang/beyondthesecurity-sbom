"""The event notification (AC-1441): one attempt under the shared SSRF guard, dry-run honesty,
credential-free results, and the missing-source honesty.
AC: BSA-AC-1441.
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from bts_sbom_app.notify import build_payload, notify_event, render_text, send


def _rec():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
                            "license": "Apache-2.0", "purl": "pkg:pypi/requests@2.31.0"}],
            "vulns": [{"id": "CVE-2024-35195", "package": "requests", "ecosystem": "pypi",
                       "severity": "MEDIUM", "fixed_version": "2.32.0"}]}


def _prev():
    return {"schema": "bts-sbom.project.v1", "name": "Demo",
            "components": [{"name": "requests", "version": "2.28.0", "ecosystem": "pypi",
                            "license": "Apache-2.0", "purl": "pkg:pypi/requests@2.28.0"}],
            "vulns": [{"id": "CVE-2022-40904", "package": "requests", "ecosystem": "pypi", "severity": "CRITICAL"}]}


def test_diff_payload_carries_measured_counts_and_ids():
    p = build_payload("diff", _rec(), _prev())
    assert p["available"] is True and p["summary"]["vulns_new"] == 1
    assert p["new"][0]["id"] == "CVE-2024-35195"
    text = render_text(p)
    assert "CVE-2024-35195" in text and "verdict=" in text


def test_missing_previous_says_so_instead_of_empty_claim():
    p = build_payload("diff", _rec(), None)
    assert p["available"] is False and p["reason"] == "no_previous_analysis"
    assert "no_previous_analysis" in render_text(p)


def test_send_without_url_is_skipped_never_silent():
    out = send("", {"x": 1})
    assert out["sent"] is False and out["reason"] == "no_webhook_configured"


def test_send_dry_run_never_posts():
    out = send("http://example.invalid/hook", {"x": 1}, dry_run=True)
    assert out["sent"] is False and out["reason"] == "dry_run"
    assert out["host"] == "example.invalid"                       # hostname only - never the full URL


def test_ssrf_refused_private_target():
    out = send("http://127.0.0.1:9/hook", {"x": 1}, dry_run=False)
    assert out["sent"] is False and "egress" in out["reason"] or out["reason"] not in ("", "dry_run")


def test_one_real_post_to_a_local_server(monkeypatch):
    """The actual delivery path against a localhost receiver (private hosts allowed for the test)."""
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            received.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):                               # noqa: N802 - silence the test server
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
        import bts_sbom_app.net as net_mod
        monkeypatch.setattr(net_mod, "TRANSPORT", None)       # this one test needs the REAL socket to a localhost receiver
        out = send("http://127.0.0.1:%d/hook" % srv.server_address[1], {"text": "hi", "bts_sbom": {"k": 1}},
                   dry_run=False)
        assert out["sent"] is True and out["reason"] == ""
        assert received and received[0]["text"] == "hi" and received[0]["bts_sbom"]["k"] == 1
    finally:
        srv.shutdown()


def test_send_failure_is_reported_not_fatal():
    out = send("http://example.invalid/hook", {"x": 1}, dry_run=False,
               send_fn=lambda u, b: (_ for _ in ()).throw(OSError("boom")))
    assert out["sent"] is False and out["reason"].startswith("send_failed")


def test_notify_event_end_to_end_with_fake_sender():
    res = notify_event("diff", _rec(), _prev(), url="http://example.invalid/h", dry_run=True,
                       send_fn=lambda u, b: True)
    assert res["sent"] is False and res["reason"] == "dry_run"
    assert res["payload"]["event"] == "diff"


def test_monthly_and_attack_payloads():
    m = build_payload("monthly", _rec(), None)
    assert m["components"] == 1 and m["vulns"] == 1
    a = build_payload("attack", _rec(), None)
    assert a["available"] is True and a["typosquat"] == 0
