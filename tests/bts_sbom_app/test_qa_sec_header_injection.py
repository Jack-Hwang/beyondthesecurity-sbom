"""QA/security adversarial probe - track sec, 2026-12-11 session (continuation).

HTTP response-splitting / header injection, EXECUTED over a raw socket (urllib refuses to send a header
value containing CR/LF at all, so a urllib-based client could never reach this - a raw socket, i.e. a
real HTTP/1.1 client library without that guard, or a buggy intermediary that un-folds headers, can).

Root cause, confirmed by direct repro:
  1. ``BaseHTTPRequestHandler.send_header`` (Python stdlib, inherited unmodified by bts_sbom_app/server.py's
     handler) writes ``"%s: %s\\r\\n" % (keyword, value)`` with NO CR/LF filtering on ``value`` at all.
  2. server.py's ``_emit()`` (bts_sbom_app/server.py, the ``X-BTS-Caller-Debug`` block) builds a response
     header value directly from ``self.headers.get("X-Forwarded-For")`` - an obsolete-line-folded ("obs-fold")
     request header is NOT collapsed to a single-line value by the stdlib request parser; the embedded
     CR/LF + continuation text survives verbatim in the string handler code reads.
  Combined, an attacker-controlled ``X-Forwarded-For`` with an obs-fold continuation line reaches the wire
  of the HTTP RESPONSE as literal extra header-looking lines - response splitting - whenever an operator
  has turned on ``BTS_SBOM_DEBUG_CALLER=1`` (an explicit, non-default diagnostic flag; the caller must also
  hold a valid credential, same as the already-regression-tested "opt-in and token-only" contract in
  test_redteam_fixes.py - this test adds the CRLF angle that one does not cover).
"""
from __future__ import annotations

import socket
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

from bts_sbom_app import evals
from bts_sbom_app import server as server_mod

TOKEN = "t0ken-header-injection-" + "z" * 20


def _start(tmp_path, monkeypatch):
    monkeypatch.setenv("BTS_SBOM_ACCESS_TOKEN", TOKEN)
    monkeypatch.setenv("BTS_SBOM_TRUST_FORWARDED", "1")
    monkeypatch.setenv("BTS_SBOM_DEBUG_CALLER", "1")
    st = server_mod.State(evals.repo_root(), str(tmp_path), None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_mod.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def _raw_request(port: int, extra_header_lines: str) -> bytes:
    """A hand-built HTTP/1.1 request so a CR/LF-bearing (obs-folded) header line can be sent at all -
    urllib and http.client both reject embedded CR/LF in a header value before the socket is touched."""
    req = ("GET /api/health HTTP/1.1\r\n"
           "Host: 127.0.0.1\r\n"
           "Authorization: Bearer %s\r\n"
           "%s"
           "Connection: close\r\n"
           "\r\n") % (TOKEN, extra_header_lines)
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req.encode("latin-1"))
    data = b""
    s.settimeout(3)
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data


def test_obs_folded_xff_cannot_split_the_http_response(tmp_path, monkeypatch):
    httpd, port = _start(tmp_path, monkeypatch)
    try:
        time.sleep(0.1)
        extra = "X-Forwarded-For: 1.2.3.4\r\n X-Injected-By-Fold: evil\r\n"
        raw = _raw_request(port, extra)
        head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
        header_lines = head.split("\r\n")[1:]                 # skip the status line
        # correct behaviour: every header the client can read starts "Name: value" on ITS OWN line with
        # no attacker-chosen line injected into the header block
        injected = [ln for ln in header_lines if ln.strip().startswith("X-Injected-By-Fold")]
        assert not injected, "attacker-controlled line reached the response header block: %r" % header_lines
    finally:
        httpd.shutdown()
