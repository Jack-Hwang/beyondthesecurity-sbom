"""A POST that creates something is sent once: ``net`` retries a 502 or a lost response by default, and a tracker or
webhook that had already done the work then filed a second ticket or repeated the alert.
AC: BSA-AC-1441, BSA-AC-1479.
"""
from __future__ import annotations

import http.server
import threading

import pytest

from bts_sbom_app import issues, net, notify, resilience, watch


@pytest.fixture
def gateway(monkeypatch):
    """A server that takes what it receives and answers 502 - a gateway error after the work was done."""
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setattr(net, "TRANSPORT", None)
    monkeypatch.setattr(net, "SLEEP", lambda _seconds: None)
    net.reset_breakers()
    yield "http://127.0.0.1:%d/hook" % server.server_port, received
    server.shutdown()
    server.server_close()


def test_a_ticket_that_failed_after_arriving_is_not_filed_again(gateway):
    """AC: BSA-AC-1479"""
    url, received = gateway
    outcome = issues._default_sender(url, {"title": "t"}, {"Authorization": "Bearer t"})
    assert outcome.state == resilience.ACCESS_FAILURE and len(received) == 1


def test_an_event_notification_is_one_attempt(gateway):
    """AC: BSA-AC-1441 - "exactly 1 attempt" held only for an injected sender: the default one made 3."""
    url, received = gateway
    result = notify.send(url, {"text": "t"}, dry_run=False)
    assert result["sent"] is False and len(received) == 1


def test_a_watch_webhook_is_one_attempt(gateway):
    """AC: BSA-AC-1479 - the next watch run compares against the same record and sends the alert again if it must."""
    url, received = gateway
    outcome = watch._default_send(url, {"text": "t"})
    assert outcome.state == resilience.ACCESS_FAILURE and len(received) == 1
