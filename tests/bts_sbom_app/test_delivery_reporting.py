"""What the app says it delivered or received is what happened: webhook and ticket answers, redirects, cut-off
responses, the half-open breaker, the egress policy and the run statistics.
AC: BSA-AC-1479, BSA-AC-1480, BSA-AC-1481, BSA-AC-1482, BSA-AC-1483, BSA-AC-1484, BSA-AC-1485.
"""
from __future__ import annotations

import http.server
import json
import threading
import urllib.request

import pytest

from bts_sbom import notice, ossscan
from bts_sbom._internal import oss_precheck
from bts_sbom_app import issues, llm, net, notify, resilience, watch
from bts_sbom_app.publish_dtrack import publish

REDIRECTS = [301, 302, 303, 307, 308]


@pytest.fixture
def server(monkeypatch):
    """A local receiver: ``state`` says what it answers, ``seen`` what reached it."""
    state, seen = {"status": 200, "body": b"ok", "location": "", "announce": None, "chunked": False}, []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self._answer()

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._answer()

        def _answer(self):
            seen.append((self.command, self.path))
            if state["chunked"]:
                self.protocol_version = "HTTP/1.1"
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"a\r\n0123456789\r\n5\r\nab")          # the second chunk never finishes
                self.close_connection = True
                return
            self.send_response(200 if self.path == "/landing" else state["status"])
            if state["location"] and self.path != "/landing":
                self.send_header("Location", state["location"])
            length = state["announce"] if state["announce"] is not None else len(state["body"])
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self.wfile.write(state["body"])
            self.close_connection = True

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setattr(net, "TRANSPORT", None)
    monkeypatch.setattr(net, "SLEEP", lambda _seconds: None)
    net.reset_breakers()
    yield "http://127.0.0.1:%d" % srv.server_port, state, seen
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("status,body", [(200, b"ok"), (204, b""), (202, b""), (200, b"1")],
                         ids=["slack-ok", "discord-204", "workflow-202", "connector-1"])
def test_any_2xx_from_a_webhook_is_a_delivery(server, status, body):
    """AC: BSA-AC-1480"""
    url, state, seen = server
    state.update(status=status, body=body)
    assert notify.send(url + "/hook", {"text": "t"}, dry_run=False)["sent"] is True
    assert watch._ok_outcome(watch._default_send(url + "/hook", {"text": "t"}))
    assert seen == [("POST", "/hook"), ("POST", "/hook")]


@pytest.mark.parametrize("status", REDIRECTS)
def test_a_redirected_webhook_or_ticket_is_not_delivered_and_not_followed(server, status):
    """AC: BSA-AC-1480 - 302 was replayed as a bodyless GET and 307 raised a "3xx success": both read as sent."""
    url, state, seen = server
    state.update(status=status, body=b"", location="/landing")
    assert notify.send(url + "/hook", {"text": "t"}, dry_run=False)["sent"] is False
    assert not watch._ok_outcome(watch._default_send(url + "/hook", {"text": "t"}))
    ticket = issues._default_sender(url + "/issues", {"title": "t"}, {})
    assert ticket.state == resilience.ACCESS_FAILURE and ticket.status == status
    assert [path for _method, path in seen] == ["/hook", "/hook", "/issues"]


@pytest.mark.parametrize("neutral", [404, 302])
def test_a_neutral_half_open_probe_closes_the_breaker(monkeypatch, neutral):
    """AC: BSA-AC-1481 - the probe slot was never given back: the host stayed refused until a restart."""
    clock = [1000.0]
    answers = [500, 500, 500, neutral, 200]
    monkeypatch.delenv("BTS_SBOM_BREAKER_THRESHOLD", raising=False)
    monkeypatch.setattr(resilience, "CLOCK", lambda: clock[0])
    monkeypatch.setattr(net, "TRANSPORT", lambda url, headers, body: (answers.pop(0), {}))
    net.reset_breakers()
    for _ in range(3):
        net.fetch_json("https://pypi.org/a", retries=0)
    clock[0] += 120
    net.fetch_json("https://pypi.org/b", retries=0)                       # the one half-open probe
    later = net.fetch_json("https://pypi.org/c", retries=0)
    assert later.state == resilience.SUCCESS and resilience.get_breaker("pypi.org").snapshot()["state"] == resilience.CLOSED


@pytest.mark.parametrize("chunked", [False, True], ids=["content-length", "chunked"])
def test_a_cut_off_response_is_a_failure_that_hands_over_nothing(server, chunked):
    """AC: BSA-AC-1482 - an archive cut off mid-way came back as ``success``; a chunked one raised out of ``net``."""
    url, state, _seen = server
    state.update(body=b"01234", announce=100, chunked=chunked)
    for got in (net.fetch_bytes(url + "/a", retries=0), net.fetch_text(url + "/a", retries=0),
                net.fetch_json(url + "/a", retries=0)):
        assert got.state == resilience.ACCESS_FAILURE and got.data is None


@pytest.mark.parametrize("chunked", [False, True], ids=["content-length", "chunked"])
def test_a_cut_off_source_archive_is_refused(server, tmp_path, chunked):
    """AC: BSA-AC-1482 - a shorter archive would have been analysed as if it were the whole project."""
    url, state, _seen = server
    state.update(body=b"01234", announce=100, chunked=chunked)
    with pytest.raises(ossscan.TargetError, match="download failed"):
        ossscan._download(url + "/src.tar", str(tmp_path / "src.tar"))


@pytest.mark.parametrize("left,whole", [(5, False), (0, True)], ids=["cut-off", "complete"])
def test_a_cut_off_license_text_is_not_put_into_a_notice(monkeypatch, left, whole):
    """AC: BSA-AC-1482"""
    class Response:
        length = left

        def read(self, *_amount):
            return b"Permission is hereby granted"

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(urllib.request, "urlopen", lambda *_args, **_kwargs: Response())
    for fetch in (notice._http_fetch, oss_precheck._default_fetcher):
        assert fetch("https://spdx.org/licenses/MIT.txt") == ("Permission is hereby granted" if whole else None)


def test_a_denying_egress_policy_stops_the_llm_call_and_the_upload(monkeypatch, tmp_path):
    """AC: BSA-AC-1483"""
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"default": "deny", "allowed_domains": []}), encoding="utf-8")
    monkeypatch.setenv("BTS_SBOM_NET_POLICY", str(policy))
    calls = []
    monkeypatch.setattr(llm, "TRANSPORT", lambda *a: calls.append(a) or (200, "{}"))
    client = llm.ChatClient.from_config("sk-test-123", "https://llm.invalid/v1", "m", provider="openai-compatible")
    with pytest.raises(llm.LLMUnavailable, match="egress policy"):
        client.complete("policy system prompt", "policy user prompt")
    got = publish({}, url="https://dt.invalid", api_key="k-123", project_id="p", dry_run=False,
                  send_fn=lambda *a: calls.append(a) or True)
    assert got["sent"] is False and got["reason"].startswith("egress_policy") and calls == []


@pytest.mark.parametrize("status,attempts,noted", [(502, 1, True), (None, 1, True), (200, 1, True),
                                                   (403, 1, False), (302, 1, False), (None, 0, False)],
                         ids=["502", "lost-answer", "200-no-ticket", "403", "redirect", "never-sent"])
def test_a_ticket_without_confirmation_says_it_may_exist(tmp_path, status, attempts, noted):
    """AC: BSA-AC-1479 - "failed" alone invited a second run, and a second ticket."""
    finding = issues.Finding(package="p", ecosystem="npm", version="1.0.0", advisory_id="GHSA-x")
    state = resilience.SUCCESS if status == 200 else resilience.ACCESS_FAILURE

    def sender(url, body, headers):
        return resilience.Outcome(state, None, status, "r", attempts)

    res = issues.file_one(finding, "github", evidence_dir=str(tmp_path), dry_run=False, sender=sender,
                          config={"token": "t", "repo": "o/r"})
    assert res.status == "failed" and ("may exist" in res.note) is noted


def test_a_sender_that_raises_leaves_no_url_or_token_in_results_or_ledgers(tmp_path):
    """AC: BSA-AC-1485 - the message of a connection error quotes what it was given: URL, headers."""
    hook = "https://hooks.invalid/services/T000/B000/s3cretpath"

    def raising(*args):
        raise RuntimeError("could not send %r" % (args,))

    results = [
        notify.send(hook, {"text": "t"}, send_fn=raising, dry_run=False),
        watch.notify(str(tmp_path), "p", {"checked_at": "", "new_alerts": []}, url=hook, dry_run=False, send_fn=raising),
        publish({}, url="https://dt.invalid", api_key="k-123", project_id="p", dry_run=False, send_fn=raising),
    ]
    finding = issues.Finding(package="p", ecosystem="npm", version="1.0.0", advisory_id="GHSA-x")
    ticket = issues.file_one(finding, "github", evidence_dir=str(tmp_path), dry_run=False, sender=raising,
                             config={"token": "t0k3n-s3cret", "repo": "o/r"})
    assert [r["sent"] for r in results] == [False, False, False] and ticket.status == "failed" and "may exist" in ticket.note
    assert all(r["reason"] == "send_failed: RuntimeError" for r in results) and ticket.reason == "send_failed: RuntimeError"
    ledgers = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.jsonl"))
    written = repr(results) + repr(ticket) + ledgers
    assert "webhook_failed" in ledgers and "s3cret" not in written and "/api/v1/bom" not in written


def test_the_run_statistics_name_only_the_host_of_a_failed_request(server):
    """AC: BSA-AC-1484 - a webhook URL is the secret itself, and ``net.STATS`` is written into batch summaries."""
    url, state, _seen = server
    state.update(status=500, body=b"")
    net.reset_stats()
    watch._default_send(url + "/services/T000/B000/s3cretpath", {"text": "t"})
    assert "127.0.0.1" in net.STATS["last_error"] and "s3cretpath" not in net.STATS["last_error"]
