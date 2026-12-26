"""The registry pull's authentication, verification and failure contract: a 401 Bearer challenge is answered
once, the token is never forwarded to a redirect target, manifests and blobs are digest-verified, a platform is
chosen or the offered ones are named, and a pull that fetched no layer is an error rather than 0 packages.
AC: BSA-AC-1459, BSA-AC-1460.
"""
from __future__ import annotations

import gzip
import hashlib
import http.server
import io
import json
import tarfile
import threading
import urllib.error

import pytest

from bts_sbom_app import net, registry_scan, resilience
from bts_sbom_app.registry_scan import parse_ref, pull, read_token_file

HOST = "registry.example.com"


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _layer(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue())


def _image(layer_raw: bytes, arch: str = "amd64"):
    cfg = json.dumps({"architecture": arch, "os": "linux", "rootfs": {"diff_ids": []}}).encode()
    manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "config": {"digest": _digest(cfg), "size": len(cfg)},
                           "layers": [{"digest": _digest(layer_raw), "size": len(layer_raw)}]}).encode()
    return cfg, manifest


class Registry:
    """A registry that requires a token for every request (the shape of quay.io, gcr.io and Docker Hub)."""

    def __init__(self, routes, *, token="t0k"):
        self.routes, self.token, self.seen = routes, token, []

    def __call__(self, url, headers, body):
        self.seen.append((url, dict(headers)))
        if url.startswith("https://auth.example.com/token?"):
            return 200, {"token": self.token}
        if headers.get("Authorization") != "Bearer " + self.token:
            return getattr(self, "refusal", 401), None, {"WWW-Authenticate": 'Bearer realm="https://auth.example.com/token",service="%s"' % HOST}
        path = url.split(HOST, 1)[1]
        return (200, self.routes[path]) if path in self.routes else (404, None)


def _serve(monkeypatch, routes):
    reg = Registry(routes)
    monkeypatch.setattr(net, "TRANSPORT", reg)
    net.reset_breakers()
    return reg


def _routes(tag_doc: bytes, cfg: bytes, layer_raw: bytes, extra=None):
    routes = {"/v2/app/tiny/manifests/1.0": tag_doc,
              "/v2/app/tiny/blobs/" + _digest(cfg): cfg,
              "/v2/app/tiny/blobs/" + _digest(layer_raw): layer_raw}
    routes.update(extra or {})
    return routes


def test_challenge_is_answered_once_and_every_blob_request_carries_the_token(tmp_path, monkeypatch):
    layer_raw = _layer("etc/os-release", b'ID=alpine\nVERSION_ID=3.19.1\n')
    cfg, manifest = _image(layer_raw)
    reg = _serve(monkeypatch, _routes(manifest, cfg, layer_raw))
    inv, _layout, gaps = pull(HOST + "/app/tiny:1.0", str(tmp_path))
    assert gaps == [] and inv["registry"]["layers_fetched"] == 1 and inv["registry"]["complete"]
    tokens = [u for u, _h in reg.seen if u.startswith("https://auth.example.com/token?")]
    assert len(tokens) == 1 and "scope=repository%3Aapp%2Ftiny%3Apull" in tokens[0] and "service=" + HOST in tokens[0]
    blobs = [h for u, h in reg.seen if "/blobs/" in u]
    assert len(blobs) == 2 and all(h.get("Authorization") == "Bearer t0k" for h in blobs)


def test_digest_reference_is_accepted_and_verified(tmp_path, monkeypatch):
    layer_raw = _layer("a", b"x")
    cfg, manifest = _image(layer_raw)
    want = _digest(manifest)
    _serve(monkeypatch, _routes(manifest, cfg, layer_raw, {"/v2/app/tiny/manifests/" + want: manifest}))
    assert parse_ref(HOST + "/app/tiny@" + want) == (HOST, "app/tiny", want)
    inv, _layout, _gaps = pull(HOST + "/app/tiny@" + want, str(tmp_path / "ok"))
    assert inv["registry"]["manifest_digest"] == want
    other = "sha256:" + "0" * 64
    _serve(monkeypatch, _routes(manifest, cfg, layer_raw, {"/v2/app/tiny/manifests/" + other: manifest}))
    with pytest.raises(ValueError, match="digest mismatch"):
        pull(HOST + "/app/tiny@" + other, str(tmp_path / "bad"))


def test_a_pull_that_fetched_no_layer_is_an_error_not_zero_packages(tmp_path, monkeypatch):
    layer_raw = _layer("a", b"x")
    cfg, manifest = _image(layer_raw)
    routes = _routes(manifest, cfg, layer_raw)
    routes["/v2/app/tiny/blobs/" + _digest(layer_raw)] = b"tampered"
    _serve(monkeypatch, routes)
    with pytest.raises(ValueError, match="no layer .* could be fetched.*MISMATCH"):
        pull(HOST + "/app/tiny:1.0", str(tmp_path))


def test_platform_is_chosen_or_the_offered_platforms_are_named(tmp_path, monkeypatch):
    amd, arm = _layer("a", b"amd"), _layer("a", b"arm")
    cfg_a, man_a = _image(amd, "amd64")
    cfg_b, man_b = _image(arm, "arm64")
    index = json.dumps({"schemaVersion": 2, "manifests": [
        {"digest": _digest(man_a), "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": _digest(man_b), "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
        {"digest": "sha256:" + "1" * 64, "platform": {"os": "unknown", "architecture": "unknown"}}]}).encode()
    routes = _routes(index, cfg_b, arm, {"/v2/app/tiny/manifests/" + _digest(man_b): man_b,
                                         "/v2/app/tiny/manifests/" + _digest(man_a): man_a,
                                         "/v2/app/tiny/blobs/" + _digest(cfg_a): cfg_a,
                                         "/v2/app/tiny/blobs/" + _digest(amd): amd})
    _serve(monkeypatch, routes)
    inv, _layout, _gaps = pull(HOST + "/app/tiny:1.0", str(tmp_path / "arm"), platform="linux/arm64")
    assert inv["registry"]["platform"] == "linux/arm64/v8"
    with pytest.raises(ValueError, match="no linux/s390x image; platforms offered: linux/amd64, linux/arm64/v8$"):
        pull(HOST + "/app/tiny:1.0", str(tmp_path / "s390"), platform="linux/s390x")


def test_a_manifest_list_entry_with_a_non_sha256_digest_is_never_picked_unverified(tmp_path, monkeypatch):
    """AC: BSA-AC-1460 - ``_manifest`` only digest-verifies a reference that starts with ``sha256:`` - a
    manifest-list entry whose own ``digest`` field is NOT a well-formed sha256 value must be excluded from
    platform selection, never fetched and trusted unverified (a malformed/malicious index must not buy its way
    past verification)."""
    layer_raw = _layer("a", b"x")
    cfg, manifest = _image(layer_raw)
    weird_ref = "latest-amd64"                              # a non-"sha256:..." digest field
    index = json.dumps({"schemaVersion": 2, "manifests": [
        {"digest": weird_ref, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
    routes = {"/v2/app/tiny/manifests/1.0": index,
              "/v2/app/tiny/manifests/" + weird_ref: manifest,
              "/v2/app/tiny/blobs/" + _digest(cfg): cfg,
              "/v2/app/tiny/blobs/" + _digest(layer_raw): layer_raw}
    _serve(monkeypatch, routes)
    with pytest.raises(ValueError, match="no linux/amd64 image; platforms offered: none"):
        pull(HOST + "/app/tiny:1.0", str(tmp_path))


def test_the_token_is_never_forwarded_to_a_redirect_target_and_redirects_are_guarded(monkeypatch):
    monkeypatch.delenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", raising=False)
    req = net._build_request("https://registry.example.com/v2/x/blobs/sha256:aa", None, {"Authorization": "Bearer s3cret"})
    handler = net._GuardedRedirect()
    new = handler.redirect_request(req, None, 307, "Temporary Redirect", {}, "https://93.184.216.34/cdn/blob")
    assert "s3cret" not in repr(new.header_items())
    with pytest.raises(urllib.error.URLError, match="redirect refused"):
        handler.redirect_request(req, None, 307, "Temporary Redirect", {}, "http://169.254.169.254/latest/meta-data/")


@pytest.mark.parametrize("content", [None, "", "  \n", "abc def", "line-one\nline-two\n", "t\u00f6ken"])
def test_an_unusable_token_file_is_an_error_and_never_an_anonymous_pull(tmp_path, monkeypatch, capsys, content):
    """AC: BSA-AC-1459 - a missing, empty or multi-token file stops the pull before any request; the value is never
    printed (an HTTP library quotes an invalid header value in its own error message)."""
    from bts_sbom_app.cli import main
    reg = _serve(monkeypatch, {})
    kf = tmp_path / "tok.txt"
    if content is not None:
        kf.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="--token-file"):
        read_token_file(str(kf))
    assert main(["registry-scan", HOST + "/app/tiny:1.0", "--out", str(tmp_path / "out"), "--token-file", str(kf)]) == 2
    out = capsys.readouterr()
    assert reg.seen == [] and "--token-file" in out.err and "line-one" not in out.err + out.out


@pytest.mark.parametrize("status", [401, 403])
def test_a_supplied_token_the_registry_refuses_is_never_swapped_for_an_anonymous_one(tmp_path, monkeypatch, status):
    """AC: BSA-AC-1459 - a 401 to the operator's own token is the registry's refusal, not a cue to ask the challenge
    realm for an anonymous token and carry on."""
    layer_raw = _layer("a", b"x")
    cfg, manifest = _image(layer_raw)
    reg = _serve(monkeypatch, _routes(manifest, cfg, layer_raw))
    reg.refusal = status
    with pytest.raises(ValueError, match="refused the token from --token-file .%d" % status):
        pull(HOST + "/app/tiny:1.0", str(tmp_path), token="not-the-token")
    assert reg.seen and all(u.startswith("https://" + HOST) for u, _h in reg.seen)
    assert all(h.get("Authorization") == "Bearer not-the-token" for _u, h in reg.seen)


def test_a_rejected_header_never_puts_the_credential_into_the_network_record(monkeypatch):
    """AC: BSA-AC-1459 - http.client quotes an invalid header value in its exception; the record that evidence files
    copy (``net.STATS``) holds no part of it. The header is refused before any connection is opened."""
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    monkeypatch.setattr(net, "TRANSPORT", None)
    net.reset_breakers()
    oc = net.fetch_json("https://registry.invalid/v2/", headers={"Authorization": "Bearer a\nS3CRET"}, retries=0)
    assert oc.state == "access_failure" and "S3CRET" not in net.STATS["last_error"] + oc.reason
    assert "invalid request header" in net.STATS["last_error"]


def test_a_token_file_with_a_byte_order_mark_is_read(tmp_path):
    """AC: BSA-AC-1459 - Windows editors save UTF-8 with a BOM; the mark is not part of the token."""
    kf = tmp_path / "tok.txt"
    kf.write_bytes(b"\xef\xbb\xbfabc.def-123\r\n")
    assert read_token_file(str(kf)) == "abc.def-123"


def _http_server(answer):
    """A real HTTP server on 127.0.0.1 whose GET is ``answer(handler)``."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            answer(self)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_a_token_request_redirected_into_the_internal_network_is_not_followed(monkeypatch):
    """AC: BSA-AC-1460 - urllib follows a 30x anywhere, and what an internal address answered was then sent to the
    registry as the token. The redirect target is judged by the same egress guard as the first URL."""
    reached = []

    def internal(handler):
        reached.append(handler.path)
        raw = b'{"token": "internal-secret"}'
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)

    secret = _http_server(internal)

    def redirect(handler):
        handler.send_response(302)
        handler.send_header("Location", "http://127.0.0.1:%d/latest/meta-data" % secret.server_port)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    front = _http_server(redirect)
    try:
        monkeypatch.setenv("NO_PROXY", "127.0.0.1")
        monkeypatch.setattr(net, "TRANSPORT", None)
        monkeypatch.setattr(net, "SLEEP", lambda _seconds: None)
        monkeypatch.setattr(net, "_egress_refusal",             # the second server stands for a private address
                            lambda url: "egress_blocked_host" if ":%d/" % secret.server_port in url else None)
        monkeypatch.setitem(registry_scan._KNOWN_TOKEN, "tokens.invalid",
                            ("http://127.0.0.1:%d/token" % front.server_port, "svc"))
        net.reset_breakers()
        assert registry_scan._token("tokens.invalid", "app/tiny") == ""
        assert reached == []
    finally:
        for server in (front, secret):
            server.shutdown()
            server.server_close()


def test_both_token_requests_are_redirect_checked(monkeypatch):
    """AC: BSA-AC-1460 - the challenge realm is chosen by the registry, so it gets the same redirect guard."""
    seen = []

    def spy(url, **kwargs):
        seen.append(kwargs.get("check_redirects"))
        return resilience.Outcome(resilience.SUCCESS, {"token": "t"}, 200, "", 1)

    monkeypatch.setattr(net, "fetch_json", spy)
    assert registry_scan._token("ghcr.io", "app/tiny") == "t"
    challenge = {"WWW-Authenticate": 'Bearer realm="https://auth.example.com/token",service="r"'}
    assert registry_scan._challenge_token(challenge, "app/tiny") == "t"
    assert seen == [True, True]
