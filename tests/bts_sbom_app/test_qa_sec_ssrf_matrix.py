"""QA/security adversarial probe - track sec, 2026-12-11 session (continuation).

SSRF guard matrix for bts_sbom_app/workspace.py's `normalize_source()` / `_check_git_host()`, exercised
DIRECTLY (no real outbound network I/O - every case below is refused or allowed by pure string/urlsplit
classification, never a socket). Per the RUNBOOK's 2026-11-27 adversarial pass this guard already closes
legacy IPv4 spellings, file:// authority mismatch and option injection; this sweep regression-checks those
and adds the forms the pass's note doesn't explicitly enumerate (IPv6, IPv4-mapped IPv6, userinfo@ in both
directions, ext:: / ssh:// / git:// transports). All cases below are EXECUTED, not inferred from reading.
"""
from __future__ import annotations

import pytest

from bts_sbom_app import workspace


def _kind(src: str):
    """('refused', message) or ('allowed', spec)."""
    try:
        return "allowed", workspace.normalize_source(src)
    except ValueError as exc:
        return "refused", str(exc)


# ---- regression: legacy IPv4 spellings + IPv6 + file:// + option/ext injection (RUNBOOK 2026-11-27) ----
@pytest.mark.parametrize("src", [
    "https://2130706433/x.git",          # decimal loopback
    "https://0x7f000001/x.git",          # hex loopback
    "https://0177.0.0.1/x.git",          # octal loopback
    "https://127.1/x.git",               # short form
    "https://127.0.0.1/x.git",           # plain loopback
    "https://[::1]/x.git",               # IPv6 loopback
    "https://[::ffff:127.0.0.1]/x.git",  # IPv4-mapped IPv6 loopback
    "https://localhost./x.git",          # trailing-dot localhost
    "https://metadata.google.internal/x.git",  # cloud metadata name
    "https://169.254.169.254/x.git",     # link-local metadata address (AWS/Azure IMDS)
    "ssh://127.0.0.1/x",
    "ssh://user@127.0.0.1/x",
    "git@127.0.0.1:x/y.git",
    "file://evil-host/etc/passwd",       # file:// naming a remote authority
    "http://127.0.0.1/x",                # http:// is blocked outright (https:// only)
    "ext::sh -c calc",                   # git ext:: transport (arbitrary command)
    "fd::3",                             # git fd:: transport
    "--upload-pack=touch x",             # option injection (leading '-')
    "-oProxyCommand=touch x",
])
def test_private_or_dangerous_source_is_refused(src):
    kind, _ = _kind(src)
    assert kind == "refused", "should have been refused: %r" % src


# ---- userinfo@ host confusion: the REAL connect target is urlsplit().hostname, not the userinfo ----
def test_userinfo_does_not_hide_a_private_host():
    """https://PUBLIC_LOOKING@127.0.0.1/... must be refused: urlsplit().hostname correctly reports
    127.0.0.1 as the actual connect target, the userinfo is decorative."""
    kind, _ = _kind("https://evil.com@127.0.0.1/x.git")
    assert kind == "refused"


def test_userinfo_spelled_as_a_private_ip_does_not_itself_create_an_ssrf():
    """https://127.0.0.1@evil.com/... connects to evil.com (a real public host) - 127.0.0.1 here is only
    a misleading username, not the connect target, so allowing this is correct, not a bypass."""
    kind, spec = _kind("https://127.0.0.1@evil.com/x.git")
    assert kind == "allowed" and workspace._url_host(spec["url"]) == "evil.com"


# ---- unsupported transports degrade to a harmless, non-existent local path (verified, not a bypass) ----
def test_git_protocol_is_not_recognised_as_a_git_transport_and_cannot_reach_the_network():
    """git:// is absent from workspace._URL_RE, so it is classified as a LOCAL path (not cloned, no
    socket is ever opened) - it ends up refused downstream as "local path does not exist" (_safe_source),
    never as a live git:// clone. Confirms the gap is a usability dead-end, not an SSRF bypass."""
    kind, spec = _kind("git://127.0.0.1/x")
    assert kind == "allowed" and spec["kind"] == "local"
    import os
    assert not os.path.exists(spec["path"])    # _safe_source() refuses this one step later


# ---- BTS_SBOM_ALLOWED_ROOTS containment: real local-path + file:// escape attempts ----
def test_allowed_roots_blocks_local_path_outside_root(tmp_path, monkeypatch):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setenv(workspace.ROOTS_ENV, str(allowed))
    kind, msg = _kind(str(outside))
    assert kind == "refused" and "outside the declared roots" in msg


def test_allowed_roots_blocks_dotdot_escape_from_inside_the_root(tmp_path, monkeypatch):
    allowed = tmp_path / "allowed"
    (allowed / "sub").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setenv(workspace.ROOTS_ENV, str(allowed))
    escape = str(allowed / "sub" / ".." / ".." / "outside")
    kind, msg = _kind(escape)
    assert kind == "refused" and "outside the declared roots" in msg


def test_allowed_roots_blocks_fileurl_outside_root(tmp_path, monkeypatch):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setenv(workspace.ROOTS_ENV, str(allowed))
    url = "file:///" + str(outside).replace("\\", "/").lstrip("/")
    kind, msg = _kind(url)
    assert kind == "refused" and "outside the declared roots" in msg


def test_allowed_roots_blocks_symlink_inside_root_pointing_outside(tmp_path, monkeypatch):
    """A symlink LIVING inside the allowed root but pointing OUTSIDE it must not launder access: the
    containment check resolves the real path (os.path.realpath), so the final target is what is tested."""
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    secret = tmp_path / "secret"
    secret.mkdir()
    (secret / "file.txt").write_text("secret", encoding="utf-8")
    link = allowed / "escape_link"
    try:
        link.symlink_to(secret, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted in this environment (no Developer Mode / admin)")
    monkeypatch.setenv(workspace.ROOTS_ENV, str(allowed))
    kind, msg = _kind(str(link))
    assert kind == "refused" and "outside the declared roots" in msg
