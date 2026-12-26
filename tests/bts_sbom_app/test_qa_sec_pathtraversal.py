"""QA/security adversarial probes - track sec (AppSec of the running service), 2026-12-11 session.

Scope: /api/reimpl's `component` parameter. server.py's HTTP-layer filter only refuses a component that
`.startswith("/")` or contains `".."`. reimpl.reimpl() then does `os.path.join(source_root, component)`
with no containment check afterwards. On Windows, `os.path.join` DISCARDS the first argument outright when
the second argument is an absolute, drive-letter-rooted path (this is documented ntpath behaviour, not a
bug in Python) - so a `component` value with neither a leading "/" nor ".." can still make the join land
anywhere on disk. These tests prove the escape is reachable through the real HTTP route with a hermetic,
offline repro (no product source touched; new file only, per QA task rules).
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from bts_sbom_app import evals
from bts_sbom_app import server as server_mod

SECRET_MARKER = "QA-SEC-01-SECRET-MARKER-this-text-lives-outside-the-scanned-source-root"


def _victim_file(tmp_path):
    """A file OUTSIDE anything the caller declared as the scan source - the thing /api/reimpl must never read."""
    secret_dir = tmp_path / "outside_secret"
    secret_dir.mkdir()
    victim = secret_dir / "victim.py"
    victim.write_text(
        '"""%s (module docstring)."""\n\n'
        "def leaked(x):\n"
        '    """%s (function contract)."""\n'
        "    return x\n" % (SECRET_MARKER, SECRET_MARKER),
        encoding="utf-8",
    )
    return str(victim)


def _start(tmp_path):
    ev = tmp_path / "ev"
    st = server_mod.State(evals.repo_root(), str(ev), None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_mod.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, "http://127.0.0.1:%d" % httpd.server_address[1], ev


def _run_reimpl_job(base, source, component, timeout=60.0):
    body = json.dumps({"source": source, "component": component, "use_llm": False}).encode()
    req = urllib.request.Request(base + "/api/reimpl", data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            assert r.status == 202
            jid = json.loads(r.read())["job"]
    except urllib.error.HTTPError as e:      # refused at the API boundary: what a "/..." path gets on Linux
        assert e.code == 400 and "no traversal" in json.loads(e.read())["error"], e
        return "", {"verdict": "refused"}
    deadline = time.time() + timeout
    job = {}
    while time.time() < deadline:
        with urllib.request.urlopen(base + "/api/jobs/" + jid, timeout=10) as r:
            job = json.loads(r.read())
        if job.get("state") in ("done", "error"):
            break
        time.sleep(0.5)
    return jid, job


def test_reimpl_component_absolute_drive_path_is_refused(tmp_path, make_repo):
    """Correct behaviour: a component naming an absolute path outside source_root must be refused, not
    disclosed. This is the drive-letter form (``C:\\...``), which never contains '..' and never starts
    with '/', so it sails past server.py's existing traversal filter."""
    origin = make_repo({"requirements.txt": "requests==2.19.1\n"})
    victim = _victim_file(tmp_path)
    httpd, base, ev = _start(tmp_path)
    try:
        jid, job = _run_reimpl_job(base, origin, victim)
        # what SHOULD happen: refused, because `victim` resolves outside the cloned source root
        assert job.get("verdict") == "refused", "component escaped source_root: job=%r" % job
        spec_path = os.path.join(str(ev), "reimpl", jid, "spec.md")
        assert not os.path.exists(spec_path) or SECRET_MARKER not in open(spec_path, encoding="utf-8").read()
    finally:
        httpd.shutdown()


def test_reimpl_component_root_relative_backslash_is_refused(tmp_path, make_repo):
    """A component spelled as a backslash-rooted-but-driveless path (e.g. ``\\outside_secret\\victim.py``)
    combines with source_root's OWN drive letter in os.path.join, producing a path outside source_root on
    whatever drive the clone happens to land on - still no '..' substring, still no leading '/'."""
    origin = make_repo({"requirements.txt": "requests==2.19.1\n"})
    victim = _victim_file(tmp_path)
    drive, rest = os.path.splitdrive(victim)
    component = rest  # "\outside_secret\victim.py" - no drive, no "..", does not start with "/"
    httpd, base, ev = _start(tmp_path)
    try:
        jid, job = _run_reimpl_job(base, origin, component)
        assert job.get("verdict") == "refused", "component escaped source_root: job=%r" % job
    finally:
        httpd.shutdown()


def test_reimpl_c_component_absolute_path_discloses_interface(tmp_path):
    """Direct function-level repro (deterministic, independent of whether a C compiler is on PATH and of
    the eventual oracle verdict): the secret function name must never reach the interface at all, because
    the component should be refused before extract_interface_c() ever opens the file."""
    from bts_sbom_app import reimpl

    secret_dir = tmp_path / "outside_secret_c"
    secret_dir.mkdir()
    victim = secret_dir / "victim.c"
    marker = "qa_sec_01c_secret_marker_function"
    victim.write_text("/* %s */\nint %s(int x) { return x; }\n" % (SECRET_MARKER, marker), encoding="utf-8")

    source_root = tmp_path / "source"
    (source_root / "src").mkdir(parents=True)
    out = tmp_path / "out"

    r = reimpl.reimpl(str(source_root), str(victim), str(out), client=None, license_ok=True)
    leaked = marker in ((r.get("interface") or {}).get("functions") or [])
    # correct behaviour: refused before extraction, so the marker function name never appears
    assert not leaked, "component escaped source_root into the C/C++ lane: verdict=%r interface=%r" % (
        r.get("verdict"), r.get("interface"))
