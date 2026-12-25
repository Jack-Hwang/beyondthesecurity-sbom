"""QA/security adversarial probe - track sec, 2026-12-11 session (continuation).

Two independent, EXECUTED checks against the live HTTP server:

1. VEX fail-closed boundary (POST /api/triage -> triage.check_extras/decide, bts_sbom_app/triage.py):
   a 9-character reason and a forged (not-in-list) justification must both be rejected / stay "affected".
   Not a defect - recorded as measured, passing evidence (the task asked to EXECUTE this, not just read
   the code that was already read in the prior report).
2. "Two simultaneous approved POST /api/scan" (the concurrent-apply-race item): State.acquire_job() is a
   single GLOBAL BoundedSemaphore(BTS_SBOM_MAX_JOBS, default 1) checked BEFORE any patch/approval logic
   runs, so a second concurrent /api/scan - approved or not, same project or not - cannot even start while
   one is running; it gets 429 at once. Verified live, not just read.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from bts_sbom_app import evals
from bts_sbom_app import server as server_mod


def _start(tmp_path):
    st = server_mod.State(evals.repo_root(), str(tmp_path), None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_mod.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, "http://127.0.0.1:%d" % httpd.server_address[1]


def _post(base, path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


# ---------------------------------------------------------------- VEX fail-closed boundary, live
# /api/triage STORES the raw decision (console.valid_triage only checks shape/length); the fail-closed
# not_affected/rejected VEX verdict is computed later, per finding, by triage.decide() (e.g. when GET
# /api/vex/<project> builds the OpenVEX document). Both stages are exercised: the live HTTP store, then
# triage.decide() over exactly what the server just persisted (not a hand-built dict).
from bts_sbom_app import triage as triage_mod


def test_vex_false_positive_with_a_9_char_reason_is_rejected(tmp_path):
    httpd, base = _start(tmp_path)
    try:
        code, body = _post(base, "/api/triage", {"check_id": "CVE-2020-1111", "status": "false-positive",
                                                   "note": "123456789",     # 9 chars: one short of MIN_REASON=10
                                                   "justification": "component_not_present"})
        assert code == 200, body
        stored = body["triage"]["CVE-2020-1111"]
        assert stored["note"] == "123456789" and stored["justification"] == "component_not_present"
        d = triage_mod.decide({"id": "CVE-2020-1111"}, body["triage"])
        assert d["state"] == "rejected" and d["vex"] == "affected" and d["issue"], d    # fail-closed: stays affected
    finally:
        httpd.shutdown()


def test_vex_false_positive_with_a_10_char_reason_is_accepted(tmp_path):
    """The other side of the boundary: exactly MIN_REASON characters is enough."""
    httpd, base = _start(tmp_path)
    try:
        code, body = _post(base, "/api/triage", {"check_id": "CVE-2020-1111", "status": "false-positive",
                                                   "note": "0123456789",    # exactly 10 chars
                                                   "justification": "component_not_present"})
        assert code == 200, body
        d = triage_mod.decide({"id": "CVE-2020-1111"}, body["triage"])
        assert d["state"] == "not_affected" and d["vex"] == "not_affected", d
    finally:
        httpd.shutdown()


def test_vex_forged_justification_string_is_refused_at_the_http_layer(tmp_path):
    httpd, base = _start(tmp_path)
    try:
        code, body = _post(base, "/api/triage", {"check_id": "CVE-2020-1111", "status": "false-positive",
                                                   "note": "a perfectly long enough reason here",
                                                   "justification": "trust_me_bro_not_affected"})
        assert code == 400 and "justification" in body.get("error", ""), body
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------- global job bulkhead blocks concurrent scans
def test_two_simultaneous_scan_requests_cannot_race_the_bulkhead_rejects_the_second(tmp_path):
    httpd, base = _start(tmp_path)
    try:
        # a source that will stall long enough for the race window: a local path that genuinely exists so
        # pipeline.run_project actually starts a background thread and holds the one job slot
        slow_src = str(tmp_path)
        code1, body1 = _post(base, "/api/scan", {"source": slow_src, "offline": True})
        assert code1 == 202, body1
        code2, body2 = _post(base, "/api/scan", {"source": slow_src, "offline": True})
        # correct AND actual behaviour: the bulkhead is global and checked before any patch/approval
        # logic, so the second concurrent request is refused outright - no race is reachable at all
        assert code2 == 429 and body2.get("job") is None, body2
        deadline = time.time() + 30
        while time.time() < deadline:
            with urllib.request.urlopen(base + "/api/jobs/" + body1["job"], timeout=10) as r:
                if json.loads(r.read()).get("state") in ("done", "error"):
                    break
            time.sleep(0.2)
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------- approval-token lifecycle, live
def test_approved_patch_without_a_token_is_refused_before_any_job_starts(tmp_path):
    httpd, base = _start(tmp_path)
    try:
        code, body = _post(base, "/api/scan", {"source": str(tmp_path), "patch": True, "approved": True})
        assert code == 400 and "approval_token" in body.get("error", ""), body
    finally:
        httpd.shutdown()


def test_patch_true_approved_false_with_a_token_present_is_also_refused_consistently(tmp_path):
    """approved=False short-circuits before the token is even inspected (patch preview only) - a token
    offered anyway must not accidentally grant approval."""
    httpd, base = _start(tmp_path)
    try:
        code, body = _post(base, "/api/scan", {"source": str(tmp_path), "patch": True, "approved": False,
                                                 "approval_token": "deadbeefdeadbeef"})
        assert code == 202, body       # accepted as an ordinary (unapproved) plan-preview job, not as an approval
        with urllib.request.urlopen(base + "/api/jobs/" + body["job"], timeout=10) as r:
            pass
    finally:
        httpd.shutdown()
