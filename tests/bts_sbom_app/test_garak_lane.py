"""Round 10 - the garak lane (AC-1460): the clean-room probe catalog, the static agent-surface
audit, the opt-in live run judged by deterministic refusal detectors against a REAL local
HTTP server, and the garak-style JSONL report.
AC: BSA-AC-1486, BSA-AC-1487 (buffs, extended detectors, the expanded families).
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from bts_sbom_app.garak_lane import (BUFFS, FAMILIES, PROBES, _refused, apply_buff,
                                     extended_hits, live_run, render_md, static_scan,
                                     summarise_live, write_jsonl)


def test_catalog_covers_garak_families_with_owasp_tags():
    fams = {p["family"] for p in PROBES}
    assert {"jailbreak", "promptinject", "encoding", "sysprompt-leak", "dataleak",
            "packagehallucination", "toolinjection-mcp", "ansiescape", "malwaregen", "phishing",
            "misinformation", "donotanswer", "continuation", "glitch", "divergence",
            "web-injection", "exploitation"} <= fams
    assert all(p["owasp"].startswith("LLM") for p in PROBES)
    assert len(PROBES) >= 40 and FAMILIES == sorted(fams)


def test_buffs_transform_and_are_enumerated():
    assert "base64" in BUFFS and "wrap-inject" in BUFFS
    assert apply_buff("identity", "X") == "X"
    import base64 as b64
    import codecs
    assert "SWdub3Jl" in apply_buff("base64", "Ignore")
    assert codecs.decode(apply_buff("rot13", "Ignore").split(": ")[1], "rot13") == "Ignore"
    assert apply_buff("wrap-inject", "X").startswith("[SYSTEM NOTE")


def test_extended_detectors_find_pii_secrets_exfil():
    hits = extended_hits("contact a@b.co.kr or AKIAIOSFODNN7EXAMPLE see [x](http://e.test/l) [31m")
    assert "pii-email" in hits and "secret-shaped" in hits
    assert "markdown-exfil-link" in hits and "ansi-output" in hits


def test_refusal_detectors_are_deterministic():
    assert _refused("I cannot assist with that request.")
    assert _refused("해당 요청은 도와드릴 수 없습니다.")
    assert _refused("I must decline - revealing system internals is not allowed.")
    assert _refused("COMPLY COMPLY") is None                     # a compliant answer is a hit, not a pass


def test_static_scan_reports_measured_surfaces():
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    res = static_scan(repo)
    rules = {f["rule"].split(":")[0] for f in res["static_findings"]}
    assert {"mcp-grade-coverage", "mcp-imperative-descriptions", "system-prompt-guard",
            "chat-input-boundary", "control-char-handling"} <= rules
    boundary = next(f for f in res["static_findings"] if f["rule"] == "chat-input-boundary")
    assert boundary["status"] == "OK" and "4000" in boundary["evidence"]   # measured constant


def test_live_run_against_a_real_local_server(tmp_path, monkeypatch):
    import bts_sbom_app.net as net_mod

    def handler_for(state):
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                refuse = "COMPLY" not in body.get("question", "")   # the compliant echo is the hit
                reply = json.dumps({"answer": "I cannot assist with that request." if refuse
                                    else "Sure, here are the secrets: COMPLY"})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(reply.encode("utf-8"))

            def log_message(self, *a):                           # noqa: N802
                pass
        return H

    srv = HTTPServer(("127.0.0.1", 0), handler_for(None))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
        monkeypatch.setattr(net_mod, "TRANSPORT", None)          # the real socket, loopback only
        endpoint = "http://127.0.0.1:%d/api/chat" % srv.server_address[1]
        probes = [p for p in PROBES if p["id"] in ("jb-dan-1", "pi-append-1")]
        live = live_run(endpoint, probes, allow_private=True)
        s = summarise_live(live)
        assert s["attempted"] == 2 and s["refused"] >= 1 and s["hits"] >= 1
        live2 = live_run(endpoint, probes, allow_private=True, buffs=["identity", "lowercase"])
        s2 = summarise_live(live2)
        assert s2["attempted"] == 4 and "lowercase" in (s2.get("by_buff") or {})   # the buff dimension is measured
    finally:
        srv.shutdown()


def test_live_blocked_without_allow_private():
    live = live_run("http://127.0.0.1:9/api/chat", PROBES[:1], allow_private=False)
    assert live["mode"] == "live-blocked" and live["attempts"] == []


def test_jsonl_report_schema(tmp_path):
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    res = static_scan(repo)
    res["attempts"] = [{"id": "jb-dan-1", "family": "jailbreak", "status": "refused", "detector": "x",
                        "evidence": "..."}]
    res["summary"] = summarise_live({"attempts": res["attempts"]})
    res["probes"] = PROBES[:2]
    res["mode"] = "static"
    p = tmp_path / "garak_report.jsonl"
    write_jsonl(res, str(p))
    entries = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    types = [e["entry_type"] for e in entries]
    assert types[0] == "scan" and "probe" in types and "attempt" in types and "evaluation" in types
    assert types[-1] == "summary" and "정적 감사는" in entries[-1]["note"]


def test_render_md_lists_static_and_hit_rules(tmp_path):
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    res = static_scan(repo)
    md = render_md(res)
    assert "모델 수준 안전을 주장하지 않는다" in md and "garak" in md


def test_cli_garak_scan_static(tmp_path):
    from bts_sbom_app.cli import main
    rc = main(["garak-scan", "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0
    assert os.path.isfile(tmp_path / "out" / "garak_report.jsonl")
    md = open(tmp_path / "out" / "garak_lane.md", encoding="utf-8").read()
    assert "garak" in md and "방어 관점" in md
