"""The PICKLE-derived audit subsystem (the F:/REA projects/PICKLE REA port, 2026-12-19).

A hand-planted fixture proves the 30-pattern detectors (the v110 catalog: D1~D15 + A1~A15) and the H0~H8 harness rubric both
directions: planted signatures are found (with file:line evidence), unplanted ones are absent,
and a control tree with nothing special reports all-absent / all-미관찰 (no false positives).
The three PICKLE-derived rules carry SBLO_Violation markers for the uvalid harness.
AC: BSA-AC-1329 (the 30-pattern catalog + signature detectors, extended to the v110 set),
AC: BSA-AC-1330 (the H0~H8 harness audit + HV-01~15 checklist + automated GAP-02/04/05/06
probes, with GAP-01/03/07 honest not_automated),
AC: BSA-AC-1331 (the PICKLE-derived policy rules + the CLI patterns/audit verbs + the
sblo_patterns/sblo_harness MCP tools).
"""
from __future__ import annotations

import json
import os

import pytest

from bts_sbom_app.sblo import pickle_audit, rules as rules_mod
from bts_sbom_app.sblo import sblo_cli

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES_DIR = os.path.join(REPO, "rules")

# (filename, content) - each line plants exactly one mechanism family
FIXTURE = [
    ("vocabulary.json", '{"atoms": ["text"], "actions": [1]}\n'),
    ("manifest.json", '{"chunks": ["a", "b"], "sha256": "ab12"}\n'),
    ("seed.py", "hpke sealed box + account.seed + aead\n"),
    ("sandbox.c", "quickjs sandbox bridge serial() runner\n"),
    ("lifecycle.c", "eraseAccountKeys on account_end + keystore alias cleanup\n"),
    ("custody.c", "nitro enclave attestation doc pcr0 cose_sign1\n"),
    ("delegation.js", "grant_days 30 max_ttl revoke expires_at\n"),
    ("filter.py", "blocked_words normalize leet confusable filter\n"),
    ("motion.js", "motion_kind matcap lerp frames keyframe\n"),
    ("release.sig.json", 'sigstore rekor transparency log "signature"\n'),
    ("plain.py", "just ordinary code, nothing special here\n"),
]
EXPECTED_PRESENT = {"D1", "D2", "D4", "D5", "D6", "D12", "A1", "A2", "A7", "A10"}


def _plant(root) -> str:
    root.mkdir()
    for fn, content in FIXTURE:
        (root / fn).write_text(content, encoding="utf-8")
    return str(root)


# ── AC-1329: the 30-pattern catalog + detectors ───────────────────────────────
def test_patterns_find_planted_and_miss_unplanted(tmp_path):
    root = _plant(tmp_path / "proj")
    r = pickle_audit.detect_patterns(root)
    assert r["count"] == 30                                   # the v110 catalog, MECE D1~D15 + A1~A15
    assert set(r["summary"]["present"]) == EXPECTED_PRESENT
    assert not (set(r["summary"]["present"]) & set(r["summary"]["absent"]))
    by_id = {d["id"]: d for d in r["details"]}
    # D5 needs ALL THREE groups (sandbox + bridge + serial) - the fixture plants all on one line
    assert by_id["D5"]["status"] == "present"
    assert by_id["D5"]["evidence"][0]["file"] == "sandbox.c" and by_id["D5"]["evidence"][0]["line"] == 1
    # D1 evidence points at the vocabulary bundle
    assert by_id["D1"]["evidence"][0]["file"] == "vocabulary.json"
    # every catalog entry carries its reuse prescription (the adoptable knowledge, not just a name)
    assert all(d["prescription"] for d in r["details"])
    assert all(d["family"] in ("D", "A") for d in r["details"])
    # the unplanted ones report absent - never guessed present
    assert by_id["A7"] in r["details"] and set(r["summary"]["absent"]) == \
        {p["id"] for p in pickle_audit.PATTERNS} - EXPECTED_PRESENT


def test_patterns_negative_control_no_false_positives(tmp_path):
    root = tmp_path / "plain"
    root.mkdir()
    (root / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    r = pickle_audit.detect_patterns(str(root))
    assert r["summary"]["absent"] == [p["id"] for p in pickle_audit.PATTERNS]
    assert r["summary"]["present"] == [] and r["summary"]["partial"] == []


def test_patterns_accept_preloaded_files():
    preloaded = [("a.py", "quickjs bridge serial()"), ("b.json", '{"atoms": 1} .ndjson chunks')]
    r = pickle_audit.detect_patterns("unused-root", preloaded=preloaded)
    assert "D5" in r["summary"]["present"] and "D1" in r["summary"]["present"]
    assert r["summary"]["absent"] == [p["id"] for p in pickle_audit.PATTERNS
                                      if p["id"] not in ("D1", "D5")]


# ── AC-1330: the H0~H8 harness audit ──────────────────────────────────────────
def test_harness_layers_hand_computed_statuses(tmp_path):
    root = _plant(tmp_path / "proj")
    h = pickle_audit.audit_harness(root)
    assert sum(h["summary"].values()) == 9                    # every layer lands exactly once
    by_id = {l["id"]: l for l in h["layers"]}
    # H3 구현: hpke/aead (seed.py) + enclave/attestation (custody.c) = 2 probe families
    assert by_id["H3"]["status"] == "구현"
    assert by_id["H3"]["probes"][0]["file"] == "seed.py" and by_id["H3"]["probes"][1]["file"] == "custody.c"
    # H5 구현: sandbox (sandbox.c) + serial() (sandbox.c) - and GAP-05 fires for exactly this shape
    assert by_id["H5"]["status"] == "구현"
    # H2 미관찰: no https/tls signature anywhere in the fixture
    assert by_id["H2"]["status"] == "미관찰" and by_id["H2"]["grade"] == "미관찰"
    assert by_id["H8"]["status"] == "부분"                    # one family (grant/ttl) only
    assert h["files_read"] == len(FIXTURE)


def test_harness_hv_checklist_and_gap_probes(tmp_path):
    root = _plant(tmp_path / "proj")
    h = pickle_audit.audit_harness(root)
    hvs = {v["id"]: v for v in h["hvs"]}
    assert len(hvs) == 15                                     # the full HV-01~15 checklist rides along
    for auto_id in ("HV-11", "HV-12", "HV-13", "HV-15"):
        assert hvs[auto_id]["status"] == "signal_found"       # the fixture plants all four mechanisms
        assert hvs[auto_id]["evidence"]
    assert hvs["HV-01"]["status"] == "not_automated"          # dynamic-only checks stay honest
    gaps = {g["id"]: g for g in h["gaps"]}
    assert len(gaps) == 7
    # GAP-05: sandbox present + no resource-limit signature = potential_gap with evidence
    assert gaps["GAP-05"]["status"] == "potential_gap" and gaps["GAP-05"]["evidence"] == "sandbox.c"
    # GAP-02/04/06 need their require-signal; the fixture lacks sqlite/tls/capability
    assert gaps["GAP-02"]["status"] == "not_applicable"
    assert gaps["GAP-01"]["status"] == "not_automated"        # GAP-01/03/07 never auto-judged
    assert gaps["GAP-07"]["status"] == "not_automated"


def test_harness_gap02_fires_on_plaintext_sqlite(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "store.py").write_text("sqlite3.connect('app.db')  # plain local database storage\n",
                                   encoding="utf-8")
    h = pickle_audit.audit_harness(str(root))
    gaps = {g["id"]: g for g in h["gaps"]}
    assert gaps["GAP-02"]["status"] == "potential_gap"        # the Pickle GAP-02 lesson, reproduced
    assert gaps["GAP-05"]["status"] == "not_applicable"       # no sandbox -> not judged


# ── AC-1331: the PICKLE-derived rules (uvalid harness) ────────────────────────
PICKLE_RULES = ("sbom_cdx_ota_bundle_signature", "sbom_nist_secure_wipe_guard",
                "sbom_nist_sandbox_resource_limits")


@pytest.mark.parametrize("folder", PICKLE_RULES)
def test_pickle_rules_uvalid_markers(folder):
    rule = rules_mod.load_rule(os.path.join(RULES_DIR, folder))
    rep = rules_mod.validate_rule(rule)
    assert rep["ok"] and rep["violations"] >= 1               # the fixture is marked to violate
    assert any("PICKLE-REA" in t for t in rule.tags(rule.ids[0]))


def test_ota_bundle_rule_clean_paths():
    rule = rules_mod.load_rule(os.path.join(RULES_DIR, "sbom_cdx_ota_bundle_signature"))
    assert rule.check({}, {"file": "app.js"}, {}) != []       # no hash -> violation
    assert rule.check({}, {"file": "app.js", "hashes": "sha256:ab"}, {}) == []
    assert rule.check({"signature": {"algo": "ed25519"}}, {"file": "app.js"}, {}) == []  # BOM-level sig vouches
    assert rule.check({}, {"file": "lib.py"}, {}) == []       # not a bundle extension


def test_wipe_guard_and_sandbox_rules_pair_logic():
    wipe = rules_mod.load_rule(os.path.join(RULES_DIR, "sbom_nist_secure_wipe_guard"))
    bom_no = {"components": [{"name": "auth_tokens"}, {"name": "plain_math"}]}
    bom_yes = {"components": [{"name": "auth_tokens"}, {"name": "key_rotation_job"}]}
    assert len(wipe.check(bom_no, {"name": "auth_tokens", "file": "a.py"}, {})) == 1
    assert wipe.check(bom_yes, {"name": "auth_tokens", "file": "a.py"}, {}) == []
    sb = rules_mod.load_rule(os.path.join(RULES_DIR, "sbom_nist_sandbox_resource_limits"))
    bom_no = {"components": [{"name": "quickjs_host"}, {"name": "math_lib"}]}
    bom_yes = {"components": [{"name": "quickjs_host"}, {"name": "vm_watchdog"}]}
    assert len(sb.check(bom_no, {"name": "quickjs_host", "file": "q.c"}, {})) == 1
    assert sb.check(bom_yes, {"name": "quickjs_host", "file": "q.c"}, {}) == []
    assert sb.check({}, {"name": "math_lib", "file": "m.py"}, {}) == []    # not an engine


# ── AC-1332: the AD1~AD5 agent-defense rubric ─────────────────────────────────
AD_FIXTURE = [
    ("ad1_gate.py", 'vocabulary schema_validate write_path compile reject allowlist\n'),
    ("ad2_eval.py", 'safe_eval jsonnull unprovided capability slot_gate provided_slots\n'),
    ("ad3_custody.py", 'ed25519 signature rekor transparency_log enclave attestation pcr0\n'),
    ("ad4_hitl.py", 'confirm_approval approval_token expected_revision digest_mismatch trackpad live_view\n'),
    ("ad5_ledger.py", 'on_conflict monotonic log_epoch rank superseded dismissed blocked_words leet confusable\n'),
]


def test_agent_defenses_five_points_hand_computed(tmp_path):
    """AC: BSA-AC-1332 — the planted AD fixture grades all five defenses 구현 with file evidence,
    the Threat→Recovery wording rides along, and the full audit carries the section."""
    root = tmp_path / "agent"
    root.mkdir()
    for fn, content in AD_FIXTURE:
        (root / fn).write_text(content, encoding="utf-8")
    ad = pickle_audit.audit_agent_defenses(str(root))
    assert [d["id"] for d in ad["defenses"]] == ["AD1", "AD2", "AD3", "AD4", "AD5"]
    assert all(d["status"] == "구현" for d in ad["defenses"])   # every defense planted with >=2 probes
    assert sum(ad["summary"].values()) == 5
    assert ad["defenses"][3]["threat"] and ad["defenses"][3]["recovery"]   # the Threat -> Guard -> Recovery model rides along
    # evidence points at the planted files
    assert ad["defenses"][0]["probes"][0]["file"] == "ad1_gate.py"
    # the full audit carries the same section
    full = pickle_audit.audit_target(str(root))
    assert full["agent_defenses"]["summary"]["구현"] == 5


def test_agent_defenses_negative_control(tmp_path):
    """AC: BSA-AC-1332 — a tree with no agent-defense signatures grades all five 미관찰."""
    root = tmp_path / "plain"
    root.mkdir()
    (root / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    ad = pickle_audit.audit_agent_defenses(str(root))
    assert ad["summary"]["미관찰"] == 5 and ad["summary"]["구현"] == 0


# ── AC-1337/1338: boundaries, platform layers, lifecycle, SD checklist ────────
def test_boundaries_five_hand_computed(tmp_path):
    """AC: BSA-AC-1337 — the planted fixture carries all five interface boundaries; the
    sblo-only fixture (FIXTURE) lights IF-B/D/E but not IF-A/C."""
    root = tmp_path / "b"
    root.mkdir()
    (root / "b.py").write_text("compose widget render .html template intent\n"
                               "quickjs sandbox bridge serial()\n"
                               "api rest endpoint sse websocket http\n"
                               "enclave attestation pcr0 cose_sign hpke sealed grant\n"
                               "keystore telecom billing fcm jni native lib\n", encoding="utf-8")
    r = pickle_audit.classify_boundaries(str(root))
    assert [b["id"] for b in r["boundaries"]] == ["IF-A", "IF-B", "IF-C", "IF-D", "IF-E"]
    assert all(b["status"] == "구현" for b in r["boundaries"])
    assert sum(r["summary"].values()) == 5
    r2 = pickle_audit.classify_boundaries(_plant(tmp_path / "proj"))
    st = {b["id"]: b["status"] for b in r2["boundaries"]}
    assert st["IF-B"] == "구현" and st["IF-D"] == "구현"      # sandbox + custody plants exist
    assert st["IF-C"] == "미관찰"                              # no api/sse signature in FIXTURE


def test_platform_layers_hand_computed_mece(tmp_path):
    """AC: BSA-AC-1337 — every file lands in exactly one layer; the ordered rules decide."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "web").mkdir()
    (root / "native").mkdir()
    (root / "vendor").mkdir()
    (root / "web" / "app.css").write_text("body { color: red }\n", encoding="utf-8")
    (root / "native" / "core.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    (root / "vendor" / "sdk.py").write_text("x = 1\n", encoding="utf-8")
    (root / "osv_client.py").write_text("x = 2\n", encoding="utf-8")
    (root / "expr_engine.py").write_text("x = 3\n", encoding="utf-8")
    (root / "keystore_util.py").write_text("x = 4\n", encoding="utf-8")
    (root / "domain_svc.py").write_text("x = 5\n", encoding="utf-8")
    r = pickle_audit.map_platform_layers(str(root))
    got = {l["id"]: l["files"] for l in r["layers"]}
    assert got == {"L1": 1, "L6": 1, "L4": 1, "L3": 1, "L0": 1, "L2": 1, "L5": 1}   # 7 files, MECE
    assert r["files_classified"] == 7
    ex = {l["id"]: l["examples"] for l in r["layers"]}
    assert ex["L1"] == ["native/core.c"] and ex["L6"] == ["web/app.css"] and ex["L5"] == ["domain_svc.py"]


def test_lifecycle_traffic_lights_and_honest_tags(tmp_path):
    """AC: BSA-AC-1338 — the planted stages light up; an absent stage in a CODE tree gets [C],
    in a docs-only tree 판정 보류 (never a fake client-absence verdict)."""
    root = tmp_path / "lc"
    root.mkdir()
    (root / "specs.py").write_text(
        "requirements acceptance criteria EARS must shall\n"
        "architecture ADR-001 contract profile\n"
        "CREATE TABLE migration asset manifest chunk\n"
        "def run_it(): pass\n"
        "pytest def test_gate bench coverage assert\n"
        "Dockerfile CI release sigstore rekor rollout\n"
        "runbook monitor telemetry healthz rollback alert backup canary\n", encoding="utf-8")
    r = pickle_audit.audit_lifecycle(str(root))
    st = {s["id"]: s["status"] for s in r["stages"]}
    assert st["S1"] == "구현" and st["S2"] == "구현" and st["S5"] == "구현" \
        and st["S6"] == "구현" and st["S7"] == "구현"
    assert len(r["stages"]) == 7 and sum(r["summary"].values()) == 7
    assert r["code_tree"] is True
    # a docs-only tree: absent stages are undetermined, not [C]
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "a.md").write_text("requirements architecture release\n", encoding="utf-8")
    r2 = pickle_audit.audit_lifecycle(str(docs))
    s4 = next(s for s in r2["stages"] if s["id"] == "S4")
    assert s4["gap_cause"].startswith("판정 보류") if s4["status"] == "미관찰" else s4["gap_cause"] is None
    assert r2["code_tree"] is False
    assert len(r["gap_cause_tags"] if "gap_cause_tags" in r else pickle_audit.GAP_CAUSE_TAGS) == 4


def test_security_decision_coverage_mapping():
    """AC: BSA-AC-1338 — SD-01~06 map onto harness layers; a fully-lit harness covers them."""
    harness = pickle_audit.audit_harness("unused", preloaded=[
        ("a.py", "oauth jwt attestation request sign\nhttps tls sse\nkeystore sqlite encrypt\n"
                 "hpke enclave hkdf\nsandbox memory limit serial\nsigstore rekor sha256 lockfile\n"
                 "audit telemetry blocked_words confirm approval grant_days billing notice\n")])
    sd = pickle_audit.security_decision_coverage(harness)
    assert [d["id"] for d in sd["decisions"]] == ["SD-0%d" % i for i in range(1, 7)]
    hits = {d["id"]: d["coverage"] for d in sd["decisions"]}
    assert all(v in ("covered", "partial") for v in hits.values())   # every layer probe lit
    assert "uncovered" not in hits.values()


def test_v110_catalog_thirty_self_detection_excluded(tmp_path):
    """AC: BSA-AC-1339 — the v110 catalog carries 30 patterns (D13~D15 + A13~A15 planted and
    found); the audit's own module is excluded from evidence so auditing this repo cannot
    self-detect; a doc-only hit carries the honest note."""
    root = tmp_path / "v110"
    root.mkdir()
    (root / "compat.c").write_text(
        "byBuild new_proc compat_old MIGRATE_UNTIL retire date\n"
        "iframe sandbox allow-scripts referrerpolicy csp nonce\n"
        "pinned_ca_spki_sha256 ttl_s api_origin serial\n", encoding="utf-8")
    (root / "gauge.py").write_text(
        'energy_gauge estimate_pct "budget" gauge variant\n'
        "tools_used activity_kind activity_label\n"
        "removed_props protected_screen confirm_destructive secure_run\n", encoding="utf-8")
    r = pickle_audit.detect_patterns(str(root))
    assert r["count"] == 30
    by = {d["id"]: d["status"] for d in r["details"]}
    assert all(by[k] == "present" for k in ("D13", "D14", "D15", "A13", "A14", "A15"))
    # auditing our own repo: no evidence may point at the audit module itself
    import bts_sbom_app
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(bts_sbom_app.__file__))))
    r2 = pickle_audit.detect_patterns(repo_root)
    for d in r2["details"]:
        for g in d["evidence"]:
            assert not (g["file"] or "").endswith("pickle_audit.py"), \
                "self-detection: %s matched %s" % (d["id"], g["file"])
    # a docs-only tree: the pattern lights with doc evidence and the honest note rides along
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "pat.md").write_text("byBuild MIGRATE_UNTIL compat_old dual track\n", encoding="utf-8")
    r3 = pickle_audit.detect_patterns(str(docs))
    d13 = next(d for d in r3["details"] if d["id"] == "D13")
    assert d13["status"] == "present" and d13["doc_only"] == 2 and d13["note"]


# ── AC-1331: the CLI + MCP surfaces ───────────────────────────────────────────
def test_cli_patterns_and_audit_verbs(tmp_path):
    root = _plant(tmp_path / "proj")
    out = tmp_path / "patterns.json"
    assert sblo_cli.main(["patterns", "--root", root, "--out", str(out)]) == 0
    doc = json.load(open(out, encoding="utf-8"))
    assert doc["count"] == 30 and "D5" in doc["summary"]["present"]
    out2 = tmp_path / "harness.json"
    assert sblo_cli.main(["audit", "--root", root, "--out", str(out2)]) == 0
    doc2 = json.load(open(out2, encoding="utf-8"))
    assert doc2["harness"]["summary"]["구현"] == 3 and doc2["meta"]["root"].endswith("proj")


def test_mcp_sblo_patterns_and_harness(tmp_path):
    import json as _json
    from bts_sbom_app import evals, mcp_server
    root = _plant(tmp_path / "proj")
    s = mcp_server.Session(evals.repo_root(), str(tmp_path / "ev"))

    def call(name, args):
        res = mcp_server._tool_result(s, name, args, None, None)
        content = res.get("content") or []
        return _json.loads(content[0]["text"]) if content else res

    r = call("sblo_patterns", {"root": root})
    assert r["count"] == 30 and "D12" in r["summary"]["present"]
    h = call("sblo_harness", {"root": root})
    assert sum(h["summary"].values()) == 9 and h["summary"]["구현"] == 3
    # the fixture's signature/enclave plants fire exactly AD3 (the custody chain), nothing else
    ad = {d["id"]: d["status"] for d in h["agent_defenses"]["defenses"]}
    assert ad["AD3"] == "구현" and ad["AD1"] == "미관찰" and ad["AD5"] == "부분"
    # the round-4 vocabularies ride the same tool: boundaries, lifecycle, SD coverage
    assert [b["id"] for b in h["boundaries"]["boundaries"]] == ["IF-A", "IF-B", "IF-C", "IF-D", "IF-E"]
    assert len(h["lifecycle"]["stages"]) == 7 and h["lifecycle"]["code_tree"] is True
    assert [d["id"] for d in h["security_decisions"]["decisions"]] == \
        ["SD-0%d" % i for i in range(1, 7)]
    # a missing root is a named error, never {}
    try:
        call("sblo_patterns", {"root": str(tmp_path / "missing")})
        raise SystemExit("expected the missing-root error")
    except ValueError as exc:
        assert "not found" in str(exc)
    help_doc = call("sblo_get_tool_help", {})
    names = [t["name"] for t in help_doc["tools"]]
    assert "sblo_patterns" in names and "sblo_harness" in names
