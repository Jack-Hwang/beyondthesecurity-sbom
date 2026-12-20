"""The PICKLE-derived audit subsystem (the F:/REA projects/PICKLE REA port, 2026-12-19).

A hand-planted fixture proves the 24-pattern detectors and the H0~H8 harness rubric both
directions: planted signatures are found (with file:line evidence), unplanted ones are absent,
and a control tree with nothing special reports all-absent / all-미관찰 (no false positives).
The three PICKLE-derived rules carry SBLO_Violation markers for the uvalid harness.
AC: BSA-AC-1329 (the 24-pattern catalog + signature detectors),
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


# ── AC-1329: the 24-pattern catalog + detectors ───────────────────────────────
def test_patterns_find_planted_and_miss_unplanted(tmp_path):
    root = _plant(tmp_path / "proj")
    r = pickle_audit.detect_patterns(root)
    assert r["count"] == 24                                   # the full catalog, MECE D1~D12 + A1~A12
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


# ── AC-1331: the CLI + MCP surfaces ───────────────────────────────────────────
def test_cli_patterns_and_audit_verbs(tmp_path):
    root = _plant(tmp_path / "proj")
    out = tmp_path / "patterns.json"
    assert sblo_cli.main(["patterns", "--root", root, "--out", str(out)]) == 0
    doc = json.load(open(out, encoding="utf-8"))
    assert doc["count"] == 24 and "D5" in doc["summary"]["present"]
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
    assert r["count"] == 24 and "D12" in r["summary"]["present"]
    h = call("sblo_harness", {"root": root})
    assert sum(h["summary"].values()) == 9 and h["summary"]["구현"] == 3
    # the fixture's signature/enclave plants fire exactly AD3 (the custody chain), nothing else
    ad = {d["id"]: d["status"] for d in h["agent_defenses"]["defenses"]}
    assert ad["AD3"] == "구현" and ad["AD1"] == "미관찰" and ad["AD5"] == "부분"
    # a missing root is a named error, never {}
    try:
        call("sblo_patterns", {"root": str(tmp_path / "missing")})
        raise SystemExit("expected the missing-root error")
    except ValueError as exc:
        assert "not found" in str(exc)
    help_doc = call("sblo_get_tool_help", {})
    names = [t["name"] for t in help_doc["tools"]]
    assert "sblo_patterns" in names and "sblo_harness" in names
