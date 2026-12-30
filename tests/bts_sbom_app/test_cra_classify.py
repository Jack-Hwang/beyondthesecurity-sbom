"""Round 57: CRA product classification (the portal's classification finder, clean-room over
Regulation (EU) 2024/2847 Annex III Class I/II and Annex IV) - critical wins, catalogue hits
cited, conformity path per class, basic default, manufacturer's declaration disclaimer.
AC: BSA-AC-1572.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.cra_classify import classify, write_report


def test_firewall_is_critical_class_ii():
    res = classify({"name": "edge-firewall", "keywords": "firewall"})
    assert res["verdict"] == "critical"
    assert any("firewalls" in h["category"] for h in res["matched"])
    assert "Art. 32(4)" in res["conformity_path"]


def test_router_is_important_per_catalogue():
    """The fetched portal groups routers under Class I - the catalogue follows that source."""
    res = classify({"name": "edge-router", "keywords": "router, networking"})
    assert res["verdict"] == "important"
    assert any("routers" in h["category"] for h in res["matched"])
    assert "notified body" in res["conformity_path"]


def test_password_manager_is_important_class_i():
    res = classify({"name": "pw-safe", "keywords": "password manager"})
    assert res["verdict"] == "important"
    assert any("password managers" in h["category"] for h in res["matched"])
    assert "notified body" in res["conformity_path"]


def test_critical_wins_over_important():
    res = classify({"name": "vpn-firewall-appliance", "keywords": "vpn, firewall"})
    assert res["verdict"] == "critical"                    # firewall (Class II) beats VPN (Class I)
    assert any(h["pattern"] == "firewall" for h in res["matched"])


def test_plain_app_is_basic_default():
    res = classify({"name": "todo-list", "keywords": "task management app"})
    assert res["verdict"] == "basic" and res["matched"] == []
    assert "Module A" in res["conformity_path"]


def test_case_insensitive_matching():
    res = classify({"name": "VPN Gateway"})
    assert res["verdict"] == "important"                   # case-insensitive vpn hit (Class I)


def test_every_verdict_carries_disclaimer():
    for profile in ({"name": "router"}, {"name": "browser"}, {"name": "todo"}):
        res = classify(profile)
        assert "법적 분류가 아니다" in res["note"] and "제조자의 선언" in res["note"]


def test_report_written(tmp_path):
    res = classify({"name": "firewall", "keywords": "firewall"})
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "CRITICAL" in md and "법적 분류가 아니다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["verdict"] == "critical"


def test_cli_cra_classify(tmp_path):
    from bts_sbom_app.cli import main
    rc = main(["cra-classify", "--name", "edge-router", "--keywords", "router, vpn",
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "cra_classification.json")
