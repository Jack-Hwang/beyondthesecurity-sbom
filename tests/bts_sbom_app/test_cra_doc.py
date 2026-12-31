"""Round 61: the EU Declaration of Conformity draft (Annex V, CRA series finale, clean-room) -
required-field validation with missing fields named, fixed sole-responsibility and declaration
statements, notified-body logic per class, draft-not-signed framing.
AC: BSA-AC-1579.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.cra_doc import draft, write_report


def _ctx(**over):
    ctx = {"product_name": "edge-gw", "product_type": "network appliance",
           "product_identifier": "GW-2026-001", "manufacturer_name": "ACME",
           "manufacturer_address": "1 Main St, Seoul", "standards": ["EN 18031-1"],
           "place": "Seoul", "date": "2026-12-31", "signer": "BJ Hwang",
           "class": "basic", "notified_body": {}}
    ctx.update(over)
    return ctx


def test_complete_draft():
    res = draft(_ctx())
    assert res["status"] == "complete" and res["missing_fields"] == []
    assert res["sole_responsibility"].startswith("This declaration")
    assert res["declaration"].startswith("The object of the declaration")


def test_missing_fields_named_not_padded():
    res = draft(_ctx(product_name="", manufacturer_address="", date=""))
    assert res["status"] == "incomplete"
    assert set(res["missing_fields"]) == {"product_name", "manufacturer_address", "date"}


def test_critical_requires_nb_number():
    res = draft(_ctx(**{"class": "critical", "notified_body": {"name": "TUV"}}))
    assert res["status"] == "incomplete"
    assert any("notified body number" in p for p in res["problems"])
    assert "Art. 32(4)" in res["nb_path"]


def test_important_nb_path_duality():
    res = draft(_ctx(**{"class": "important"}))
    assert "harmonised standards" in res["nb_path"] and "notified body" in res["nb_path"]


def test_basic_says_no_nb():
    res = draft(_ctx())
    assert "no notified body" in res["nb_path"]


def test_nb_number_ce_mark_note():
    res = draft(_ctx(**{"class": "important", "notified_body": {"number": "0123", "name": "TUV"}}))
    assert res["nb_number"] == "0123"


def test_draft_not_signed_framing(tmp_path):
    res = draft(_ctx())
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "서명은 인간의 행위다" in md and "법률 자문이 아니며" in md
    assert json.load(open(arts[1], encoding="utf-8"))["status"] == "complete"


def test_cli_cra_doc(tmp_path):
    from bts_sbom_app.cli import main
    p = tmp_path / "ctx.json"
    p.write_text(json.dumps(_ctx()), encoding="utf-8")
    rc = main(["cra-doc", "--context", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "cra_doc.json")
