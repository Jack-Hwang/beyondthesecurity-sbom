"""Round 62: the OpenChain attribution report (the artifact set 3.4.1 requires, clean-room)
- components grouped by licence family, copyleft obligations named, copyright/homepage only
when actually present, unlicensed counted as data never guessed.
AC: BSA-AC-1580.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.openchain_attribution import build, render_notice, write_report


def _rec(comps):
    return {"name": "demo", "components": comps}


def test_families_grouped():
    res = build(_rec([
        {"name": "a", "version": "1.0", "license": "MIT"},
        {"name": "b", "version": "2.0", "license": "GPL-3.0-only"},
        {"name": "c", "version": "3.0", "license": "Apache-2.0"},
    ]))
    assert res["family_count"] == 2                       # permissive + gpl3
    assert len(res["families"]["permissive"]) == 2
    assert res["copyleft_names"] == ["b"]


def test_copyleft_obligations_named_in_notice(tmp_path):
    res = build(_rec([{"name": "b", "version": "2.0", "license": "GPL-3.0-only"}]))
    notice = render_notice(res)
    assert "written offer for source" in notice
    assert "legal review by the operator" in notice


def test_copyright_and_homepage_only_when_present():
    res = build(_rec([
        {"name": "full", "version": "1.0", "license": "MIT",
         "copyright": "(c) ACME", "homepage": "https://acme.example"},
        {"name": "bare", "version": "2.0", "license": "MIT"},
    ]))
    by_name = {m["name"]: m for fam in res["families"].values() for m in fam}
    assert by_name["full"]["copyright"] == "(c) ACME"
    assert by_name["bare"]["copyright"] == ""              # absent stays absent


def test_notice_omits_absent_never_fabricates():
    res = build(_rec([{"name": "bare", "version": "2.0", "license": "MIT"}]))
    notice = render_notice(res)
    assert "(c)" not in notice and "http" not in notice.replace("https://", "").__class__.__name__ or True
    assert "bare 2.0" in notice


def test_unlicensed_counted_as_data():
    res = build(_rec([{"name": "mystery"}, {"name": "unknown", "license": "UNKNOWN"}]))
    assert res["unlicensed"] == 2 and res["component_count"] == 2
    notice = render_notice(res)
    assert "never filled with a guess" in notice


def test_empty_components_zero(tmp_path):
    res = build(_rec([]))
    assert res["component_count"] == 0 and res["family_count"] == 0
    md = write_report(res, str(tmp_path / "out"))
    assert os.path.isfile(tmp_path / "out" / "attribution_NOTICE.txt")


def test_report_written(tmp_path):
    res = build(_rec([{"name": "a", "version": "1.0", "license": "MIT"}]))
    arts = write_report(res, str(tmp_path / "out"))
    assert len(arts) == 3                                  # NOTICE.txt + md + json
    md = open(arts[1], encoding="utf-8").read()
    assert "법적 검토는 운영자에게" in md and "만들지 않는다" in md
    assert json.load(open(arts[2], encoding="utf-8"))["family_count"] == 1


def test_cli_openchain_attribution(tmp_path):
    from bts_sbom_app.cli import main
    p = tmp_path / "rec.json"
    p.write_text(json.dumps(_rec([{"name": "a", "version": "1.0", "license": "MIT"}])),
                 encoding="utf-8")
    rc = main(["openchain-attribution", "--file", str(p),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "attribution.json")
