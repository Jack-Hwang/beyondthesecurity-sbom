"""Round 29: the severity consistency check (advisory data-quality, clean-room on the
existing cvss bands) - scored findings' labels recomputed, mismatches named both sides,
unscored never judged, no edits.
AC: BSA-AC-1544.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.severity_consistency import _score_of, check_record, write_report


def _rec(vulns):
    return {"name": "demo", "vulns": vulns}


def V(sev, score):
    return {"id": "CVE-1", "severity": sev, "cvss": score}


def test_score_extraction_prefers_valid():
    assert _score_of(V("LOW", 3.7)) == 3.7
    assert _score_of({"cvss": "bad", "cvss_v3": 5.0}) == 5.0        # falls through junk
    assert _score_of({"cvss": 11.0}) is None                        # out of range never trusted
    assert _score_of({"cvss": {"base": 7.5}}) is None               # dict form unsupported


def test_matching_labels_counted():
    res = check_record(_rec([V("LOW", 3.7), V("HIGH", 7.5), V("CRITICAL", 9.8), V("MEDIUM", 5.0)]))
    assert res["counts"] == {"match": 4, "mismatch": 0, "unscored": 0}
    assert res["mismatches"] == []


def test_mismatch_named_both_sides():
    res = check_record(_rec([V("HIGH", 9.8)]))                       # NVD-style lagged label
    assert res["counts"]["mismatch"] == 1
    m = res["mismatches"][0]
    assert m["claimed"] == "HIGH" and m["band"] == "CRITICAL" and m["score"] == 9.8


def test_commercial_spellings_absorbed():
    res = check_record(_rec([{"id": "GHSA-1", "severity": "MODERATE", "cvss": 5.0}]))
    assert res["counts"]["match"] == 1                               # MODERATE == MEDIUM band


def test_unknown_spelling_still_compared():
    res = check_record(_rec([{"id": "CVE-9", "severity": "SEVERE", "cvss": 1.0}]))
    assert res["counts"]["mismatch"] == 1 and res["mismatches"][0]["claimed"] == "SEVERE"


def test_unscored_never_judged():
    res = check_record(_rec([{"id": "CVE-2", "severity": "CRITICAL"},        # no number
                             {"id": "CVE-3", "severity": "LOW", "cvss": None}]))
    assert res["counts"] == {"match": 0, "mismatch": 0, "unscored": 2}


def test_zero_score_is_none_band():
    res = check_record(_rec([{"id": "CVE-4", "severity": "NONE", "cvss": 0.0}]))
    assert res["counts"]["match"] == 1


def test_empty_record_zero_checked():
    res = check_record(_rec([]))
    assert res["checked"] == 0 and "불일치 없음" in _md(res)


def _md(res):
    from bts_sbom_app.severity_consistency import render_md
    return render_md(res)


def test_report_written(tmp_path):
    res = check_record(_rec([V("HIGH", 9.8)]))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "불일치" in md and "고치지 않" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["mismatch"] == 1


def test_cli_severity_consistency(tmp_path):
    from bts_sbom_app.cli import main
    p = tmp_path / "rec.json"
    p.write_text(json.dumps(_rec([V("HIGH", 9.8)])), encoding="utf-8")
    rc = main(["severity-consistency", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "severity_consistency.json")
