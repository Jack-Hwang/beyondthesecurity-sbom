"""Round 46: SARIF ingestion (the external-producer widening, clean-room) - foreign SARIF
2.1.0 normalised and matched against a record by file path, levels kept as-is, report-only.
AC: BSA-AC-1561.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.sarif_import import ingest, load_sarif, normalise, write_report


def _sarif():
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": [
        {"ruleId": "python.flask.debug", "level": "warning",
         "message": {"text": "debug mode enabled"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py", "uriBaseId": "%SRCROOT%"},
                                             "region": {"startLine": 42}}}]},
        {"ruleId": "python.sql.inject", "level": "error",
         "message": {"text": "raw sql"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "routes/data.py"},
                                             "region": {"startLine": 7}}}]}]}]}


def _rec():
    return {"name": "demo", "components": [
        {"name": "app-src", "files": ["app.py"]},
        {"name": "nodegoat", "files": ["routes/data.py"]}],
        "vulns": [{"id": "CVE-1", "files": ["app.py"]}]}


def test_normalise_extracts_rows():
    rows = normalise(_sarif())
    assert len(rows) == 2
    assert rows[0]["ruleId"] == "python.flask.debug" and rows[0]["tool"] == "semgrep"
    assert rows[0]["file"] == "app.py" and rows[0]["line"] == 42


def test_version_refused(tmp_path):
    (tmp_path / "old.json").write_text(json.dumps({"version": "2.0.0", "runs": []}), encoding="utf-8")
    assert load_sarif(str(tmp_path / "old.json")) is None
    res = ingest(str(tmp_path / "old.json"))
    assert res["status"] == "refused" and "2.1.0" in res["reason"]
    assert ingest(str(tmp_path / "absent.json"))["status"] == "refused"


def test_match_classes_against_record(tmp_path):
    p = tmp_path / "log.sarif"
    p.write_text(json.dumps(_sarif()), encoding="utf-8")
    r = tmp_path / "rec.json"
    r.write_text(json.dumps(_rec()), encoding="utf-8")
    res = ingest(str(p), record_path=str(r))
    assert res["counts"] == {"own_match": 1, "component_match": 1, "unmatched": 0}
    rows = {row["ruleId"]: row for row in res["rows"]}
    assert rows["python.flask.debug"]["cls"] == "own_match"
    assert rows["python.sql.inject"]["cls"] == "component_match"
    assert rows["python.sql.inject"]["context"] == "nodegoat"


def test_unmatched_new_signals(tmp_path):
    p = tmp_path / "log.sarif"
    p.write_text(json.dumps(_sarif()), encoding="utf-8")
    res = ingest(str(p))
    assert res["counts"]["unmatched"] == 2 and res["record"] is None


def test_no_mutation(tmp_path):
    p = tmp_path / "log.sarif"
    p.write_text(json.dumps(_sarif()), encoding="utf-8")
    r = tmp_path / "rec.json"
    r.write_text(json.dumps(_rec()), encoding="utf-8")
    before = r.read_text(encoding="utf-8")
    ingest(str(p), record_path=str(r))
    assert r.read_text(encoding="utf-8") == before


def test_empty_run_is_data(tmp_path):
    p = tmp_path / "log.sarif"
    p.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]}),
                 encoding="utf-8")
    res = ingest(str(p))
    assert res["result_count"] == 0
    md = write_report(res, str(tmp_path / "out"))
    assert "빈 실행도 데이터다" in open(md[0], encoding="utf-8").read()


def test_report_written(tmp_path):
    p = tmp_path / "log.sarif"
    p.write_text(json.dumps(_sarif()), encoding="utf-8")
    res = ingest(str(p))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "환산하지 않고" in md and "semgrep" in md
    assert json.load(open(arts[1], encoding="utf-8"))["result_count"] == 2


def test_cli_sarif_import(tmp_path):
    from bts_sbom_app.cli import main
    p = tmp_path / "log.sarif"
    p.write_text(json.dumps(_sarif()), encoding="utf-8")
    rc = main(["sarif-import", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "sarif_import.json")
