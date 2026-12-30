"""Round 41: the version hygiene check (placeholder-version detection, clean-room) -
value-shape lens over the shared reader, patterns named per finding, review-queue framing.
AC: BSA-AC-1556.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.version_hygiene import classify_version, measure, measure_file, write_report


def C(n, v):
    return {"name": n, "version": v}


def test_classify_patterns():
    assert classify_version("1.2.3") is None
    assert classify_version("2.0.0-SNAPSHOT") == "snapshot"
    assert classify_version("1.0.BUILD-SNAPSHOT") == "snapshot"
    assert classify_version("latest") == "latest"
    assert classify_version("*") == "star"
    assert classify_version("0.0.0") == "zero"
    assert classify_version("0.0") == "zero"
    assert classify_version("1.0.0.dev5") == "dev_suffix"
    assert classify_version("0.9.0") is None                # a real 0.x release is concrete


def test_measure_counts_and_names(tmp_path=None):
    doc = {"bomFormat": "CycloneDX", "components": [
        C("good", "1.2.3"), C("snap", "2.0.0-SNAPSHOT"), C("zero", "0.0.0"),
        C("empty", ""), C("none_ver", None)]}
    res = measure(doc)
    assert res["counts"] == {"empty": 2, "placeholder": 2, "concrete": 1}
    pats = {f["component"]: f["pattern"] for f in res["findings"]}
    assert pats == {"snap": "snapshot", "zero": "zero", "empty": "empty", "none_ver": "empty"}


def test_empty_components_zero(tmp_path):
    res = measure({"bomFormat": "CycloneDX", "components": []})
    assert res["component_count"] == 0 and sum(res["counts"].values()) == 0
    md = write_report(res, str(tmp_path / "out"))
    assert "플레이스홀더 없음" in open(md[0], encoding="utf-8").read()


def test_concrete_only_clean(tmp_path):
    res = measure({"bomFormat": "CycloneDX", "components": [C("a", "1.0"), C("b", "2.3.1")]})
    assert res["counts"]["placeholder"] == 0 and res["counts"]["empty"] == 0
    assert res["findings"] == []


def test_file_unreadable(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{broken", encoding="utf-8")
    res = measure_file(str(p))
    assert res["status"] == "access_failure"
    md = write_report(res, str(tmp_path / "out"))
    assert "측정 불가" in open(md[0], encoding="utf-8").read()


def test_report_written(tmp_path):
    p = tmp_path / "doc.cdx.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        C("a", "1.0"), C("b", "latest")]}), encoding="utf-8")
    res = measure_file(str(p))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "검토 대기열" in md and "latest" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["placeholder"] == 1


def test_cli_version_hygiene(tmp_path):
    from bts_sbom_app.cli import main
    p = tmp_path / "doc.cdx.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [C("a", "1.0")]}), encoding="utf-8")
    rc = main(["version-hygiene", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "version_hygiene.json")
