"""Round 24: cross-format SBOM consistency (record <-> CycloneDX <-> SPDX, clean-room) -
pairwise (name, version) component sets and vulnerability id sets, one-sided differences
named, missing artifacts unmeasured.
AC: BSA-AC-1539.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.format_consistency import (compare_artifacts, compare_pair,
                                             components_of, find_artifacts,
                                             vuln_ids_of, write_report)


def _record(comps, vuln_ids):
    return {"name": "demo", "components": [{"name": n, "version": v} for n, v in comps],
            "vulns": [{"id": i} for i in vuln_ids]}


def _cdx(comps, vuln_ids):
    return {"bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{"type": "library", "name": n, "version": v} for n, v in comps],
            "vulnerabilities": [{"id": i} for i in vuln_ids]}


def _spdx(comps, vuln_ids):
    return {"spdxVersion": "SPDX-2.3", "name": "demo",
            "packages": [{"name": n, "versionInfo": v, "spdxId": "SPDXRef-Package-" + n}
                         for n, v in comps],
            "vulnerabilities": [{"id": i} for i in vuln_ids]}


def test_components_of_three_shapes():
    assert ("lodash", "4.17.21") in components_of(_record([("lodash", "4.17.21")], []))
    assert ("lodash", "4.17.21") in components_of(_cdx([("lodash", "4.17.21")], []))
    assert ("lodash", "4.17.21") in components_of(_spdx([("lodash", "4.17.21")], []))


def test_spdx_root_package_excluded():
    doc = _spdx([("lodash", "4.17.21")], [])
    doc["packages"].insert(0, {"name": "demo", "versionInfo": "1.0.0", "spdxId": "SPDXRef-Root"})
    assert ("demo", "1.0.0") not in components_of(doc) and len(components_of(doc)) == 1


def test_vuln_ids_both_vocabularies():
    assert vuln_ids_of(_record([], ["CVE-1", "CVE-2"])) == {"CVE-1", "CVE-2"}
    assert vuln_ids_of({"vulnerabilities": [{"name": "GHSA-x"}]}) == {"GHSA-x"}


def test_consistent_pair_verdict():
    res = compare_pair("record", _record([("a", "1")], ["CVE-1"]), "cdx", _cdx([("a", "1")], ["CVE-1"]))
    assert res["consistent"] is True and res["components_only_record"] == []


def test_one_sided_differences_named():
    res = compare_pair("record", _record([("a", "1"), ("ghost", "2")], ["CVE-1", "CVE-2"]),
                       "cdx", _cdx([("a", "1"), ("phantom", "3")], ["CVE-1"]))
    assert res["consistent"] is False
    assert res["components_only_record"] == ["ghost@2"]
    assert res["components_only_cdx"] == ["phantom@3"]
    assert res["vulns_only_record"] == ["CVE-2"] and res["vulns_only_cdx"] == []


def test_artifacts_end_to_end(tmp_path):
    (tmp_path / "demo.json").write_text(json.dumps(_record([("a", "1")], ["CVE-1"])), encoding="utf-8")
    (tmp_path / "demo.cdx.json").write_text(json.dumps(_cdx([("a", "1")], ["CVE-1"])), encoding="utf-8")
    (tmp_path / "demo.spdx.json").write_text(json.dumps(_spdx([("a", "1")], ["CVE-1"])), encoding="utf-8")
    found = find_artifacts(str(tmp_path))
    assert found is not None
    res = compare_artifacts(*found)
    assert res["measured_pairs"] == 2 and res["consistent_pairs"] == 2
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "일치 [O]" in md and "직렬라이저가 다르다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["consistent_pairs"] == 2


def test_missing_spdx_unmeasured(tmp_path):
    (tmp_path / "demo.json").write_text(json.dumps(_record([("a", "1")], [])), encoding="utf-8")
    (tmp_path / "demo.cdx.json").write_text(json.dumps(_cdx([("a", "1")], [])), encoding="utf-8")
    res = compare_artifacts(str(tmp_path / "demo.json"), str(tmp_path / "demo.cdx.json"),
                            str(tmp_path / "demo.spdx.json"))
    spdx_pair = next(p for p in res["pairs"] if p["pair"] == "cdx vs spdx")
    assert spdx_pair["status"] == "unmeasured" and "demo.spdx.json" in spdx_pair["reason"]
    assert res["measured_pairs"] == 1
    md = write_report(res, str(tmp_path / "out"))[0]
    assert "측정 불가" in open(md, encoding="utf-8").read()


def test_broken_cdx_json_clean_error(tmp_path):
    (tmp_path / "demo.json").write_text("{}", encoding="utf-8")
    (tmp_path / "demo.cdx.json").write_text("{broken", encoding="utf-8")
    (tmp_path / "demo.spdx.json").write_text("{}", encoding="utf-8")
    res = compare_artifacts(str(tmp_path / "demo.json"), str(tmp_path / "demo.cdx.json"),
                            str(tmp_path / "demo.spdx.json"))
    assert res["measured_pairs"] == 0 and res["missing"]   # both pairs involve the broken cdx
    assert all(p.get("status") == "unmeasured" for p in res["pairs"])


def test_find_artifacts_none_for_empty_dir(tmp_path):
    assert find_artifacts(str(tmp_path)) is None
    assert find_artifacts(str(tmp_path / "nope")) is None


def test_cli_format_consistency(tmp_path):
    from bts_sbom_app.cli import main
    (tmp_path / "demo.json").write_text(json.dumps(_record([("a", "1")], ["CVE-1"])), encoding="utf-8")
    (tmp_path / "demo.cdx.json").write_text(json.dumps(_cdx([("a", "1")], ["CVE-1"])), encoding="utf-8")
    (tmp_path / "demo.spdx.json").write_text(json.dumps(_spdx([("a", "1")], ["CVE-1"])), encoding="utf-8")
    rc = main(["format-consistency", "--dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "format_consistency.json")
