"""Round 36: the SBOM document substance check (hollow-SBOM detection, document-level lens,
clean-room) - coverage shares across both vocabularies, single-component flag, stated
heuristic verdicts as data not gate.
AC: BSA-AC-1551.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.sbom_substance import measure, measure_file, write_report


def _cdx(components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components}


def _rich(n):
    return [{"name": "pkg%d" % i, "version": "1.%d.0" % i,
             "purl": "pkg:npm/pkg%d@1.%d.0" % (i, i),
             "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
             "licenses": [{"license": {"id": "MIT"}}]} for i in range(n)]


def test_substantial_document():
    res = measure(_cdx(_rich(6)))
    assert res["verdict"] == "substantial" and res["component_count"] == 6
    assert res["coverage"]["version"] == 100.0 and res["coverage"]["hash"] == 100.0


def test_hollow_single_component():
    res = measure(_cdx([{"name": "self"}]))
    assert res["verdict"] == "hollow" and res["single_component"] is True
    assert res["coverage"]["version"] == 0.0


def test_hollow_low_version_coverage():
    comps = _rich(6)[:1] + [{"name": "x%d" % i} for i in range(5)]   # 1 of 6 versioned
    res = measure(_cdx(comps))
    assert res["verdict"] == "hollow"                                # 16.7% < 50%
    assert res["single_component"] is False


def test_partial_middle_ground():
    comps = _rich(6)[:3] + [{"name": "x%d" % i} for i in range(3)]   # 3 of 6 versioned = 50%
    res = measure(_cdx(comps))
    assert res["verdict"] == "partial"


def test_spdx_vocabulary_measured():
    doc = {"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "p%d" % i, "versionInfo": "2.%d" % i,
         "licenseConcluded": "MIT",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": "pkg:pypi/p%d@2.%d" % (i, i)}],
         "checksums": [{"algorithm": "SHA256", "checksumValue": "b" * 64}]} for i in range(5)]}
    res = measure(doc)
    assert res["component_count"] == 5
    assert res["coverage"]["version"] == 100.0 and res["coverage"]["licence"] == 100.0
    assert res["coverage"]["purl"] == 100.0                       # externalRefs purl counted
    assert res["verdict"] == "substantial"


def test_empty_components_is_hollow_zero():
    res = measure(_cdx([]))
    assert res["verdict"] == "hollow" and res["component_count"] == 0
    assert all(v == 0.0 for v in res["coverage"].values())          # 0 counts are data, not padded


def test_file_unreadable_clean_error(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{broken", encoding="utf-8")
    res = measure_file(str(p))
    assert res["status"] == "access_failure" and "unreadable" in res["reason"]
    md = write_report(res, str(tmp_path / "out"))
    assert "측정 불가" in open(md[0], encoding="utf-8").read()


def test_report_written(tmp_path):
    res = measure_file(_write(tmp_path, _cdx(_rich(6))))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "substantial" in md and "휴리스틱" in md and "공급자를 판단하지 않는다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["verdict"] == "substantial"


def _write(tmp_path, doc):
    p = tmp_path / "doc.cdx.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return str(p)


def test_cli_sbom_substance(tmp_path):
    from bts_sbom_app.cli import main
    p = _write(tmp_path, _cdx(_rich(6)))
    rc = main(["sbom-substance", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "sbom_substance.json")
