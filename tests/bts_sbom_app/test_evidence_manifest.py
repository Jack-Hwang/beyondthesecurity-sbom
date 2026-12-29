"""Round 30: the evidence folder integrity manifest (in-toto-style evidence manifests and
the drift-gate pattern, clean-room) - role inventory, sha256 digests, required-role
missing naming, 3-class baseline drift.
AC: BSA-AC-1545.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.evidence_manifest import compare, inventory, manifest, write_report


def _project(tmp_path, files):
    d = tmp_path / "proj"
    d.mkdir(parents=True)
    for fn, content in files.items():
        (d / fn).write_text(content, encoding="utf-8")
    return str(d)


def test_inventory_roles_and_digests(tmp_path):
    d = _project(tmp_path, {"proj.json": '{"name":"proj"}',
                            "proj.cdx.json": '{"bomFormat":"CycloneDX"}',
                            "proj.spdx.json": '{"spdxVersion":"SPDX-2.3"}',
                            "proj.vex.json": '{"@context":"openvex"}',
                            "proj.prev.json": '{"name":"proj-old"}',
                            "notes.txt": "skipped"})
    res = inventory(d)
    assert res["artifact_count"] == 5 and res["other_count"] == 0
    assert res["roles"] == {"record": 1, "cdx": 1, "spdx": 1, "vex": 1, "prev": 1}
    assert res["missing_required"] == []
    rec = next(f for f in res["files"] if f["role"] == "record")
    assert len(rec["sha256"]) == 64 and rec["size"] == 15


def test_missing_record_named(tmp_path):
    d = _project(tmp_path, {"proj.cdx.json": "{}"})
    res = inventory(d)
    assert res["missing_required"] == ["record"]
    md = write_report(manifest(d), str(tmp_path / "out"))
    assert "필수 역할 누락: record" in open(md[0], encoding="utf-8").read()


def test_missing_folder_and_empty(tmp_path):
    assert inventory(str(tmp_path / "nope"))["status"] == "not_present"
    empty = tmp_path / "void"
    empty.mkdir()
    res = manifest(str(empty))
    assert res["status"] == "empty"


def test_compare_three_classes(tmp_path):
    old = inventory(_project(tmp_path / "a", {"p.json": '{"v":1}', "gone.spdx.json": "{}"}))
    new = inventory(_project(tmp_path / "b", {"p.json": '{"v":2}', "fresh.vex.json": "{}"}))
    d = compare(old, new)
    assert d["changed_count"] == 1 and d["changed"][0]["file"] == "p.json"
    assert d["new"] == ["fresh.vex.json"] and d["missing"] == ["gone.spdx.json"]
    assert d["drift"] is True


def test_no_drift_identical(tmp_path):
    d = _project(tmp_path / "same", {"p.json": '{"v":1}'})
    d2 = compare(inventory(d), inventory(d))
    assert d2["drift"] is False and d2["changed_count"] == 0


def test_manifest_baseline_cycle(tmp_path):
    d = _project(tmp_path, {"p.json": '{"v":1}'})
    first = manifest(d)
    assert first["drift"] is None and "비교 원본" in first["note"] and "서명이 아니다" in first["note"]
    arts = write_report(first, str(tmp_path / "out"))
    with open(os.path.join(d, "p.json"), "w", encoding="utf-8") as fh:
        fh.write('{"v":2}')                                      # tamper: same file, new content
    second = manifest(d, baseline_path=arts[1])
    assert second["drift"]["changed_count"] == 1
    assert second["drift"]["changed"][0]["old_sha256"] == first["files"][0]["sha256"]
    assert "서명이 아니다" in second["note"]                      # attest is the signing verb, not this
    write_report(second, str(tmp_path / "out2"))
    md = open(os.path.join(tmp_path / "out2", "evidence_manifest.md"), encoding="utf-8").read()
    assert "changed 1" in md


def test_baseline_unreadable_named(tmp_path):
    d = _project(tmp_path, {"p.json": "{}"})
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    res = manifest(d, baseline_path=str(bad))
    assert "baseline unreadable" in res["drift"]["error"]


def test_cli_evidence_manifest(tmp_path):
    from bts_sbom_app.cli import main
    d = _project(tmp_path, {"proj.json": '{"name":"proj"}'})
    rc = main(["evidence-manifest", "--dir", d, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "evidence_manifest.json")
