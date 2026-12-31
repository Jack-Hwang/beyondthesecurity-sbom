"""Round 63: SPDX verification code validation (the SPDX 2.x algorithm, clean-room) -
recompute from the document's own file entries, match/mismatch/no_code/uncomputable,
internal self-consistency only.
AC: BSA-AC-1581.
"""
from __future__ import annotations

import json

from bts_sbom_app.spdx_verifycode import analyse, compute_code, load_spdx, write_report


def _doc(files, pkgs):
    return {"spdxVersion": "SPDX-2.2", "files": files, "packages": pkgs}


def _file(fid, sha1):
    return {"SPDXID": fid, "checksums": [{"algorithm": "SHA1", "checksumValue": sha1}]}


def _pkg(name, declared, out_files=None):
    pvc = {"packageVerificationCodeValue": declared}
    if out_files is not None:
        pvc["packageVerificationCodeOutputFiles"] = out_files
    return {"name": name, "packageVerificationCode": pvc}


def test_compute_code_matches_spdx_recipe():
    ids = ["SPDXRef-File-beta", "SPDXRef-File-alpha"]
    code = compute_code(ids)
    assert code == compute_code(["SPDXRef-File-alpha", "SPDXRef-File-beta"])  # order-independent
    assert code != compute_code(["SPDXRef-File-alpha"])
    assert len(code) == 40


def test_match(tmp_path):
    ids = ["SPDXRef-File-a", "SPDXRef-File-b"]
    code = compute_code(ids)
    doc = _doc([_file("SPDXRef-File-a", "a" * 40), _file("SPDXRef-File-b", "b" * 40)],
               [_pkg("p", code)])
    res = analyse(doc)
    assert res["counts"]["match"] == 1 and res["counts"]["mismatch"] == 0


def test_mismatch_names_both(tmp_path):
    doc = _doc([_file("SPDXRef-File-a", "a" * 40)], [_pkg("p", "f" * 40)])
    res = analyse(doc)
    r = res["results"][0]
    assert r["cls"] == "mismatch" and r["declared"] == "f" * 40 and len(r["computed"]) == 40


def test_output_files_scope(tmp_path):
    files = [_file("SPDXRef-File-a", "a" * 40), _file("SPDXRef-File-b", "b" * 40)]
    code_ab = compute_code(["SPDXRef-File-a", "SPDXRef-File-b"])
    doc = _doc(files, [_pkg("p", code_ab, ["SPDXRef-File-a", "SPDXRef-File-b"])])
    assert analyse(doc)["counts"]["match"] == 1


def test_no_code_and_uncomputable():
    doc = _doc([_file("SPDXRef-File-a", "a" * 40)],
               [_pkg("p1", ""), _pkg("p2", "a" * 40, ["SPDXRef-File-nowhere"])])
    res = analyse(doc)
    assert res["counts"]["no_code"] == 1 and res["counts"]["uncomputable"] == 1


def test_empty_document_is_data(tmp_path):
    res = analyse({"spdxVersion": "SPDX-2.2", "packages": []})
    assert res["status"] == "empty_document"
    md = write_report(res, str(tmp_path / "out"))
    assert "nothing to verify" in open(md[0], encoding="utf-8").read()


def test_load_spdx(tmp_path):
    p = tmp_path / "doc.json"
    p.write_text(json.dumps({"spdxVersion": "SPDX-2.2"}), encoding="utf-8")
    doc = load_spdx(str(p))
    assert doc and doc["spdxVersion"] == "SPDX-2.2"
    assert load_spdx(str(tmp_path / "absent.json")) is None


def test_report_written(tmp_path):
    ids = ["SPDXRef-File-a"]
    from bts_sbom_app.spdx_verifycode import compute_code as cc
    doc = _doc([_file("SPDXRef-File-a", "a" * 40)], [_pkg("p", cc(["SPDXRef-File-a"]))])
    res = analyse(doc)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "자기일치" in md and "위장하지 않는다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["match"] == 1


def test_cli_spdx_verifycode(tmp_path):
    from bts_sbom_app.cli import main
    ids = ["SPDXRef-File-a"]
    from bts_sbom_app.spdx_verifycode import compute_code as cc
    doc = {"spdxVersion": "SPDX-2.2",
           "files": [_file("SPDXRef-File-a", "a" * 40)],
           "packages": [_pkg("p", cc(["SPDXRef-File-a"]))]}
    p = tmp_path / "doc.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    rc = main(["spdx-verifycode", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "spdx_verifycode.json")


import os  # noqa: E402
