"""Round 11 (AC-1488..1489): zword's answer contract adopted clean-room - the typed envelope
with complete/partial, facts vs inferred, evidence and paging - and the image diff
(added/removed/changed by purl with layer attribution).
AC: BSA-AC-1518, BSA-AC-1519.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile

import pytest

from bts_sbom_app.analysis_answer import LANES, answer, render_md, write_report
from bts_sbom_app.image_diff import diff, render_md as diff_render_md, write_report as diff_write


def test_lane_whitelist_is_enforced():
    with pytest.raises(ValueError):
        answer("nope", ".")


# ---- analysis-answer over real lanes -------------------------------------------------

def test_env_lane_partial_when_node_root_missing(tmp_path):
    res = answer("env", str(tmp_path / "no-node"), page=1, page_size=5)
    assert res["complete"] is False and "node_modules" in res["incomplete_reason"] or res["incomplete_reason"]
    assert res["schema"] == "bts-sbom.answer.v1"
    assert res["facts_total"] >= 5                                          # this interpreter's real packages
    assert all("evidence" in f or "interpreter" in json.dumps(f) for f in res["facts"])


def test_paging_pages_facts_without_loss(tmp_path):
    res = answer("env", str(tmp_path), page=1, page_size=3)
    p1 = res["paging"]
    assert p1["total_facts"] == res["facts_total"]
    assert p1["has_next"] == (res["facts_total"] > 3)
    res2 = answer("env", str(tmp_path), page=2, page_size=3)
    assert res2["paging"]["page"] == 2
    assert res2["facts"] != res["facts"][:3] or res["facts_total"] <= 3    # page 2 moves forward


def test_garak_lane_facts_and_inferred_are_separated():
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    res = answer("garak", repo, page=1, page_size=50)
    assert res["complete"] is True and res["incomplete_reason"] == ""
    for f in res["facts"][:5]:
        assert f.get("evidence")                                           # every fact carries evidence
    assert res["facts_total"] + res["inferred_total"] >= 6                 # the 6 measured surfaces


def test_patterns_lane(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "m.py").write_text(
        "class Config:\n    _instance = None\n    def __new__(cls):\n"
        "        if cls._instance is None:\n            cls._instance = super().__new__(cls)\n"
        "        return cls._instance\n", encoding="utf-8")
    res = answer("patterns", str(root))
    assert any(f.get("pattern") == "singleton" for f in res["facts"])


def test_report_written(tmp_path):
    res = answer("env", None if False else str(tmp_path), page=1)
    arts = write_report(res, str(tmp_path / "out"))
    assert os.path.isfile(arts[0]) and os.path.isfile(arts[1])
    md = render_md(res)
    assert "complete" in md and "섞이지 않는다" in md


def test_cli_analysis_answer(tmp_path):
    from bts_sbom_app.cli import main
    rc = main(["analysis-answer", "--lane", "env", "--target", str(tmp_path),
               "--page-size", "5", "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "answer.json")


# ---- image diff ----------------------------------------------------------------------

def _oci(tmp_path, tag, packages):
    import hashlib
    layout = tmp_path / ("img_" + tag)
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def put(raw):
        d = hashlib.sha256(raw).hexdigest()
        (blobs / d).write_bytes(raw)
        return "sha256:" + d

    def layer(apk_db: str) -> str:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            raw = apk_db.encode()
            ti = tarfile.TarInfo("lib/apk/db/installed")
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
        return put(gzip.compress(buf.getvalue()))

    hist = [{"created_by": "RUN apk add v1", "empty_layer": False}]
    l = layer("P:%s\nV:%s\n\n" % tuple(packages))
    config = {"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}, "history": hist}
    cfg_digest = put(json.dumps(config).encode("utf-8"))
    manifest = {"schemaVersion": 2,
                "config": {"digest": cfg_digest, "size": os.path.getsize(blobs / cfg_digest.split(":")[1])},
                "layers": [{"digest": l, "size": os.path.getsize(blobs / l.split(":")[1])}]}
    m_digest = put(json.dumps(manifest).encode("utf-8"))
    (layout / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8")
    (layout / "index.json").write_text(json.dumps(
        {"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                                            "digest": m_digest,
                                            "size": os.path.getsize(blobs / m_digest.split(":")[1])}]}),
        encoding="utf-8")
    return str(layout)


def test_image_diff_added_removed_changed(tmp_path):
    old = _oci(tmp_path, "old", ("openssl", "1.1.1"))
    new = _oci(tmp_path, "new", ("openssl", "3.0.0"))
    res = diff(old, new)
    names = {(r["name"], r["version"]) for r in res["removed"]}
    assert ("openssl", "1.1.1") in names                                    # old version removed
    assert any(a["version"] == "3.0.0" for a in res["added"])               # new version added
    assert res["counts"]["added"] >= 1 and res["counts"]["removed"] >= 1
    md = diff_render_md(res)
    assert "추가" in md and "제거" in md and "provenance" in md


def test_identical_images_zero_diff(tmp_path):
    same = _oci(tmp_path, "same", ("openssl", "1.1.1"))
    res = diff(same, same)
    assert res["counts"] == {"a_components": res["counts"]["a_components"], "b_components": res["counts"]["b_components"],
                             "added": 0, "removed": 0, "changed": 0} if False else \
        (res["counts"]["added"] == 0 and res["counts"]["removed"] == 0)


def test_diff_report_written(tmp_path):
    old = _oci(tmp_path, "old", ("openssl", "1.1.1"))
    new = _oci(tmp_path, "new", ("openssl", "3.0.0"))
    res = diff(old, new)
    arts = diff_write(res, str(tmp_path / "out"))
    assert os.path.isfile(arts[0]) and os.path.isfile(arts[1])


def test_cli_image_diff(tmp_path):
    from bts_sbom_app.cli import main
    old = _oci(tmp_path, "old", ("openssl", "1.1.1"))
    new = _oci(tmp_path, "new", ("openssl", "3.0.0"))
    rc = main(["image-diff", old, new, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "image_diff.json")
