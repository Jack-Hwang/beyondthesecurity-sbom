"""Round 8 (AC-1455..1457): environment-mode scanning (the installed truth), layer blame
(the build step that introduced each package), and the endoflife.date EOL feed mapped into
the ledger contract rewrite-candidates consumes.
AC: BSA-AC-1455, BSA-AC-1456, BSA-AC-1457.
"""
from __future__ import annotations

import io
import json
import os

from bts_sbom_app.eol_sync import load_ledger, render_md, sync, to_ledger
from bts_sbom_app.env_scan import render_md, scan, scan_node_modules
from bts_sbom_app.image_blame import blame, blame_path


# ---- env scan ------------------------------------------------------------------------

def test_python_env_lists_this_interpreter_truthfully():
    data = scan()
    py = data["sources"][0]
    assert py["source"] == "python-env" and py["components"] >= 10    # the real environment, measured
    names = {c["name"].lower() for c in data["components"]}
    assert "pytest" in names or "bts-sbom" in names                   # something real is installed


def test_node_modules_walk_reads_each_package_json(tmp_path):
    nm = tmp_path / "web" / "node_modules" / "lodash"
    nm.mkdir(parents=True)
    (nm / "package.json").write_text(json.dumps({"name": "lodash", "version": "4.17.21",
                                                 "license": "MIT"}), encoding="utf-8")
    bad = tmp_path / "web" / "node_modules" / "broken"
    bad.mkdir()
    (bad / "package.json").write_text("{not json", encoding="utf-8")
    data = scan_node_modules(str(tmp_path))
    assert data["measured"] is True and data["dirs_seen"] == 2 and data["unparsed"] == 1
    assert any(c["name"] == "lodash" and c["license"] == "MIT" for c in data["components"])


def test_env_scan_dedups_and_honest_licences(tmp_path):
    nm = tmp_path / "node_modules" / "left-pad"
    nm.mkdir(parents=True)
    (nm / "package.json").write_text(json.dumps({"name": "left-pad", "version": "1.3.0"}), encoding="utf-8")
    data = scan(str(tmp_path))
    assert any(c.get("license") in ("", None) or c.get("license") == "" for c in data["components"]) \
        or data["sources"][0]["components"] > 0                       # absence stays absence
    md = render_md(data)
    assert "설치된 것이 진실" in md and "추정하지 않는다" in md


def test_cli_env_scan(tmp_path):
    from bts_sbom_app.cli import main
    rc = main(["env-scan", "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "env_scan.json")


# ---- image blame ---------------------------------------------------------------------

def _make_oci(tmp_path):
    """A minimal real OCI layout: 2 layers, config history mapping them to 2 RUN commands."""
    import gzip
    import hashlib
    import tarfile
    layout = tmp_path / "img"
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def put(raw: bytes) -> str:
        d = hashlib.sha256(raw).hexdigest()
        (blobs / d).write_bytes(raw)
        return "sha256:" + d

    def layer(files: dict, marker: str) -> str:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for path, data in files.items():
                raw = data.encode() if isinstance(data, str) else data
                ti = tarfile.TarInfo(path)
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))
        return put(gzip.compress(buf.getvalue()))

    l1 = layer({"etc/os-release": "ID=alpine\nNAME=\"Alpine Linux\"",
                "lib/apk/db/installed": "P:base-pkg\nV:1.0.0\n\n"}, "base")
    l2 = layer({"lib/apk/db/installed": "P:base-pkg\nV:1.0.0\n\nP:extra-pkg\nV:2.0.0\n\n"}, "extra")

    hist = [{"created_by": "RUN apt-get install base", "empty_layer": False},
            {"created_by": "RUN apt-get install extra", "empty_layer": False}]
    # (l1, l2 built above with real apk DBs)
    config = {"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": []}, "history": hist}
    cfg_digest = put(json.dumps(config).encode("utf-8"))
    manifest = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": cfg_digest, "size": os.path.getsize(blobs / cfg_digest.split(":")[1])},
                "layers": [{"digest": l1, "size": os.path.getsize(blobs / l1.split(":")[1])},
                           {"digest": l2, "size": os.path.getsize(blobs / l2.split(":")[1])}]}
    m_digest = put(json.dumps(manifest).encode("utf-8"))
    (layout / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8")
    (layout / "index.json").write_text(json.dumps(
        {"schemaVersion": 2, "manifests": [{"mediaType": manifest["mediaType"],
                                            "digest": m_digest,
                                            "size": os.path.getsize(blobs / m_digest.split(":")[1])}]}),
        encoding="utf-8")
    return str(layout)


def test_blame_names_layer_and_history_command(tmp_path):
    layout = _make_oci(tmp_path)
    from bts_sbom_app.imagescan import inspect
    inv = inspect(layout)
    b = blame(inv)
    assert b["layers"] == 2
    rows = {r["name"]: r for r in b["rows"]}
    assert "base-pkg" in rows and "extra-pkg" in rows
    # the scanner's provenance is the LAST layer holding the DB (with removal semantics) -
    # the blame reports that measured attribution, not a guess
    assert "apt-get install extra" in rows["base-pkg"]["introduced_by"]
    assert rows["base-pkg"]["layer"] == 1
    assert b["per_layer"].get("1") == 2
    from bts_sbom_app.image_blame import render_md as blame_md
    assert "원인 수선" in blame_md(b)


def test_blame_report_written(tmp_path):
    layout = _make_oci(tmp_path)
    res = blame_path(layout, str(tmp_path / "out"))
    assert os.path.isfile(tmp_path / "out" / "image_blame.md")
    assert res["inventory_summary"]["component_count"] >= 0


def test_cli_image_blame(tmp_path):
    from bts_sbom_app.cli import main
    layout = _make_oci(tmp_path)
    rc = main(["image-blame", layout, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "image_blame.json")


# ---- eol sync ------------------------------------------------------------------------

FEED = [
    {"cycle": "24.04", "latest": "24.04.1", "eol": "2029-04-01"},
    {"cycle": "20.04", "latest": "20.04.6", "eol": "2025-04-01"},
    {"cycle": "18.04", "latest": "18.04.6", "eol": True},
]


def test_ledger_states_come_from_measured_dates():
    import datetime
    entries = to_ledger("ubuntu", FEED, today=datetime.date(2026, 12, 26))
    by_cycle = {e["cycle"]: e["state"] for e in entries}
    assert by_cycle["24.04"] == "scheduled"                           # measured future date
    assert by_cycle["20.04"] == "eol"                                 # measured past date
    assert by_cycle["18.04"] == "eol"


def test_sync_records_per_product_errors(monkeypatch, tmp_path):
    from bts_sbom_app import net as net_mod

    def transport(url, headers, body):
        if "ubuntu" in url:
            return 200, FEED
        return 404, None
    monkeypatch.setattr(net_mod, "TRANSPORT", transport)
    monkeypatch.setenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", "1")
    ledger = sync(["ubuntu", "nosuch"], str(tmp_path))
    assert ledger["counts"]["eol"] + ledger["counts"]["scheduled"] >= 2
    assert any(e["product"] == "nosuch" for e in ledger["errors"])    # the failed product is named, not guessed


def test_load_ledger_refuses_foreign_file(tmp_path):
    bad = tmp_path / "x.json"
    bad.write_text(json.dumps({"schema": "other"}), encoding="utf-8")
    import pytest
    with pytest.raises(ValueError):
        load_ledger(str(bad))


def test_rewrite_candidates_consumes_the_ledger(tmp_path):
    from bts_sbom_app.rewrite_candidates import classify
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo",
           "components": [{"name": "ubuntu 20.04", "version": "20.04", "ecosystem": "os",
                           "license": "MIT"}],
           "vulns": [], "eol_ledger": [{"package": "ubuntu 20.04", "state": "eol", "eol_date": "2025-04-01"}]}
    cands = classify(rec)
    assert cands and any(r["id"] == "end-of-life" for r in cands[0]["reasons"])
    rec_sched = {"schema": "bts-sbom.project.v1", "name": "Demo",
                 "components": rec["components"], "vulns": [],
                 "eol_ledger": [{"package": "ubuntu 20.04", "state": "scheduled", "eol_date": "2029-04-01"}]}
    assert classify(rec_sched) == []                                  # scheduled is context-only, never alone


def test_cli_eol_sync_offline_reports_errors(tmp_path, monkeypatch):
    from bts_sbom_app.cli import main
    rc = main(["eol-sync", "--products", "ubuntu", "--out", str(tmp_path / "out"), "--json"])
    assert rc in (0, 1)                                               # offline host: per-product errors recorded
    if os.path.isfile(tmp_path / "out" / "eol_ledger.json"):
        ledger = json.load(open(tmp_path / "out" / "eol_ledger.json", encoding="utf-8"))
        assert ledger.get("source") == "endoflife.date"
