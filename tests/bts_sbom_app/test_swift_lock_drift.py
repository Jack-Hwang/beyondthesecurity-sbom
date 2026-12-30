"""Round 55: SPM manifest vs lockfile drift (the Swift extension, clean-room) - Package.swift
declaration regex vs Package.resolved pins paired by derived identity, the lock-drift family
classes, branch/revision requirements as unknown_req.
AC: BSA-AC-1570.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.swift_lock_drift import (_identity, analyse, parse_package_swift,
                                           parse_resolved, write_report)

SWIFT = """// swift-tools-version:5.9
import PackageDescription

let package = Package(
    dependencies: [
        .package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0"),
        .package(url: "https://github.com/vapor/vapor", from: "4.0.0"),
        .package(url: "https://github.com/swift-server/async-http-client", exact: "1.15.0"),
        .package(url: "https://example.com/local-tool", branch: "main"),
    ]
)"""

RESOLVED = {
    "pins": [
        {"identity": "swift-argument-parser", "kind": "remoteSourceControl",
         "location": "https://github.com/apple/swift-argument-parser",
         "state": {"version": "1.4.0"}},
        {"identity": "vapor", "kind": "remoteSourceControl",
         "location": "https://github.com/vapor/vapor",
         "state": {"version": "4.89.0"}},
        {"identity": "async-http-client", "kind": "remoteSourceControl",
         "location": "https://github.com/swift-server/async-http-client",
         "state": {"revision": "abc123def", "version": "1.14.0"}},
        {"identity": "stray-package", "location": "https://example.com/stray",
         "state": {"version": "2.0.0"}},
    ]
}


def _project(tmp_path, swift=SWIFT, resolved=RESOLVED):
    (tmp_path / "Package.swift").write_text(swift, encoding="utf-8")
    (tmp_path / "Package.resolved").write_text(json.dumps(resolved), encoding="utf-8")
    return str(tmp_path)


def test_identity_derivation():
    assert _identity("https://github.com/apple/swift-argument-parser") == "swift-argument-parser"
    assert _identity("https://example.com/Local-Tool.git") == "local-tool"


def test_parse_declarations(tmp_path):
    p = tmp_path / "Package.swift"
    p.write_text(SWIFT, encoding="utf-8")
    deps = parse_package_swift(str(p))
    assert deps["https://github.com/apple/swift-argument-parser"]["kind"] == "from"
    assert deps["https://github.com/swift-server/async-http-client"]["kind"] == "exact"
    assert deps["https://example.com/local-tool"]["kind"] == "unknown_req"   # branch: main


def test_parse_resolved_pins(tmp_path):
    p = tmp_path / "Package.resolved"
    p.write_text(json.dumps(RESOLVED), encoding="utf-8")
    lock = parse_resolved(str(p))
    assert lock["vapor"]["version"] == "4.89.0"
    assert lock["async-http-client"]["revision"] == "abc123def"


def test_class_matrix(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"]["matched"] == 2                     # argument-parser 1.4.0 from 1.2.0; vapor 4.89.0 from 4.0.0
    assert res["counts"]["drifted"] == 1                     # async-http exact 1.15.0 vs 1.14.0
    assert res["counts"]["unknown_req"] >= 1                 # branch main
    assert res["counts"]["lock_only"] == 1                   # stray-package
    assert res["counts"]["manifest_only"] == 0


def test_drifted_named(tmp_path):
    res = analyse(_project(tmp_path))
    drifted = next(r for r in res["rows"] if r["cls"] == "drifted")
    assert drifted["name"] == "async-http-client" and drifted["locked"] == "1.14.0"


def test_absent_unmeasured_broken(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "sonly").mkdir()
    (tmp_path / "sonly" / "Package.swift").write_text(SWIFT, encoding="utf-8")
    assert analyse(str(tmp_path / "sonly"))["status"] == "unmeasured"
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "Package.swift").write_text(SWIFT, encoding="utf-8")
    (tmp_path / "broken" / "Package.resolved").write_text("{bad", encoding="utf-8")
    assert analyse(str(tmp_path / "broken"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "수동 명령" in md and "identity" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["drifted"] == 1


def test_cli_swift_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["swift-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "swift_lock_drift.json")
