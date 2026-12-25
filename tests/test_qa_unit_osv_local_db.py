"""QA unit-coverage pass: bts_sbom/_internal/osv_local_db.py (offline OSV
vulnerability DB: exact-result cache + imported per-ecosystem dump index).

Two defects are ALREADY confirmed and covered by strict-xfail tests in
tests/bts_sbom_app/test_qa_sbom_vuln_matching.py (GIT-type ranges evaluated
as semver bounds in ``_vuln_affects``) -- this file deliberately does not
duplicate those and instead covers the rest of the module: init_db's schema,
store_exact/lookup_exact round-trip (incl. case-folding and corrupt-row
handling), lookup_by_package's three-state contract (None=unknown package,
[]=known package but not affected, [vulns]=affected), lookup()'s documented
exact-then-index precedence, fetch_ecosystems_index's live/fallback paths,
import_ecosystem_dump end-to-end, stats(), and withdrawn/alias pass-through.

Injection seams (hermetic, no real network):
  - HTTP: the module-level ``_http_get`` function (monkeypatched per test).
  - DB file: the module-level ``DB_PATH`` global that ``_connect()`` reads
    (monkeypatched to a tmp_path file per test so nothing touches the repo's
    real bts_sbom_osv_local.db or the CWD).
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bts_sbom._internal import osv_local_db as db  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    """Every test gets its own throwaway sqlite file; never the repo's real one."""
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "qa_unit_osv_local.db"))
    yield


# --------------------------------------------------------------------------- init_db schema
def test_init_db_creates_expected_tables_and_is_idempotent():
    db.init_db()
    db.init_db()   # must not raise / must not duplicate on a second call
    conn = sqlite3.connect(db.DB_PATH)
    try:
        names = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    finally:
        conn.close()
    assert {"exact_cache", "vulns", "pkg_map", "import_meta"} <= names


# --------------------------------------------------------------------------- exact_cache layer
def test_store_exact_and_lookup_exact_round_trip():
    raw = [{"id": "GHSA-1", "summary": "x"}]
    db.store_exact("npm", "Left-Pad", "1.0.0", raw)
    got = db.lookup_exact("npm", "left-pad", "1.0.0")   # case-folded on both write and read
    assert got == raw


def test_lookup_exact_miss_returns_none():
    assert db.lookup_exact("npm", "nonexistent-pkg", "1.0.0") is None


def test_lookup_exact_is_case_insensitive_on_package_name():
    db.store_exact("npm", "UPPER", "2.0.0", [{"id": "X"}])
    assert db.lookup_exact("npm", "upper", "2.0.0") == [{"id": "X"}]
    assert db.lookup_exact("npm", "UPPER", "2.0.0") == [{"id": "X"}]


def test_lookup_exact_handles_corrupt_row_without_raising():
    db.init_db()
    conn = sqlite3.connect(db.DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO exact_cache "
            "(ecosystem, package_name, version, vulns_json, updated_at) VALUES (?,?,?,?,?)",
            ("npm", "broken", "1.0.0", "{not valid json", 0.0))
        conn.commit()
    finally:
        conn.close()
    # fail-closed: a corrupt row must not raise, and the honest answer is
    # "no verified result" (None), not a silently wrong empty list.
    assert db.lookup_exact("npm", "broken", "1.0.0") is None


def test_store_exact_distinct_versions_do_not_collide():
    db.store_exact("npm", "pkg", "1.0.0", [{"id": "OLD"}])
    db.store_exact("npm", "pkg", "2.0.0", [{"id": "NEW"}])
    assert db.lookup_exact("npm", "pkg", "1.0.0") == [{"id": "OLD"}]
    assert db.lookup_exact("npm", "pkg", "2.0.0") == [{"id": "NEW"}]


# --------------------------------------------------------------------------- pkg_index layer (manual population)
def _seed_pkg_index(ecosystem, vuln_id, vuln_json, package_names):
    db.init_db()
    conn = sqlite3.connect(db.DB_PATH)
    try:
        conn.execute("INSERT OR REPLACE INTO vulns (ecosystem, vuln_id, vuln_json) VALUES (?,?,?)",
                     (ecosystem, vuln_id, json.dumps(vuln_json)))
        for pname in package_names:
            conn.execute("INSERT OR REPLACE INTO pkg_map (ecosystem, package_name, vuln_id) VALUES (?,?,?)",
                         (ecosystem, pname.lower(), vuln_id))
        conn.commit()
    finally:
        conn.close()


def test_lookup_by_package_unknown_package_returns_none():
    assert db.lookup_by_package("npm", "never-imported-pkg", "1.0.0") is None


def test_lookup_by_package_known_package_not_affected_returns_empty_list():
    vuln = {"id": "GHSA-X", "affected": [{"package": {"name": "pkg", "ecosystem": "npm"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}]}
    _seed_pkg_index("npm", "GHSA-X", vuln, ["pkg"])
    # package IS known (imported) but version 5.0.0 is past the fix -> [] not None
    result = db.lookup_by_package("npm", "pkg", "5.0.0")
    assert result == []


def test_lookup_by_package_returns_matching_vuln_for_affected_version():
    vuln = {"id": "GHSA-Y", "affected": [{"package": {"name": "pkg", "ecosystem": "npm"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}]}
    _seed_pkg_index("npm", "GHSA-Y", vuln, ["pkg"])
    result = db.lookup_by_package("npm", "pkg", "0.5.0")
    assert result is not None and len(result) == 1
    assert result[0]["id"] == "GHSA-Y"


def test_lookup_by_package_explicit_versions_list_match():
    vuln = {"id": "GHSA-Z", "affected": [{"package": {"name": "pkg", "ecosystem": "npm"},
             "versions": ["1.2.3-special"], "ranges": []}]}
    _seed_pkg_index("npm", "GHSA-Z", vuln, ["pkg"])
    assert db.lookup_by_package("npm", "pkg", "1.2.3-special")[0]["id"] == "GHSA-Z"
    assert db.lookup_by_package("npm", "pkg", "1.2.3-other") == []


def test_lookup_by_package_skips_unparsable_json_row_but_keeps_good_ones():
    db.init_db()
    conn = sqlite3.connect(db.DB_PATH)
    try:
        conn.execute("INSERT OR REPLACE INTO vulns (ecosystem, vuln_id, vuln_json) VALUES (?,?,?)",
                     ("npm", "BAD", "{not json"))
        conn.execute("INSERT OR REPLACE INTO pkg_map (ecosystem, package_name, vuln_id) VALUES (?,?,?)",
                     ("npm", "pkg", "BAD"))
        conn.commit()
    finally:
        conn.close()
    good = {"id": "GOOD", "affected": [{"package": {"name": "pkg", "ecosystem": "npm"},
             "versions": ["1.0.0"]}]}
    _seed_pkg_index("npm", "GOOD", good, ["pkg"])
    result = db.lookup_by_package("npm", "pkg", "1.0.0")
    assert result is not None
    assert [v["id"] for v in result] == ["GOOD"]   # the corrupt row is silently skipped, not fatal


def test_lookup_by_package_passes_through_withdrawn_and_aliases_unchanged():
    # osv_local_db itself does NOT filter withdrawn advisories (that happens
    # one layer up, in osvscanner._split_withdrawn, applied uniformly to
    # both online and offline results) -- this documents/pins that
    # pass-through contract so a future change doesn't silently start
    # filtering (or silently stop) without a test noticing.
    vuln = {"id": "GHSA-WD", "withdrawn": "2024-01-01T00:00:00Z",
             "aliases": ["CVE-2024-9999"],
             "affected": [{"package": {"name": "pkg", "ecosystem": "npm"}, "versions": ["1.0.0"]}]}
    _seed_pkg_index("npm", "GHSA-WD", vuln, ["pkg"])
    result = db.lookup_by_package("npm", "pkg", "1.0.0")
    assert result == [vuln]
    assert result[0]["withdrawn"] == "2024-01-01T00:00:00Z"
    assert result[0]["aliases"] == ["CVE-2024-9999"]


# --------------------------------------------------------------------------- lookup() precedence
def test_lookup_prefers_exact_cache_over_pkg_index():
    # seed CONFLICTING answers in both layers; exact must win per the
    # documented "exact store first, then imported dump index" contract.
    db.store_exact("npm", "pkg", "1.0.0", [{"id": "FROM-EXACT"}])
    vuln = {"id": "FROM-INDEX", "affected": [{"package": {"name": "pkg", "ecosystem": "npm"},
             "versions": ["1.0.0"]}]}
    _seed_pkg_index("npm", "FROM-INDEX", vuln, ["pkg"])
    assert db.lookup("npm", "pkg", "1.0.0") == [{"id": "FROM-EXACT"}]


def test_lookup_falls_back_to_pkg_index_when_no_exact_entry():
    vuln = {"id": "ONLY-INDEX", "affected": [{"package": {"name": "pkg2", "ecosystem": "npm"},
             "versions": ["1.0.0"]}]}
    _seed_pkg_index("npm", "ONLY-INDEX", vuln, ["pkg2"])
    result = db.lookup("npm", "pkg2", "1.0.0")
    assert result == [vuln]


def test_lookup_returns_none_when_neither_layer_has_the_package():
    assert db.lookup("npm", "totally-unknown", "1.0.0") is None


# --------------------------------------------------------------------------- fetch_ecosystems_index
def test_fetch_ecosystems_index_parses_lines_and_drops_blanks(monkeypatch):
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=20: {"status_code": 200, "text": "PyPI\nnpm\n\nGo\n"})
    assert db.fetch_ecosystems_index() == ["PyPI", "npm", "Go"]


def test_fetch_ecosystems_index_falls_back_on_http_error(monkeypatch):
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=20: {"status_code": 500, "text": ""})
    assert db.fetch_ecosystems_index() == list(db._FALLBACK_ECOSYSTEMS)


def test_fetch_ecosystems_index_falls_back_on_exception(monkeypatch):
    def boom(url, timeout=20):
        raise OSError("no network")
    monkeypatch.setattr(db, "_http_get", boom)
    assert db.fetch_ecosystems_index() == list(db._FALLBACK_ECOSYSTEMS)


def test_fetch_ecosystems_index_falls_back_on_empty_body(monkeypatch):
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=20: {"status_code": 200, "text": "   \n  \n"})
    assert db.fetch_ecosystems_index() == list(db._FALLBACK_ECOSYSTEMS)


# --------------------------------------------------------------------------- import_ecosystem_dump
def _make_osv_zip(records):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i, rec in enumerate(records):
            zf.writestr(f"{rec.get('id') or 'rec'}-{i}.json", json.dumps(rec))
    return buf.getvalue()


def test_import_ecosystem_dump_indexes_records_and_links_packages(monkeypatch):
    records = [
        {"id": "GHSA-A", "affected": [{"package": {"name": "Foo"}}, {"package": {"name": "Bar"}}]},
        {"id": "GHSA-B", "affected": [{"package": {"name": "Foo"}}]},   # same package, 2nd advisory
    ]
    content = _make_osv_zip(records)
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=120: {"status_code": 200, "content": content})
    result = db.import_ecosystem_dump("npm")
    assert result["ok"] is True
    assert result["vuln_count"] == 2

    # end-to-end: the import must be queryable through lookup_by_package.
    foo_hits = db.lookup_by_package("npm", "Foo", "1.0.0")   # no ranges/versions -> never matches a version
    assert foo_hits == []   # package known, but neither record restricts by version so none "affect" 1.0.0...
    # ...however both records ARE linked to "foo" in pkg_map (that's the real thing under test):
    conn = sqlite3.connect(db.DB_PATH)
    try:
        linked = {r[0] for r in conn.execute(
            "SELECT vuln_id FROM pkg_map WHERE ecosystem='npm' AND package_name='foo'").fetchall()}
    finally:
        conn.close()
    assert linked == {"GHSA-A", "GHSA-B"}


def test_import_ecosystem_dump_skips_records_without_an_id(monkeypatch):
    records = [{"affected": [{"package": {"name": "noid-pkg"}}]},   # no "id" -> must be skipped
               {"id": "GHSA-OK", "affected": [{"package": {"name": "ok-pkg"}}]}]
    content = _make_osv_zip(records)
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=120: {"status_code": 200, "content": content})
    result = db.import_ecosystem_dump("npm")
    assert result["vuln_count"] == 1


def test_import_ecosystem_dump_skips_unparsable_json_entries(monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("broken.json", "{not valid json at all")
        zf.writestr("good.json", json.dumps({"id": "GHSA-GOOD", "affected": []}))
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=120: {"status_code": 200, "content": buf.getvalue()})
    result = db.import_ecosystem_dump("npm")
    assert result["ok"] is True
    assert result["vuln_count"] == 1   # only the parseable record counted


def test_import_ecosystem_dump_reports_http_failure_without_touching_db(monkeypatch):
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=120: {"status_code": 404, "content": b""})
    result = db.import_ecosystem_dump("npm")
    assert result == {"ok": False, "error": "HTTP 404",
                       "url": f"{db.OSV_DUMP_BASE_URL}/npm/all.zip"}
    assert not os.path.exists(db.DB_PATH)   # init_db() is only called AFTER the HTTP check succeeds


def test_import_ecosystem_dump_reports_transport_exception(monkeypatch):
    def boom(url, timeout=120):
        raise OSError("dns failure")
    monkeypatch.setattr(db, "_http_get", boom)
    result = db.import_ecosystem_dump("npm")
    assert result["ok"] is False
    assert "dns failure" in result["error"]


# --------------------------------------------------------------------------- stats()
def test_stats_reports_exact_and_indexed_counts(monkeypatch):
    db.store_exact("npm", "pkg", "1.0.0", [{"id": "X"}])
    records = [{"id": "GHSA-S1", "affected": [{"package": {"name": "pkg"}}]}]
    monkeypatch.setattr(db, "_http_get",
                         lambda url, timeout=120: {"status_code": 200, "content": _make_osv_zip(records)})
    db.import_ecosystem_dump("npm")

    s = db.stats()
    assert s["exact_entries"] == 1
    assert s["indexed_rows"] == 1
    assert len(s["imported_ecosystems"]) == 1
    entry = s["imported_ecosystems"][0]
    assert entry["ecosystem"] == "npm"
    assert entry["vuln_count"] == 1
    # "imported_at" is formatted "%Y-%m-%d %H:%M" -- known, checkable shape
    import re
    assert re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$", entry["imported_at"])


def test_stats_on_empty_db_is_all_zero():
    db.init_db()
    s = db.stats()
    assert s["exact_entries"] == 0
    assert s["indexed_rows"] == 0
    assert s["imported_ecosystems"] == []


# --------------------------------------------------------------------------- _vuln_affects direct
def test_vuln_affects_package_name_is_case_insensitive():
    vuln = {"affected": [{"package": {"name": "Left-Pad", "ecosystem": "npm"}, "versions": ["1.0.0"]}]}
    assert db._vuln_affects(vuln, "left-pad", "1.0.0") is True
    assert db._vuln_affects(vuln, "LEFT-PAD", "1.0.0") is True
    assert db._vuln_affects(vuln, "left-pad", "2.0.0") is False


def test_vuln_affects_no_affected_entries_is_false():
    assert db._vuln_affects({"affected": []}, "pkg", "1.0.0") is False
    assert db._vuln_affects({}, "pkg", "1.0.0") is False
