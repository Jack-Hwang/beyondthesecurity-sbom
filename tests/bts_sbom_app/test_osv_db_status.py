"""Round 26: the local OSV database status report (Grype `db status` convergence,
clean-room) - read-only measurement of the mirror with honest 4-state failures.
AC: BSA-AC-1541.
"""
from __future__ import annotations

import json
import os
import sqlite3

from bts_sbom_app.osv_db_status import default_db_path, status, write_report


def _seed(tmp_path, rows=5):
    p = tmp_path / "osv.db"
    conn = sqlite3.connect(str(p))
    conn.execute("CREATE TABLE advisories (id TEXT, modified TEXT, published TEXT, summary TEXT)")
    conn.execute("CREATE TABLE package_name (name TEXT)")
    for i in range(rows):
        conn.execute("INSERT INTO advisories VALUES (?, ?, ?, ?)",
                     ("CVE-2020-%04d" % i, "2021-0%d-01T00:00:00Z" % (i + 1), "2021-0%d-01" % (i + 1), "s"))
    conn.execute("INSERT INTO package_name VALUES ('lodash')")
    conn.commit()
    conn.close()
    return str(p)


def test_not_present_names_knob_and_build_path(tmp_path):
    res = status(str(tmp_path / "nope.db"))
    assert res["status"] == "not_present" and "BTS_SBOM_OSV_DB_PATH" in res["guide"]
    assert "osv_local_db" in res["guide"]


def test_zero_byte_is_empty_not_ok():
    res = status("evidence/runs/bts_sbom_osv_local.db")     # the real current 0-byte mirror
    if os.path.getsize("evidence/runs/bts_sbom_osv_local.db") == 0:
        assert res["status"] == "empty_file" and res["size"] == 0


def test_openable_db_measured(tmp_path):
    res = status(_seed(tmp_path))
    assert res["status"] == "ok"
    assert res["total_rows"] == 6 and sorted(res["tables"]) == ["advisories", "package_name"]
    assert res["date_range"] == ["2021-01-01", "2021-05-01"]  # modified range measured
    assert res["file_age_days"] == 0


def test_schema_less_honest(tmp_path):
    p = tmp_path / "notables.db"
    conn = sqlite3.connect(str(p))
    conn.execute("PRAGMA user_version=1")                    # writes a header, 0 user tables
    conn.commit()
    conn.close()
    res = status(str(p))
    assert res["status"] == "schema_less" and "never built" in res["reason"]


def test_non_sqlite_file_fails_honestly(tmp_path):
    p = tmp_path / "garbage.db"
    p.write_bytes(b"definitely not sqlite" * 10)
    res = status(str(p))
    assert res["status"] == "access_failure" and "not openable" in res["reason"]


def test_zero_row_tables_counted_as_data(tmp_path):
    p = _seed(tmp_path, rows=0)
    res = status(p)
    assert res["status"] == "ok" and res["total_rows"] == 1  # only package_name's row
    assert res["counts"]["advisories"] == 0                  # 0 advisories is data, not error


def test_default_path_prefers_env(tmp_path, monkeypatch):
    monkeypatch.delenv("BTS_SBOM_OSV_DB_PATH", raising=False)
    assert default_db_path("/x").endswith("bts_sbom_osv_local.db")
    monkeypatch.setenv("BTS_SBOM_OSV_DB_PATH", str(tmp_path / "custom.db"))
    assert default_db_path("/x") == str(tmp_path / "custom.db")


def test_report_written(tmp_path):
    res = status(_seed(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "총" in md and "게이트가 아니다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["status"] == "ok"


def test_report_failure_shape(tmp_path):
    res = status(str(tmp_path / "nope.db"))
    arts = write_report(res, str(tmp_path / "out"))
    assert "not_present" in open(arts[0], encoding="utf-8").read()


def test_cli_osv_db_status(tmp_path, monkeypatch):
    from bts_sbom_app.cli import main
    db = _seed(tmp_path)
    monkeypatch.setenv("BTS_SBOM_OSV_DB_PATH", db)
    rc = main(["osv-db-status", "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "osv_db_status.json")
