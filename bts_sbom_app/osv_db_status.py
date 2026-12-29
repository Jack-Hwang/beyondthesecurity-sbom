"""Local OSV database status report (round 26 - Grype's `db status` convergence, clean-room):
the local OSV SQLite mirror is opened READ-ONLY and measured - table inventory, per-table
row counts, advisory date range from modified/published columns, file size and age - so the
operator sees exactly what the offline vulnerability data can and cannot answer. Freshness
is reported as measured data, never as a gate. A missing, zero-byte, non-SQLite or
schema-less database is an honest 4-state failure naming the environment knob
(BTS_SBOM_OSV_DB_PATH) and the scanner build path - 0 advisories in an openable database is
data, not an error.
AC: BSA-AC-1541.
"""
from __future__ import annotations

import datetime
import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

_DATE_COLS = ("modified", "published")


def default_db_path(root: str) -> str:
    return os.environ.get("BTS_SBOM_OSV_DB_PATH") or os.path.join(root, "bts_sbom_osv_local.db")


def _age_days(ts: float) -> int:
    return max(0, (datetime.datetime.now() - datetime.datetime.fromtimestamp(ts)).days)


def status(db_path: str) -> Dict[str, Any]:
    """Measure the local OSV mirror; every failure shape is named, none guessed over."""
    if not os.path.isfile(db_path):
        return {"status": "not_present", "path": db_path,
                "reason": "database file does not exist",
                "guide": "set BTS_SBOM_OSV_DB_PATH or run the scanner build (bts_sbom/_internal/osv_local_db.py)",
                "note": "DB 부재는 데이터가 아니다 - 상태를 지어내지 않는다."}
    size = os.path.getsize(db_path)
    if size == 0:
        return {"status": "empty_file", "path": db_path, "size": 0,
                "reason": "0-byte file - the mirror holds no advisories",
                "guide": "run the scanner build to seed the mirror",
                "note": "0바이트 파일은 빈 데이터다 - 정상으로 세지 않는다."}
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % db_path.replace("\\", "/"), uri=True)
        conn.row_factory = sqlite3.Row
    except sqlite3.Error as e:
        return {"status": "access_failure", "path": db_path, "size": size,
                "reason": "not openable as SQLite: %s" % e,
                "note": "열 수 없는 파일은 조용히 건너뛰지 않는다."}
    try:
        tables = [r["name"] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    except sqlite3.Error as e:                              # lazy open: garbage surfaces here
        return {"status": "access_failure", "path": db_path, "size": size,
                "reason": "not openable as SQLite: %s" % e,
                "note": "열 수 없는 파일은 조용히 건너뛰지 않는다."}
    try:
        tables = [r["name"] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        if not tables:
            return {"status": "schema_less", "path": db_path, "size": size,
                    "reason": "no user tables - the mirror was never built",
                    "guide": "run the scanner build to seed the mirror"}
        counts: Dict[str, int] = {}
        date_min: Optional[str] = None
        date_max: Optional[str] = None
        for t in tables:
            try:
                counts[t] = conn.execute("SELECT COUNT(*) AS c FROM \"%s\"" % t).fetchone()["c"]
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(\"%s\")" % t)}
                for dc in _DATE_COLS:
                    if dc in cols and counts[t]:
                        row = conn.execute(
                            "SELECT MIN(\"%s\") AS lo, MAX(\"%s\") AS hi FROM \"%s\"" % (dc, dc, t)).fetchone()
                        lo, hi = str(row["lo"] or ""), str(row["hi"] or "")
                        if hi:
                            date_max = max(date_max or "", hi[:10])
                        if lo:
                            date_min = min(date_min or "9999-99-99", lo[:10])
            except sqlite3.Error:
                counts[t] = -1                                  # unreadable table counted as data
        total = sum(v for v in counts.values() if v > 0)
        return {"status": "ok", "path": db_path, "size": size,
                "size_human": "%.1f KiB" % (size / 1024) if size < 1 << 20 else "%.1f MiB" % (size / (1 << 20)),
                "file_age_days": _age_days(os.path.getmtime(db_path)),
                "tables": tables, "counts": counts, "total_rows": total,
                "date_range": [date_min, date_max] if date_max else None,
                "note": "최근성은 실측 데이터다 - stale 임계 게이트가 아니다. 운영자가 판단한다."}
    finally:
        conn.close()


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 로컬 OSV DB 상태 [O]", ""]
    if res["status"] != "ok":
        lines += ["- 상태: **%s** - %s" % (res["status"], res["reason"])]
        if res.get("guide"):
            lines.append("- 안내: %s" % res["guide"])
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    lines += ["- 경로: %s (%s, 파일 경과 %d일)" % (res["path"], res["size_human"], res["file_age_days"])]
    lines += ["- 행: 총 %d개 · %d개 테이블" % (res["total_rows"], len(res["tables"]))]
    if res.get("date_range"):
        lines.append("  - 자문 날짜 범위: %s ~ %s" % tuple(res["date_range"]))
    lines += ["", "| 테이블 | 행수 |", "|---|---|"]
    lines += ["| %s | %s |" % (t, c if c >= 0 else "읽기실패(데이터로 집계)") for t, c in sorted(res["counts"].items())]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "osv_db_status.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "osv_db_status.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
