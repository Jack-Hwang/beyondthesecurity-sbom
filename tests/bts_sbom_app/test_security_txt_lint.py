"""Round 50: the security.txt lint (RFC 9116 validation of a FOREIGN file, clean-room -
generation and serving already exist as AC-1242/1246, this direction validates) - required
fields, duplicate and expired Expires named with days past, extension fields as data.
AC: BSA-AC-1565.
"""
from __future__ import annotations

import datetime
import json
import os

from bts_sbom_app.security_txt_lint import lint, lint_file, parse_file, write_report

GOOD = """# our security policy
Contact: mailto:security@example.com
Contact: https://example.com/contact
Expires: 2027-06-01T00:00:00.000Z
Preferred-Languages: ko, en
CSAF: https://example.com/csaf
"""

EXPIRED = """Contact: mailto:sec@example.com
Expires: 2020-01-01T00:00:00.000Z
Expires: 2021-01-01T00:00:00.000Z
Contact: mailto:sec2@example.com
"""


def test_parse_fields_case_insensitive(tmp_path):
    p = tmp_path / "security.txt"
    p.write_text(GOOD, encoding="utf-8")
    doc = parse_file(str(p))
    assert doc["fields"]["contact"] == ["mailto:security@example.com", "https://example.com/contact"]
    assert "csaf" in doc["fields"]


def test_good_file_ok():
    res = lint(parse_doc(GOOD))
    assert res["ok"] is True and res["problems"] == []
    assert res["contact_count"] == 2 and res["signature_present"] is False


def parse_doc(text):
    import tempfile
    p = __import__("pathlib").Path(tempfile.mkdtemp()) / "security.txt"
    p.write_text(text, encoding="utf-8")
    return parse_file(str(p))


def test_missing_contact_named():
    res = lint(parse_doc("Expires: 2027-06-01T00:00:00Z\n"))
    assert any(p["field"] == "contact" and "missing" in p["problem"] for p in res["problems"])
    assert res["ok"] is False


def test_expired_named_with_days(tmp_path):
    res = lint(parse_doc(EXPIRED), today=datetime.date(2026, 12, 30))
    expired = [p for p in res["problems"] if "expired" in p["problem"]]
    assert expired and "day(s) ago" in expired[0]["problem"]
    assert res["days_past_expiry"] and res["days_past_expiry"] > 2000


def test_duplicate_expires_named():
    res = lint(parse_doc(EXPIRED))
    dup = [p for p in res["problems"] if "allows 1" in p["problem"]]
    assert dup and dup[0]["field"] == "expires"


def test_malformed_line_and_unknown_fields():
    res = lint(parse_doc("Contact: mailto:a@b.c\nExpires: 2027-06-01\nnosuchfield without colon\nX-Custom: v\n"))
    fields = res["fields_present"]
    assert "x-custom" in fields                              # extension field reported as data
    assert any(p["field"] == "syntax" for p in res["problems"])


def test_not_present_and_unreadable(tmp_path):
    res = lint_file(str(tmp_path / "nope.txt"))
    assert res["status"] == "not_present"
    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"\xff\xff\xfebinary\xff")                # invalid utf-8 -> ValueError
    res2 = lint_file(str(bad))
    assert res2["status"] == "access_failure" and "unreadable" in res2["reason"]


def test_report_written(tmp_path):
    p = tmp_path / "security.txt"
    p.write_text(GOOD, encoding="utf-8")
    res = lint_file(str(p))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "배포는 운영자의 몫이다" in md and "도달 가능한지는 확인하지" in md
    assert json.load(open(arts[1], encoding="utf-8"))["ok"] is True


def test_cli_security_txt_lint(tmp_path):
    from bts_sbom_app.cli import main
    p = tmp_path / "security.txt"
    p.write_text(GOOD, encoding="utf-8")
    rc = main(["security-txt-lint", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "security_txt_lint.json")
