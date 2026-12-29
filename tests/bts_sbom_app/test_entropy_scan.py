"""Round 17 (AC-1532): the Shannon entropy secret scanner - high-entropy strings in source
files flagged as potential hardcoded secrets that pattern matching would miss.
AC: BSA-AC-1532.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.entropy_scan import _entropy, render_md, scan, write_report


def _tree(tmp_path, files):
    root = tmp_path / "src"
    root.mkdir()
    for fn, src in files.items():
        p = root / fn
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    return str(root)


def test_high_entropy_string_flagged(tmp_path):
    root = _tree(tmp_path, {"config.py": 'API_KEY = "aJ3kL9mN2pQ5rT8vW1xY4zA6bC8dE0fG"\n'})
    res = scan(root)
    assert res["finding_count"] >= 1
    f = res["findings"][0]
    assert f["entropy"] >= 4.5 and f["length"] >= 20


def test_low_entropy_string_not_flagged(tmp_path):
    root = _tree(tmp_path, {"app.py": 'MESSAGE = "hello world this is a test"\n'})
    res = scan(root)
    assert res["finding_count"] == 0


def test_urls_and_imports_excluded(tmp_path):
    root = _tree(tmp_path, {"app.py": 'import os\nURL = "https://api.example.com/v2/endpoint/path/here"\n'})
    res = scan(root)
    assert res["finding_count"] == 0                                      # URL excluded by pattern


def test_env_file_scanned(tmp_path):
    root = _tree(tmp_path, {".env": 'SECRET_TOKEN=TEST_4eC39HqLyjWDvjtEiMpF3a8xN7yB2wQ5demo\n'})
    res = scan(root)
    assert res["finding_count"] >= 1


def test_no_secrets_is_zero_not_fabricated(tmp_path):
    root = _tree(tmp_path, {"clean.py": 'x = "short"\n'})
    res = scan(root)
    assert res["finding_count"] == 0
    assert res["files_scanned"] == 1


def test_report_hides_full_value(tmp_path):
    root = _tree(tmp_path, {"app.py": 'TOKEN = "aJ3kL9mN2pQ5rT8vW1xY4zA6bC8dE0fG2hI5jK8l"\n'})
    res = scan(root)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "aJ3kL9mN2pQ5rT8vW1xY4zA6bC8dE0fG2hI5jK8l" not in md           # full value hidden
    assert "…" in md or "…" in str(res["findings"])                       # truncated preview shown


def test_md_reports_stats(tmp_path):
    root = _tree(tmp_path, {"app.py": 'K = "aJ3kL9mN2pQ5rT8vW1xY4zA6bC8dE0fG2hI5jK8l"\n'})
    res = scan(root)
    md = render_md(res)
    assert "엔트로피" in md and "통계적 휴리스틱" in md


def test_cli_entropy_scan(tmp_path):
    from bts_sbom_app.cli import main
    root = _tree(tmp_path, {"app.py": 'K = "aJ3kL9mN2pQ5rT8vW1xY4zA6bC8dE0fG2hI5jK8l"\n'})
    rc = main(["entropy-scan", "--root", root, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "entropy_scan.json")
