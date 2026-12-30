"""Round 58: the Gradle version catalog consistency check (the validation direction over
the AC-1514 inventory direction, clean-room) - broken version.ref and bundle members named,
unused and inline versions counted as data, read-only.
AC: BSA-AC-1573.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.gradle_catalog import check, parse_catalog, write_report

GOOD = """[versions]
commons = "3.14.0"
junit = "5.10.0"

[libraries]
commons-lang3 = { module = "org.apache.commons:commons-lang3", version.ref = "commons" }
junit-jupiter = { module = "org.junit.jupiter:junit-jupiter", version.ref = "junit" }

[plugins]
shadow = { id = "com.github.johnrengelman.shadow", version.ref = "commons" }

[bundles]
testing = ["junit-jupiter"]
"""

BROKEN = """[versions]
commons = "3.14.0"
junit = "5.10.0"

[libraries]
broken-lib = { module = "x:y", version.ref = "nonexistent" }
inline-lib = { module = "a:b", version = "1.0.0" }
orphan-lib = { module = "c:d", version.ref = "commons" }

[bundles]
bad = ["orphan-lib", "ghost-library"]
"""


def _project(tmp_path, content=GOOD):
    (tmp_path / "gradle").mkdir(parents=True, exist_ok=True)
    (tmp_path / "gradle" / "libs.versions.toml").write_text(content, encoding="utf-8")
    return str(tmp_path)


def test_good_catalog_ok(tmp_path):
    res = check(_project(tmp_path))
    assert res["verdict"] == "ok" and res["broken"] == 0
    assert res["versions_count"] == 2 and res["libraries_count"] == 2
    assert res["unused_versions"] == []                       # both versions referenced


def test_broken_refs_and_bundle_named(tmp_path):
    res = check(_project(tmp_path, BROKEN))
    assert res["verdict"] == "broken" and res["broken"] == 2
    assert any(b["ref"] == "nonexistent" and b["name"] == "broken-lib" for b in res["broken_refs"])
    assert any(b["member"] == "ghost-library" and b["bundle"] == "bad" for b in res["broken_bundle"])
    md = write_report(res, str(tmp_path / "out"))
    assert "빌드 실패" in open(md[0], encoding="utf-8").read()


def test_unused_and_inline_are_data(tmp_path):
    res = check(_project(tmp_path, BROKEN))
    assert "junit" in res["unused_versions"]                  # declared, never referenced
    assert "library:inline-lib" in res["inline_version"]


def test_not_present_and_broken_toml(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert check(str(void))["status"] == "not_present"
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "gradle").mkdir()
    (bad / "gradle" / "libs.versions.toml").write_text("[versions\nbroken", encoding="utf-8")
    assert check(str(bad))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = check(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "고치지 않는다" in md and "ok" in md
    assert json.load(open(arts[1], encoding="utf-8"))["verdict"] == "ok"


def test_cli_gradle_catalog(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["gradle-catalog", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "gradle_catalog.json")
