"""Round 21: the package name risk analyser (Socket convergence, clean-room) - typosquat
(edit distance <= 2, same ecosystem) and cross-ecosystem dependency-confusion flags against
an operator-supplied corpus, unmeasured without one.
AC: BSA-AC-1536.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.name_risk import analyse, analyse_file, levenshtein, load_corpus, write_report

CORPUS = {"npm": ["lodash", "express", "request", "react"], "pypi": ["requests", "flask"]}


def _doc(*comps):
    return {"components": list(comps)}


def test_levenshtein_basics():
    assert levenshtein("lodash", "lodash") == 0
    assert levenshtein("lodash", "lodahs") == 2          # two substitutions
    assert levenshtein("react", "racts") == 2            # delete 'e', insert 's'
    assert levenshtein("", "abc") == 3


def test_typosquat_flagged_within_distance_2():
    res = analyse(_doc({"name": "lodahs", "purl": "pkg:npm/lodahs@1.0.0"}), CORPUS)
    assert res["finding_count"] == 1
    f = res["findings"][0]
    assert f["kind"] == "typosquat" and "lodash(2)" in f["detail"]


def test_distance_3_not_flagged():
    res = analyse(_doc({"name": "xyzabc", "purl": "pkg:npm/xyzabc@1.0.0"}), CORPUS)
    assert res["finding_count"] == 0


def test_exact_same_ecosystem_name_not_typosquat():
    res = analyse(_doc({"name": "lodash", "purl": "pkg:npm/lodash@4.17.21"}), CORPUS)
    assert res["finding_count"] == 0                     # identity is not a typo


def test_cross_ecosystem_dependency_confusion():
    res = analyse(_doc({"name": "requests", "purl": "pkg:npm/requests@1.0.0"}), CORPUS)
    kinds = {f["kind"] for f in res["findings"]}
    assert "cross_ecosystem" in kinds
    assert any("well-known pypi" in f["detail"] for f in res["findings"])


def test_no_purl_ecosystem_skips_ecosystem_specific_rules():
    res = analyse(_doc({"name": "lodahs"}), CORPUS)
    assert res["finding_count"] == 0                     # no ecosystem -> no distance/other rules fire


def test_counts_reported():
    res = analyse(_doc({"name": "lodahs", "purl": "pkg:npm/lodahs@1.0"},
                       {"name": "nopurlhere"}), CORPUS)
    assert res["component_count"] == 2                   # both carry names; second has no purl
    assert res["corpus_ecosystems"] == {"npm": 4, "pypi": 2}


def test_missing_corpus_is_unmeasured_never_clean(tmp_path):
    res = analyse_file("whatever.json", str(tmp_path / "nope.json"))
    assert res["status"] == "unmeasured" and "no clean bill" in res["reason"]
    md = write_report(res, str(tmp_path / "out"))
    assert "측정 불가" in open(md[0], encoding="utf-8").read()


def test_analyse_file_measured(tmp_path):
    (tmp_path / "corpus.json").write_text(json.dumps(CORPUS), encoding="utf-8")
    (tmp_path / "sbom.json").write_text(json.dumps(
        _doc({"name": "lodahs", "purl": "pkg:npm/lodahs@1.0.0"})), encoding="utf-8")
    res = analyse_file(str(tmp_path / "sbom.json"), str(tmp_path / "corpus.json"))
    assert res["status"] == "measured" and res["finding_count"] == 1


def test_broken_corpus_json_is_unmeasured(tmp_path):
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    assert load_corpus(str(tmp_path / "bad.json")) is None


def test_report_written(tmp_path):
    res = analyse(_doc({"name": "lodahs", "purl": "pkg:npm/lodahs@1.0"}), CORPUS)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "typosquat" in md and "잠재적 리스크" in md
    assert os.path.isfile(arts[1])


def test_cli_name_risk(tmp_path):
    from bts_sbom_app.cli import main
    (tmp_path / "corpus.json").write_text(json.dumps(CORPUS), encoding="utf-8")
    (tmp_path / "sbom.json").write_text(json.dumps(
        _doc({"name": "lodahs", "purl": "pkg:npm/lodahs@1.0.0"})), encoding="utf-8")
    rc = main(["name-risk", "--file", str(tmp_path / "sbom.json"),
               "--corpus", str(tmp_path / "corpus.json"), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "name_risk.json")
