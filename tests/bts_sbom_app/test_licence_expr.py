"""Round 25: SPDX licence expression evaluation (FOSSA/Mend convergence, layered on the
existing licence matrix rule table) - OR picks the best branch, AND takes the worst with
UNKNOWN poisoning, WITH noted, unparsable never guessed.
AC: BSA-AC-1540.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.licence_expr import analyse_record, atoms_of, evaluate, parse_expression, write_report

PROJ = "MIT"


def test_parse_precedence_and_parens():
    assert parse_expression("Apache-2.0 OR MIT AND GPL-2.0-only")[0] == "or"     # AND binds tighter
    assert parse_expression("(Apache-2.0 OR MIT) AND GPL-2.0-only")[0] == "and"  # parens respected (AC-47)
    assert parse_expression("Apache-2.0 WITH LLVM-exception")[0] == "with"


def test_unparsable_returns_none_not_guess():
    assert parse_expression("Apache-2.0 OR (MIT") is None
    assert parse_expression("Foo AND") is None
    assert parse_expression(")MIT(") is None


def test_atoms_collected_with_exceptions():
    assert atoms_of(parse_expression("A OR (B WITH C) AND D")) == [("A", None), ("B", "C"), ("D", None)]


def test_or_picks_best_branch():
    v, rule = evaluate(parse_expression("Apache-2.0 OR GPL-2.0-only"), PROJ, "binary")
    assert v == "OK" and "best branch" in rule                  # permissive branch chosen


def test_and_takes_worst_branch():
    v, _ = evaluate(parse_expression("Apache-2.0 AND GPL-2.0-only"), PROJ, "binary")
    assert v == "CONFLICT"                                      # gpl2-only INTO MIT conflicts per the rule table


def test_and_unknown_poisons():
    v, rule = evaluate(parse_expression("Apache-2.0 AND Totally-Unknown-1.0"), PROJ, "binary")
    assert v == "UNKNOWN" and "cannot be proven" in rule        # unprovable atom poisons the AND


def test_with_exception_noted():
    v, rule = evaluate(parse_expression("Apache-2.0 WITH LLVM-exception"), PROJ, "binary")
    assert v == "OK" and "LLVM-exception" in rule


def test_record_real_shapes_measured():
    rec = {"name": "demo", "license": "MIT", "components": [
        {"name": "a", "license": "BSD-3-Clause AND MIT"},                 # real NodeGoat shape
        {"name": "b", "license": "Apache-2.0 OR MIT"},                    # real NodeGoat shape
        {"name": "c", "license": "MIT"},                                  # atomic -> matrix lane, skipped
        {"name": "d", "license": "BSD-2-Clause OR (Garbage AND"},
    ]}
    res = analyse_record(rec)
    assert res["component_count"] == 3
    assert res["counts"]["OK"] == 2 and res["counts"]["UNKNOWN"] == 1
    assert res["unparsed"] == 1 and "never guessed" in res["rows"][2]["rule"]
    assert res["rows"][0]["atoms"] == ["BSD-3-Clause", "MIT"]


def test_no_compound_expressions_reported():
    res = analyse_record({"name": "p", "license": "MIT", "components": [{"name": "x", "license": "MIT"}]})
    assert res["component_count"] == 0 and "복합식 없음" in render_md_safe(res)


def render_md_safe(res):
    from bts_sbom_app.licence_expr import render_md
    return render_md(res)


def test_report_written(tmp_path):
    rec = {"name": "demo", "license": "MIT", "components": [{"name": "a", "license": "BSD-3-Clause OR MIT"}]}
    res = analyse_record(rec)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "최선 분기" in md and "법적 조언이 아니다" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["OK"] == 1


def test_cli_licence_expr(tmp_path):
    from bts_sbom_app.cli import main
    rec = {"name": "demo", "license": "MIT", "components": [{"name": "a", "license": "BSD-3-Clause AND MIT"}]}
    p = tmp_path / "rec.json"
    p.write_text(json.dumps(rec), encoding="utf-8")
    rc = main(["licence-expr", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "licence_expr.json")
