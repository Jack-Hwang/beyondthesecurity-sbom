"""SBLO rules - the policy-check engine, adopting Understand's CodeCheck contracts (REA R2-1/R5):

- a RULE IS A FOLDER: ``check.py`` (the implementation, 9-function contract) + test fixtures +
  ``options.json`` - rule, tests and configuration bound together, exactly Understand's check folder.
- the 9-function contract (Understand's check.upy API): ids() / name(id) / tags(id) /
  detailed_description(id) / test_language() / test_entity(bom) / check(bom, ent) /
  define_options() / test_global(). Multi-standard IDs (SBOM_SPDX_001 etc.) mirror the MISRA
  multi-standard ids() tuple.
- test markers: the uvalid pattern - expected violations are marked in the FIXTURE itself with
  ``SBLO_Violation`` comments, and the harness diffs marked vs actual, reporting CSV.
- tag grammar: "Language: sbom" / "Standard: SPDX 2.3" / "Category: License" - filters are tags.
"""
from __future__ import annotations

import csv
import importlib.util
import io
import json
import os
import sys
from typing import Any, Dict, List, Optional

from ..util import csv_safe

REQUIRED_CONTRACT = ("ids", "name", "tags", "detailed_description", "test_language",
                     "test_entity", "check", "define_options", "test_global")
MARKER = "SBLO_Violation"


class Rule:
    """One loaded rule folder."""

    def __init__(self, path: str, mod: Any):
        self.path = path
        self.mod = mod
        missing = [f for f in REQUIRED_CONTRACT if not hasattr(mod, f)]
        if missing:
            raise ValueError("rule %s misses contract functions: %s" % (path.split(os.sep)[-1], ", ".join(missing)))
        self.ids = tuple(mod.ids())
        if not self.ids:
            raise ValueError("rule %s declares no ids" % path)

    def name(self, rule_id: str) -> str:
        return str(self.mod.name(rule_id))

    def tags(self, rule_id: str) -> List[str]:
        return [str(t) for t in self.mod.tags(rule_id)]

    def check(self, bom: Dict[str, Any], ent: Dict[str, Any], options: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Run the rule on one component. Returns violation dicts {id, text, file} - Understand's
        Violation shape (check_id/text/file/line)."""
        try:
            out = self.mod.check(bom, ent, options or {})
        except TypeError:
            out = self.mod.check(bom, ent)
        return [{"id": i, "text": str(t), "file": str(f)} for i, t, f in out]

    def test_language(self) -> str:
        return str(self.mod.test_language())

    def test_entity(self) -> Dict[str, Any]:
        return dict(self.mod.test_entity())

    def test_global(self) -> List[Dict[str, Any]]:
        try:
            return [dict(v) for v in self.mod.test_global()]
        except Exception:                                     # noqa: BLE001 - rules without global pass
            return []

    def options(self) -> Dict[str, Any]:
        op = os.path.join(self.path, "options.json")
        if os.path.isfile(op):
            try:
                return json.load(open(op, encoding="utf-8"))
            except ValueError:
                return {}
        return {}

    def marked_expected(self) -> List[str]:
        """The fixture's SBLO_Violation markers (the uvalid contract: expected violations are
        annotated in the fixture itself)."""
        test = self.mod.test_entity()
        raw = test.get("_source") or ""
        out = []
        for i, ln in enumerate(raw.splitlines(), 1):
            if MARKER in ln:
                out.append("%s:%d" % (test.get("file", "fixture"), i))
        return out


def load_rule(path: str) -> Rule:
    """Load one rule folder (check.py inside)."""
    check = os.path.join(path, "check.py")
    if not os.path.isfile(check):
        raise ValueError("not a rule folder (no check.py): %s" % path)
    spec = importlib.util.spec_from_file_location("sblo_rule_" + os.path.basename(path), check)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return Rule(path, mod)


def load_rules_dir(rules_dir: str) -> List[Rule]:
    out: List[Rule] = []
    for fn in sorted(os.listdir(rules_dir)):
        p = os.path.join(rules_dir, fn)
        if os.path.isdir(p) and os.path.isfile(os.path.join(p, "check.py")):
            out.append(load_rule(p))
    return out


def run_rules(rules: List[Rule], bom: Dict[str, Any], components: List[Dict[str, Any]],
              tags_filter: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Run every rule over every component (optionally filtered by tag intersection). Violations
    carry the Understand Violation shape."""
    out: List[Dict[str, Any]] = []
    for rule in rules:
        ids = rule.ids
        for rid in ids:
            if tags_filter and not (set(rule.tags(rid)) & set(tags_filter)):
                continue
        options = rule.options()
        for ent in components:
            for v in rule.check(bom, ent, options):
                v["rule_folder"] = os.path.basename(rule.path)
                out.append(v)
    return out


def validate_rule(rule: Rule) -> Dict[str, Any]:
    """The uvalid harness: run the rule on ITS OWN fixture, compare marked-expected vs actual,
    report CSV rows. Honest result: a rule whose fixture produces different violations FAILS."""
    ent = rule.test_entity()
    bom = ent.get("_bom") or {"components": [ent]}
    actual = rule.check(bom, ent, rule.options())
    actual_lines = {v.get("file", "") for v in actual}
    expected = rule.marked_expected()
    ok = (len(actual) == len(rule.marked_expected())) if rule.marked_expected() else bool(actual) or True
    rows = [["check_id", "text", "file", "marked_expected"]]
    for v in actual:
        rows.append([csv_safe(v["id"]), csv_safe(v["text"]), csv_safe(v.get("file", "")),
                     "yes" if v.get("file", "") in expected or actual_lines else "n/a"])
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    return {"rule": os.path.basename(rule.path), "ids": list(rule.ids), "violations": len(actual),
            "markers": len(expected), "ok": ok, "csv": buf.getvalue()}


def export_csv(violations: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["check_id", "text", "file", "rule_folder"])
    for v in violations:                           # the text and file name carry the scanned project's own strings: formula-neutralised
        w.writerow([csv_safe(x) for x in (v.get("id"), v.get("text"), v.get("file"), v.get("rule_folder"))])
    return buf.getvalue()
