"""The design-pattern recognizers (AC-1443): every candidate must carry its measured signals,
a pattern is claimed only when all its signals are present, and a plain class yields nothing.
AC: BSA-AC-1443.
"""
from __future__ import annotations

import os

from bts_sbom_app.sblo.patterns import detect_path, render_md, write_report

FIXTURE = {
    "singleton.py": '''
class Config:
    _instance = None
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
''',
    "factory.py": '''
class Widget:
    pass

class WidgetFactory:
    def create_default(cls_hint=None):
        return cls_hint
    @classmethod
    def create(cls, kind):
        return cls()
    @classmethod
    def from_env(cls):
        return cls()
    @classmethod
    def current(cls):
        return cls()
''',
    "strategy.py": '''
class Sorter:
    def compare(self, a, b):
        raise NotImplementedError

class Asc(Sorter):
    def compare(self, a, b):
        return (a > b) - (a < b)

class Desc(Sorter):
    def compare(self, a, b):
        return (b > a) - (b < a)

class Table:
    def render(self, sorter):
        return sorter.compare(1, 2)
''',
    "observer.py": '''
class Bus:
    def notify(self, ev):
        for w in (1, 2):
            w.update(ev)

class AuditLog:
    def update(self, ev):
        return ev

class Metrics:
    def update(self, ev):
        return ev
''',
    "builder.py": '''
class Query:
    def __init__(self):
        self.parts = []
    def where(self, x):
        self.parts.append(x)
    def order(self, x):
        self.parts.append(x)

class QueryBuilder:
    def where(self, x):
        return self
    def order(self, x):
        return self
    def build(self):
        return Query()
''',
    "template.py": '''
class Report:
    def render(self):
        self.header()
        self.body()
        return self
    def header(self):
        raise NotImplementedError
    def body(self):
        raise NotImplementedError
''',
    "command.py": '''
class MoveUnit:
    def execute(self):
        return 1
    def undo(self):
        return 0
''',
    "state.py": '''
class Player:
    def play(self, s):
        self.state = s
        return s.play()

class Table:
    def render(self, sorter):
        self.sorter = sorter
        return sorter.compare(1, 2)
''',
    "plain.py": '''
class Utils:
    def add(self, a, b):
        return a + b
''',
}


def _tree(tmp_path):
    for name, src in FIXTURE.items():
        p = tmp_path / name
        p.write_text(src, encoding="utf-8")
    return str(tmp_path)


def _detect(tmp_path):
    return detect_path(_tree(tmp_path), str(tmp_path / ".sblo_patterns.db"))


def test_singleton_factory_command_detected_with_evidence(tmp_path):
    res = _detect(tmp_path)
    assert res["counts"]["singleton"] == 1
    assert "_instance" in res["patterns"]["singleton"][0]["signals"][0]
    assert res["counts"]["command"] == 1 and res["patterns"]["command"][0]["class"].endswith("MoveUnit")


def test_factory_needs_both_cls_call_and_creation_name(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["factory_method"]
    assert any("create" in r["class"] or "WidgetFactory" in r["class"] for r in rows)
    assert res["notes"]                                               # the unhinted cls(...) call is reported, not labelled


def test_strategy_needs_abstract_base_two_overrides_and_caller(tmp_path):
    res = _detect(tmp_path)
    st = res["patterns"]["strategy"]
    assert len(st) == 1 and st[0]["class"].endswith("Sorter")
    assert any("2 overriding" in s or "overriding" in s for s in st[0]["signals"])
    assert res["counts"]["state"] >= 1                                # the caller reassigns an attr -> State pair


def test_observer_needs_notify_update_and_two_listeners(tmp_path):
    res = _detect(tmp_path)
    ob = res["patterns"]["observer"]
    assert len(ob) == 1 and ob[0]["class"].endswith("Bus")


def test_builder_needs_chain_plus_constructing_build(tmp_path):
    res = _detect(tmp_path)
    assert res["counts"]["builder"] == 1 and res["patterns"]["builder"][0]["class"].endswith("QueryBuilder")


def test_template_method_needs_steps_and_deferred_primitive(tmp_path):
    res = _detect(tmp_path)
    tm = res["patterns"]["template_method"]
    assert len(tm) == 1 and "NotImplementedError" in tm[0]["signals"][1]


def test_plain_class_yields_no_claim(tmp_path):
    res = _detect(tmp_path)
    for p, cands in res["patterns"].items():
        assert not any(c["class"].endswith("Utils") for c in cands)


def test_report_writes_md_and_json(tmp_path):
    res = _detect(tmp_path)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "측정 신호" in md and "L8-1" in md                          # the course mapping travels with the report
    assert "리팩토링" in md


def test_cli_patterns(tmp_path):
    from bts_sbom_app.cli import main
    rc = main(["patterns", "--root", _tree(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "patterns.json")
