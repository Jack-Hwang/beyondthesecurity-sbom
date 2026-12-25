"""Reach-evidence prioritization (AC-1446) and the round-4 wrapper-family pattern
recognizers (AC-1447): honest reach grades, and held-receiver signals for
decorator / proxy / adapter / composite / facade.
AC: BSA-AC-1446, BSA-AC-1447.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.priority import rank, render_md, write_report
from bts_sbom_app.sblo.patterns import detect_path

PURL = "pkg:pypi/requests@2.31.0"


def _rec(with_reach=True):
    rec = {"schema": "bts-sbom.project.v1", "name": "Demo",
           "components": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi",
                           "license": "Apache-2.0", "purl": PURL},
                          {"name": "flask", "version": "3.0.0", "ecosystem": "pypi",
                           "license": "BSD-3-Clause", "purl": "pkg:pypi/flask@3.0.0"}],
           "vulns": [
               {"id": "CVE-A-KEV", "package": "requests", "ecosystem": "pypi", "severity": "HIGH",
                "fixed_version": "2.32.0", "purl": PURL, "kev": True},
               {"id": "CVE-B-CALLED", "package": "requests", "ecosystem": "pypi", "severity": "MEDIUM",
                "purl": PURL},
               {"id": "CVE-C-NOEV", "package": "flask", "ecosystem": "pypi", "severity": "HIGH",
                "purl": "pkg:pypi/flask@3.0.0"}]}
    if with_reach:
        rec["reach"] = {"components": [
            {"ecosystem": "pypi", "name": "requests", "version": "2.31.0", "purl": PURL,
             "verdict": "called", "evidence": ["app/client.py:12"]},
            {"ecosystem": "pypi", "name": "flask", "version": "3.0.0", "purl": "pkg:pypi/flask@3.0.0",
             "verdict": "not_found", "evidence": []}]}
    return rec


def test_called_vuln_outranks_equal_severity_without_evidence():
    res = rank(_rec())
    by_id = {r["id"]: r for r in res["rows"]}
    assert by_id["CVE-B-CALLED"]["reach_grade"] == "reachable-evidence(called)"
    assert by_id["CVE-C-NOEV"]["reach_grade"] == "analyzed-no-usage"
    assert res["rows"][0]["id"] in ("CVE-A-KEV", "CVE-B-CALLED")       # evidence/KEV float up
    assert by_id["CVE-A-KEV"]["priority_score"] > by_id["CVE-C-NOEV"]["priority_score"]


def test_no_reach_section_means_not_measured_never_safe():
    res = rank(_rec(with_reach=False))
    assert all(r["reach_grade"] == "not_measured" for r in res["rows"])
    assert "안전" not in render_md(res) or "not_measured는 미측정" in render_md(res)


def test_counts_and_report(tmp_path):
    res = rank(_rec())
    assert res["counts"].get("reachable-evidence(called)") == 2       # the requests rows
    assert res["counts"].get("analyzed-no-usage") == 1                # the flask row
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "등급 분포" in md and "미측정" in md
    assert os.path.isfile(arts[1])


def test_cli_priority(tmp_path):
    from bts_sbom_app.cli import main
    runs = tmp_path / "runs" / "Demo"
    runs.mkdir(parents=True)
    (runs / "Demo.json").write_text(json.dumps(_rec()), encoding="utf-8")
    rc = main(["priority", "--project", "Demo", "--evidence", str(tmp_path / "runs"),
               "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "priority.md")


# ---- round-4 wrapper-family recognizers -----------------------------------------------

FIXTURE = {
    "wrap.py": '''
class Notifier:
    def send(self, msg):
        return msg

class NotifyDecorator(Notifier):
    def __init__(self, inner):
        self.inner = inner
    def send(self, msg):
        return self.inner.send(msg)

class NotifyProxy:
    def __init__(self, real):
        self.real = real
    def send(self, msg):
        return self.real.send(msg)

class LegacySink:
    def write_line(self, x):
        return x

class SinkAdapter:
    def __init__(self, sink):
        self.sink = sink
    def send(self, msg):
        return self.sink.write_line(msg)
''',
    "composite.py": '''
class Node:
    def __init__(self):
        self.child = None
    def add(self):
        self.child = Node()
        return self
    def total(self):
        if self.child:
            return 1 + self.child.total()
        return 1
''',
    "facade.py": '''
class Amp:
    def on(self):
        return 1
class Screen:
    def down(self):
        return 2
class Player:
    def play(self):
        return 3

class HomeTheater:
    def watch(self):
        return Amp().on(), Screen().down(), Player().play()
''',
    "plain.py": '''
class Utils:
    def add(self, a, b):
        return a + b
''',
}


def _detect(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    for name, src in FIXTURE.items():
        (root / name).write_text(src, encoding="utf-8")
    return detect_path(str(root), str(tmp_path / "db.sqlite"))


def test_decorator_inherits_and_forwards_same_name(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["decorator"]
    assert len(rows) == 1 and rows[0]["class"].endswith("NotifyDecorator")


def test_proxy_forwards_without_inheritance(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["proxy"]
    assert len(rows) == 1 and rows[0]["class"].endswith("NotifyProxy")


def test_adapter_translates_to_held_method(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["adapter"]
    assert len(rows) == 1 and rows[0]["class"].endswith("SinkAdapter")
    assert "write_line" in rows[0]["signals"][0]


def test_composite_needs_own_type_child_and_recursion(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["composite"]
    assert len(rows) == 1 and rows[0]["class"].endswith("Node")


def test_facade_needs_three_subsystems(tmp_path):
    res = _detect(tmp_path)
    rows = res["patterns"]["facade"]
    assert len(rows) == 1 and rows[0]["class"].endswith("HomeTheater")


def test_plain_class_yields_no_wrapper_claim(tmp_path):
    res = _detect(tmp_path)
    for p, cands in res["patterns"].items():
        assert not any(c["class"].endswith("Utils") for c in cands)
