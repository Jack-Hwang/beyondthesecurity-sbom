"""QA-GATE adversarial probes for bts_sbom_app/compat.py (the Python patch-compatibility static gate).

Mission: find verdicts the gate gets WRONG, ranked by danger - a false "compatible" (the gate says an upgrade is
safe when the project actually breaks) is the worst outcome, a false "breaking" is merely annoying. Every fixture
below states ground truth by construction and, where practical, PROVES it by actually exec()-ing the fake OLD and
NEW release trees against the project's own call site in this process (no network, no repo mutation).

Scope: tests/bts_sbom_app/test_compat.py already covers the documented behaviour (removed symbols, rejected call
shapes, pin conflicts, decorated-call downgrade, runtime differential). This file only adds NEW adversarial shapes
from the QA brief: getattr-string call sites, __all__/star-import tricks, conditional defs, property<->method flips,
dataclass field reorder, keyword-only conversion, aliasing, subclassing, module-constant type changes, renamed/
reparented exceptions.
"""
from __future__ import annotations

import sys
import textwrap
import types
from typing import Any, Dict, List, Optional

import pytest

from bts_sbom_app import compat, engine


def _d(s: str) -> str:
    return textwrap.dedent(s).lstrip("\n")


class FakeProvider:
    """Minimal stand-in for compat.PyPIProvider, local to this file (see test_compat.py for the canonical one)."""

    def __init__(self, releases: Dict[tuple, Dict[str, str]]) -> None:
        self.releases = releases

    def meta(self, name: str, version: str) -> Optional[Dict[str, Any]]:
        k = (engine._canon("pypi", name), version)
        return {"requires_dist": [], "requires_python": "", "files": []} if k in self.releases else None

    def artifact(self, name: str, version: str) -> Optional[compat.Artifact]:
        k = (engine._canon("pypi", name), version)
        tree = self.releases.get(k)
        return None if tree is None else compat.Artifact(tree, {}, "wheel", "x.whl")


def _plan(name: str, cur: str, to: str) -> Dict[str, Any]:
    return {"component": name, "ecosystem": "PyPI", "current_version": cur, "safe_version": to, "status": "upgrade",
            "breaking_risk": "low", "files": ["app.py"], "verification": {"clean": True}}


def _project(tmp_path, files: Dict[str, str], name: str = "proj") -> str:
    root = tmp_path / name
    for rel, txt in files.items():
        fp = root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(txt, encoding="utf-8", newline="\n")
    return str(root)


def _assess(root: str, old: Dict[str, str], new: Dict[str, str], app_rel: str = "app.py", name: str = "toylib") -> Dict[str, Any]:
    prov = FakeProvider({(name, "1.0"): old, (name, "2.0"): new})
    res = compat.assess(root, [_plan(name, "1.0", "2.0")], [{"name": name, "version": "1.0", "ecosystem": "PyPI",
                        "relationship": "direct", "files": [app_rel]}], provider=prov)
    return res["plans"][0]


def _exec_tree(tree: Dict[str, str], pkg: str = "toylib") -> types.ModuleType:
    """Really import a fake release tree (in-memory, sys.modules-isolated) to get ground truth by execution.
    ``tree`` keys already carry the package prefix (``toylib/__init__.py``, ``toylib/util.py``, ...)."""
    for k in list(sys.modules):
        if k == pkg or k.startswith(pkg + "."):
            del sys.modules[k]
    mods: Dict[str, Any] = {}
    for rel in tree:                      # phase 1: create + register every module object, children attached to their parent
        if not rel.endswith(".py"):
            continue
        parts = rel[:-3].split("/")
        is_pkg = parts[-1] == "__init__"
        dotted = ".".join(parts[:-1]) if is_pkg else ".".join(parts)
        m = types.ModuleType(dotted)
        if is_pkg:
            m.__path__ = []
            m.__package__ = dotted
        else:
            m.__package__ = dotted.rsplit(".", 1)[0] if "." in dotted else dotted
        sys.modules[dotted] = m          # register BEFORE exec: relative imports/star-imports may look it up
        mods[rel] = (dotted, m)
    for dotted, m in mods.values():
        if "." in dotted:
            parent, leaf = dotted.rsplit(".", 1)
            if parent in sys.modules:
                setattr(sys.modules[parent], leaf, m)
    # phase 2: run leaves first and every package's __init__ last (a package body may star-import its children)
    for rel in sorted(mods, key=lambda r: (-r.count("/"), r.endswith("__init__.py"))):
        exec(compile(tree[rel], rel, "exec"), mods[rel][1].__dict__)  # noqa: S102 - our own synthetic fixture, not external input
    return sys.modules[pkg]


def _restore(pkg: str, saved: Dict[str, types.ModuleType]) -> None:
    for k in list(sys.modules):
        if k == pkg or k.startswith(pkg + "."):
            del sys.modules[k]
    sys.modules.update(saved)


# ======================================================================================= QA-GATE-01 (CRITICAL)
def test_getattr_literal_string_call_is_invisible_to_the_usage_scanner_false_compatible(tmp_path):
    """QA-GATE-01 (severity: critical - false 'compatible').

    The project's ONLY use of the package is ``getattr(toylib, "fetch")(...)``: a very common dynamic-dispatch
    idiom (plugin tables, serializer registries). Ground truth: the new release removes ``fetch`` entirely, so
    this call raises AttributeError after the upgrade - PROVEN below by actually exec()-ing both release trees
    and calling the project's code pattern against each.

    Observed: ``compat.scan_usage`` records neither ``toylib.fetch`` as used (visit_Call's getattr special-case
    suppresses the 'dynamic' flag for a literal-string second argument at bts_sbom_app/compat.py:669-673 but never
    calls ``self._rec`` to record the resolved symbol either - it is simply dropped) nor as dynamic, so the gate's
    only usage record for ``toylib`` is the bare ``import toylib`` (a module reference). ``compat.assess_plan``
    therefore reports ``compatible`` with ``counts.used == 0`` for a project that provably breaks.
    """
    OLD = {"toylib/__init__.py": "def fetch(url, timeout=10, verify=True):\n    return url\n"}
    NEW = {"toylib/__init__.py": "def fetch_v2(url, timeout=10):\n    return url\n"}  # fetch is gone, renamed

    # ground truth by execution: OLD supports the call pattern, NEW does not
    saved = {k: v for k, v in sys.modules.items() if k == "toylib" or k.startswith("toylib.")}
    try:
        old_mod = _exec_tree(OLD)
        getattr(old_mod, "fetch")("u", 5, True)          # does not raise: proves OLD is callable this way
        new_mod = _exec_tree(NEW)
        with pytest.raises(AttributeError):
            getattr(new_mod, "fetch")("u", 5, True)      # proves the upgrade actually breaks this project
    finally:
        _restore("toylib", saved)

    app = 'import toylib\nr = getattr(toylib, "fetch")("u", 5, True)\n'
    root = _project(tmp_path, {"app.py": app})
    r = _assess(root, OLD, NEW)
    # correct behaviour: a getattr(pkg, "literal")(...) call site must count as usage of the symbol it names, and a
    # removed symbol used that way must not be reported 'compatible'.
    assert r["counts"]["used"] > 0, "the getattr(pkg, 'literal')(...) call site was never recorded as usage"
    assert r["status"] != compat.COMPATIBLE, "QA-GATE-01: gate must not report 'compatible' for a project that AttributeErrors after the upgrade"


# ======================================================================================= QA-GATE-02 (CRITICAL)
def test_method_turned_into_a_property_on_a_tracked_class_is_a_false_compatible(tmp_path):
    """QA-GATE-02 (severity: critical - false 'compatible').

    Ground truth: OLD exposes ``Client.legacy`` as a callable method (``c.legacy()`` works, proven below); NEW turns it
    into a ``@property`` returning an int, so ``c.legacy()`` raises ``TypeError: 'int' object is not callable`` at
    runtime (also proven below) - the project is broken by the upgrade.

    Observed: the project's own code constructs ``toylib.Client()`` (a tracked constructor call with a known, stable
    signature - no finding there, correctly) and then calls ``.legacy()`` on the RETURNED instance. That second call is
    invisible to symbol-chain tracking (documented: returned-object methods are not tracked), but it IS counted once in
    the generic ``attr_calls`` counter (bts_sbom_app/compat.py:666-667) that ``compare()`` uses for its one safety net for
    this exact situation - CMP-METHOD (line 829-832). That safety net only looks at methods ABSENT from the new class
    (``gone = [n for n in mo.methods if n not in mn.methods]``); here ``legacy`` is NOT absent, it is still a key of
    ``mn.methods`` (recorded as kind ``var`` because ``_function_member`` renames a ``@property``-decorated def to a
    var-kind Member in place - bts_sbom_app/compat.py:318-320), so ``gone`` is empty and the whole safety net is skipped.
    No finding of ANY level is raised; the plan's only other usage (the constructor) is unconditionally compatible, so
    ``assess_plan`` reports ``compatible`` for a project that TypeErrors on first use after the upgrade.
    """
    OLD = {"toylib/__init__.py": _d('''
        class Client:
            def legacy(self):
                return 1
    ''')}
    NEW = {"toylib/__init__.py": _d('''
        class Client:
            @property
            def legacy(self):
                return 1
    ''')}
    saved = {k: v for k, v in sys.modules.items() if k == "toylib" or k.startswith("toylib.")}
    try:
        old_mod = _exec_tree(OLD)
        assert old_mod.Client().legacy() == 1
        new_mod = _exec_tree(NEW)
        with pytest.raises(TypeError):
            new_mod.Client().legacy()
    finally:
        _restore("toylib", saved)

    app = "import toylib\nc = toylib.Client()\nc.legacy()\n"
    root = _project(tmp_path, {"app.py": app})
    r = _assess(root, OLD, NEW)
    assert r["status"] != compat.COMPATIBLE, "a method turned into a property that breaks the call site must not be 'compatible'"
    assert r["findings"], "no finding of any level was raised for a call site that TypeErrors after the upgrade"


# ======================================================================================= QA-GATE-03 (triaged: not a defect)
def test_a_name_served_only_through_a_star_reexported_lazy_module_is_never_reported_compatible(tmp_path):
    """QA-GATE-03 - triaged 2026-12-12: NOT a defect; kept as a regression guard for the honest verdict.

    The original probe claimed a false 'compatible' for a name that only a star-reexported lazy module (module-level
    ``__getattr__``) serves. Two things were wrong with it: (1) its fixture never worked even in the OLD release - a star
    import copies only the names in the source's ``__all__`` (or its public ``__dict__``), and a lazily served name is neither,
    so the ground-truth assertion ``old_mod.special() == 1`` could not hold (a strict xfail hid that: the test "failed" in the
    fixture, never reaching the gate); (2) the claimed verdict is not what the gate says. A symbol it cannot resolve in the
    current release counts as ``unresolved`` and a plan with nothing verified is UNVERIFIED / PARTIAL - never COMPATIBLE.

    Valid fixture: ``util.__all__`` lists the lazy name, so the star import really exposes it in OLD (``__getattr__`` serves it
    at import time) and NEW drops it from ``__all__`` - the project provably breaks (executed below)."""
    OLD = {
        "toylib/__init__.py": "from .util import *\n",
        "toylib/util.py": _d('''
            __all__ = ["special"]

            def __getattr__(name):
                if name == "special":
                    return lambda: 1
                raise AttributeError(name)
        '''),
    }
    NEW = {
        "toylib/__init__.py": "from .util import *\n",
        "toylib/util.py": _d('''
            __all__ = []

            def __getattr__(name):
                raise AttributeError(name)
        '''),
    }
    saved = {k: v for k, v in sys.modules.items() if k == "toylib" or k.startswith("toylib.")}
    try:
        old_mod = _exec_tree(OLD)
        assert old_mod.special() == 1
        new_mod = _exec_tree(NEW)
        with pytest.raises(AttributeError):
            new_mod.special()
    finally:
        _restore("toylib", saved)

    app = "import toylib\nr = toylib.special()\n"
    root = _project(tmp_path, {"app.py": app})
    r = _assess(root, OLD, NEW)
    # Ground truth: this project breaks after the upgrade. The gate cannot prove it - but it must not vouch for it either.
    assert r["status"] in (compat.UNVERIFIED, compat.PARTIAL, compat.REVIEW, compat.BREAKING), (
        "a name served only through a star-reexported lazy module must never be 'compatible' / 'not_direct' (status=%r, findings=%r)"
        % (r["status"], r["findings"]))


# ======================================================================================= QA-GATE-04
def test_keyword_only_conversion_and_renamed_parameter_used_by_keyword(tmp_path):
    """QA-GATE-04 (negative control - confirms correct detection).

    OLD: ``def fetch(url, verify=True)``; call site ``fetch("u", verify=False)``. NEW renames the keyword to
    ``ssl_verify``. Ground truth: ``TypeError: unexpected keyword argument 'verify'``. The gate must flag BREAKING.
    """
    OLD = {"toylib/__init__.py": "def fetch(url, verify=True):\n    return url\n"}
    NEW = {"toylib/__init__.py": "def fetch(url, ssl_verify=True):\n    return url\n"}
    app = 'import toylib\ntoylib.fetch("u", verify=False)\n'
    root = _project(tmp_path, {"app.py": app})
    r = _assess(root, OLD, NEW)
    assert r["status"] == compat.BREAKING
    assert any(f["rule"] == "CMP-CALL" and "verify" in f["detail"] for f in r["findings"])


# ======================================================================================= QA-GATE-05
def test_import_alias_and_from_import_as_are_both_tracked(tmp_path):
    """QA-GATE-05 (negative control). ``import toylib as t`` and ``from toylib import fetch as f`` both resolve
    to the real symbol and a removed-in-NEW function is still caught through either alias."""
    OLD = {"toylib/__init__.py": "def fetch(url):\n    return url\n"}
    NEW = {"toylib/__init__.py": "def fetch_v2(url):\n    return url\n"}
    app = _d('''
        import toylib as t
        from toylib import fetch as f
        t.fetch("u")
        f("u")
    ''')
    root = _project(tmp_path, {"app.py": app})
    r = _assess(root, OLD, NEW)
    assert r["status"] == compat.BREAKING
    assert {f["symbol"] for f in r["findings"]} == {"toylib.fetch"}


# ======================================================================================= QA-GATE-06
def test_conditional_definition_try_except_import_fallback_first_branch_wins(tmp_path):
    """QA-GATE-06 (documented limitation, not newly reported as a defect - included for coverage).

    OLD defines ``parse`` twice inside ``try/except ImportError`` with DIFFERENT signatures; the gate's
    ``_walk_body`` descends into both branches but ``members.setdefault`` keeps only the FIRST textual
    definition. This means the modelled signature may not match the one that actually executes at import time,
    depending on whether the import succeeds. We assert the known (first-wins) behaviour here so a future
    accidental change is caught, and flag it as a coverage gap in the report rather than re-deriving it as a new
    finding (compat.py's own HONESTY list already says static analysis cannot see behaviour hidden by version/
    import branches)."""
    OLD = {"toylib/__init__.py": _d('''
        try:
            import ujson
            def parse(s, strict=True):
                return s
        except ImportError:
            def parse(s):
                return s
    ''')}
    NEW = {"toylib/__init__.py": "def parse(s):\n    return s\n"}
    app = 'import toylib\ntoylib.parse("x", strict=False)\n'
    root = _project(tmp_path, {"app.py": app})
    r = _assess(root, OLD, NEW)
    # the modelled OLD signature is the FIRST branch (strict=True kwarg accepted) regardless of whether ujson
    # exists on the real machine that runs the project - ground truth at runtime depends on an unmodelled fact.
    assert r["status"] == compat.BREAKING   # first branch accepted 'strict'; NEW's single def does not
    assert any(f["rule"] == "CMP-CALL" for f in r["findings"])
