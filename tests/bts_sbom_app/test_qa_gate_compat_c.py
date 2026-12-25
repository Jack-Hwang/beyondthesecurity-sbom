"""QA-GATE adversarial probes for bts_sbom_app/compat_c.py (the C/C++ patch-compatibility gate).

Same mission as test_qa_gate_compat_py.py: hunt false 'compatible' verdicts first. Ground truth is proved where
practical by actually invoking gcc with -fsyntax-only on the project's own call site against the OLD and the NEW
headers (never built/linked, never executed - matches the module's own "nothing is built, linked or run" claim
for the declaration-diff layer; the compiler differential IS a real compile, which is exactly what we use to
establish ground truth independently of the gate's own heuristics).
"""
from __future__ import annotations

import os
import subprocess
import textwrap
from typing import Any, Dict

import pytest

from bts_sbom_app import compat_c, cparse

TC = compat_c._toolchain()
needs_cc = pytest.mark.skipif(not TC["cc"], reason="no C compiler on PATH")


def _w(root: str, rel: str, text: str) -> str:
    fp = os.path.join(root, rel)
    os.makedirs(os.path.dirname(fp), exist_ok=True)
    with open(fp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(textwrap.dedent(text).lstrip("\n"))
    return fp


def _syntax_only(cc: str, src: str, include_dir: str) -> subprocess.CompletedProcess:
    return subprocess.run([cc, "-fsyntax-only", "-std=gnu11", "-I", include_dir, src], capture_output=True, text=True)


# ======================================================================================= QA-GATE-11 (CRITICAL)
def test_function_like_macro_turning_into_a_real_function_with_more_params_is_a_false_compatible(tmp_path):
    """QA-GATE-11 (severity: critical - false 'compatible').

    Real-world shape: a project formalises a macro into a type-safe function and adds a parameter (textbook
    "macro that hides a function" from the adversarial brief) - e.g. zlib-style ``gzgetc`` macro -> inline function,
    or a project adding a required ``level`` argument when promoting ``LOG(msg)`` to a real API.

    OLD: ``#define LOG(msg) ((void)(msg))`` (1 argument). NEW: ``void LOG(const char *msg, int level);`` (2
    arguments, no macro). The project's call site ``LOG("hi");`` passes 1 argument.

    Ground truth (proved below with a real ``-fsyntax-only`` compile): the call compiles clean against OLD, and
    fails against NEW with ``error: too few arguments to function 'LOG'`` - this is a genuine breaking change.

    Observed: ``compat_c.compare()`` (bts_sbom_app/compat_c.py:217-242) resolves ``sym in ofn`` (false, LOG is a
    macro in OLD) then falls to ``sym in omac`` (true): ``n = nmac.get(sym)`` is ``None`` (no macro in NEW), so it
    takes the ``if n is None:`` branch, finds ``sym in nfn`` true (NEW defines it as a function) and does
    ``verified += 1; continue`` - WITHOUT ever comparing ``info["calls"]`` against the new function's parameter
    count. No CMP-C-CALL finding is raised for a call the new prototype provably rejects.
    """
    OLD_H = _d('''
        #ifndef LOGH_H
        #define LOGH_H
        #define LOG(msg) ((void)(msg))
        #endif
    ''')
    NEW_H = _d('''
        #ifndef LOGH_H
        #define LOGH_H
        void LOG(const char *msg, int level);
        #endif
    ''')
    APP = _d('''
        #include "logh.h"
        int main(void) {
            LOG("hi");
            return 0;
        }
    ''')
    base = str(tmp_path)
    old_dir, new_dir = os.path.join(base, "old"), os.path.join(base, "new")
    _w(old_dir, "logh.h", OLD_H)
    _w(new_dir, "logh.h", NEW_H)
    app_path = _w(base, "app/main.c", APP)

    if TC["cc"]:
        r_old = _syntax_only(TC["cc"], app_path, old_dir)
        r_new = _syntax_only(TC["cc"], app_path, new_dir)
        assert r_old.returncode == 0, "ground-truth OLD header must compile clean:\n%s" % r_old.stderr
        assert r_new.returncode != 0 and "too few arguments" in r_new.stderr, (
            "ground-truth NEW header must reject the call:\n%s" % r_new.stderr)

    old_api, new_api = compat_c.api_model({"logh.h": OLD_H}), compat_c.api_model({"logh.h": NEW_H})
    usage = compat_c.usage_of([("app/main.c", APP)], old_api)
    assert usage["symbols"].get("LOG", {}).get("calls"), "the macro call site must be recorded with its argument count"
    cmp = compat_c.compare(usage, old_api, new_api)
    assert any(f["rule"] == "CMP-C-CALL" and f["level"] == compat_c.BREAKING for f in cmp["findings"]), (
        "QA-GATE-11: a 1-argument call must be rejected against a 2-required-argument replacement function; "
        "findings=%r" % cmp["findings"])


# ======================================================================================= QA-GATE-12 (CRITICAL)
def test_function_turning_into_a_function_like_macro_with_fewer_params_is_a_false_compatible(tmp_path):
    """QA-GATE-12 (severity: critical - false 'compatible').

    OLD: ``int DBG(const char *msg, int level);`` (2 required arguments). NEW inlines it as a 1-argument macro:
    ``#define DBG(msg) ((void)(msg))``. The project's call site ``DBG("hi", 1);`` passes 2 arguments.

    Ground truth (proved below): compiles against OLD, fails against NEW with a macro-argument-count error.

    Observed: ``compare()``'s ``sym in ofn`` branch (compat_c.py:217-242) takes ``nf = nfn.get(sym)`` (``None``,
    NEW has no function of that name) and ``nm = nmac.get(sym)`` (the new macro, true) - the removal-guard
    condition is false so it falls straight to ``verified += 1`` and then ``if nf:`` is false, so the entire
    per-call argument-count loop (which only exists inside that ``if nf:`` block) never runs. The 2-argument call
    site is never checked against the macro's 1-parameter list.
    """
    OLD_H = _d('''
        #ifndef DBGH_H
        #define DBGH_H
        int DBG(const char *msg, int level);
        #endif
    ''')
    NEW_H = _d('''
        #ifndef DBGH_H
        #define DBGH_H
        #define DBG(msg) ((void)(msg))
        #endif
    ''')
    APP = _d('''
        #include "dbgh.h"
        int main(void) {
            DBG("hi", 1);
            return 0;
        }
    ''')
    base = str(tmp_path)
    old_dir, new_dir = os.path.join(base, "old"), os.path.join(base, "new")
    _w(old_dir, "dbgh.h", OLD_H)
    _w(new_dir, "dbgh.h", NEW_H)
    app_path = _w(base, "app/main.c", APP)

    if TC["cc"]:
        r_old = _syntax_only(TC["cc"], app_path, old_dir)
        r_new = _syntax_only(TC["cc"], app_path, new_dir)
        assert r_old.returncode == 0, "ground-truth OLD header must compile clean:\n%s" % r_old.stderr
        assert r_new.returncode != 0, "ground-truth NEW macro must reject the 2-argument call:\n%s" % r_new.stderr

    old_api, new_api = compat_c.api_model({"dbgh.h": OLD_H}), compat_c.api_model({"dbgh.h": NEW_H})
    usage = compat_c.usage_of([("app/main.c", APP)], old_api)
    cmp = compat_c.compare(usage, old_api, new_api)
    assert any(f["rule"] == "CMP-C-CALL" and f["level"] == compat_c.BREAKING for f in cmp["findings"]), (
        "QA-GATE-12: a 2-argument call must be rejected against a 1-parameter macro replacement; findings=%r" % cmp["findings"])


# ======================================================================================= QA-GATE-13 (negative control)
def test_enum_value_shift_from_a_middle_insertion_is_caught_as_review(tmp_path):
    """QA-GATE-13 (negative control). Inserting an enumerator in the middle shifts every later one's value; the
    project uses the SHIFTED enumerator by name - this must be flagged (review: "stored or exchanged values change
    meaning"), confirming the task's "enum value shifts when an enumerator is inserted in the middle" scenario is
    handled correctly, not a new defect."""
    OLD_H = "enum mode { M_A, M_B, M_C };\n"           # A=0 B=1 C=2
    NEW_H = "enum mode { M_A, M_X, M_B, M_C };\n"       # A=0 X=1 B=2 C=3 (B, C shifted)
    APP = "#include <h.h>\nint main(void){ return M_C; }\n"
    old_api, new_api = compat_c.api_model({"h.h": OLD_H}), compat_c.api_model({"h.h": NEW_H})
    usage = compat_c.usage_of([("app.c", APP)], old_api)
    cmp = compat_c.compare(usage, old_api, new_api)
    assert any(f["rule"] == "CMP-C-VALUE" and f["symbol"] == "M_C" for f in cmp["findings"])


def _d(s: str) -> str:
    return textwrap.dedent(s).lstrip("\n")
