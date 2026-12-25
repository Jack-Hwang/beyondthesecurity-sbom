"""QA known-answer tests for the reachability HONEST VERDICT CONTRACT.

Target: bts_sbom.reachability.ReachabilityEngine / enrich_sca_vulns, which link
SCA CVE findings to the call graph built by bts_sbom._internal.callgraph.

Method: every fixture is a small C/C++ source tree built in tmp_path where the
test KNOWS BY CONSTRUCTION whether the "vulnerable" function is reachable from
main. Ground truth for a subset is cross-checked by actually compiling and
running the program with gcc (the binary prints which function ran) so the
dynamic result is the oracle, independent of the static analyzer's own logic.

The dangerous failure direction documented in reachability.py's module
docstring is a FALSE 'UNREACHABLE' verdict. These tests are written to catch
that direction specifically: wherever the true/ambiguous answer is "we cannot
be sure", the only acceptable verdicts are REACHABLE (if a path truly exists)
or REACHABILITY_UNKNOWN -- never UNREACHABLE.

Hermetic: everything lives under tmp_path. No repo files are modified.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import textwrap

import pytest

from bts_sbom.reachability import (
    ReachabilityEngine,
    VERDICT_REACHABLE,
    VERDICT_UNREACHABLE,
    VERDICT_UNKNOWN,
    enrich_sca_vulns,
)

GCC = shutil.which("gcc")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _write(tmp_path, files: dict) -> list:
    paths = []
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content), encoding="utf-8")
        paths.append(str(p))
    return paths


def _vuln(cve_id="CVE-QA-0001", functions=("vuln_func",), **kw):
    v = {"cve_id": cve_id, "package": "qa-pkg", "version": "1.0",
         "affected_functions": list(functions)}
    v.update(kw)
    return v


def _declared_complete(paths):
    return {"mode": "declared", "declared_complete": True,
            "translation_units": list(paths)}


def _run_gcc(tmp_path, sources, exe_name="a"):
    """Compile sources with gcc and run the resulting binary. Returns stdout.
    Skips (not fails) the calling test if gcc is unavailable."""
    if GCC is None:
        pytest.skip("gcc not available")
    exe = tmp_path / (exe_name + (".exe" if os.name == "nt" else ""))
    cmd = [GCC, "-O0", "-w", "-o", str(exe)] + list(sources)
    cp = subprocess.run(cmd, cwd=str(tmp_path), capture_output=True, text=True)
    assert cp.returncode == 0, f"gcc failed: {cp.stderr}"
    rp = subprocess.run([str(exe)], cwd=str(tmp_path), capture_output=True, text=True)
    return rp.stdout


# --------------------------------------------------------------------------
# 1. direct call -> REACHABLE (gcc cross-checked)
# --------------------------------------------------------------------------

def test_direct_call_is_reachable_and_matches_gcc_oracle(tmp_path):
    src = _write(tmp_path, {"main.c": """
        #include <stdio.h>
        void vuln_func(void) { printf("VULN_RAN\\n"); }
        int main(void) { vuln_func(); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE
    assert res[0].reachable_via == ["main", "vuln_func"]

    out = _run_gcc(tmp_path, src)
    assert "VULN_RAN" in out, "dynamic oracle: vuln_func really does run"


# --------------------------------------------------------------------------
# 2. transitive chain (3 hops) -> REACHABLE
# --------------------------------------------------------------------------

def test_transitive_chain_is_reachable(tmp_path):
    src = _write(tmp_path, {"main.c": """
        void vuln_func(void) {}
        void mid_b(void) { vuln_func(); }
        void mid_a(void) { mid_b(); }
        int main(void) { mid_a(); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE
    assert res[0].reachable_via == ["main", "mid_a", "mid_b", "vuln_func"]


# --------------------------------------------------------------------------
# 3. recursion / mutual recursion -> REACHABLE, no infinite loop
# --------------------------------------------------------------------------

def test_direct_recursion_still_reachable_no_hang(tmp_path):
    src = _write(tmp_path, {"main.c": """
        void vuln_func(int n) { if (n > 0) vuln_func(n - 1); }
        int main(void) { vuln_func(3); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE


def test_mutual_recursion_reachable_no_hang(tmp_path):
    src = _write(tmp_path, {"main.c": """
        void ping(int n);
        void vuln_func(int n) { if (n > 0) ping(n - 1); }
        void ping(int n) { if (n > 0) vuln_func(n - 1); }
        int main(void) { ping(5); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE


# --------------------------------------------------------------------------
# 4. function pointer in a plain variable -> must NOT be falsely UNREACHABLE
# --------------------------------------------------------------------------

def test_function_pointer_variable_indirection_never_false_unreachable(tmp_path):
    """fp = vuln_func; fp();  -- no '&' address-of, no call-argument
    registration pattern either. The analyzer cannot see this is a call to
    vuln_func (it only sees an indirect call to the unresolved symbol 'fp'),
    so the honest answer is UNKNOWN, never a confident UNREACHABLE."""
    src = _write(tmp_path, {"main.c": """
        typedef void (*fp_t)(void);
        void vuln_func(void) {}
        void caller(void) {
            fp_t fp = vuln_func;
            fp();
        }
        int main(void) { caller(); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict != VERDICT_UNREACHABLE
    assert res[0].verdict == VERDICT_UNKNOWN


# --------------------------------------------------------------------------
# 5. function pointer stored in an array -> never false UNREACHABLE
# --------------------------------------------------------------------------

def test_function_pointer_array_never_false_unreachable(tmp_path):
    src = _write(tmp_path, {"main.c": """
        typedef void (*fp_t)(void);
        void other(void) {}
        void vuln_func(void) {}
        fp_t handlers[3] = { other, vuln_func, 0 };
        void caller(void) { handlers[1](); }
        int main(void) { caller(); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict != VERDICT_UNREACHABLE


# --------------------------------------------------------------------------
# 6. function pointer stored in a struct member (ops-table) -> never false
#    UNREACHABLE
# --------------------------------------------------------------------------

def test_function_pointer_struct_member_never_false_unreachable(tmp_path):
    src = _write(tmp_path, {"main.c": """
        typedef struct { void (*init)(void); } ops_t;
        void vuln_func(void) {}
        ops_t my_ops = { vuln_func };
        void caller(ops_t *o) { o->init(); }
        int main(void) { caller(&my_ops); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict != VERDICT_UNREACHABLE


# --------------------------------------------------------------------------
# 7. callbacks registered then invoked by the RUNTIME/framework, never
#    called directly in our source -> must be UNKNOWN, never UNREACHABLE
# --------------------------------------------------------------------------

@pytest.mark.parametrize("registration", [
    'signal(SIGINT, vuln_func);',
    'qsort(arr, 2, sizeof(int), vuln_func);',
    'atexit(vuln_func);',
    'pthread_create(&tid, 0, vuln_func, 0);',
])
def test_registered_callback_never_directly_called_is_unknown(tmp_path, registration):
    src = _write(tmp_path, {"main.c": f"""
        #include <signal.h>
        #include <stdlib.h>
        int vuln_func(void *arg) {{ return 0; }}
        int arr[2];
        void *tid;
        int main(void) {{
            {registration}
            return 0;
        }}
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_UNKNOWN, (
        f"registration pattern {registration!r} must never be downgraded to "
        f"UNREACHABLE; got {res[0].verdict}")
    assert res[0].verdict != VERDICT_UNREACHABLE


# --------------------------------------------------------------------------
# 8. virtual dispatch / vtables in C++: ambiguous same-name override must
#    resolve to UNKNOWN, never a false REACHABLE *or* false UNREACHABLE
# --------------------------------------------------------------------------

def test_virtual_dispatch_same_name_override_is_not_false_unreachable(tmp_path):
    """Base::handle is never called; only Derived::handle (the override) is
    vulnerable and IS called via a base-class pointer (classic virtual
    dispatch). The analyzer does not build/consult a vtable in the
    reachability path (verified: ReachabilityEngine uses bare-name adjacency
    only), so this is at minimum required to not claim UNREACHABLE for the
    truly-called override."""
    src = _write(tmp_path, {"main.cpp": """
        struct Base { virtual void handle(void) {} };
        struct Derived : Base { void handle(void) override {} };
        void vuln_func(void) {}
        struct Derived2 : Base { void handle(void) override { vuln_func(); } };
        int main(void) {
            Base *b = new Derived2();
            b->handle();
            return 0;
        }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict != VERDICT_UNREACHABLE


# --------------------------------------------------------------------------
# 9. templates: a call to a template function that internally calls the
#    vulnerable function -> REACHABLE
# --------------------------------------------------------------------------

def test_template_function_body_call_is_reachable(tmp_path):
    src = _write(tmp_path, {"main.cpp": """
        void vuln_func(void) {}
        template <typename T>
        T wrapper(T x) { vuln_func(); return x; }
        int main(void) { return wrapper<int>(1); }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE


# --------------------------------------------------------------------------
# 10. macro that hides a call -> the regex parser cannot see through the
#     macro; if that is the ONLY call site, the honest answer is UNKNOWN
#     (never UNREACHABLE) -- this matches the documented
#     "macro-generated... calls are not visible" caveat.
# --------------------------------------------------------------------------

def test_macro_hidden_call_is_unknown_not_unreachable(tmp_path):
    src = _write(tmp_path, {"main.c": """
        void vuln_func(void) {}
        #define CALL_VULN() vuln_func()
        int main(void) { CALL_VULN(); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict != VERDICT_UNREACHABLE
    assert res[0].verdict == VERDICT_UNKNOWN


# --------------------------------------------------------------------------
# 11. conditional compilation (#if 0 / #ifdef UNDEFINED): the analyzer has NO
#     preprocessor, so it is control-flow-insensitive to #if in BOTH
#     directions. Ground truth via gcc: with the macro undefined the branch
#     is compiled out and the function is dynamically dead. Measured: the
#     static analyzer still reports REACHABLE regardless -- this is the SAFE
#     over-approximation direction (never hides a real vuln), documented
#     here as a measured precision gap, not a false-UNREACHABLE defect.
# --------------------------------------------------------------------------

def test_conditional_compilation_is_over_approximated_safe_direction(tmp_path):
    src = _write(tmp_path, {"main.c": """
        #include <stdio.h>
        void vuln_func(void) { printf("VULN_RAN\\n"); }
        int main(void) {
        #ifdef NEVER_DEFINED_FEATURE
            vuln_func();
        #endif
            return 0;
        }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    # Measured characteristic: textual match ignores the #ifdef guard and
    # reports REACHABLE even though NEVER_DEFINED_FEATURE is never defined.
    assert res[0].verdict == VERDICT_REACHABLE

    out = _run_gcc(tmp_path, src)
    assert "VULN_RAN" not in out, (
        "dynamic oracle: with the feature macro undefined, vuln_func never "
        "actually runs -- the static verdict over-approximates (safe "
        "direction: it never hides a real vuln, but it is not precise)")


# --------------------------------------------------------------------------
# 12. static functions with the SAME NAME in different translation units:
#     bare-name collision must downgrade to UNKNOWN, never silently bind to
#     the wrong definition and claim REACHABLE or UNREACHABLE with confidence
# --------------------------------------------------------------------------

def test_same_name_static_collision_downgrades_to_unknown(tmp_path):
    """TU 'a.c' has main() -> helper() where a.c's own static helper() does
    NOT call vuln_func. TU 'b.c' has an unrelated static helper() that DOES
    call vuln_func, but b.c's helper is never invoked from main. True
    (dynamic) ground truth is UNREACHABLE. Because the bare-name graph
    cannot tell the two 'helper' definitions apart, the honest verdict must
    be UNKNOWN, not a confident claim either way."""
    src = _write(tmp_path, {
        "a.c": """
            #include <stdio.h>
            void vuln_func(void) { printf("VULN_RAN\\n"); }
            static void helper(void) { printf("A_HELPER\\n"); }
            int main(void) { helper(); return 0; }
        """,
        "b.c": """
            void vuln_func(void);
            static void helper(void) { vuln_func(); }
            void unused_entry(void) { helper(); }
        """,
    })
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_UNKNOWN
    assert "collision" in " ".join(res[0].unknown_reasons).lower() or \
           "collision" in res[0].detail.lower()

    # dynamic oracle: a.c's helper() never calls vuln_func, even though b.c's
    # unrelated same-named helper() (never invoked from main) does
    out = _run_gcc(tmp_path, src)
    assert "VULN_RAN" not in out
    assert "A_HELPER" in out


# --------------------------------------------------------------------------
# 13. dead/unreachable branch (if (0)) still textually matched -> over-
#     approximates REACHABLE (safe direction), confirmed against gcc oracle
# --------------------------------------------------------------------------

def test_dead_branch_call_is_over_approximated_not_hidden(tmp_path):
    src = _write(tmp_path, {"main.c": """
        #include <stdio.h>
        void vuln_func(void) { printf("VULN_RAN\\n"); }
        int main(void) {
            if (0) { vuln_func(); }
            return 0;
        }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE  # over-approximation; safe direction

    out = _run_gcc(tmp_path, src)
    assert "VULN_RAN" not in out  # dynamically dead


# --------------------------------------------------------------------------
# 14. header-inline function call -> REACHABLE
# --------------------------------------------------------------------------

def test_header_inline_function_call_is_reachable(tmp_path):
    src = _write(tmp_path, {
        "lib.h": """
            static inline void helper_inline(void);
            void vuln_func(void);
            static inline void helper_inline(void) { vuln_func(); }
        """,
        "main.c": """
            #include "lib.h"
            void vuln_func(void) {}
            int main(void) { helper_inline(); return 0; }
        """,
    })
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE


# --------------------------------------------------------------------------
# 15. dlsym / dynamic loading -> must yield UNKNOWN, never UNREACHABLE
# --------------------------------------------------------------------------

def test_dlsym_dynamic_load_is_never_unreachable(tmp_path):
    src = _write(tmp_path, {"main.c": """
        #include <dlfcn.h>
        typedef void (*fn_t)(void);
        void vuln_func(void) {}
        void loader(void *handle) {
            fn_t fn = (fn_t)dlsym(handle, "vuln_func");
            fn();
        }
        int main(void) { loader(0); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict != VERDICT_UNREACHABLE
    assert res[0].verdict == VERDICT_UNKNOWN


def test_dlsym_with_no_other_unresolved_symbol_still_not_unreachable(tmp_path):
    """Isolates the dlsym case from the 'any external call taints the whole
    graph' confound: here the ONLY externally-unresolved name anywhere in
    the sources is dlsym itself/the cast target. Even in this minimal form
    the verdict must not be UNREACHABLE."""
    src = _write(tmp_path, {"main.c": """
        extern void *dlsym(void *handle, const char *symbol);
        typedef void (*fn_t)(void);
        void vuln_func(void) {}
        fn_t resolve_target(void *handle) {
            return (fn_t)dlsym(handle, "vuln_func");
        }
        int main(void) {
            fn_t fn = resolve_target(0);
            fn();
            return 0;
        }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict != VERDICT_UNREACHABLE


# --------------------------------------------------------------------------
# 16. main vs library entry points: no main / no default entry point defined
#     -> UNKNOWN for everything (nothing to anchor a BFS root on)
# --------------------------------------------------------------------------

def test_no_main_no_effective_entry_point_is_unknown(tmp_path):
    src = _write(tmp_path, {"lib.c": """
        void vuln_func(void) {}
        void library_api(void) { vuln_func(); }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_UNKNOWN
    assert any("no effective entry point" in r for r in res[0].unknown_reasons)
    assert res[0].root_completeness["roots_resolved"] is False


def test_custom_library_entry_points_make_it_reachable(tmp_path):
    """Same library, but the caller declares its real entry points (e.g. a
    library's public API surface) instead of relying on main()-shaped
    defaults -- this should now resolve normally."""
    src = _write(tmp_path, {"lib.c": """
        void vuln_func(void) {}
        void library_api(void) { vuln_func(); }
    """})
    eng = ReachabilityEngine(entry_points={"library_api"},
                             build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_REACHABLE


# --------------------------------------------------------------------------
# 17. incomplete graphs: unresolved indirect calls downgrade confidence to
#     UNKNOWN even when a *different* vuln function truly has no path
# --------------------------------------------------------------------------

def test_unresolved_callee_elsewhere_blocks_unreachable_for_unrelated_vuln(tmp_path):
    src = _write(tmp_path, {"main.c": """
        void vuln_func(void) {}
        void unrelated_thing(void) {}
        void does_ffi(void) { some_external_only_function(); }
        int main(void) { unrelated_thing(); does_ffi(); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    # vuln_func is defined, never called anywhere -- but the graph is not
    # complete (some_external_only_function leaves the analyzed graph), so
    # UNREACHABLE is not provable.
    assert res[0].verdict == VERDICT_UNKNOWN
    assert any("leave the analyzed graph" in r for r in res[0].unknown_reasons)


def test_fully_resolved_graph_can_legitimately_say_unreachable(tmp_path):
    """Sanity check that the engine CAN still say UNREACHABLE when every
    completeness assumption genuinely holds (no callbacks, no collisions,
    no unresolved callees, declared-complete build model, resolved entries).
    Without this, 'never produces a false UNREACHABLE' would be trivially
    true only because the engine never produces UNREACHABLE at all."""
    src = _write(tmp_path, {"main.c": """
        void vuln_func(void) {}
        void unrelated_thing(void) {}
        int main(void) { unrelated_thing(); return 0; }
    """})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_UNREACHABLE
    assert res[0].assumptions  # assumptions are disclosed, per the contract


# --------------------------------------------------------------------------
# 18. empty / garbage / huge inputs
# --------------------------------------------------------------------------

def test_empty_source_list_is_unknown_for_every_vuln():
    eng = ReachabilityEngine()
    res = eng.analyze([], [_vuln(), _vuln(cve_id="CVE-QA-0002")])
    assert len(res) == 2
    assert all(r.verdict == VERDICT_UNKNOWN for r in res)


def test_garbage_non_c_content_is_unknown_not_crash(tmp_path):
    src = _write(tmp_path, {"garbage.c": "}}}{{{ ][ ;;; <<<>>> \x00\x01 not C at all"})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    res = eng.analyze(src, [_vuln()])
    assert res[0].verdict == VERDICT_UNKNOWN


def test_missing_source_file_recorded_as_failed_not_silently_dropped(tmp_path):
    missing = str(tmp_path / "does_not_exist.c")
    eng = ReachabilityEngine(build_model=_declared_complete([missing]))
    res = eng.analyze([missing], [_vuln()])
    assert res[0].verdict == VERDICT_UNKNOWN


def test_huge_input_completes_quickly_and_is_internally_consistent(tmp_path):
    """1000 chained functions; vuln_func sits in the middle of the chain.
    This exercises BFS performance/robustness, not just a 2-node graph."""
    n = 1000
    lines = ["void f0(void) {}"]
    for i in range(1, n):
        if i == n // 2:
            lines.append(f"void vuln_func(void) {{}}")
            lines.append(f"void f{i}(void) {{ vuln_func(); f{i-1}(); }}")
        else:
            lines.append(f"void f{i}(void) {{ f{i-1}(); }}")
    lines.append(f"int main(void) {{ f{n-1}(); return 0; }}")
    src = _write(tmp_path, {"huge.c": "\n".join(lines)})
    eng = ReachabilityEngine(build_model=_declared_complete(src))
    import time
    t0 = time.time()
    res = eng.analyze(src, [_vuln()])
    elapsed = time.time() - t0
    assert res[0].verdict == VERDICT_REACHABLE
    assert elapsed < 10.0


# --------------------------------------------------------------------------
# 19. enrich_sca_vulns pipeline surface (how verdicts reach the VEX/SBOM
#     path) -- UNKNOWN must never surface as exploitable=false
# --------------------------------------------------------------------------

def test_enrich_sca_vulns_unknown_never_implies_not_exploitable(tmp_path):
    src = _write(tmp_path, {"lib.c": """
        void vuln_func(void) {}
    """})
    vulns = [_vuln()]
    enrich_sca_vulns(vulns, src)
    v = vulns[0]
    assert v["reachability"] == VERDICT_UNKNOWN
    assert v["vulnerability_present"] == "asserted_by_advisory_match"
    assert v["reachability_exploitable"] is None  # never a downgrade signal


def test_enrich_sca_vulns_reachable_path_is_preserved_for_vex(tmp_path):
    src = _write(tmp_path, {"main.c": """
        void vuln_func(void) {}
        int main(void) { vuln_func(); return 0; }
    """})
    vulns = [_vuln()]
    enrich_sca_vulns(vulns, src)
    v = vulns[0]
    assert v["reachability"] == VERDICT_REACHABLE
    assert v["reachability_path"] == ["main", "vuln_func"]
    assert v["vulnerability_present"] == "asserted_by_advisory_match"
