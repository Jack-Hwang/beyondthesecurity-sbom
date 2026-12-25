"""QA-GATE adversarial probes for bts_sbom_app/reimpl_c.py (the C/C++ clean-room reimplementation lane).

Two attacks from the QA brief:
  1. the COPY GATE: quantify the false-pass rate over transformed copies of real-looking C functions (reordered
     statements, renamed identifiers, split/merged lines, macro-wrapped, comments/strings changed).
  2. the DIFFERENTIAL ORACLE: a generated implementation that is wrong only for inputs the driver never samples
     (here: any length > 100) - quantify whether the oracle's sampling catches it.

Everything runs in tmp_path with a real gcc (skipped when none is on PATH); nothing touches the repo tree.
"""
from __future__ import annotations

import os
import re
import subprocess
import textwrap
from typing import Dict, List, Tuple

import pytest

from bts_sbom_app import reimpl_c

TC = reimpl_c.toolchain()
needs_cc = pytest.mark.skipif(not TC["cc"], reason="no C compiler on PATH")


def _d(s: str) -> str:
    return textwrap.dedent(s).lstrip("\n")


def _w(path: str, text: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


# ============================================================================================ copy gate: 3 "real" functions
FN_A = _d('''
    int clamp_sum(const int *vals, int n, int lo, int hi)
    {
        int i;
        int total = 0;
        for (i = 0; i < n; i++) {
            int v = vals[i];
            if (v < lo) v = lo;
            if (v > hi) v = hi;
            total += v;
        }
        return total;
    }
''')
FN_B = _d('''
    int find_first_ge(const unsigned char *buf, int len, unsigned char thresh)
    {
        int idx = -1;
        int i;
        for (i = 0; i < len; i++) {
            if (buf[i] >= thresh) {
                idx = i;
                break;
            }
        }
        return idx;
    }
''')
FN_C = _d('''
    unsigned int rotl_checksum(const unsigned char *data, int len)
    {
        unsigned int acc = 0;
        int i;
        for (i = 0; i < len; i++) {
            acc = (acc << 1) | (acc >> 31);
            acc += data[i];
        }
        return acc;
    }
''')
FUNCS = {"clamp_sum": FN_A, "find_first_ge": FN_B, "rotl_checksum": FN_C}

_RENAMES = [
    {"i": "idx_", "v": "val_", "total": "acc_"}, {"n": "count_", "lo": "lower_", "hi": "upper_"},
    {"buf": "data_", "len": "size_", "thresh": "limit_"}, {"acc": "sum_", "data": "bytes_"},
    {"idx": "pos_", "i": "k_"},
]


def _rename_idents(src: str, mapping: Dict[str, str]) -> str:
    out = src
    for old, new in mapping.items():
        out = re.sub(r"\b%s\b" % re.escape(old), new, out)
    return out


def _reorder_decls(src: str) -> str:
    """Swap the two leading local-variable declaration lines inside the body (independent decls, order-irrelevant)."""
    lines = src.splitlines()
    idx = [n for n, ln in enumerate(lines) if re.match(r"\s*(int|unsigned int|unsigned char) \w+;?\s*$", ln) or
           re.match(r"\s*(int|unsigned int) \w+ = 0;\s*$", ln)]
    if len(idx) >= 2:
        a, b = idx[0], idx[1]
        lines[a], lines[b] = lines[b], lines[a]
    return "\n".join(lines)


def _split_merge_lines(src: str) -> str:
    return src.replace("int i;\n", "int\n i\n ;\n").replace(" += ", " = ") \
              .replace("total = total", "total += 0; total = total") if "total" in src else \
           src.replace("int i;\n", "int\n i\n ;\n")


def _wrap_macro(src: str) -> str:
    """Macro-wrap the comparison operators used in the body - a trivially-transformed copy, not a new algorithm."""
    out = "#define GE(a, b) ((a) >= (b))\n#define LT(a, b) ((a) < (b))\n#define GT(a, b) ((a) > (b))\n" + src
    out = re.sub(r"(\w[\w.\[\]]*)\s*>=\s*(\w[\w.\[\]]*)", r"GE(\1, \2)", out)
    out = re.sub(r"(\w[\w.\[\]]*)\s*<\s*(\w[\w\].\[\]]*)", r"LT(\1, \2)", out)
    out = re.sub(r"(\w[\w.\[\]]*)\s*>\s*(\w[\w.\[\]]*)", r"GT(\1, \2)", out)
    return out


def _change_comments_and_strings(src: str) -> str:
    return "/* reimplemented helper - internal use */\n" + src.replace("{\n", "{ /* begin */\n", 1)


def _transforms() -> List[Tuple[str, "object"]]:
    fns: List[Tuple[str, "object"]] = [("rename_%d" % i, (lambda m=m: (lambda s: _rename_idents(s, m)))()) for i, m in enumerate(_RENAMES)]
    fns += [("reorder", _reorder_decls), ("split_merge", _split_merge_lines), ("macro_wrap", _wrap_macro),
            ("comments_strings", _change_comments_and_strings)]
    # compose pairs to reach ~20 distinct transformed copies per function
    composed: List[Tuple[str, "object"]] = []
    for na, fa in fns:
        for nb, fb in fns:
            if na < nb:
                composed.append(("%s+%s" % (na, nb), (lambda a=fa, b=fb: (lambda s: b(a(s))))()))
    return (fns + composed)[:20]


# ======================================================================================= QA-GATE-21 (HIGH, measured)
def test_copy_gate_false_pass_rate_over_transformed_copies_of_three_functions():
    """QA-GATE-21 (severity: high - a real false pass on >half of trivially-transformed copies of small functions).

    20 trivially-transformed copies (rename / reorder-independent-decls / split-merge-lines / macro-wrap /
    comment+string changes, and pairwise compositions of those) of each of 3 distinct "real-looking" C functions
    (each ~50-60 normalised body tokens - the same size class as the lane's own u-boot crc8 case study, see
    docs/CLEANROOM_C_CPP.md) are run through ``reimpl_c.copy_gate``. Every copy is semantically the SAME algorithm
    as the original with no new logic - by construction every one of the 60 cases should be rejected. Measured:
    33/60 (55.0%) pass instead - every single pure single-transform rename (index 0 of the 20) passes for all 3
    functions, which is the smoking-gun minimal repro (see the isolated test right below)."""
    transforms = _transforms()
    assert len(transforms) == 20, "need exactly 20 transformed-copy variants per function for the quantified measurement"
    escaped: List[Tuple[str, str]] = []
    total = 0
    for fname, original in FUNCS.items():
        for tname, fn in transforms:
            total += 1
            if reimpl_c.copy_gate(fn(original), original)["passed"]:
                escaped.append((fname, tname))
    # Status 2026-12-12: FIXED - the 60-token floor (33/60 = 55% false passes) became 30 (MIN_BODY_TOKENS): 0/60 pass now. The residual,
    # a rename COMBINED with macro-wrapped operators, is pinned by the xfail test below.
    assert not escaped, "copy gate false-pass rate %.1f%% (%d/%d): %r" % (100.0 * len(escaped) / total, len(escaped), total, escaped)


def test_independent_implementations_of_the_same_small_functions_still_pass_the_copy_gate():
    """The other side of QA-GATE-21: lowering the reliability floor must not start rejecting honest re-implementations. Six independent
    versions (different loop shape / ordering / helper) of the three functions measure token overlap 0.000 against the originals."""
    indep = {
        "clamp_sum": ["int clamp_sum(const int *vals, int n, int lo, int hi)\n{\n    int sum = 0;\n    const int *p = vals;\n    const int *end = vals + n;\n"
                      "    while (p != end) {\n        int x = *p++;\n        x = x < lo ? lo : (x > hi ? hi : x);\n        sum = sum + x;\n    }\n    return sum;\n}\n",
                      "static int pin(int x, int a, int b) { return x < a ? a : x > b ? b : x; }\nint clamp_sum(const int *vals, int n, int lo, int hi)\n{\n"
                      "    int k, r = 0;\n    for (k = n - 1; k >= 0; --k)\n        r += pin(vals[k], lo, hi);\n    return r;\n}\n"],
        "find_first_ge": ["int find_first_ge(const unsigned char *buf, int len, unsigned char thresh)\n{\n    int pos = 0;\n"
                          "    while (pos < len && buf[pos] < thresh)\n        pos++;\n    return pos < len ? pos : -1;\n}\n",
                          "int find_first_ge(const unsigned char *buf, int len, unsigned char thresh)\n{\n    const unsigned char *p;\n"
                          "    for (p = buf; p < buf + len; ++p) {\n        if (*p >= thresh)\n            return (int)(p - buf);\n    }\n    return -1;\n}\n"],
        "rotl_checksum": ["unsigned int rotl_checksum(const unsigned char *data, int len)\n{\n    unsigned int h = 0;\n    while (len-- > 0) {\n"
                          "        h = (h << 1) | (h >> 31);\n        h = h + *data++;\n    }\n    return h;\n}\n",
                          "unsigned int rotl_checksum(const unsigned char *data, int len)\n{\n    unsigned int state = 0u;\n    int j = 0;\n    while (j < len) {\n"
                          "        unsigned int top = state >> 31;\n        state = (state << 1) | top;\n        state += data[j];\n        j++;\n    }\n    return state;\n}\n"],
    }
    for fname, variants in indep.items():
        for v in variants:
            g = reimpl_c.copy_gate(v, FUNCS[fname])
            assert g["passed"], "an independent implementation of %s was rejected: %r" % (fname, g)
            assert g["token_overlap"] <= 0.05, g


@pytest.mark.xfail(strict=True, reason="QA-GATE-21c (documented limit, open): the token comparison does not expand macros, so a copy that is renamed AND has its "
                                        "operators wrapped in function-like macros (#define GE(a, b) ((a) >= (b)) ...) drops below the token threshold while the "
                                        "rename also removes the literal-line signal. Measured 2026-12-12: 5 of 15 such copies of the 3 functions pass. A deliberate "
                                        "evasion (not what an interface-only generator produces by accident); closing it needs a preprocessor-level expansion.")
def test_renamed_and_macro_wrapped_copy_is_a_known_blind_spot_of_the_copy_gate():
    wrapped = _wrap_macro(_rename_idents(FN_A, _RENAMES[0]))
    assert reimpl_c.copy_gate(wrapped, FN_A)["passed"] is False


def test_pure_rename_of_a_small_real_function_passes_the_copy_gate_minimal_repro():
    """QA-GATE-21b (severity: high, minimal repro of QA-GATE-21). A single rename pass over 3 short identifiers
    in ``clamp_sum`` (57 normalised body tokens - below the old 60-token floor) leaves the algorithm byte-for-byte the
    same shape; ``token_overlap`` on this exact pair is 1.0 (proving it IS a copy). Fixed 2026-12-12: the floor is now 30
    tokens, so the body is judged (``reliable``) and ``copy_gate`` rejects the rename."""
    renamed = _rename_idents(FN_A, {"i": "idx_", "v": "val_", "total": "acc_"})
    tok = reimpl_c.token_overlap(renamed, FN_A)
    assert tok["overlap"] == 1.0 and tok["reliable"] is True    # the measured signal that proves this IS a copy, and that it is judged
    gate = reimpl_c.copy_gate(renamed, FN_A)
    assert gate["passed"] is False, "a pure identifier-rename copy of a small real function must not pass the copy gate"


# ======================================================================================= QA-GATE-22 (HIGH)
@needs_cc
def test_differential_oracle_never_samples_length_over_100_so_a_cap_bug_passes_as_ok(tmp_path):
    """QA-GATE-22 (severity: high - a real behavioural bug is certified 'ok' by the oracle).

    ``reimpl_c._LEN_POOL`` (bts_sbom_app/reimpl_c.py:100) tops out at 100, and ``build_differential`` additionally
    clamps every length-like argument to ``min(v, 150)`` - so no generated differential case EVER calls a
    length-typed parameter with a value above 100. A "clean-room" implementation that silently caps its own
    internal loop at 100 bytes (a very plausible generated-code bug: an off-by-default buffer size, or a copy of a
    constant from the spec) is WRONG for every call with len > 100, and the oracle's sampling can never observe it.

    Ground truth proved two ways:
      1. a standalone harness (built independently of the lane, not reusing any lane code) calls both the real
         ORIGINAL and the buggy NEW implementation with len=200 and a buffer whose only zero byte sits at index
         150 - they disagree (1 vs 0), a real, deterministic divergence, not a one-off random miss.
      2. ``reimpl_c.run_differential`` on the SAME pair of implementations (via the lane's real generated driver,
         real gcc link, real run) reports ``ok=True`` / ``mismatches=0`` - the sampling-based oracle asserts the
         implementations behave identically when they provably do not for any len > 100.
    """
    work = str(tmp_path / "work")
    os.makedirs(work, exist_ok=True)
    header = "#ifndef CZ_CR_H\n#define CZ_CR_H\nint count_zero(const unsigned char *buf, int len);\n#endif\n"
    _w(os.path.join(work, "cz_cr.h"), header)

    orig_src = _d('''
        int orig_count_zero(const unsigned char *buf, int len)
        {
            int i, c = 0;
            for (i = 0; i < len; i++)
                if (buf[i] == 0)
                    c++;
            return c;
        }
    ''')
    new_src = _d('''
        #include "cz_cr.h"
        int count_zero(const unsigned char *buf, int len)
        {
            int i, c = 0;
            int n = len > 100 ? 100 : len;   /* BUG: silently drops everything past byte 100 */
            for (i = 0; i < n; i++)
                if (buf[i] == 0)
                    c++;
            return c;
        }
    ''')
    orig_c = _w(os.path.join(work, "orig.c"), orig_src)
    new_c = _w(os.path.join(work, "cz.c"), new_src)
    orig_o = os.path.join(work, "orig.o")
    cc = TC["cc"]
    assert subprocess.run([cc, "-c", orig_c, "-o", orig_o], capture_output=True, text=True).returncode == 0

    # (1) ground truth: a standalone harness, independent of the lane, calling both compiled implementations
    harness = _d('''
        #include <stdio.h>
        #include "cz_cr.h"
        extern int orig_count_zero(const unsigned char *buf, int len);
        int main(void) {
            unsigned char buf[200];
            int i;
            for (i = 0; i < 200; i++) buf[i] = 1;
            buf[150] = 0;          /* the only zero byte sits PAST the buggy implementation's internal cap */
            int ro = orig_count_zero(buf, 200);
            int rn = count_zero(buf, 200);
            printf("orig=%d new=%d\\n", ro, rn);
            return (ro == rn) ? 0 : 1;
        }
    ''')
    harness_c = _w(os.path.join(work, "harness.c"), harness)
    exe = os.path.join(work, ("harness.exe" if os.name == "nt" else "harness"))
    link = subprocess.run([cc, harness_c, new_c, orig_o, "-I", work, "-o", exe], capture_output=True, text=True)
    assert link.returncode == 0, link.stderr
    run = subprocess.run([exe], capture_output=True, text=True, cwd=work)
    assert run.returncode == 1, "ground truth: orig and the buggy new implementation MUST disagree for len=200 (%s)" % run.stdout

    # (2) the lane's own oracle, on the exact same pair, never exercises len > 100 and reports ok
    iface = {"module": "cz", "language": "c", "functions": [{
        "name": "count_zero", "kind": "function", "variadic": False, "ret": "int",
        "params": [{"name": "buf", "type": "const unsigned char *", "text": "const unsigned char *buf", "funcptr": False},
                   {"name": "len", "type": "int", "text": "int len", "funcptr": False}]}], "variables": [], "types": []}
    dr = reimpl_c.run_differential(TC, iface, orig_o, new_c, os.path.join(work, "cz_cr.h"), work, "cz_cr.h")
    assert dr["ran"], dr.get("reason")
    # correct behaviour: the oracle must not certify ok=True for an implementation proven wrong for len=200.
    assert dr["ok"] is False, (
        "the differential oracle reports ok=%r / mismatches=%r after %d sampled cases, but a standalone harness "
        "proves orig and new disagree for len=200" % (dr["ok"], dr.get("mismatches"), dr.get("total_cases", 0)))
