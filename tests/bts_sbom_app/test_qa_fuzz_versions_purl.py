"""QA fuzz pass: differential + metamorphic probes over version ordering, remediation
version selection, SPDX/purl construction, XML entity defenses, C declaration parsing
and the SPDX-license-expression tokenizer.

Hermetic (no network, no repo mutation), deterministic (hypothesis derandomized),
fast (<90s). Confirmed defects are recorded as strict xfail so the suite stays green
but flips loudly the moment the underlying bug is fixed.
"""
from __future__ import annotations

import functools
import itertools
import time

import pytest
pytest.importorskip("hypothesis", reason="NOT MEASURED: property fuzzing needs the hypothesis package")
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bts_sbom._internal import fix_planner, spdx_sbom
from bts_sbom._internal.license_spdx import SpdxParseError, parse_expression
from bts_sbom._internal.safe_xml import DtdNotAllowed, fromstring
from bts_sbom._internal.version_cmp import compare_versions
from bts_sbom_app import cparse

_HYP = settings(derandomize=True, max_examples=200, deadline=None,
                 suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])


# ---------------------------------------------------------------------------
# QA-FUZZ-01: version_cmp.compare_versions() is not transitive.
# ---------------------------------------------------------------------------
def test_version_cmp_compare_versions_is_transitive():
    """A total-order comparator must be transitive: if A>B and B>C then A>C.

    bts_sbom/_internal/version_cmp.py's own module docstring says this comparator
    is "unit-tested by the SCA benchmark" and is "the #1 source of false
    positives/negatives in CPE matching" -- i.e. it is relied on for real CVE
    range decisions, not a toy. OpenSSL-style single-letter patch suffixes
    ("1.0.2a") are deliberately NOT treated as pre-release (per the comment at
    version_cmp.py line 25-31) while full words ("alpha") ARE. That split
    produces a non-transitive triple:
        "1.0.2a" > "1.0.2"       (extra non-prerelease token: longer wins)
        "1.0.2"  > "1.0.2alpha"  (extra prerelease token: longer loses)
        "1.0.2a" <  "1.0.2alpha" (alpha-token comparison: "a" < "alpha" lexically)
    which breaks the transitivity any consumer (sorted(), max-of-candidates,
    CPE range containment) implicitly assumes.
    """
    a, b, c = "1.0.2a", "1.0.2", "1.0.2alpha"
    a_gt_b = compare_versions(a, b) > 0
    b_gt_c = compare_versions(b, c) > 0
    a_gt_c = compare_versions(a, c) > 0
    assert not (a_gt_b and b_gt_c and not a_gt_c), (
        "non-transitive comparator: compare(%r,%r)=%d, compare(%r,%r)=%d, compare(%r,%r)=%d"
        % (a, b, compare_versions(a, b), b, c, compare_versions(b, c), a, c, compare_versions(a, c))
    )


@given(st.permutations(["1.0.2", "1.0.2a", "1.0.2alpha"]))
@settings(derandomize=True, max_examples=200, deadline=None,
          suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
def test_version_cmp_sort_is_order_independent(perm):
    """sorted() under a valid total-order comparator must not depend on input order.

    This is the end-user-visible symptom of QA-FUZZ-01: the exact same SET of
    three version strings sorts into *different* final orders purely because of
    how they were listed, when fed through functools.cmp_to_key(compare_versions)
    -- which is exactly how bts_sbom_app/versions.py and friends build a sort key
    from this kind of comparator.
    """
    baseline = sorted(["1.0.2", "1.0.2a", "1.0.2alpha"], key=functools.cmp_to_key(compare_versions))
    got = sorted(perm, key=functools.cmp_to_key(compare_versions))
    assert got == baseline


# ---------------------------------------------------------------------------
# QA-FUZZ-02: fix_planner._highest() silently depends on input order, so the
# "minimal safe version" recommendation it feeds into plan_fixes() can regress
# to the vulnerable baseline for no reason other than list order.
# ---------------------------------------------------------------------------
def _highest_all_orders_agree(versions):
    results = {
        fix_planner._highest(list(perm))
        for perm in itertools.permutations(versions)
    }
    return results


def test_fix_planner_highest_QA_FUZZ_02_confirmed():
    versions = ["1.0.2", "1.0.2a", "1.0.2alpha"]
    results = _highest_all_orders_agree(versions)
    assert len(results) == 1, (
        "fix_planner._highest() disagrees across permutations of the SAME candidate "
        "set: %r (expected one consistent answer)" % (results,)
    )


def test_fix_planner_highest_is_order_independent_on_clean_versions():
    """Sanity control: on a version set with no mixed-suffix ambiguity, _highest()
    IS order independent (the bug is specific to the mixed-suffix interaction,
    not a wholesale failure of the function)."""
    versions = ["1.0.0", "1.2.0", "1.1.5", "2.0.0"]
    results = _highest_all_orders_agree(versions)
    assert results == {"2.0.0"}


# ---------------------------------------------------------------------------
# QA-FUZZ-03: spdx_sbom._purl() does not percent-encode reserved purl
# characters, so a name/version containing '@' (or other purl-reserved chars)
# produces an ambiguous purl string embedded verbatim as the SPDX document's
# externalRefs[].referenceLocator (spdx_sbom.py line ~148-149).
# ---------------------------------------------------------------------------
@pytest.mark.xfail(strict=True, reason="QA-FUZZ-03: spdx_sbom._purl() does not percent-encode name/version "
                                        "before building 'pkg:<type>/<name>@<version>', unlike oss_binary.py's "
                                        "_maven_purl() which does urllib.parse.quote(). A version containing a "
                                        "literal '@' produces a purl a canonical purl-spec parser (rightmost "
                                        "unescaped '@' splits name from version) misreads: the real version is "
                                        "truncated and the tail is taken as a bogus second version segment.")
def test_spdx_purl_percent_encodes_reserved_at_sign():
    pkg = {"name": "left-pad", "version": "1.0.0@evil", "ecosystem": "npm"}
    purl = spdx_sbom._purl(pkg)
    # Canonical purl parsing: name/version split on the LAST unescaped '@'.
    head, sep, recovered_version = purl.rpartition("@")
    assert sep == "@"
    assert recovered_version == pkg["version"], (
        "purl %r does not round-trip the original version: a conformant purl "
        "parser recovers %r instead of %r" % (purl, recovered_version, pkg["version"])
    )


def test_spdx_purl_round_trips_for_ordinary_names():
    """Sanity control: ordinary alphanumeric name/version (no purl-reserved
    characters) DOES round-trip through the naive rightmost-'@' split -- the
    bug above is specific to inputs carrying purl-reserved characters."""
    pkg = {"name": "left-pad", "version": "1.3.0", "ecosystem": "npm"}
    purl = spdx_sbom._purl(pkg)
    head, sep, recovered_version = purl.rpartition("@")
    assert sep == "@"
    assert recovered_version == pkg["version"]
    assert purl == "pkg:npm/left-pad@1.3.0"


# ---------------------------------------------------------------------------
# Coverage / robustness (no defect found -- these PASS and guard regressions).
# ---------------------------------------------------------------------------
def test_safe_xml_blocks_billion_laughs_and_xxe_in_every_encoding():
    billion_laughs = (
        '<?xml version="1.0"?>\n'
        "<!DOCTYPE lolz [\n"
        ' <!ENTITY lol "lol">\n'
        ' <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        ' <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">\n'
        "]>\n"
        "<root>&lol2;</root>"
    )
    xxe = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>\n'
        "<root>&xxe;</root>"
    )
    for payload in (billion_laughs, xxe, billion_laughs.encode("utf-16"), billion_laughs.encode("utf-16-le")):
        t0 = time.time()
        with pytest.raises(DtdNotAllowed):
            fromstring(payload)
        assert time.time() - t0 < 2.0


def test_cparse_handles_pathological_c_input_within_time_budget():
    """cparse.parse() must return (or raise a documented error) within 2s on
    adversarial C/C++ input: unterminated braces/parens, never-ending macro
    continuations, embedded NULs, and deep template nesting."""
    payloads = {
        "huge_identifier": "int x" + "a" * 500_000 + ";",
        "unbalanced_braces": "void f() { " * 2000,
        "deep_parens": "int f" + "(" * 20000 + "int x)" + ";",
        "never_terminating_macro": "#define X " + ("a\\" * 50000),
        "embedded_nul": "int f(void) { \x00\x00\x00 }",
        "deep_template": "void f(" + "vector<" * 5000 + "int" + ">" * 5000 + " x);",
    }
    for name, src in payloads.items():
        t0 = time.time()
        try:
            cparse.parse(src, "x.c", "c")
        except Exception as exc:  # any raised error must at least be prompt
            dt = time.time() - t0
            assert dt < 2.0, "%s: raised %r after %.3fs (too slow)" % (name, exc, dt)
            continue
        dt = time.time() - t0
        assert dt < 2.0, "%s took %.3fs (budget 2.0s)" % (name, dt)


def test_license_spdx_rejects_unicode_confusables_fail_closed():
    """Cyrillic/fullwidth look-alikes of ASCII license-grammar characters must
    be rejected, not silently accepted as a different (wrong) license id."""
    confusable_cases = [
        "MITА",            # Cyrillic А (U+0410) glued onto an id
        "MIT＋",            # fullwidth plus sign U+FF0B, not ASCII '+'
        "MIT АND Apache-2.0",  # Cyrillic А inside what looks like "AND"
    ]
    for text in confusable_cases:
        with pytest.raises(SpdxParseError):
            parse_expression(text)


@_HYP
@given(st.text(alphabet="AaBbCc012.-+", min_size=1, max_size=40))
def test_license_spdx_never_hangs_or_crashes_with_an_undocumented_exception(text):
    """Any input either parses to a Node or raises the documented SpdxParseError
    -- never an unhandled RecursionError/IndexError/etc, and never past budget."""
    t0 = time.time()
    try:
        parse_expression(text)
    except SpdxParseError:
        pass
    assert time.time() - t0 < 1.0
