"""QA unit-coverage pass: bts_sbom/_internal/version_cmp.py (tolerant version
comparator used by CPE / CVE version-range matching).

Every assertion here has a known-answer oracle: either a documented invariant
from the module's own docstring (OpenSSL single-letter suffix ordering, the
pre-release-token tail rule, RPM epoch priority over version magnitude) or a
hand-computed value from the stated algorithm. The one already-known defect
(QA-FUZZ-01, non-transitivity of compare_versions across mixed OpenSSL-letter
vs full-word suffixes) has its own xfail test in
tests/bts_sbom_app/test_qa_fuzz_versions_purl.py and is deliberately not
duplicated here.

Hermetic: pure functions, no I/O, no network.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bts_sbom._internal import version_cmp as vc  # noqa: E402


# --------------------------------------------------------------------------- compare() / wrappers
def test_compare_basic_numeric_ordering():
    assert vc.compare("1.2.3", "1.2.3") == 0
    assert vc.compare("1.2.3", "1.2.4") == -1
    assert vc.compare("1.10.0", "1.9.0") == 1   # numeric, not lexicographic: 10 > 9


def test_compare_debian_epoch_and_v_prefix_are_stripped():
    assert vc.compare("v1.2.3", "1.2.3") == 0
    assert vc.compare("1:2.3", "2.3") == 0        # epoch stripped by compare() itself (not epoch-aware)


def test_compare_numeric_token_outranks_alpha_token_same_position():
    # documented rule: "1.0 vs 1.a -> 0 > a, numeric is greater"
    assert vc.compare("1.0", "1.a") == 1
    assert vc.compare("1.a", "1.0") == -1


def test_compare_openssl_single_letter_patch_suffix_is_greater_than_bare_base():
    # module docstring: single-letter suffixes ("1.0.2a") are deliberately NOT
    # pre-release words, so the EXTRA-token-wins rule applies: 1.0.2a > 1.0.2.
    assert vc.compare("1.0.2a", "1.0.2") == 1
    assert vc.compare("1.0.2", "1.0.2a") == -1


def test_compare_openssl_single_letter_suffixes_order_alphabetically():
    # "1.0.2a" ... "1.0.2u" ordering used for real OpenSSL releases.
    assert vc.compare("1.0.2a", "1.0.2m") == -1
    assert vc.compare("1.0.2u", "1.0.2a") == 1
    assert vc.compare("1.0.2m", "1.0.2m") == 0


def test_compare_full_word_prerelease_token_sorts_before_base():
    # documented tail rule: an extra PRE-RELEASE token makes the longer side LESS.
    assert vc.compare("1.0.2", "1.0.2rc1") == 1
    assert vc.compare("1.0.2", "1.0.2alpha") == 1
    assert vc.compare("1.0.2", "1.0.2beta") == 1
    assert vc.compare("1.0.2rc1", "1.0.2") == -1


def test_compare_wrapper_functions_agree_with_compare():
    assert vc.lt("1.0.0", "1.0.1") is True
    assert vc.le("1.0.0", "1.0.0") is True
    assert vc.gt("1.0.1", "1.0.0") is True
    assert vc.ge("1.0.0", "1.0.0") is True
    assert vc.eq("1.0.0", "1.0.0") is True
    assert vc.lt("1.0.1", "1.0.0") is False


# --------------------------------------------------------------------------- _detect_format
def test_detect_format_classifies_each_family():
    assert vc._detect_format("1:2.3.4") == "rpm_epoch"
    assert vc._detect_format("2:1.2.3-4.el8") == "rpm_epoch"
    assert vc._detect_format("v0.0.0-20240101-abcdef012345") == "go_pseudo"
    assert vc._detect_format("2023") == "calver"
    assert vc._detect_format("2023.11") == "calver"
    assert vc._detect_format("2023.11.05") == "calver"
    assert vc._detect_format("1.2.3") == "semver"   # generic fallback label
    assert vc._detect_format("5.4.0-rc1") == "semver"


# --------------------------------------------------------------------------- _parse_rpm
def test_parse_rpm_full_epoch_version_release():
    assert vc._parse_rpm("2:1.2.3-4.el8") == (2, "1.2.3", "4.el8")


def test_parse_rpm_epoch_no_release():
    assert vc._parse_rpm("1:2.3.4") == (1, "2.3.4", "")


def test_parse_rpm_no_epoch_treated_as_zero():
    assert vc._parse_rpm("1.2.3-4") == (0, "1.2.3", "4")
    assert vc._parse_rpm("1.2.3") == (0, "1.2.3", "")


# --------------------------------------------------------------------------- RPM epoch comparator
def test_compare_versions_rpm_epoch_outranks_version_magnitude():
    # Documented priority: Epoch > Version > Release. An epoch-1 package must
    # beat an epoch-0 package even though the bare version number is smaller.
    assert vc.compare_versions("1:2.0", "3.0") == 1
    assert vc.compare_versions("3.0", "1:2.0") == -1


def test_compare_versions_rpm_epoch_equal_falls_through_to_version_then_release():
    assert vc.compare_versions("2:1.2.3-4.el8", "2:1.2.3-5.el8") == -1   # release lex compare
    assert vc.compare_versions("2:1.2.3-4.el8", "2:1.2.4-1.el8") == -1  # version wins over release
    assert vc.compare_versions("1:2.3.4", "1:2.3.4") == 0


# --------------------------------------------------------------------------- Go pseudo-version comparator
def test_compare_versions_go_pseudo_always_loses_to_real_tag():
    assert vc.compare_versions("v0.0.0-20240101-abcdef012345", "v1.0.0") == -1
    assert vc.compare_versions("v1.0.0", "v0.0.0-20240101-abcdef012345") == 1


def test_compare_versions_go_pseudo_pair_orders_by_embedded_date():
    older = "v0.0.0-20200101-aaaaaaaaaaaa"
    newer = "v0.0.0-20240101-bbbbbbbbbbbb"
    assert vc.compare_versions(older, newer) == -1
    assert vc.compare_versions(newer, older) == 1
    assert vc.compare_versions(older, older) == 0


# --------------------------------------------------------------------------- CalVer comparator
def test_compare_versions_calver_missing_components_default_to_zero():
    assert vc.compare_versions("2023", "2023.1") == -1
    assert vc.compare_versions("2023.1", "2023.1.15") == -1
    assert vc.compare_versions("2023", "2023") == 0
    assert vc.compare_versions("2024", "2023.12.31") == 1


def test_compare_versions_dispatch_requires_both_sides_calver():
    # One side a plain 3-part dotted version (not 4-digit-year calver) must
    # NOT be routed through the calver comparator; it falls to generic.
    assert vc._detect_format("1.2.3") != "calver"
    # sanity: dispatcher still returns a defined, self-consistent answer
    assert vc.compare_versions("1.2.3", "1.2.4") == vc.compare("1.2.3", "1.2.4")


# --------------------------------------------------------------------------- generic fallback via dispatcher
def test_compare_versions_generic_dispatch_matches_compare():
    assert vc.compare_versions("1.0.2a", "1.0.2") == vc.compare("1.0.2a", "1.0.2")
    assert vc.compare_versions("5.4.0-rc1", "5.4.0") == vc.compare("5.4.0-rc1", "5.4.0")
