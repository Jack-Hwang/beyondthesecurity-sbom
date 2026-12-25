"""QA unit-coverage pass: bts_sbom/_internal/version_ranges.py (ecosystem-aware
vulnerable-version-range evaluation -- the core CVE-matching logic).

Known-answer oracles used here (all independent of this implementation):
  - the canonical SemVer 2.0.0 spec precedence-example chain (semver.org §11)
  - the PEP 440 "summary of permitted suffixes and relative ordering" chain
    (python packaging spec)
  - the npm-semver caret/tilde range spec (github.com/npm/node-semver)
  - the module's OWN docstring OSV range-event example
A false negative (missed vulnerable version) is the dangerous direction per
the task brief, so range-containment ("Interval.contains") is tested at both
boundaries of every interval, not just the interior.
"""
from __future__ import annotations

import functools
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bts_sbom._internal import version_ranges as vr  # noqa: E402


# --------------------------------------------------------------------------- detect_ordering
def test_detect_ordering_maps_known_ecosystems():
    assert vr.detect_ordering("npm") == "semver"
    assert vr.detect_ordering("PyPI") == "pep440"
    assert vr.detect_ordering("pypi") == "pep440"
    assert vr.detect_ordering("Maven") == "maven"
    assert vr.detect_ordering("crates.io") == "semver"
    assert vr.detect_ordering("unknown-ecosystem-xyz") == "generic"
    assert vr.detect_ordering("") == "generic"
    assert vr.detect_ordering(None) == "generic"


def test_detect_ordering_range_type_overrides_ecosystem():
    # a SEMVER range type selects the semver comparator for ecosystems with no version syntax of their own ...
    assert vr.detect_ordering("npm", range_type="SEMVER") == "semver"
    assert vr.detect_ordering("Debian:12", range_type="SEMVER") == "semver"
    assert vr.detect_ordering(None, range_type="SEMVER") == "semver"


def test_detect_ordering_semver_range_type_never_overrides_pep440_or_maven():
    # ... but never for an ecosystem whose own ordering is PEP 440 / Maven: CVE-mirror records label PyPI ranges
    # SEMVER, and reading "1.11.post1" as an unparsable semver hid a vulnerable version (QA-MATCH-01).
    assert vr.detect_ordering("PyPI", range_type="SEMVER") == "pep440"
    assert vr.detect_ordering("pypi", range_type="semver") == "pep440"
    assert vr.detect_ordering("Maven", range_type="SEMVER") == "maven"
    assert vr.affects("1.11.post1", "PyPI",
                      events=[{"introduced": "1.11.0"}, {"fixed": "1.11.28"}], range_type="SEMVER") is True


def test_detect_ordering_distro_qualifier_preserves_base_prefix_match():
    # "Debian:12" is not literally in the table but its base "debian" is not
    # either (the table only lists package-manager ecosystems); confirm the
    # documented fallback to "generic" for distro-qualified strings.
    assert vr.detect_ordering("Debian:12") == "generic"
    assert vr.detect_ordering("npm:something") == "semver"  # prefix match on base


# --------------------------------------------------------------------------- SemVer precedence (spec chain)
def test_compare_eco_semver_matches_the_canonical_spec_precedence_chain():
    chain = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
             "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
    sorted_chain = sorted(chain, key=functools.cmp_to_key(
        lambda a, b: vr.compare_eco(a, b, "semver")))
    assert sorted_chain == chain, "violates SemVer 2.0.0 spec precedence example (semver.org #11)"


def test_compare_eco_semver_build_metadata_is_ignored():
    assert vr.compare_eco("1.2.3+build1", "1.2.3+build2", "semver") == 0
    assert vr.compare_eco("1.2.3+build1", "1.2.3", "semver") == 0


# --------------------------------------------------------------------------- PEP 440 ordering chain
def test_compare_eco_pep440_matches_the_spec_ordering_chain():
    chain = ["1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12",
              "1.0b1.dev456", "1.0b2", "1.0b2.post345.dev456", "1.0b2.post345",
              "1.0rc1.dev456", "1.0rc1", "1.0", "1.0.post456.dev34",
              "1.0.post456", "1.1.dev1"]
    sorted_chain = sorted(chain, key=functools.cmp_to_key(
        lambda a, b: vr.compare_eco(a, b, "pep440")))
    assert sorted_chain == chain, "violates PEP 440 relative-ordering example"


def test_compare_eco_pep440_epoch_outranks_release_number():
    assert vr.compare_eco("1!1.0", "2.0", "pep440") == 1   # epoch 1 beats epoch 0 regardless of release


def test_compare_eco_pep440_release_zero_padding():
    assert vr.compare_eco("1.0", "1.0.0", "pep440") == 0


# --------------------------------------------------------------------------- Maven ordering
def test_compare_eco_maven_qualifier_precedence():
    assert vr.compare_eco("1.0-alpha", "1.0-beta", "maven") == -1
    assert vr.compare_eco("1.0-beta", "1.0-rc1", "maven") == -1
    assert vr.compare_eco("1.0-rc1", "1.0", "maven") == -1       # rc < final
    assert vr.compare_eco("1.0", "1.0-sp1", "maven") == -1       # final < sp
    assert vr.compare_eco("1.0", "1.0.0", "maven") == 0          # zero-padded release equality


def test_compare_eco_unparsable_falls_back_to_generic_tolerant_compare():
    from bts_sbom._internal import version_cmp
    # "1.0.2a" is not a clean SemVer string under the strict _semver_key regex's
    # pre-release grammar in the way the generic comparator treats it; verify
    # the fallback delegates to version_cmp.compare_versions consistently.
    a, b = "1.0.2a", "1.0.2m"
    assert vr.compare_eco(a, b, "generic") == version_cmp.compare_versions(a, b)


# --------------------------------------------------------------------------- Interval.contains
def test_interval_contains_half_open_default_boundaries():
    iv = vr.Interval(low="1.0.0", high="2.0.0")
    assert iv.contains("1.0.0", "semver") is True     # low inclusive
    assert iv.contains("1.9.9", "semver") is True
    assert iv.contains("2.0.0", "semver") is False     # high EXCLUSIVE (OSV fixed semantics)
    assert iv.contains("0.9.9", "semver") is False
    assert iv.contains("2.0.1", "semver") is False


def test_interval_contains_last_affected_is_inclusive():
    iv = vr.Interval(low="1.0.0", high="2.0.3", high_inclusive=True)
    assert iv.contains("2.0.3", "semver") is True
    assert iv.contains("2.0.4", "semver") is False


def test_interval_contains_unbounded_both_sides():
    iv = vr.Interval()
    assert iv.contains("0.0.1", "semver") is True
    assert iv.contains("999.0.0", "generic") is True


def test_interval_low_zero_means_no_lower_bound():
    # "introduced": "0" is OSV's documented spelling for "from the beginning".
    iv = vr.Interval(low="0", high="1.2.8")
    assert iv.contains("0.0.1", "semver") is True
    assert iv.contains("1.2.7", "semver") is True
    assert iv.contains("1.2.8", "semver") is False


# --------------------------------------------------------------------------- intervals_from_events
def test_intervals_from_events_module_docstring_example():
    events = [{"introduced": "0"}, {"fixed": "1.2.8"},
              {"introduced": "2.0.0"}, {"last_affected": "2.0.3"}]
    ivs = vr.intervals_from_events(events, "semver")
    assert len(ivs) == 2
    assert ivs[0].low == "0" and ivs[0].high == "1.2.8" and ivs[0].high_inclusive is False
    assert ivs[1].low == "2.0.0" and ivs[1].high == "2.0.3" and ivs[1].high_inclusive is True
    # end-to-end containment check at every boundary
    assert any(iv.contains("1.2.7", "semver") for iv in ivs)
    assert not any(iv.contains("1.2.8", "semver") for iv in ivs)   # fixed excl.
    assert any(iv.contains("2.0.3", "semver") for iv in ivs)       # last_affected incl.
    assert not any(iv.contains("2.0.4", "semver") for iv in ivs)
    assert not any(iv.contains("1.5.0", "semver") for iv in ivs)   # gap between windows: PATCHED


def test_intervals_from_events_unterminated_window_stays_open():
    ivs = vr.intervals_from_events([{"introduced": "5.0.0"}], "semver")
    assert len(ivs) == 1
    assert ivs[0].low == "5.0.0" and ivs[0].high == ""
    assert ivs[0].contains("999.0.0", "semver") is True   # still vulnerable, no fix yet


def test_intervals_from_events_fixed_without_introduced_means_from_zero():
    ivs = vr.intervals_from_events([{"fixed": "1.0.0"}], "semver")
    assert len(ivs) == 1
    assert ivs[0].low == "" and ivs[0].high == "1.0.0"
    assert ivs[0].contains("0.0.1", "semver") is True


def test_intervals_from_events_skips_malformed_and_limit_events():
    ivs = vr.intervals_from_events([None, "not-a-dict", {"limit": "100"},
                                     {"introduced": "1.0"}], "semver")
    assert len(ivs) == 1
    assert ivs[0].low == "1.0" and ivs[0].high == ""


def test_intervals_from_events_empty_or_none_input():
    assert vr.intervals_from_events([], "semver") == []
    assert vr.intervals_from_events(None, "semver") == []


# --------------------------------------------------------------------------- parse_range_string
def test_parse_range_string_wildcard_and_empty():
    for s in ("*", "", "   "):
        ivs = vr.parse_range_string(s, "semver")
        assert ivs is not None and len(ivs) == 1
        assert ivs[0].contains("0.0.1", "semver") is True
        assert ivs[0].contains("999.0.0", "semver") is True


def test_parse_range_string_simple_comparators():
    ivs = vr.parse_range_string("<1.2.3", "semver")
    assert ivs[0].low == "" and ivs[0].high == "1.2.3" and ivs[0].high_inclusive is False
    assert ivs[0].contains("1.2.2", "semver") is True
    assert ivs[0].contains("1.2.3", "semver") is False


def test_parse_range_string_comparator_conjunction():
    ivs = vr.parse_range_string(">= 1.0.0, < 1.2.3", "semver")
    assert len(ivs) == 1
    iv = ivs[0]
    assert iv.contains("1.0.0", "semver") is True
    assert iv.contains("1.2.2", "semver") is True
    assert iv.contains("1.2.3", "semver") is False
    assert iv.contains("0.9.9", "semver") is False


def test_parse_range_string_hyphen_range():
    ivs = vr.parse_range_string("1.0 - 2.0", "semver")
    iv = ivs[0]
    assert iv.low == "1.0" and iv.high == "2.0"
    assert iv.contains("1.0", "semver") is True
    assert iv.contains("1.9.9", "semver") is True
    assert iv.contains("2.0", "semver") is False   # advisory convention: high exclusive at the series


def test_parse_range_string_equality_forms():
    for s in ("=1.5.0", "==1.5.0"):
        ivs = vr.parse_range_string(s, "semver")
        iv = ivs[0]
        assert iv.contains("1.5.0", "semver") is True
        assert iv.contains("1.5.1", "semver") is False
        assert iv.contains("1.4.9", "semver") is False


def test_parse_range_string_npm_tilde_and_caret_match_node_semver_spec():
    # ~1.2.3 -> >=1.2.3 <1.3.0  (node-semver "Tilde Ranges")
    iv = vr.parse_range_string("~1.2.3", "semver")[0]
    assert iv.contains("1.2.3", "semver") is True
    assert iv.contains("1.2.99", "semver") is True
    assert iv.contains("1.3.0", "semver") is False

    # ^1.2.3 -> >=1.2.3 <2.0.0  (major pinned)
    iv = vr.parse_range_string("^1.2.3", "semver")[0]
    assert iv.contains("1.9.9", "semver") is True
    assert iv.contains("2.0.0", "semver") is False

    # ^0.2.3 -> >=0.2.3 <0.3.0  (0.x.y: only patch-level changes)
    iv = vr.parse_range_string("^0.2.3", "semver")[0]
    assert iv.contains("0.2.9", "semver") is True
    assert iv.contains("0.3.0", "semver") is False

    # ^0.0.3 -> >=0.0.3 <0.0.4  (0.0.x: exact patch pin)
    iv = vr.parse_range_string("^0.0.3", "semver")[0]
    assert iv.contains("0.0.3", "semver") is True
    assert iv.contains("0.0.4", "semver") is False


def test_parse_range_string_unparsable_returns_none():
    assert vr.parse_range_string(",,,", "semver") is None


# --------------------------------------------------------------------------- affects() public API + precedence
def test_affects_empty_version_is_always_false():
    assert vr.affects("", ecosystem="npm", range_string="*") is False
    assert vr.affects(None, ecosystem="npm", range_string="*") is False


def test_affects_precedence_versions_beats_events_and_range_string():
    # documented precedence: versions > events > range_string.
    # events/range_string would both say "affected"; the explicit versions
    # list says this exact version is not one of the listed ones -> False.
    result = vr.affects(
        "1.0.0", ecosystem="npm",
        versions=["9.9.9"],
        events=[{"introduced": "0"}, {"fixed": "5.0.0"}],
        range_string=">=0,<5.0.0",
    )
    assert result is False
    assert vr.affects("9.9.9", ecosystem="npm", versions=["9.9.9"],
                       events=[{"introduced": "99.0.0"}]) is True


def test_affects_falls_back_through_events_then_range_string():
    assert vr.affects("1.5.0", ecosystem="npm",
                       events=[{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]) is True
    assert vr.affects("1.5.0", ecosystem="npm", range_string=">=1.0.0,<2.0.0") is True
    assert vr.affects("3.0.0", ecosystem="npm", range_string=">=1.0.0,<2.0.0") is False


def test_affects_malformed_range_string_is_honest_false_not_a_guess():
    assert vr.affects("1.0.0", ecosystem="npm", range_string=",,,") is False


def test_affects_no_range_description_is_false():
    assert vr.affects("1.0.0", ecosystem="npm") is False
