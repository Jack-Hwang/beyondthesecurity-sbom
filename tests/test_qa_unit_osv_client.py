"""QA unit-coverage pass: bts_sbom/_internal/osv_client.py (OSV.dev HTTP client:
ecosystem mapping, CVSS v2/v3/v4 scoring, retry/backoff, batch chunking, and
the multi-window fixed-version selection in _parse_vulns).

Injection seam: the module's single network boundary is the module-level
function ``_post_json`` (one urllib.request.urlopen call). Every test here
monkeypatches ``osv_client._post_json`` -- NEVER real network, no downloads.
``time.sleep`` is also monkeypatched to a no-op so the 3-retry/exponential
backoff path (up to ~7s + the 0.1s rate-limit courtesy sleep per call) does
not blow the test-suite time budget.

Known-answer oracles:
  - CVSS v3.1 "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" = 9.8 (textbook NVD
    calculator reference vector, independently verifiable).
  - CVSS v2 "AV:N/AC:L/Au:N/C:C/I:C/A:C" = 10.0 (textbook full-impact vector).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bts_sbom._internal import osv_client as oc  # noqa: E402


# --------------------------------------------------------------------------- map_ecosystem
def test_map_ecosystem_known_package_managers():
    c = oc.OsvClient()
    assert c.map_ecosystem("python") == "PyPI"
    assert c.map_ecosystem("pypi") == "PyPI"
    assert c.map_ecosystem("npm") == "npm"
    assert c.map_ecosystem("node") == "npm"
    assert c.map_ecosystem("cargo") == "crates.io"
    assert c.map_ecosystem("maven") == "Maven"
    assert c.map_ecosystem("nuget") == "NuGet"


def test_map_ecosystem_is_case_insensitive_and_strips_whitespace():
    c = oc.OsvClient()
    assert c.map_ecosystem("  PyThOn  ") == "PyPI"
    assert c.map_ecosystem("NPM") == "npm"


def test_map_ecosystem_unknown_falls_back_to_oss_fuzz():
    c = oc.OsvClient()
    assert c.map_ecosystem("totally-unknown-xyz") == "OSS-Fuzz"
    assert c.map_ecosystem("") == "OSS-Fuzz"
    assert c.map_ecosystem(None) == "OSS-Fuzz"


def test_map_ecosystem_preserves_distro_version_qualifier():
    c = oc.OsvClient()
    assert c.map_ecosystem("debian:12") == "Debian:12"
    assert c.map_ecosystem("alpine:v3.20") == "Alpine:v3.20"
    assert c.map_ecosystem("Ubuntu:22.04") == "Ubuntu:22.04"


def test_map_ecosystem_qualifier_not_preserved_for_non_qualifying_distro():
    # documented: only the Debian/Ubuntu/Alpine/Rocky/Alma/Wolfi family keeps
    # its qualifier; "rpm:8" canonicalises to "Red Hat" (not in that set) and
    # the whole raw "rpm:8" string also isn't a map key, so it falls through
    # to the OSS-Fuzz catch-all -- measured/documented current behaviour.
    c = oc.OsvClient()
    assert c.map_ecosystem("rpm:8") == "OSS-Fuzz"


# --------------------------------------------------------------------------- CVSS scoring
def test_cvss_v3_known_textbook_vector():
    assert oc._cvss_score_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_cvss_v2_known_textbook_vector():
    assert oc._cvss_score_from_vector("AV:N/AC:L/Au:N/C:C/I:C/A:C") == 10.0


def test_cvss_v4_monotonic_in_attack_vector():
    # Independent relative invariant (not a memorised anchor number): a
    # network-exploitable vector must never score LOWER than an otherwise
    # identical physical-access vector.
    base = "CVSS:4.0/AV:{av}/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    net = oc._cvss_score_from_vector(base.format(av="N"))
    phys = oc._cvss_score_from_vector(base.format(av="P"))
    assert net is not None and phys is not None
    assert net >= phys


def test_cvss_score_returns_none_for_unparseable_or_empty():
    assert oc._cvss_score_from_vector("") is None
    assert oc._cvss_score_from_vector(None) is None
    assert oc._cvss_score_from_vector("not-a-cvss-vector") is None
    assert oc._cvss_score_from_vector("CVSS:3.1/AV:N") is None   # missing required metrics


# --------------------------------------------------------------------------- post_query retry/backoff
def test_post_query_succeeds_on_first_try(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    calls = []

    def fake_post_json(url, payload, timeout=15):
        calls.append((url, payload))
        return 200, {"vulns": []}

    monkeypatch.setattr(oc, "_post_json", fake_post_json)
    c = oc.OsvClient()
    data, ok = c.post_query(c.api_url, {"x": 1})
    assert ok is True
    assert data == {"vulns": []}
    assert len(calls) == 1


def test_post_query_retries_on_429_then_succeeds(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    attempts = {"n": 0}

    def fake_post_json(url, payload, timeout=15):
        attempts["n"] += 1
        if attempts["n"] == 1:
            return 429, None
        return 200, {"vulns": [{"id": "X"}]}

    monkeypatch.setattr(oc, "_post_json", fake_post_json)
    c = oc.OsvClient()
    data, ok = c.post_query(c.api_url, {"x": 1})
    assert ok is True
    assert data == {"vulns": [{"id": "X"}]}
    assert attempts["n"] == 2


def test_post_query_exhausts_retries_on_persistent_5xx(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    attempts = {"n": 0}

    def fake_post_json(url, payload, timeout=15):
        attempts["n"] += 1
        return 503, None

    monkeypatch.setattr(oc, "_post_json", fake_post_json)
    c = oc.OsvClient()
    data, ok = c.post_query(c.api_url, {"x": 1})
    assert ok is False
    assert data is None
    assert attempts["n"] == 3   # documented: 3 retries


def test_post_query_treats_network_exception_same_as_failure(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    attempts = {"n": 0}

    def fake_post_json(url, payload, timeout=15):
        attempts["n"] += 1
        raise OSError("connection refused")

    monkeypatch.setattr(oc, "_post_json", fake_post_json)
    c = oc.OsvClient()
    data, ok = c.post_query(c.api_url, {"x": 1})
    assert ok is False and data is None
    assert attempts["n"] == 3


# --------------------------------------------------------------------------- query_package_raw / query_package
def test_query_package_raw_returns_vulns_and_ok_true(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    monkeypatch.setattr(oc, "_post_json",
                         lambda url, payload, timeout=15: (200, {"vulns": [{"id": "GHSA-1"}]}))
    c = oc.OsvClient()
    vulns, ok = c.query_package_raw("left-pad", "1.0.0", "npm")
    assert ok is True
    assert vulns == [{"id": "GHSA-1"}]


def test_query_package_raw_ok_false_on_unreachable(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    monkeypatch.setattr(oc, "_post_json",
                         lambda url, payload, timeout=15: (500, None))
    c = oc.OsvClient()
    vulns, ok = c.query_package_raw("left-pad", "1.0.0", "npm")
    assert ok is False
    assert vulns == []


def test_query_package_parses_into_osvvuln_objects(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    raw = {"vulns": [{
        "id": "GHSA-abc", "aliases": ["CVE-2024-0001"], "summary": "bad thing",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"name": "left-pad", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER",
                                  "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]}],
        "references": [{"url": "https://example.invalid/adv"}, {"type": "WEB"}],
    }]}
    monkeypatch.setattr(oc, "_post_json", lambda url, payload, timeout=15: (200, raw))
    c = oc.OsvClient()
    vulns = c.query_package("left-pad", "1.0.0", "npm")
    assert len(vulns) == 1
    v = vulns[0]
    assert v.vuln_id == "GHSA-abc"
    assert v.aliases == ["CVE-2024-0001"]
    assert v.cvss_score == 9.8
    assert v.severity == "CRITICAL"
    assert v.fixed_version == "1.3.0"
    assert v.references == ["https://example.invalid/adv"]   # entries without url are dropped


def test_query_package_empty_response_returns_empty_list(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    monkeypatch.setattr(oc, "_post_json", lambda url, payload, timeout=15: (200, {}))
    c = oc.OsvClient()
    assert c.query_package("left-pad", "1.0.0", "npm") == []


# --------------------------------------------------------------------------- query_batch
def test_query_batch_empty_input():
    c = oc.OsvClient()
    assert c.query_batch([]) == []


def test_query_batch_maps_results_back_to_each_package_in_order(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)

    def fake_post_json(url, payload, timeout=15):
        assert url.endswith("querybatch")
        queries = payload["queries"]
        results = []
        for q in queries:
            if q["package"]["name"] == "vulnerable-pkg":
                results.append({"vulns": [{"id": "GHSA-vuln"}]})
            else:
                results.append({"vulns": []})
        return 200, {"results": results}

    monkeypatch.setattr(oc, "_post_json", fake_post_json)
    c = oc.OsvClient()
    pkgs = [{"name": "clean-pkg", "version": "1.0.0", "ecosystem": "npm"},
            {"name": "vulnerable-pkg", "version": "1.0.0", "ecosystem": "npm"}]
    out = c.query_batch(pkgs)
    assert len(out) == 2
    assert out[0] == []
    assert len(out[1]) == 1 and out[1][0].vuln_id == "GHSA-vuln"


def test_query_batch_failure_fills_empty_lists_for_whole_chunk(monkeypatch):
    monkeypatch.setattr(oc.time, "sleep", lambda *_: None)
    monkeypatch.setattr(oc, "_post_json", lambda url, payload, timeout=15: (500, None))
    c = oc.OsvClient()
    pkgs = [{"name": "a", "version": "1.0.0", "ecosystem": "npm"},
            {"name": "b", "version": "1.0.0", "ecosystem": "npm"}]
    out = c.query_batch(pkgs)
    assert out == [[], []]


# --------------------------------------------------------------------------- _parse_vulns multi-window fixed-version selection
def _multi_window_vuln():
    return {
        "id": "TEST-MULTI", "aliases": [], "summary": "multi-window",
        "affected": [{"package": {"name": "pkg", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [
                          {"introduced": "0"}, {"fixed": "1.2.0"},
                          {"introduced": "2.0.0"}, {"fixed": "2.5.0"},
                      ]}]}],
    }


def test_parse_vulns_picks_fixed_bound_of_the_containing_window(monkeypatch):
    c = oc.OsvClient()
    v = _multi_window_vuln()
    # version 2.1.0 falls in the SECOND window [2.0.0, 2.5.0) -> must recommend 2.5.0
    out = c._parse_vulns([v], "pkg", "2.1.0")
    assert out[0].fixed_version == "2.5.0"


def test_parse_vulns_picks_fixed_bound_of_first_window_when_version_is_there(monkeypatch):
    c = oc.OsvClient()
    v = _multi_window_vuln()
    # version 0.5.0 falls in the FIRST window [0, 1.2.0) -> must recommend 1.2.0, not 2.5.0
    out = c._parse_vulns([v], "pkg", "0.5.0")
    assert out[0].fixed_version == "1.2.0"


def test_parse_vulns_package_name_match_is_case_insensitive_and_filters_others():
    c = oc.OsvClient()
    v = {"id": "T", "affected": [
        {"package": {"name": "Other-Pkg", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}]},
        {"package": {"name": "PKG", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]},
    ]}
    out = c._parse_vulns([v], "pkg", "0.1.0")
    assert out[0].fixed_version == "1.0.0"   # only the matching-name affected entry counts


def test_parse_vulns_severity_bands_from_cvss_score():
    c = oc.OsvClient()

    def vuln_with_vector(vec):
        return {"id": "T", "severity": [{"type": "CVSS_V3", "score": vec}], "affected": []}

    crit = c._parse_vulns([vuln_with_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")], "x", "1.0")[0]
    assert crit.severity == "CRITICAL" and crit.cvss_score == 9.8

    low = c._parse_vulns([vuln_with_vector("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L")], "x", "1.0")[0]
    assert low.severity == "LOW"
