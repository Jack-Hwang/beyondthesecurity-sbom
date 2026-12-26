"""sbom.cyclonedx()'s component ``hashes``: only a well-formed hex digest under a recognised CycloneDX
algorithm name is ever written as the component's own file hash. A lockfile-shaped but non-artifact value
(a go.sum ``h1:<base64>`` token, a truncated digest, a non-canonical algorithm name) must be dropped, never
repaired into something that reads as a real hash. AC: BSA-AC-1468.
"""
from __future__ import annotations

from bts_sbom_app.sbom import cyclonedx, validate_cyclonedx


def _comp(hashes):
    return {"name": "demo", "version": "1.0.0", "ecosystem": "pypi", "purl": "pkg:pypi/demo@1.0.0", "hashes": hashes}


def _component_from(hashes):
    doc = cyclonedx("Demo", [_comp(hashes)], [])
    assert validate_cyclonedx(doc) == []
    return doc["components"][0]


def test_a_well_formed_lockfile_digest_is_carried_through_and_validates():
    comp = _component_from([{"alg": "SHA-256", "content": "AB" * 32}])   # lockfile_facts hex_hash() shape (upper- or lower-case hex)
    assert comp["hashes"] == [{"alg": "SHA-256", "content": "ab" * 32}]


def test_a_go_sum_h1_token_is_never_presented_as_the_component_file_hash():
    """go.sum lines carry an ``h1:<base64>`` module hash, not a hex digest of the artifact - this is never a
    component ``hashes`` entry even if a caller mislabels it with a real algorithm name."""
    comp = _component_from([{"alg": "SHA-256", "content": "h1:nAC+LlD/CvGFCj7fjrGFnEWm1FNSYDzVLb5m38j5SyE="}])
    assert "hashes" not in comp
    # also marked as an explicit unknown (never silently absent-and-unasked-about)
    assert {"name": "bts-sbom:unknown", "value": "hash"} in comp["properties"]


def test_a_non_canonical_algorithm_name_is_dropped_not_repaired():
    comp = _component_from([{"alg": "sha256", "content": "ab" * 32}])    # lower-case: not the CycloneDX enum spelling
    assert "hashes" not in comp


def test_a_truncated_digest_is_dropped_not_repaired():
    comp = _component_from([{"alg": "SHA-256", "content": "deadbeef"}])  # 8 hex chars, not the 64 SHA-256 needs
    assert "hashes" not in comp


def test_a_non_hex_digest_is_dropped_not_repaired():
    comp = _component_from([{"alg": "SHA-256", "content": "z" * 64}])   # right length, not hex
    assert "hashes" not in comp


def test_one_well_formed_entry_survives_alongside_a_bad_one():
    comp = _component_from([{"alg": "SHA-256", "content": "h1:bogus"}, {"alg": "SHA-1", "content": "aa" * 20}])
    assert comp["hashes"] == [{"alg": "SHA-1", "content": "aa" * 20}]
