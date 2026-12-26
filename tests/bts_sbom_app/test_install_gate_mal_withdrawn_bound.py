"""install_gate's malicious-package check (bts_sbom_app/install_gate.py) - three defects found by re-reading
the AC-1469 diff and verified here: (1) an id that is ITSELF "MAL-" must block even when its OSV advisory
document cannot be fetched (the regression: a fetch failure used to downgrade it to "blocked_unverified",
which --allow-unverified would then let through - a known-malicious package installing anyway); (2) a
fetched document that is "withdrawn" must never block, MAL- id/alias or CWE-506 included; (3) the per-call
advisory-document fetch is bounded (MAX_DOC_FETCHES) so a lockfile naming many distinct advisories cannot
open an unbounded number of individual /v1/vulns/<id> connections.
AC: BSA-AC-1469.
"""
from __future__ import annotations

from bts_sbom_app import install_gate as ig
from bts_sbom_app import net


# ------------------------------------------------------------------------------------------------ MAL- id blocks regardless of fetch
def test_mal_id_blocks_even_when_its_document_is_unfetchable(monkeypatch):
    """The measured regression: install_gate used to check `id.startswith("MAL-")` on the querybatch answer
    directly (no fetch needed); the AC-1469 rewrite made the malicious verdict depend on fetching the full
    document, so a 404 on that fetch downgraded a KNOWN-malicious id to merely "unverified" - and
    --allow-unverified would then let it through. A MAL- id is malicious by construction; its own document
    need not even be reachable to say so."""
    def _fn(url, headers, body):
        if url.endswith("/querybatch"):
            return 200, {"results": [{"vulns": [{"id": "MAL-0001-evil"}]}]}
        return 404, None                                        # the document fetch always fails
    monkeypatch.setattr(net, "TRANSPORT", _fn)
    coord = ig.Coordinate("PyPI", "evil-pkg", "1.0.0")

    result = ig.check([coord])
    assert result.blocked is True
    mal = next(f for f in result.findings if f.kind == "malicious_advisory")
    assert mal.severity == "CRITICAL" and mal.advisory_ids == ("MAL-0001-evil",)

    # and the critical regression check: --allow-unverified must NOT let this through, because the
    # malicious_advisory finding is not a "lookup_failed" one
    result2 = ig.check([coord], allow_on_failure=True)
    assert result2.blocked is True
    mal2 = next(f for f in result2.findings if f.kind == "malicious_advisory")
    assert mal2.advisory_ids == ("MAL-0001-evil",)


def test_non_mal_id_with_unfetchable_document_still_only_blocked_unverified(monkeypatch):
    """Contrast case: an id that does NOT start with MAL- carries no malice signal on its own - its document
    must still be fetched to know about a CWE-506/alias classification, so a fetch failure stays
    "blocked_unverified" (overridable with --allow-unverified), never promoted to "malicious_advisory"."""
    def _fn(url, headers, body):
        if url.endswith("/querybatch"):
            return 200, {"results": [{"vulns": [{"id": "GHSA-unknown"}]}]}
        return 404, None
    monkeypatch.setattr(net, "TRANSPORT", _fn)
    coord = ig.Coordinate("npm", "some-pkg", "1.0.0")
    result = ig.check([coord])
    assert result.blocked is True
    kinds = {f.kind for f in result.findings}
    assert "malicious_advisory" not in kinds
    lf = next(f for f in result.findings if f.kind == "lookup_failed")
    assert lf.severity == "blocked_unverified"
    result2 = ig.check([coord], allow_on_failure=True)
    assert result2.blocked is False


# ------------------------------------------------------------------------------------------------ withdrawn never blocks
def test_withdrawn_mal_advisory_does_not_block():
    doc = {"id": "MAL-0002-retracted", "aliases": [], "withdrawn": "2024-01-01T00:00:00Z"}
    assert ig._doc_malware_ids(doc) == []


def test_withdrawn_cwe_506_advisory_does_not_block():
    doc = {"id": "GHSA-xxxx", "aliases": [], "withdrawn": "2024-01-01T00:00:00Z",
          "database_specific": {"cwe_ids": ["CWE-506"]}}
    assert ig._doc_malware_ids(doc) == []


def test_withdrawn_advisory_end_to_end_does_not_block(monkeypatch):
    def _fn(url, headers, body):
        if url.endswith("/querybatch"):
            return 200, {"results": [{"vulns": [{"id": "MAL-0003-old"}]}]}
        return 200, {"id": "MAL-0003-old", "aliases": [], "withdrawn": "2024-01-01T00:00:00Z"}
    monkeypatch.setattr(net, "TRANSPORT", _fn)
    coord = ig.Coordinate("PyPI", "once-bad-now-retracted", "1.0.0")
    result = ig.check([coord])
    kinds = {f.kind for f in result.findings}
    assert "malicious_advisory" not in kinds
    assert "lookup_failed" not in kinds                            # the document WAS fetched - nothing unverified either


# ------------------------------------------------------------------------------------------------ bounded document fetches
def test_document_fetches_are_bounded_for_a_large_set_of_distinct_advisory_ids(monkeypatch):
    """A lockfile naming far more distinct advisory ids than MAX_DOC_FETCHES must not open one HTTP
    connection per id: the fetch count is capped, and the excess ids are treated like any other
    unfetchable document (fail-closed), never silently dropped."""
    monkeypatch.setattr(ig, "MAX_DOC_FETCHES", 3)
    n = 10
    fetch_calls: list = []

    def _fn(url, headers, body):
        if url.endswith("/querybatch"):
            results = []
            for q in body["queries"]:
                idx = q["package"]["name"].rsplit("-", 1)[-1]
                results.append({"vulns": [{"id": "GHSA-id-%s" % idx}]})
            return 200, {"results": results}
        fetch_calls.append(url)
        return 200, {"id": url.rsplit("/", 1)[-1], "aliases": []}

    monkeypatch.setattr(net, "TRANSPORT", _fn)
    coords = [ig.Coordinate("npm", "pkg-%d" % i, "1.0.0") for i in range(n)]
    result = ig.check(coords)

    assert len(fetch_calls) <= 3, "document fetches must be bounded by MAX_DOC_FETCHES, not one per id"
    # every id beyond the cap is unfetched and must still be reported - fail-closed, not silently clean
    assert result.blocked is True
    assert len(result.unverified) >= n - 3
