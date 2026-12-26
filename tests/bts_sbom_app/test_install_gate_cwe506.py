"""install_gate's malicious-package check (bts_sbom_app/install_gate.py): block on id/alias "MAL-" OR a
CWE-506 (Embedded Malicious Code) classification, and block as unverified when an advisory document could
not be fetched - the real GHSA malware advisories (ua-parser-js, event-stream, node-ipc) carry CWE-506 with
no MAL- alias at all, so the id-prefix-only check used to let them through.
AC: BSA-AC-1469.
"""
from __future__ import annotations

import pytest

from bts_sbom_app import install_gate as ig
from bts_sbom_app import net, osv


def _osv_transport(mal_names=frozenset(), cwe_names=frozenset(), unfetchable=frozenset(), fail=False):
    def _vid_for(name):
        if name in mal_names:
            return "MAL-0001-evil"
        if name in cwe_names:
            return "GHSA-cwe5-0600-malw"
        return None

    def _fn(url, headers, body):
        if fail:
            return 500, None
        if url.endswith("/querybatch"):
            results = []
            for q in body["queries"]:
                vid = _vid_for(q["package"]["name"])
                results.append({"vulns": [{"id": vid}]} if vid else {"vulns": []})
            return 200, {"results": results}
        vid = url.rsplit("/", 1)[-1]
        if vid in unfetchable:
            return 404, None
        if vid == "GHSA-cwe5-0600-malw":
            return 200, {"id": vid, "aliases": [], "database_specific": {"cwe_ids": ["CWE-506"]}}
        return 200, {"id": vid, "aliases": []}
    return _fn


# ------------------------------------------------------------------------------------------------ the real-world shape: CWE-506, no MAL- alias
def test_cwe_506_with_no_mal_alias_blocks_as_malicious(monkeypatch):
    """ua-parser-js 0.7.29 (GHSA-pjwm-rvh2-c87w), event-stream (GHSA-mh6f-8j2x-4483) and node-ipc
    (GHSA-97m3-w2cp-4xx6) are CWE-506 malware advisories with NO MAL- id or alias. The measured defect:
    the old code checked only `id.startswith("MAL-")` on the querybatch answer and let these through."""
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(cwe_names={"ua-parser-js"}))
    coord = ig.Coordinate("npm", "ua-parser-js", "0.7.29")
    result = ig.check([coord])
    assert result.blocked is True
    mal = next(f for f in result.findings if f.kind == "malicious_advisory")
    assert mal.severity == "CRITICAL"
    assert mal.advisory_ids == ("GHSA-cwe5-0600-malw",)


def test_mal_prefixed_alias_inside_the_document_also_blocks(monkeypatch):
    """A GHSA id whose fetched document lists a MAL- ALIAS (not its own top-level id) must still block -
    the id/alias check is inside the fetched document, never limited to the top-level id string."""
    def _fn(url, headers, body):
        if url.endswith("/querybatch"):
            return 200, {"results": [{"vulns": [{"id": "GHSA-ghsa-alias"}]}]}
        return 200, {"id": "GHSA-ghsa-alias", "aliases": ["MAL-9999-alias"]}
    monkeypatch.setattr(net, "TRANSPORT", _fn)
    coord = ig.Coordinate("npm", "some-pkg", "1.0.0")
    result = ig.check([coord])
    assert result.blocked is True
    mal = next(f for f in result.findings if f.kind == "malicious_advisory")
    assert "GHSA-ghsa-alias" in mal.advisory_ids


def test_plain_mal_id_still_blocks_unchanged(monkeypatch):
    """The original, already-correct case must keep working: an id that is literally MAL- itself."""
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(mal_names={"evil-pkg"}))
    coord = ig.Coordinate("PyPI", "evil-pkg", "1.0.0")
    result = ig.check([coord])
    assert result.blocked is True
    mal = next(f for f in result.findings if f.kind == "malicious_advisory")
    assert mal.advisory_ids == ("MAL-0001-evil",)


def test_a_cwe_other_than_506_does_not_block():
    doc = {"id": "GHSA-other", "aliases": [], "database_specific": {"cwe_ids": ["CWE-79"]}}
    assert ig._doc_malware_ids(doc) == []


# ------------------------------------------------------------------------------------------------ fail-closed when the document cannot be fetched
def test_unfetchable_advisory_document_blocks_as_unverified_not_as_clean(monkeypatch):
    """The querybatch answer named an advisory id, but its full document (where aliases and CWE live)
    could not be fetched - this must block as unverified, never read as a clean/absent finding."""
    monkeypatch.setattr(net, "TRANSPORT",
                        _osv_transport(cwe_names={"some-pkg"}, unfetchable={"GHSA-cwe5-0600-malw"}))
    coord = ig.Coordinate("npm", "some-pkg", "1.0.0")
    result = ig.check([coord])
    assert result.blocked is True
    assert coord in result.unverified
    lf = next(f for f in result.findings if f.kind == "lookup_failed")
    assert lf.severity == "blocked_unverified"
    assert "GHSA-cwe5-0600-malw" in lf.detail


def test_allow_unverified_still_lets_an_unfetchable_document_through(monkeypatch):
    """--allow-unverified stays meaningful for this new failure mode too: explicitly overridable, never
    silently bypassed."""
    monkeypatch.setattr(net, "TRANSPORT",
                        _osv_transport(cwe_names={"some-pkg"}, unfetchable={"GHSA-cwe5-0600-malw"}))
    coord = ig.Coordinate("npm", "some-pkg", "1.0.0")
    result = ig.check([coord], allow_on_failure=True)
    assert result.blocked is False
    assert coord in result.unverified


def test_a_coordinate_with_no_advisories_never_fetches_any_document(monkeypatch):
    """No ids to check -> no document fetch at all (efficiency + honesty: nothing to name as unverified)."""
    calls = []

    def _fn(url, headers, body):
        calls.append(url)
        return 200, {"results": [{"vulns": []}]}
    monkeypatch.setattr(net, "TRANSPORT", _fn)
    coord = ig.Coordinate("PyPI", "requests", "2.19.0")
    result = ig.check([coord])
    assert result.blocked is False
    assert all(url.endswith("/querybatch") for url in calls)


# ------------------------------------------------------------------------------------------------ CLI end to end
def test_run_cli_blocks_on_cwe_506_malware_with_no_mal_alias(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(net, "TRANSPORT", _osv_transport(cwe_names={"ua-parser-js"}))
    bad = tmp_path / "package.json"
    bad.write_text('{"dependencies": {"ua-parser-js": "0.7.29"}}', encoding="utf-8")
    code = ig.run_cli([str(bad)])
    out = capsys.readouterr().out
    assert code == 1 and "BLOCKED" in out and "ua-parser-js" in out
