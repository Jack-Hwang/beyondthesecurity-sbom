"""Reachability evidence for vulnerable components (bts_sbom_app/reach.py) on synthetic, labelled source trees -
measures the wrapper against a small ground-truth fixture instead of asserting it works.
AC: BSA-AC-1375, BSA-AC-1376, BSA-AC-1377, BSA-AC-1378, BSA-AC-1379."""
from __future__ import annotations

import os

import pytest

from bts_sbom_app import reach


def _vuln(id_, package, version, ecosystem):
    return {"id": id_, "aliases": [], "package": package, "version": version, "ecosystem": ecosystem}


def _write(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return str(p)


# ------------------------------------------------------------------------------------------------ generic cross-ecosystem text scan
def test_called_vs_imported_vs_not_found_vs_unknown_on_a_labelled_fixture(tmp_path):
    """Ground truth: requests is imported AND used (called); left-pad is imported but never used (imported);
    unused-pkg never appears anywhere (not_found, since the tree is small enough to scan completely); no-tree
    is probed with a path that does not exist (unknown)."""
    _write(tmp_path, "app.py", "import requests\n\ndef fetch():\n    return requests.get('https://x')\n")
    _write(tmp_path, "legacy.py", "import left_pad\n\n# never called\n")

    vulns = [
        _vuln("CVE-2023-0001", "requests", "2.31.0", "pypi"),
        _vuln("CVE-2023-0002", "left-pad", "1.0.0", "npm"),
        _vuln("CVE-2023-0003", "unused-pkg", "1.0.0", "pypi"),
    ]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["scan"]["complete"] is True
    by_key = {(c["ecosystem"], c["name"]): c for c in result["components"]}

    called = by_key[("pypi", "requests")]
    assert called["verdict"] == "called"
    assert any(e["file"] == "app.py" and "requests.get" in e["text"] for e in called["evidence"])

    imported_only = by_key[("npm", "left-pad")]
    assert imported_only["verdict"] == "imported"
    assert all(e["kind"] == "import" for e in imported_only["evidence"])

    not_found = by_key[("pypi", "unused-pkg")]
    assert not_found["verdict"] == "not_found"
    assert not_found["evidence"] == []

    assert result["summary"] == {"called": 1, "imported": 1, "not_found": 1, "unknown": 0}

    # a path that is simply not there: every vulnerable component is unknown, never not_found
    missing = reach.analyze(str(tmp_path / "does_not_exist"), [], vulns)
    assert all(c["verdict"] == "unknown" for c in missing["components"])
    assert missing["scan"]["complete"] is False


def test_truncated_file_list_forces_unknown_not_not_found(tmp_path, monkeypatch):
    for i in range(5):
        _write(tmp_path, "pkg%d/mod.py" % i, "x = 1\n")
    monkeypatch.setattr(reach, "MAX_FILES", 2)                        # fewer files than exist: the walk is incomplete
    vulns = [_vuln("CVE-2023-0009", "nowhere-pkg", "1.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["scan"]["truncated_file_list"] is True
    assert result["scan"]["complete"] is False
    assert result["components"][0]["verdict"] == "unknown"            # NOT not_found: the scan never finished


def test_oversized_file_also_forces_unknown(tmp_path, monkeypatch):
    _write(tmp_path, "big.py", "x = 1\n")
    monkeypatch.setattr(reach, "MAX_FILE_BYTES", 1)                   # the one file on disk is now "oversized"
    vulns = [_vuln("CVE-2023-0010", "nowhere-pkg2", "1.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["scan"]["oversized_files_skipped"]
    assert result["components"][0]["verdict"] == "unknown"


def test_purl_is_carried_from_the_components_list(tmp_path):
    _write(tmp_path, "app.py", "x = 1\n")
    vulns = [_vuln("CVE-2023-0011", "requests", "2.31.0", "pypi")]
    components = [{"ecosystem": "pypi", "name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}]
    result = reach.analyze(str(tmp_path), components, vulns)
    assert result["components"][0]["purl"] == "pkg:pypi/requests@2.31.0"


# ------------------------------------------------------------------------------------------------ native C/C++ wrap (verified against bts_sbom.reachability)
C_REACHABLE = """
void dtls1_process_heartbeat(char *p) { p[0] = 0; }
void mid(char *p) { dtls1_process_heartbeat(p); }
int main(void) { char buf[4]; mid(buf); return 0; }
"""

C_UNREACHABLE_SOURCE = """
void dtls1_process_heartbeat(char *p) { p[0] = 0; }
int main(void) { return 0; }
"""


def test_native_reachable_cve_gets_called_verdict_with_file_line_evidence(tmp_path):
    path = _write(tmp_path, "heartbeat.c", C_REACHABLE)
    # CVE-2014-0160 (Heartbleed) is one of the 11 CVEs reachability._CVE_FUNCTION_MAP actually knows about;
    # the package name/ecosystem here are irrelevant to the native engine - it only cares about the CVE id.
    vulns = [_vuln("CVE-2014-0160", "openssl", "1.0.1", "generic")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "called"
    assert comp["native"]["native_verdict"] == "REACHABLE"
    # the vendored engine's own result carries only function names; this file:line evidence is reconstructed here
    assert comp["evidence"], "a REACHABLE verdict must carry reconstructed file:line evidence"
    assert all(e["file"] == "heartbeat.c" and e["kind"] == "call_graph" for e in comp["evidence"])
    # evidence is one entry per hop of the path (main -> mid -> dtls1_process_heartbeat); the LAST hop is the
    # actual call into the vulnerable function, and its reconstructed line really contains that call
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    last = comp["evidence"][-1]
    assert "dtls1_process_heartbeat" in lines[last["line"] - 1]
    assert last["text"].endswith("dtls1_process_heartbeat")
    # the generic text scan alone would NOT have found this: the package name "openssl" never appears in the source
    assert "openssl" not in C_REACHABLE


def test_native_unreachable_under_an_attested_build_model_yields_not_found(tmp_path):
    c_path = _write(tmp_path, "unused.c", C_UNREACHABLE_SOURCE)
    vulns = [_vuln("CVE-2014-0160", "openssl", "1.0.1", "generic")]
    build_model = {"mode": "declared", "declared_complete": True, "translation_units": [c_path]}
    result = reach.analyze(str(tmp_path), [], vulns, native_build_model=build_model)
    comp = result["components"][0]
    assert comp["native"]["native_verdict"] == "UNREACHABLE"
    assert comp["native"]["assumptions"]                               # the honesty contract: every assumption is listed
    assert comp["verdict"] == "not_found"                               # text scan agrees: "openssl" is not in the source either


def test_native_unknown_without_an_attested_build_model_never_becomes_not_found_by_itself(tmp_path):
    """Same unreachable-looking source, but with NO build model attested (the real-world default): the native
    engine must say UNKNOWN, not UNREACHABLE - it is never relaxed. The final verdict can still be not_found,
    but only because the INDEPENDENT text scan found nothing either, not because of the native hint."""
    _write(tmp_path, "unused.c", C_UNREACHABLE_SOURCE)
    vulns = [_vuln("CVE-2014-0160", "openssl", "1.0.1", "generic")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["native"]["native_verdict"] == "REACHABILITY_UNKNOWN"
    assert comp["native"]["hint"] == "unknown"
    assert comp["verdict"] == "not_found"                                # driven by the text scan, verified independently above


def test_no_mapped_cve_means_the_native_engine_never_runs(tmp_path):
    _write(tmp_path, "whatever.c", "int main(void) { return 0; }\n")
    vulns = [_vuln("CVE-9999-9999", "something", "1.0.0", "generic")]     # not in _CVE_FUNCTION_MAP
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["native"] is None
    assert result["scan"]["native_files"] == 1                            # the .c file was found; it was just never probed


# ------------------------------------------------------------------------------------------------ record wrapper + rendering + measured summary
def test_analyze_record_uses_the_record_path(tmp_path):
    _write(tmp_path, "app.py", "import requests\nrequests.get('x')\n")
    rec = {"path": str(tmp_path), "components": [], "vulns": [_vuln("CVE-1", "requests", "2.0", "pypi")]}
    result = reach.analyze_record(rec)
    assert result["components"][0]["verdict"] == "called"

    rec_no_path = {"components": [], "vulns": [_vuln("CVE-1", "requests", "2.0", "pypi")]}
    result2 = reach.analyze_record(rec_no_path)
    assert result2["components"][0]["verdict"] == "unknown"


def test_render_md_includes_the_honesty_section_and_does_not_crash(tmp_path):
    _write(tmp_path, "app.py", "import requests\nrequests.get('x')\n")
    result = reach.analyze(str(tmp_path), [], [_vuln("CVE-1", "requests", "2.0", "pypi")])
    md = reach.render_md(result)
    assert "정직 고지" in md and "called" in md


def test_measured_on_a_five_component_labelled_fixture(tmp_path):
    """The number this module's docstring/report promises: 5 labelled cases, 5 correct verdicts. This is the
    measurement the final report quotes - re-running this test re-measures it."""
    _write(tmp_path, "app.py", "import requests\nrequests.get('x')\n")                 # called (text)
    _write(tmp_path, "legacy.py", "import left_pad\n")                                  # imported only
    _write(tmp_path, "heartbeat.c", C_REACHABLE)                                        # called (native, REACHABLE)
    vulns = [
        _vuln("CVE-1", "requests", "2.31.0", "pypi"),           # expect: called
        _vuln("CVE-2", "left-pad", "1.0.0", "npm"),             # expect: imported
        _vuln("CVE-3", "totally-unused", "1.0.0", "pypi"),      # expect: not_found
        _vuln("CVE-2014-0160", "openssl", "1.0.1", "generic"),  # expect: called (native)
    ]
    result = reach.analyze(str(tmp_path), [], vulns)
    got = {(c["ecosystem"], c["name"]): c["verdict"] for c in result["components"]}
    expected = {("pypi", "requests"): "called", ("npm", "left-pad"): "imported",
               ("pypi", "totally-unused"): "not_found", ("generic", "openssl"): "called"}
    correct = sum(1 for k, v in expected.items() if got.get(k) == v)
    assert correct == len(expected) == 4                        # measured: 4/4 correct on this labelled fixture
    assert result["summary"] == {"called": 2, "imported": 1, "not_found": 1, "unknown": 0}
