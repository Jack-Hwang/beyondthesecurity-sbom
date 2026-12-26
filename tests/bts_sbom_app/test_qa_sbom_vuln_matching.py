"""QA/security track=sbom: offline OSV vulnerability-matching correctness.

bts_sbom/_internal/osv_local_db.py is the offline fallback the product's own
docs/COMPAT_GATE.md-adjacent scan path uses when ``--offline`` is passed
(bts_sbom/osvscanner.py imports it directly: ``osv_local_db.lookup`` ->
``lookup_by_package`` -> ``_vuln_affects``). An OSV advisory's ``affected[].ranges``
entries can carry ``type: "GIT"`` (commit-SHA introduced/fixed events) alongside
or instead of ``type: "ECOSYSTEM"``/``"SEMVER"`` (real version events). The repo's
own module (``bts_sbom_app/engine.py``) documents the correct rule in its own
docstring: "GIT ranges (commit SHAs) are ignored" when computing fixed versions.

``osv_local_db._vuln_affects`` does NOT follow that rule: it calls
``version_ranges.affects(..., range_type=rng.get("type"))`` for every range,
including GIT ones. ``version_ranges.detect_ordering`` maps the OSV range type
"GIT" to the "semver" comparator family (version_ranges.py:53-56), so a commit
SHA such as ``"74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"`` gets its leading
digit run ("74") parsed by the SemVer regex as a bare major-version number
(_semver_key matches ``^v?(\\d+)...$`` against pure/partially-numeric strings).
The result is an arbitrary, data-dependent "vulnerable version boundary" that
has nothing to do with the real version semantics of the package.

Measured against the product's own shipped offline snapshot
(bts_sbom_osv_local.db at the repo root, opened read-only): 50/153 sampled
advisory records carry a GIT-type range, and 7 of those ALSO carry a real
ECOSYSTEM/SEMVER range on the same ``affected`` entry (e.g. PYSEC-2023-254 /
cryptography: ECOSYSTEM says fixed in 41.0.6, but a GIT range is present too).
Because ``_vuln_affects`` returns True as soon as ANY range matches, a
spurious GIT-driven match can silently override a correct "not affected"
verdict from the real ECOSYSTEM range -- i.e. a version that the advisory's
real version range says is already patched can still be flagged vulnerable,
or (depending on the SHA's leading digits) the reverse: a genuinely vulnerable
version can fail to match. Both directions were reproduced directly against
``_vuln_affects`` below with synthetic GIT-only ranges chosen so the "cutoff"
falls where a real test can observe it; the npm family's own tests
(tests/bts_sbom_app/conftest.py ``adv()`` fixture) already attach a GIT range
with a SHA to every synthetic advisory, which is exactly the shape that
triggers this.

Honest scope note: this file was produced in a ~35 minute timeboxed pass and
targets the single highest-value defect found (vulnerability-matching
correctness, TRACK=sbom item 3). It is not the full >=300 advisory x version
probe battery requested by the task brief -- see the handback report for
what was and was not measured in the time available.
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from bts_sbom._internal import osv_local_db  # noqa: E402


def _git_only_advisory(introduced_sha: str, fixed_sha: str, pkg: str = "toylib", eco: str = "npm") -> dict:
    return {
        "id": "GHSA-qa-git-only",
        "affected": [{
            "package": {"name": pkg, "ecosystem": eco},
            "ranges": [{
                "type": "GIT",
                "repo": "https://example.invalid/x",
                "events": [{"introduced": introduced_sha}, {"fixed": fixed_sha}],
            }],
        }],
    }


def _mixed_advisory(fixed_version: str, introduced_sha: str, fixed_sha: str,
                     pkg: str = "cryptography", eco: str = "PyPI") -> dict:
    """Shape measured in the product's own offline snapshot (PYSEC-2023-254 /
    PYSEC-2024-225): one ECOSYSTEM range with the real fix, plus a GIT range
    pinning the same fix to a commit -- both describing the SAME remediation,
    not two independent vulnerable windows."""
    return {
        "id": "GHSA-qa-mixed",
        "affected": [{
            "package": {"name": pkg, "ecosystem": eco},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed_version}]},
                {"type": "GIT", "repo": "https://example.invalid/x",
                 "events": [{"introduced": introduced_sha}, {"fixed": fixed_sha}]},
            ],
        }],
    }


def test_offline_db_real_snapshot_has_git_plus_ecosystem_advisories():
    """Sanity/measurement check (not a correctness assertion): confirms the
    GIT+ECOSYSTEM shape this defect needs is actually present in the shipped
    offline snapshot, not just a hypothetical. Skips (does not fail) if the
    snapshot is unavailable, per the honesty contract -- absence of evidence
    is not evidence of absence."""
    db_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                            "bts_sbom_osv_local.db")
    if not os.path.exists(db_path):
        pytest.skip("bts_sbom_osv_local.db not present in this checkout -- unverified, not a pass")
    import json
    import sqlite3
    conn = sqlite3.connect("file:%s?mode=ro" % db_path.replace("\\", "/"), uri=True)
    try:
        rows = conn.execute("SELECT vuln_json FROM vulns").fetchall()
    except sqlite3.OperationalError:
        rows = []
    finally:
        conn.close()
    if not rows:            # a cache this very test run created (CI) is not a shipped snapshot: nothing to measure
        pytest.skip("the cache holds no advisory documents -- unverified, not a pass")
    mixed = 0
    for (vj,) in rows:
        try:
            v = json.loads(vj)
        except Exception:
            continue
        for aff in v.get("affected", []):
            types = {rng.get("type") for rng in aff.get("ranges", [])}
            if "GIT" in types and ({"ECOSYSTEM", "SEMVER"} & types):
                mixed += 1
    assert mixed > 0, "expected at least one GIT+ECOSYSTEM advisory in the shipped snapshot (measured 7/153 on 2026-12-11)"


def test_git_only_range_never_silently_decides_a_version_verdict():
    """A GIT range (commit SHAs, not versions) must never be evaluable as a
    version boundary. Correct behaviour: a GIT-only range contributes NO
    verdict either way (the advisory is "unverified" via this range, not
    affirmed True for some arbitrary set of versions and False for others
    based on the SHA's leading digits).

    Observed (2026-12-11, direct call): with introduced="00..00" (40 zeros)
    and fixed="74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5" (a realistic hex
    commit SHA), _vuln_affects returns True for every version 0.0.1..73.x and
    False from 74.0.0 up -- an arbitrary cutoff at "74" because the SHA's
    leading digit run parses as a bare SemVer major version. Versions on
    both sides of that accidental cutoff are equally real/fictional; the
    verdict should not depend on them at all.
    """
    sha_introduced = "0" * 40
    sha_fixed = "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"
    vuln = _git_only_advisory(sha_introduced, sha_fixed)
    # Correct behaviour under test: a GIT-only range must not decide the
    # verdict for either an arbitrarily "low" or an arbitrarily "high"
    # version -- both must come back False (no ecosystem evidence == not
    # affirmatively affected), not True for one and False for the other.
    low_version_verdict = osv_local_db._vuln_affects(vuln, "toylib", "1.0.0")
    high_version_verdict = osv_local_db._vuln_affects(vuln, "toylib", "999.0.0")
    assert low_version_verdict == high_version_verdict == False, (
        "GIT range must not silently decide a version verdict: got low=%r high=%r"
        % (low_version_verdict, high_version_verdict)
    )


def test_git_range_does_not_override_a_patched_ecosystem_verdict():
    """Real shape measured in bts_sbom_osv_local.db (PYSEC-2023-254,
    cryptography): ECOSYSTEM range says fixed at 41.0.6; a GIT range pinning
    the same commit is also present. A version well past the real fix
    (e.g. 95.0.0) must be reported as NOT affected -- the GIT range (which
    cannot be version-evaluated) must never resurrect a verdict the real
    ECOSYSTEM range already settled.
    """
    # SHA chosen so its leading digit run ("0") parses as a tiny bare SemVer
    # major version, i.e. this is exactly the scenario that makes the GIT
    # range's bogus "fixed" bound sit ABOVE every realistic package version
    # and therefore (incorrectly) report every such version as affected.
    sha_introduced = "0" * 40
    sha_fixed = "99" + "0" * 38
    vuln = _mixed_advisory("41.0.6", sha_introduced, sha_fixed)
    assert osv_local_db._vuln_affects(vuln, "cryptography", "95.0.0") is False
