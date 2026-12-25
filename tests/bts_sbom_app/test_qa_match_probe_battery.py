"""QA-MATCH: domain-accuracy probes for vuln matching / CVSS / licenses / alias-merge against
independent oracles, run over the real shipped offline snapshot (bts_sbom_osv_local.db).

Scope / honesty notes:
  - The already-known defect (GIT-type OSV ranges evaluated as semver in
    bts_sbom/_internal/osv_local_db.py _vuln_affects, producing false positives for
    PYSEC-2015-11 / PYSEC-2016-16 / PYSEC-2024-225 and friends) is NOT re-asserted here;
    probes below filter it out by construction (independent evaluator never scores a
    GIT-typed range) so it does not drown out NEW findings.
  - QA-MATCH-01..05 below are NEW, distinct from that known issue.
  - This file is read-only against the repo's bts_sbom_osv_local.db and writes nothing
    outside pytest's tmp_path / this process's memory. No network, no pip install.
"""
from __future__ import annotations

import collections
import json
import math
import os
import sqlite3

import pytest
from packaging.version import InvalidVersion, Version

from bts_sbom._internal import osv_local_db, version_ranges
from bts_sbom_app import cvss as prod_cvss
from bts_sbom_app import engine
from bts_sbom_app import licenses as lic
from bts_sbom import osvscanner

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB_PATH = os.path.join(REPO, "bts_sbom_osv_local.db")
PKGS = ("django", "cryptography", "jinja2", "requests")
if not os.path.isfile(DB_PATH):          # the snapshot is a local build artefact, not part of the repository
    pytest.skip("NOT MEASURED: bts_sbom_osv_local.db is not in this checkout", allow_module_level=True)


def _conn():
    return sqlite3.connect("file:%s?mode=ro" % DB_PATH.replace("\\", "/"), uri=True)


def _load_vulns():
    c = _conn()
    out = {}
    for _eco, vid, vj in c.execute("select ecosystem, vuln_id, vuln_json from vulns"):
        out[vid] = json.loads(vj)
    c.close()
    return out


VULNS = _load_vulns()


def _V(s):
    try:
        return Version(s)
    except InvalidVersion:
        return None


def _eco_range_affects(events, v):
    """Independent ECOSYSTEM/SEMVER evaluator (packaging-based PEP440 ordering). None if not evaluable."""
    pts = []
    for e in events:
        for k in ("introduced", "fixed", "last_affected", "limit"):
            if k in e:
                val = e[k]
                pv = Version("0") if (k == "introduced" and val == "0") else _V(val)
                if pv is None:
                    return None
                pts.append((pv, k))
    if not pts:
        return None
    order = {"introduced": 0, "fixed": 1, "last_affected": 2, "limit": 3}
    pts.sort(key=lambda t: (t[0], order[t[1]]))
    affected = False
    for pv, k in pts:
        if k == "introduced" and v >= pv:
            affected = True
        elif k == "fixed" and v >= pv:
            affected = False
        elif k == "last_affected" and v > pv:
            affected = False
        elif k == "limit" and v >= pv:
            affected = False
    return affected


def _indep_affects_one(vuln, name, version):
    v = _V(version)
    if v is None:
        return None
    verdict = False
    for aff in vuln.get("affected", []):
        p = aff.get("package", {})
        if p.get("name", "").lower() != name.lower():
            continue
        if version in (aff.get("versions") or []):
            return True
        for rng in aff.get("ranges", []):
            if (rng.get("type") or "").upper() == "GIT":  # GIT never decides (known issue; excluded by design)
                continue
            if _eco_range_affects(rng.get("events") or [], v):
                verdict = True
    return verdict


def _indep_set(name, version):
    return {vid for vid, vj in VULNS.items() if _indep_affects_one(vj, name, version)}


def _product_set(name, version):
    res = osv_local_db.lookup_by_package("PyPI", name, version)
    return None if res is None else {x["id"] for x in res}


def _bump_last(ver_str, delta):
    parts = ver_str.split(".")
    if not all(p.isdigit() for p in parts):
        return None
    parts[-1] = str(int(parts[-1]) + delta)
    return ".".join(parts)


def _gen_probes():
    """>=300 deterministic probes spanning the required variant classes."""
    range_points = collections.defaultdict(set)
    explicit_versions = collections.defaultdict(set)
    introduced_points = collections.defaultdict(set)
    fixed_points = collections.defaultdict(set)
    last_affected_points = collections.defaultdict(set)
    for v in VULNS.values():
        for a in v.get("affected", []):
            n = (a.get("package") or {}).get("name")
            if not n:
                continue
            n = n.lower()
            for ver in (a.get("versions") or []):
                explicit_versions[n].add(ver)
            for rng in a.get("ranges", []):
                if (rng.get("type") or "").upper() == "GIT":
                    continue
                for e in rng.get("events", []):
                    for k in ("introduced", "fixed", "last_affected", "limit"):
                        if k in e and e[k] != "0":
                            range_points[n].add(e[k])
                    if "introduced" in e and e["introduced"] != "0":
                        introduced_points[n].add(e["introduced"])
                    if "fixed" in e:
                        fixed_points[n].add(e["fixed"])
                    if "last_affected" in e:
                        last_affected_points[n].add(e["last_affected"])

    def skey(s):
        v = _V(s)
        return (v is None, v if v else Version("0"), s)

    probes = []
    for n in PKGS:
        rp = sorted(range_points[n], key=skey)
        ip = sorted(introduced_points[n], key=skey)
        fp = sorted(fixed_points[n], key=skey)
        lp = sorted(last_affected_points[n], key=skey)
        ev = sorted(explicit_versions[n])

        for p in rp:
            probes.append(("range_point_exact", n, p))
        for p in ip:
            down = _bump_last(p, -1)
            if down and not down.startswith("-"):
                probes.append(("introduced_minus1", n, down))
        for p in fp:
            probes.append(("exactly_fixed_version", n, p))
            up = _bump_last(p, 1)
            if up:
                probes.append(("fixed_plus1", n, up))
        for p in lp:
            probes.append(("last_affected_boundary", n, p))
            up = _bump_last(p, 1)
            if up:
                probes.append(("last_affected_plus1", n, up))

        base_pool = (ip + fp + lp)[:12]
        for p in base_pool:
            for suffix, lbl in (("rc1", "prerelease_rc"), ("a1", "prerelease_alpha"), ("b1", "prerelease_beta"),
                                 (".dev0", "prerelease_dev"), (".post1", "postrelease")):
                probes.append((lbl, n, p + suffix))
            probes.append(("epoch_variant", n, "1!" + p))
            probes.append(("four_segment", n, p + ".0"))

        if ip:
            for low in ("0.1", "0.0.1", "0.1.0"):
                probes.append(("below_first_introduced", n, low))

        for p in ev[:30]:
            probes.append(("explicit_versions_list", n, p))

        sample_ver = ip[0] if ip else (ev[0] if ev else "1.0")
        for variant in (n.upper(), n.capitalize(), n.title()):
            probes.append(("name_case_variant", variant, sample_ver))
        underscored = n.replace("2", "_2") if "2" in n else n + "_"
        probes.append(("name_underscore_variant", underscored, sample_ver))

    return probes


PROBES = _gen_probes()

# Until 2026-12-12 this block excluded ids whose only evidence was a known-broken evaluation path (GIT ranges read as semver:
# PYSEC-2015-11 / 2016-16 / 2024-225; Bitnami records labelled "SEMVER" read in the wrong ordering: BIT-*). Both are fixed
# (QA-SBOM-01/02, QA-MATCH-01), the measured disagreement is now ZERO, and an exclusion that no longer excludes anything
# only hides the next regression - so the lists are empty and the battery asserts exactly zero (see the summary test).
_KNOWN_NOISE_PREFIXES: tuple = ()
_KNOWN_NOISE_IDS: set = set()


def test_probe_battery_has_at_least_300_probes():
    assert len(PROBES) >= 300, "battery must cover >=300 probes per the QA charter, got %d" % len(PROBES)


def test_probe_battery_summary_and_no_new_disagreements():
    """Permanent regression oracle over the full >=300-probe battery, against the shipped offline snapshot, with NO tolerated disagreement.

    Measured (2026-12-12, 659 generated probes, 610 evaluable by the independent PEP 440 oracle):
        before any fix : 648 false positives / 1 false negative  (GIT ranges read as semver; Bitnami "SEMVER" ranges read in the wrong ordering)
        after the GIT fix and a first MATCH-01 fix (version_ranges only): 48 false positives / 1 false negative - all BIT-* records,
            because the offline lookup evaluated them in the RECORD's ecosystem ("Bitnami") instead of the queried one ("PyPI")
        after the query ecosystem reaches the comparator: 0 / 0
    The known-noise exclusions that used to hide the BIT-* rows are gone: a disagreement of any kind fails this test."""
    fp_total = fn_total = evaluated = 0
    disagreements = []
    for label, pkg, ver in PROBES:
        if _V(ver) is None:
            continue
        indep = _indep_set(pkg, ver)
        prod = _product_set(pkg, ver)
        if prod is None:
            continue
        evaluated += 1
        fp = prod - indep
        fn = indep - prod
        fp_total += len(fp)
        fn_total += len(fn)
        if fp or fn:
            disagreements.append((label, pkg, ver, sorted(fp), sorted(fn)))
    print("probes:", len(PROBES), "evaluated:", evaluated, "total FP:", fp_total, "total FN:", fn_total)
    for d in disagreements[:20]:
        print("  ", d)
    assert evaluated >= 300, "the oracle must actually evaluate the battery, evaluated %d" % evaluated
    assert disagreements == [], "disagreements with the independent oracle: %r" % disagreements[:10]


def test_QA_MATCH_01_pep440_postrelease_missed_under_semver_range_type():
    events = [{"introduced": "1.11.0"}, {"fixed": "1.11.28"}]
    assert version_ranges.affects("1.11.post1", "PyPI", events=events, range_type="SEMVER") is True


def test_QA_MATCH_01_control_pep440_ordering_itself_is_correct():
    """Control proving the comparator (not the ordering SELECTION) is sound: pinned so a future fix
    to detect_ordering() cannot regress the underlying pep440 compare."""
    assert version_ranges.compare_eco("1.11.post1", "1.11.0", "pep440") == 1
    assert version_ranges.compare_eco("1.11.post1", "1.11.28", "pep440") == -1


# ---------------------------------------------------------------------------------------------
# exact_cache staleness (161 rows total; 14 fall inside the django/cryptography/jinja2/requests
# scope where this suite has an independent ground truth to compare against).
# ---------------------------------------------------------------------------------------------
def test_exact_cache_rows_in_scope_are_not_stale():
    """Measured, not assumed: of the 14 exact_cache rows for our 4 scoped packages, every id that
    ALSO exists in the offline vulns table agrees with independent live-range evaluation (excluding
    the already-known GIT-false-positive ids and BIT-* cross-ecosystem ids). exact_cache legitimately
    knows MORE advisories than the offline pkg_index for some (package, version) pairs (e.g. requests
    2.19.1 / 2.28.2 carry GHSA-j8r2-6x86-q33q, GHSA-x84v-xcm2-53pg, PYSEC-2018-28, PYSEC-2023-74 that
    were never imported into the `vulns` table at all) -- that is a pkg_index COVERAGE GAP, not cache
    staleness, since lookup() prefers exact_cache and therefore still returns the right answer."""
    c = _conn()
    rows = c.execute("select package_name, version, vulns_json from exact_cache").fetchall()
    c.close()
    scoped_rows = [r for r in rows if r[0] in PKGS]
    assert len(scoped_rows) >= 10
    wrong_answers = []
    for pkg, ver, vj in scoped_rows:
        if _V(ver) is None:
            continue
        cached = {x["id"] for x in (json.loads(vj) or [])}
        # restrict comparison to ids BOTH sides can judge: present in our vulns table, and not
        # already-known noise (GIT false-positive / BIT- cross-ecosystem).
        known_ids = set(VULNS) - {i for i in VULNS if i.startswith("BIT-")}
        cached_known = cached & known_ids
        indep = _indep_set(pkg, ver) & known_ids
        # a vuln the live cache marked present but our indep evaluator (GIT-blind) can't confirm is
        # NOT a disagreement by itself unless the vuln has an evaluable ECOSYSTEM/SEMVER range that
        # contradicts it.
        for vid in cached_known - indep:
            v = VULNS[vid]
            has_eco_range = any((r.get("type") or "").upper() in ("ECOSYSTEM", "SEMVER")
                                 for a in v.get("affected", []) for r in a.get("ranges", []))
            if has_eco_range and vid not in ("PYSEC-2015-11", "PYSEC-2016-16", "PYSEC-2024-225"):
                wrong_answers.append((pkg, ver, vid, "cache says present, live ECOSYSTEM/SEMVER range disagrees"))
    assert wrong_answers == [], "stale/wrong exact_cache answers found: %r" % wrong_answers


# ---------------------------------------------------------------------------------------------
# CVSS v3.1 independent recompute (permanent oracle): FIRST spec sec 7.1, implemented fresh here
# (NOT importing bts_sbom_app.cvss internals) against every distinct v3 vector in the snapshot.
# ---------------------------------------------------------------------------------------------
def _indep_cvss_v3(vector):
    parts = vector.split("/")[1:]
    m = dict(p.split(":") for p in parts)
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
    ac = {"L": 0.77, "H": 0.44}[m["AC"]]
    ui = {"N": 0.85, "R": 0.62}[m["UI"]]
    scope_changed = m["S"] == "C"
    pr = {"N": 0.85, "L": (0.68 if scope_changed else 0.62), "H": (0.50 if scope_changed else 0.27)}[m["PR"]]
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    cc, ii, aa = cia[m["C"]], cia[m["I"]], cia[m["A"]]
    iss = 1 - (1 - cc) * (1 - ii) * (1 - aa)
    impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15) if scope_changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0

    def roundup(x):
        i = int(round(x * 100000))
        if i % 10000 == 0:
            return i / 100000.0
        return (math.floor(i / 10000) + 1) / 10.0

    return roundup(min(1.08 * (impact + expl), 10)) if scope_changed else roundup(min(impact + expl, 10))


def _snapshot_v3_vectors():
    out = set()
    for v in VULNS.values():
        for s in v.get("severity") or []:
            sc = s.get("score", "") if isinstance(s, dict) else ""
            if sc.startswith("CVSS:3."):
                out.add(sc)
    return sorted(out)


def test_cvss_v3_1_recompute_matches_product_for_every_snapshot_vector():
    vectors = _snapshot_v3_vectors()
    assert len(vectors) >= 30, "expected a healthy sample of distinct v3 vectors, got %d" % len(vectors)
    mismatches = []
    for vec in vectors:
        mine = _indep_cvss_v3(vec)
        theirs = prod_cvss.base_score_v3(vec)
        if theirs is None or abs(mine - theirs) > 1e-9:
            mismatches.append((vec, mine, theirs))
    assert mismatches == [], "CVSS v3.1 base-score mismatches vs independent FIRST-spec recompute: %r" % mismatches


def test_cvss_severity_label_bands_are_first_spec_bands():
    cases = [(0.0, "NONE"), (0.1, "LOW"), (3.9, "LOW"), (4.0, "MEDIUM"), (6.9, "MEDIUM"),
              (7.0, "HIGH"), (8.9, "HIGH"), (9.0, "CRITICAL"), (10.0, "CRITICAL")]
    for score, expected in cases:
        assert prod_cvss.label(score) == expected
    assert prod_cvss.label(None) == "UNKNOWN"


# ---------------------------------------------------------------------------------------------
# Alias de-duplication: spurious-shared-alias over-merge, and legitimate same-CVE merge.
# ---------------------------------------------------------------------------------------------
def test_legitimate_shared_alias_does_merge():
    """Two records of the same real vulnerability (one lists the other's id as an alias) must
    collapse into one finding -- this is the whole point of alias grouping."""
    raw = [
        {"id": "GHSA-real-real-real", "aliases": ["CVE-2030-00001"], "summary": "real dup A"},
        {"id": "CVE-2030-00001", "aliases": ["GHSA-real-real-real"], "summary": "real dup B"},
    ]
    groups = engine._merge_vulns(raw)
    assert len(groups) == 1
    assert {v["id"] for v in groups[0]} == {"GHSA-real-real-real", "CVE-2030-00001"}


@pytest.mark.xfail(strict=True, reason=(
    "QA-MATCH-02: engine._merge_vulns (bts_sbom_app/engine.py:133-155) is a plain union-find over "
    "id+aliases with no corroboration beyond ONE shared token. Two advisories describing genuinely "
    "different vulnerabilities (different summaries/CVSS, e.g. a SQLi vs an unrelated path-traversal) "
    "that happen to share a single spurious alias (a data error upstream, which does occur in GHSA/CVE "
    "cross-reference feeds) are silently collapsed into ONE finding; _normalize() then keeps only the "
    "higher-CVSS record's summary/fixed_version via best=max(grp, key=cvss...), so the second, "
    "genuinely distinct vulnerability disappears from the report entirely (an over-merge = a hidden "
    "vulnerability, exactly the scenario this test constructs). "
    "Repro: engine._merge_vulns([{'id':'GHSA-aaaa-aaaa-aaaa','aliases':['SPURIOUS-1'],...}, "
    "{'id':'PYSEC-bbbb-1','aliases':['SPURIOUS-1'],...}]) returns ONE group of 2, not two groups of 1. "
    "Fix proposal: before unioning on a shared alias token, require it to be a *mutual* reference "
    "(each side's own 'aliases' list names the OTHER's primary id), or require agreement on >=1 "
    "additional signal (overlapping affected package+range) rather than any single shared token."
))
def test_QA_MATCH_02_spurious_shared_alias_does_not_over_merge():
    raw = [
        {"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["SPURIOUS-1"], "summary": "Vuln A: SQL injection in module foo"},
        {"id": "PYSEC-bbbb-1", "aliases": ["SPURIOUS-1"], "summary": "Vuln B: unrelated path traversal in module bar"},
    ]
    groups = engine._merge_vulns(raw)
    assert len(groups) == 2, "two genuinely distinct advisories must not collapse into one finding"


def test_withdrawn_advisories_are_excluded_from_active_set():
    raw = [
        {"id": "GHSA-withdrawn-1", "withdrawn": "2024-01-01T00:00:00Z", "summary": "retracted duplicate"},
        {"id": "PYSEC-active-1", "summary": "still active"},
    ]
    active, withdrawn = osvscanner._split_withdrawn(raw)
    assert [v["id"] for v in active] == ["PYSEC-active-1"]
    assert [v["id"] for v in withdrawn] == ["GHSA-withdrawn-1"]


def test_snapshot_has_no_withdrawn_advisories_measured_not_assumed():
    """Honesty check: the snapshot happens to carry zero withdrawn records, so withdrawn filtering
    cannot be exercised end-to-end against real data here -- this is recorded explicitly rather than
    silently assumed clean (see test_withdrawn_advisories_are_excluded_from_active_set for the
    synthetic-data proof that the filter itself works)."""
    withdrawn_in_snapshot = sum(1 for v in VULNS.values() if v.get("withdrawn"))
    assert withdrawn_in_snapshot == 0  # measured fact about THIS snapshot, not a claim about the feature


# ---------------------------------------------------------------------------------------------
# Licenses: gold table (SPDX normalize/category) + the proprietary-collapses-to-unknown finding.
# ---------------------------------------------------------------------------------------------
GOLD_LICENSES = [
    ("MIT", "permissive"), ("MIT License", "permissive"), ("GPLv2+", "strong-copyleft"),
    ("GPL-2.0-or-later", "strong-copyleft"), ("GNU General Public License v3 (GPLv3)", "strong-copyleft"),
    ("GNU General Public License v3", "strong-copyleft"), ("Apache License, Version 2.0", "permissive"),
    ("Apache-2.0", "permissive"), ("Apache 2.0", "permissive"), ("BSD", "permissive"),
    ("BSD-3-Clause", "permissive"), ("BSD-2-Clause", "permissive"), ("New BSD License", "permissive"),
    ("LGPL", "weak-copyleft"), ("LGPLv3", "weak-copyleft"), ("LGPL-2.1-only", "weak-copyleft"),
    ("MPL 2.0", "weak-copyleft"), ("MPL-2.0", "weak-copyleft"), ("EPL-1.0", "weak-copyleft"),
    ("Eclipse Public License 1.0", "weak-copyleft"), ("CDDL", "weak-copyleft"), ("CDDL-1.0", "weak-copyleft"),
    ("SSPL-1.0", "network-copyleft"), ("AGPL-3.0-or-later", "network-copyleft"), ("AGPL", "network-copyleft"),
    ("MIT OR Apache-2.0", "permissive"), ("GPL-2.0-only WITH Classpath-exception-2.0", "weak-copyleft"),
    ("GPL-2.0", "strong-copyleft"), ("GPL-2.0+", "strong-copyleft"), ("MIT/X11", "permissive"),
    ("Mozilla Public License 2.0 (MPL 2.0)", "weak-copyleft"), ("ISC", "permissive"),
    ("ISC License (ISCL)", "permissive"), ("Zlib", "permissive"), ("Zlib License", "permissive"),
    ("Python Software Foundation License", "permissive"), ("PSF-2.0", "permissive"),
    ("Public Domain", "public-domain"), ("Unlicense", "public-domain"), ("CC0-1.0", "public-domain"),
    ("BSL-1.0", "permissive"), ("Boost Software License 1.0", "permissive"), ("Artistic-2.0", "permissive"),
    ("WTFPL", "permissive"), ("BUSL-1.1", "restricted"), ("Elastic-2.0", "restricted"),
    ("CC-BY-4.0", "permissive"), ("CC-BY-SA-4.0", "weak-copyleft"), ("CC-BY-NC-4.0", "restricted"),
    ("EUPL-1.2", "weak-copyleft"), ("OSL-3.0", "weak-copyleft"), ("MS-PL", "permissive"),
    ("MS-RL", "weak-copyleft"), ("Ruby", "permissive"), ("PostgreSQL License", "permissive"),
    ("curl", "permissive"), ("JSON License", "permissive"), ("UPL-1.0", "permissive"), ("HPND", "permissive"),
    ("0BSD", "permissive"), ("NCSA", "permissive"), ("Unicode-DFS-2016", "permissive"), ("AFL-3.0", "permissive"),
    ("Artistic-1.0-Perl", "permissive"), ("MIT-CMU", "permissive"),
    ("GPL-3.0-only WITH Classpath-exception-2.0", "weak-copyleft"), ("LGPL-2.0-or-later", "weak-copyleft"),
    ("AGPL-3.0-only", "network-copyleft"), ("MPL-1.1", "weak-copyleft"), ("EPL-2.0", "weak-copyleft"),
    ("CPL-1.0", "weak-copyleft"), ("GNU Lesser General Public License v2 or later (LGPLv2+)", "weak-copyleft"),
    ("(MIT)", "permissive"), ("GPL-2.0-only", "strong-copyleft"), ("GPL-3.0-only", "strong-copyleft"),
    ("GPL-3.0-or-later", "strong-copyleft"), ("Apache Software License", "permissive"),
    ("The Unlicense", "public-domain"), ("MIT License AND Apache-2.0", "permissive"),
    ("LGPLv2+", "weak-copyleft"), ("LGPLv2", "weak-copyleft"), ("AFL-2.1", "permissive"),
    ("lgplv3+", "weak-copyleft"), ("gplv3+", "strong-copyleft"), ("BSD-4-Clause", "permissive"),
    ("OFL-1.1", "permissive"), ("MS-PL License", "permissive"),
]


def test_license_gold_table_normalize_and_category():
    assert len(GOLD_LICENSES) >= 80, "gold license table must have >=80 entries, got %d" % len(GOLD_LICENSES)
    failures = []
    for raw, expected_cat in GOLD_LICENSES:
        expr, _status = lic.normalize(raw)
        cat = lic.category(expr) if expr else "unknown"
        if cat != expected_cat:
            failures.append((raw, expr, cat, expected_cat))
    assert failures == [], "license category mismatches: %r" % failures


@pytest.mark.xfail(strict=True, reason=(
    "QA-MATCH-03: a component that self-declares 'Proprietary' (either via the raw license field, "
    "or the real-world PyPI trove classifier 'License :: Other/Proprietary License') gets ZERO "
    "distinguishing signal and is bucketed identically to a package with NO license metadata at all. "
    "At the normalize layer, bts_sbom_app/licenses.py _NOISE (line ~76) explicitly lists 'proprietary' "
    "and 'commercial' as noise tokens -> normalize() returns ('', 'empty'), the same tuple as a "
    "genuinely blank field; category() then returns 'unknown' either way, so 'this vendor told us it is "
    "proprietary' and 'we have no idea' are indistinguishable downstream (same policy bucket, same "
    "severity, same obligations list ['identify the license first'] -- which is actively misleading for "
    "the proprietary case, where the obligation is 'get a commercial license / do not redistribute', "
    "not 'go find the license text'). "
    "At the registry-resolution layer, bts_sbom_app/licenses.py _registry() (line ~400-402) only reads "
    "PyPI classifiers that start with 'License :: OSI Approved :: '; a package shipping the standard "
    "'License :: Other/Proprietary License' classifier (real-world, e.g. many commercial SDKs on PyPI) "
    "is silently skipped by that loop and contributes no license evidence whatsoever, falling through "
    "to the same 'no evidence' path as an unlicensed package. "
    "This matches the earlier agent's note referenced in the QA brief. "
    "Fix proposal: give 'proprietary'/'commercial' and the matching PyPI classifier their own SPDX-like "
    "pseudo-id (e.g. 'LicenseRef-proprietary') and category ('proprietary', policy-denied by default "
    "for binary/saas distribution), instead of folding them into the same bucket as unresolved/unknown."
))
def test_QA_MATCH_03_proprietary_is_not_distinguished_from_unknown():
    expr_proprietary, status_proprietary = lic.normalize("Proprietary")
    expr_blank, status_blank = lic.normalize("")
    cat_proprietary = lic.category(expr_proprietary) if expr_proprietary else "unknown"
    cat_blank = lic.category(expr_blank) if expr_blank else "unknown"
    # correct behaviour: a package that SAYS it is proprietary must not look identical to one with
    # no evidence at all -- assert they differ (today they are both ("", "empty", "unknown")).
    assert (status_proprietary, cat_proprietary) != (status_blank, cat_blank)
