"""Maven accuracy at the app layer: the headline names what was not covered, the planner asks Maven Central before it says "clean".

Origin (2026-12-12 finance-Java demo): a pom with ${property} versions scanned as "0 components - 0 vulnerabilities" (T3), the
SBOM held only the 20 declared dependencies (T4), and the patch planner proposed versions that do not exist on Maven Central
(`log4j:log4j` 2.0, `bcprov-jdk15on` 1.78) as "verified clean" (T2).  Everything here runs on a fake Maven Central / deps.dev /
OSV routed through ``net.TRANSPORT`` (the conftest forbids every other network call).
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Tuple

import pytest

from bts_sbom import osvscanner
from bts_sbom._internal import maven_graph, osv_local_db
from bts_sbom_app import cli, engine, gaps, maven_registry, net, patch, remediate, report


@pytest.fixture(autouse=True)
def _private_osv_db(tmp_path_factory, monkeypatch):
    """Offline scans read the local advisory DB: every test gets its own empty one (never the developer's ./bts_sbom_osv_local.db)."""
    monkeypatch.setattr(osv_local_db, "DB_PATH", str(tmp_path_factory.mktemp("osvdb") / "osv_local.db"))


# ------------------------------------------------------------------------------------------------------ a fake Maven world
def metadata_xml(name: str, vers: List[str]) -> str:
    g, a = name.split(":")
    return ('<?xml version="1.0" encoding="UTF-8"?><metadata><groupId>%s</groupId><artifactId>%s</artifactId><versioning>'
            "<latest>%s</latest><release>%s</release><versions>%s</versions><lastUpdated>20260101000000</lastUpdated></versioning></metadata>"
            % (g, a, vers[-1], vers[-1], "".join("<version>%s</version>" % v for v in vers)))


RELOCATED_POM = ("<project><modelVersion>4.0.0</modelVersion><groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId><version>8.0.33</version>"
                 "<distributionManagement><relocation><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>8.0.33</version>"
                 "<message>MySQL Connector/J artifacts moved to reverse-DNS compliant Maven 2+ coordinates.</message></relocation></distributionManagement></project>")


class Central:
    """Maven Central (metadata + POMs), deps.dev (dependency graphs) and OSV (batch queries) behind ``net.TRANSPORT``."""

    def __init__(self) -> None:
        self.published: Dict[str, List[str]] = {}               # "g:a" -> published versions
        self.poms: Dict[str, str] = {}                          # "g:a:v" -> POM text
        self.graphs: Dict[Tuple[str, str], Dict[str, Any]] = {}  # (name, version) -> deps.dev ':dependencies' document
        self.dirty: Dict[Tuple[str, str], List[str]] = {}       # (name, version) -> OSV advisory ids that affect it
        self.down: set = set()                                  # coordinates whose maven-metadata.xml answers 503
        self.down_poms: set = set()                             # "g:a:v" whose POM answers 503
        self.calls: List[str] = []
        self.queried: List[Tuple[str, str]] = []                # (name, version) pairs sent to OSV

    def http(self, url: str, headers: Dict[str, str], body: Any) -> Tuple[int, Any]:
        self.calls.append(url)
        base = "https://repo1.maven.org/maven2/"
        if url.startswith(base):
            path = url[len(base):]
            if path.endswith("/maven-metadata.xml"):
                parts = path[:-len("/maven-metadata.xml")].split("/")
                name = "%s:%s" % (".".join(parts[:-1]), parts[-1])
                if name in self.down:
                    return 503, None
                return (200, metadata_xml(name, self.published[name])) if name in self.published else (404, None)
            m = re.match(r"(.+)/([^/]+)/([^/]+)/\2-\3\.pom$", path)
            if m:
                key = "%s:%s:%s" % (m.group(1).replace("/", "."), m.group(2), m.group(3))
                if key in self.down_poms:
                    return 503, None
                return (200, self.poms[key]) if key in self.poms else (404, None)
        if url.startswith("https://api.deps.dev/v3/systems/maven/packages/"):
            m = re.match(r"https://api\.deps\.dev/v3/systems/maven/packages/([^/]+)/versions/([^/]+):dependencies$", url)
            key = (urllib.parse.unquote(m.group(1)), urllib.parse.unquote(m.group(2))) if m else None
            return (200, self.graphs[key]) if key in self.graphs else (404, None)
        if url == "https://api.osv.dev/v1/querybatch":
            out = []
            for q in body["queries"]:
                self.queried.append((q["package"]["name"], q["version"]))
                out.append({"vulns": [{"id": i, "modified": "x"} for i in self.dirty.get((q["package"]["name"], q["version"]), [])]})
            return 200, {"results": out}
        raise AssertionError("unexpected network call: %s" % url)


@pytest.fixture
def central() -> Central:
    c = Central()
    net.TRANSPORT = c.http                                      # the conftest's autouse fixture resets it after the test
    return c


def dd(root: Tuple[str, str], tree: Dict[Tuple[str, str], List[Tuple[str, str]]]) -> Dict[str, Any]:
    keys, idx, edges, queue = [root], {root: 0}, [], [root]
    while queue:
        cur = queue.pop(0)
        for child in tree.get(cur, []):
            if child not in idx:
                idx[child] = len(keys)
                keys.append(child)
                queue.append(child)
            edges.append({"fromNode": idx[cur], "toNode": idx[child], "requirement": "x"})
    return {"nodes": [{"versionKey": {"system": "MAVEN", "name": n, "version": v}, "bundled": False,
                       "relation": "SELF" if i == 0 else "INDIRECT", "errors": []} for i, (n, v) in enumerate(keys)], "edges": edges}


def pom(deps: str, props: str = "", parent: str = "") -> str:
    return ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>%s<groupId>org.demo</groupId>'
            "<artifactId>app</artifactId><version>1.0</version><properties>%s</properties><dependencies>%s</dependencies></project>") % (parent, props, deps)


def dep(g: str, a: str, v: str = "", scope: str = "") -> str:
    return "<dependency><groupId>%s</groupId><artifactId>%s</artifactId>%s%s</dependency>" % (
        g, a, ("<version>%s</version>" % v) if v else "", ("<scope>%s</scope>" % scope) if scope else "")


def record(path: str, **opts: Any) -> Dict[str, Any]:
    """What pipeline.run_project builds for the headline: the engine facts + the metrics line."""
    ana = engine.analyze(path, **opts)
    return {"name": "demo", "source": path, "components": ana["components"], "vulns": ana["vulns"], "plans": [],
            "metrics": {"components": len(ana["components"]), "vulns": len(ana["vulns"]), "severity": {}},
            "engine": {"status": ana["status"], "data_status": ana["data_status"], "vulnerability_presence": ana["vulnerability_presence"],
                       "sources": ana["sources"], "unsupported": ana["unsupported"], "notes": ana["notes"]}}


# ============================================================================================ AC-1319 through the app
def test_a_property_and_parent_pom_gives_the_components_of_its_literal_twin_through_the_app(tmp_path):
    """AC: BSA-AC-1319 - engine.analyze: ${property}, parent-inherited and dependencyManagement versions give the literal twin's components, each saying how its version was found."""
    literal, model = tmp_path / "literal", tmp_path / "model"
    (model / "app").mkdir(parents=True)
    literal.mkdir()
    jackson, log4j, slf4j = ("com.fasterxml.jackson.core", "jackson-databind"), ("org.apache.logging.log4j", "log4j-core"), ("org.slf4j", "slf4j-api")
    (literal / "pom.xml").write_text(pom(dep(*jackson, "2.9.8") + dep(*log4j, "2.14.1") + dep(*slf4j, "1.7.30")), encoding="utf-8")
    (model / "pom.xml").write_text(                                                   # the parent: one property and one managed version
        '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>org.corp</groupId><artifactId>corp-parent</artifactId>'
        "<version>7</version><packaging>pom</packaging><properties><log4j.version>2.14.1</log4j.version></properties>"
        "<dependencyManagement><dependencies>" + dep(*slf4j, "1.7.30") + "</dependencies></dependencyManagement></project>", encoding="utf-8")
    (model / "app" / "pom.xml").write_text(                                           # the child: an own property, an inherited one, an inherited managed version
        pom(dep(*jackson, "${jackson.version}") + dep(*log4j, "${log4j.version}") + dep(*slf4j), props="<jackson.version>2.9.8</jackson.version>",
            parent="<parent><groupId>org.corp</groupId><artifactId>corp-parent</artifactId><version>7</version></parent>"), encoding="utf-8")
    twin, ana = engine.analyze(str(literal), offline=True), engine.analyze(str(model), offline=True)
    pairs = lambda a: sorted((c["name"], c["version"]) for c in a["components"])      # noqa: E731
    assert pairs(ana) == pairs(twin) == [("com.fasterxml.jackson.core:jackson-databind", "2.9.8"), ("org.apache.logging.log4j:log4j-core", "2.14.1"),
                                         ("org.slf4j:slf4j-api", "1.7.30")]                  # 3 of 3 (the property pom used to scan as 0 components)
    assert ana["status"]["version_unresolved"] == 0
    how = {c["name"]: c["version_evidence"] for c in ana["components"]}
    assert "${jackson.version} -> 2.9.8" in how["com.fasterxml.jackson.core:jackson-databind"]
    assert "${log4j.version} -> 2.14.1" in how["org.apache.logging.log4j:log4j-core"]     # the parent's <properties>
    assert "managed by dependencyManagement" in how["org.slf4j:slf4j-api"]


# ============================================================================================ AC-1320 / AC-1323 the headline
def test_headline_prints_a_coverage_line_for_an_unresolved_pom(tmp_path):
    """AC: BSA-AC-1320 - the measured failure: a pom whose versions do not resolve printed a bare '0 components - 0 vulnerabilities'."""
    (tmp_path / "pom.xml").write_text(pom(dep("g", "ok", "1.0") + dep("g", "a", "${va}") + dep("g", "b", "${vb}") + dep("g", "c", "${vc}") + dep("g", "d", "${vd}")),
                                      encoding="utf-8")
    rec = record(str(tmp_path), offline=True)
    assert len(rec["components"]) == 5                                              # none dropped (it used to be 0)
    assert rec["engine"]["status"]["version_unresolved"] == 4
    md = report.project_md(rec)
    line = next(ln for ln in md.splitlines() if ln.startswith("- coverage:"))
    assert "**partial**" in line and "4 package(s) have no resolved version" in line
    assert "g:a ${va}" in line and "g:b ${vb}" in line and "g:c ${vc}" in line and "g:d ${vd}" not in line        # up to 3 coordinates named
    assert "- components: 5 " in md


def test_a_direct_only_pom_sbom_is_named_as_a_coverage_gap(tmp_path):
    """AC: BSA-AC-1323 - gap entry 1 of 1 per non-complete mode (not_requested): 'direct-only' is stated, never implied complete."""
    (tmp_path / "pom.xml").write_text(pom(dep("g", "a", "1.0") + dep("g", "b", "2.0")), encoding="utf-8")
    rec = record(str(tmp_path), offline=True)
    codes = [g["code"] for g in gaps.of(rec)]
    assert "maven_transitive:not_requested" in codes
    detail = next(g["detail"] for g in gaps.of(rec) if g["code"] == "maven_transitive:not_requested")
    assert "2 declared dependencies only" in detail and "--transitive" in detail
    assert "transitive dependencies were not resolved" in report.project_md(rec)


def test_transitive_on_an_offline_scan_is_a_named_gap(tmp_path):
    """AC: BSA-AC-1323 - mode 'offline' is a gap entry too: the user asked for the closure and did not get it."""
    (tmp_path / "pom.xml").write_text(pom(dep("g", "a", "1.0")), encoding="utf-8")
    rec = record(str(tmp_path), offline=True, transitive=True)
    assert rec["engine"]["status"]["maven_transitive"]["mode"] == "offline"
    assert "maven_transitive:offline" in [g["code"] for g in gaps.of(rec)]


def test_a_partial_closure_names_what_could_not_be_expanded_and_a_complete_one_has_no_gap():
    """AC: BSA-AC-1323 - mode 'partial' is a gap entry naming the failed dependencies; mode 'complete' is the only mode without one."""
    partial = {"engine": {"status": {"maven_transitive": {"mode": "partial", "declared": 3, "unresolved_direct": 1,
                                                          "failed": ["g:b@2: no dependency graph (deps.dev unreachable or the version is unknown to it)"]}}}}
    (gap,) = [g for g in gaps.of(partial) if g["code"] == "maven_transitive:partial"]
    assert "2 declared dependencies could not be expanded" in gap["detail"] and "g:b@2" in gap["detail"]
    complete = {"engine": {"status": {"maven_transitive": {"mode": "complete", "declared": 3, "unresolved_direct": 0, "failed": []}}}}
    assert [g for g in gaps.of(complete) if g["code"].startswith("maven_transitive")] == []


def test_a_non_maven_record_gets_no_maven_gap():
    """AC: BSA-AC-1323 - a record without scan_status.maven_transitive (every non-Maven project, every older record) has no such gap."""
    assert [g for g in gaps.of({"engine": {"status": {"mode": "online"}}}) if g["code"].startswith("maven_transitive")] == []


# ============================================================================================ AC-1321 / AC-1322 through the app's transport
def test_remote_parent_pom_is_read_through_the_guarded_transport(tmp_path, central):
    """AC: BSA-AC-1321 - an online scan reads the remote parent over net.* (egress guard + test hook) from Maven Central only."""
    central.poms["org.corp:corp-parent:7"] = ('<project><groupId>org.corp</groupId><artifactId>corp-parent</artifactId><version>7</version>'
                                              "<properties><jackson.version>2.13.4</jackson.version></properties></project>")
    (tmp_path / "pom.xml").write_text(pom(dep("com.fasterxml.jackson.core", "jackson-databind", "${jackson.version}"),
                                          parent="<parent><groupId>org.corp</groupId><artifactId>corp-parent</artifactId><version>7</version></parent>"),
                                      encoding="utf-8")
    scanner = osvscanner.OsvScanner(offline=False)
    scanner._query_package = lambda n, v, e: ([], "queried_online")                # type: ignore[method-assign]
    engine._wire_maven(scanner, offline=False, transitive=False)
    native = engine.scan(str(tmp_path), scanner=scanner)
    pk = [p for r in native["results"] for p in r["packages"]]
    assert [(p["package"]["name"], p["package"]["version"]) for p in pk] == [("com.fasterxml.jackson.core:jackson-databind", "2.13.4")]
    assert central.calls == ["https://repo1.maven.org/maven2/org/corp/corp-parent/7/corp-parent-7.pom"]


def test_transitive_scan_through_the_app_adds_components_and_records_complete(tmp_path, central):
    """AC: BSA-AC-1322 - end to end through engine.analyze: the closure arrives as relationship=transitive components, mode 'complete', no gap left."""
    a, b = ("g:a", "1.0"), ("g:b", "2.0")
    central.graphs[a] = dd(a, {a: [b], b: [("g:c", "3.0")]})
    (tmp_path / "pom.xml").write_text(pom(dep("g", "a", "1.0")), encoding="utf-8")
    scanner = osvscanner.OsvScanner(offline=False)
    scanner._query_package = lambda n, v, e: ([], "queried_online")                # type: ignore[method-assign]
    engine._wire_maven(scanner, offline=False, transitive=True)
    ana = engine.analyze(str(tmp_path), scanner=scanner)
    by = {c["name"]: c for c in ana["components"]}
    assert sorted(by) == ["g:a", "g:b", "g:c"]
    assert (by["g:a"]["relationship"], by["g:b"]["relationship"], by["g:c"]["relationship"]) == ("direct", "transitive", "transitive")
    assert by["g:c"]["depth"] == 2 and by["g:c"]["parents"] == ["g:b@2.0"]
    assert ana["status"]["maven_transitive"]["mode"] == "complete" and ana["status"]["maven_transitive"]["added"] == 2
    assert [g for g in gaps.of({"engine": {"status": ana["status"]}}) if g["code"].startswith("maven_transitive")] == []
    assert any(u.startswith("https://api.deps.dev/v3/systems/maven/packages/g%3Aa/versions/1.0:dependencies") for u in central.calls)


def test_engine_scan_flips_the_switch_on_a_caller_supplied_scanner_and_names_an_unable_one(tmp_path):
    """AC: BSA-AC-1322 - a supplied scanner that can expand gets transitive=True; one that cannot is named in the notes, not silently direct-only."""
    (tmp_path / "pom.xml").write_text(pom(dep("g", "a", "1.0")), encoding="utf-8")

    class Plain:
        def scan(self, path, with_licenses=False, guided_remediation=False):
            return {"results": [], "scan_status": {}, "notes": []}

    native = engine.scan(str(tmp_path), scanner=Plain(), transitive=True)
    assert any("cannot do it" in n for n in native["notes"])
    sc = osvscanner.OsvScanner(offline=True)
    engine.scan(str(tmp_path), scanner=sc, transitive=True)
    assert sc.transitive is True


def test_cli_transitive_flag_reaches_the_engine_options():
    """AC: BSA-AC-1322 - `scan --transitive` becomes engine_opts['transitive'] (and flows on to the patch loop's re-scan); the default is off."""
    ap = cli.build_parser()
    assert cli._settings(ap.parse_args(["scan", "somewhere", "--transitive"]))["engine_opts"]["transitive"] is True
    assert cli._settings(ap.parse_args(["scan", "somewhere"]))["engine_opts"]["transitive"] is False
    assert cli._settings(ap.parse_args(["patch", "somewhere", "--transitive"]))["engine_opts"]["transitive"] is True


# ============================================================================================ AC-1324 the planner asks Maven Central
def plans_for(*specs: Tuple[str, str, str]) -> List[Dict[str, Any]]:
    """remediate.plan over (name, current version, advisory 'fixed in') triples - one advisory each, like the demo's planner input."""
    comps = [{"ecosystem": "Maven", "name": n, "version": c, "relationship": "direct", "files": ["pom.xml"]} for n, c, f in specs]
    vulns = [{"ecosystem": "Maven", "package": n, "version": c, "fixed_version": f, "id": "GHSA-%04d" % i, "severity": "HIGH", "cvss": 7.5, "files": ["pom.xml"]}
             for i, (n, c, f) in enumerate(specs)]
    return remediate.plan(comps, vulns)


def test_a_published_candidate_keeps_its_clean_verdict(central):
    """AC: BSA-AC-1324 - test 1 of 5: a candidate that Maven Central lists and OSV does not flag is exists=True and clean=True."""
    central.published["org.apache.commons:commons-lang3"] = ["3.11", "3.12.0", "3.13.0"]
    plans = plans_for(("org.apache.commons:commons-lang3", "3.11", "3.12.0"))
    remediate.verify(plans)
    p = plans[0]
    assert (p["status"], p["safe_version"], p["verification"]["clean"], p["verification"]["exists"]) == ("upgrade", "3.12.0", True, True)
    assert "adjusted_from" not in p["verification"] and remediate.summary(plans)["unpublished"] == 0


def test_an_unpublished_candidate_is_never_verified_clean(central):
    """AC: BSA-AC-1324 - test 2 of 5: the measured defect - log4j:log4j 2.0 was 'verified clean' although Central stops at 1.2.17."""
    central.published["log4j:log4j"] = ["1.2.15", "1.2.16", "1.2.17"]
    plans = plans_for(("log4j:log4j", "1.2.14", "2.0"))
    remediate.verify(plans)
    p, v = plans[0], plans[0]["verification"]
    assert v["exists"] is False and v["clean"] is not True and v["stopped"] == "not_published"
    assert (p["status"], p["safe_version"], p["unpublished_candidate"]) == ("no_fix", "", "2.0")
    assert p["uncleared"] == ["GHSA-0000"] and p["clears"] == []                    # the advisory is NOT cleared by anything that exists
    assert "2.0 is not published" in v["exists_reason"] and "1.2.17" in v["exists_reason"]
    assert [q for q in central.queried if q[0] == "log4j:log4j"] == []              # no OSV answer is sought for a version that does not exist
    s = remediate.summary(plans)
    assert (s["unpublished"], s["no_fix"], s["verified_clean"]) == (1, 1, 0)


def test_an_unpublished_candidate_moves_to_the_next_published_release(central):
    """AC: BSA-AC-1324 - test 3 of 5: 2.0 is not published -> the smallest published STABLE release above it (2.0.1), re-verified by OSV."""
    central.published["org.example:lib"] = ["1.9", "2.0.1", "2.1-beta1", "2.1"]
    plans = plans_for(("org.example:lib", "1.5", "2.0"))
    remediate.verify(plans)
    p, v = plans[0], plans[0]["verification"]
    assert (p["status"], p["safe_version"], v["adjusted_from"], v["exists"], v["clean"]) == ("upgrade", "2.0.1", "2.0", True, True)
    assert ("org.example:lib", "2.0.1") in central.queried and ("org.example:lib", "2.0") not in central.queried
    assert "next published release is 2.0.1" in v["exists_reason"]


def test_only_a_pre_release_above_the_candidate_is_not_a_replacement(central):
    """AC: BSA-AC-1324 - test 3b: a beta/rc above the missing candidate is never proposed as the fix."""
    central.published["org.example:lib"] = ["1.9", "2.1-beta1", "2.1-rc1"]
    plans = plans_for(("org.example:lib", "1.5", "2.0"))
    remediate.verify(plans)
    assert plans[0]["status"] == "no_fix" and plans[0]["verification"]["exists"] is False


def test_an_index_that_lags_does_not_make_a_published_version_missing(central):
    """AC: BSA-AC-1324 - a version absent from maven-metadata.xml is called unpublished only after its own POM is also a 404 on Central."""
    central.published["org.example:lib"] = ["1.9"]                                    # the index does not list 2.0 yet ...
    central.poms["org.example:lib:2.0"] = "<project/>"                                # ... but the version is there
    plans = plans_for(("org.example:lib", "1.5", "2.0"))
    remediate.verify(plans)
    p, v = plans[0], plans[0]["verification"]
    assert v["exists"] is True and (p["status"], p["safe_version"]) == ("upgrade", "2.0") and "index lags" in v["exists_reason"]
    assert "adjusted_from" not in v and v["clean"] is True


def test_an_absence_that_cannot_be_confirmed_is_unverified_not_missing(central):
    """AC: BSA-AC-1324 - index says absent and the confirming POM request fails (503): exists stays None, the plan is not rewritten or blocked."""
    central.published["org.example:lib"] = ["1.9"]
    central.down_poms.add("org.example:lib:2.0")
    plans = plans_for(("org.example:lib", "1.5", "2.0"))
    remediate.verify(plans)
    p, v = plans[0], plans[0]["verification"]
    assert v["exists"] is None and "could not be checked" in v["exists_reason"] and (p["status"], p["safe_version"]) == ("upgrade", "2.0")


@pytest.mark.parametrize("how", ["down", "absent"])
def test_an_unreadable_registry_leaves_existence_unverified_not_missing(central, how):
    """AC: BSA-AC-1324 - test 4 of 5: 503 / no listing -> exists=None with the reason; the plan is untouched and still counted as unchecked."""
    if how == "down":
        central.published["org.example:lib"] = ["1.9", "2.0"]
        central.down.add("org.example:lib")
    plans = plans_for(("org.example:lib", "1.5", "2.0"))
    remediate.verify(plans)
    p, v = plans[0], plans[0]["verification"]
    assert v["exists"] is None and v["exists_reason"] and (p["status"], p["safe_version"]) == ("upgrade", "2.0")
    assert v["clean"] is True                                                       # OSV's own answer is unchanged
    assert remediate.summary(plans)["registry_unchecked"] == 1 and remediate.summary(plans)["unpublished"] == 0


def test_apply_refuses_to_write_an_unpublished_version_even_when_approved(tmp_path):
    """AC: BSA-AC-1324 - test 5 of 5: approval does not make a version that is not published writable (status blocked, file byte-identical)."""
    text = pom(dep("org.example", "lib", "1.5"))
    (tmp_path / "pom.xml").write_text(text, encoding="utf-8", newline="")
    plan = {"component": "org.example:lib", "ecosystem": "Maven", "current_version": "1.5", "safe_version": "2.0", "status": "upgrade", "files": ["pom.xml"],
            "clears": ["GHSA-0000"], "uncleared": [], "major_bump": True, "verification": {"clean": None, "exists": False}}
    out = patch.apply(str(tmp_path), [plan], approved=True, token=patch.approval_digest([plan]))
    assert out["status"] == "nothing_applied" and out["changed_files"] == []
    assert out["results"][0]["status"] == "blocked" and "not published" in out["results"][0]["detail"]
    assert (tmp_path / "pom.xml").read_text(encoding="utf-8") == text


# ============================================================================================ AC-1325 release families
CORE, API = "org.apache.logging.log4j:log4j-core", "org.apache.logging.log4j:log4j-api"


def test_siblings_of_one_release_end_on_one_version(central):
    """AC: BSA-AC-1325 - test 1 of 3: log4j-core wanted 2.25.4, log4j-api 2.25.5 (measured skew) -> both end on 2.25.5, re-verified, family recorded."""
    for n in (CORE, API):
        central.published[n] = ["2.14.1", "2.25.4", "2.25.5"]
    plans = plans_for((CORE, "2.14.1", "2.25.4"), (API, "2.14.1", "2.25.5"))
    remediate.verify(plans)
    got = {p["component"]: p for p in plans}
    assert {p["safe_version"] for p in plans} == {"2.25.5"}
    assert got[CORE]["verification"]["aligned_from"] == "2.25.4" and "aligned_from" not in got[API]["verification"]
    fam = got[CORE]["verification"]["family"]
    assert fam == got[API]["verification"]["family"] and fam["aligned"] is True and fam["target"] == "2.25.5" and fam["members"] == sorted([CORE, API])
    assert (CORE, "2.25.5") in central.queried and got[CORE]["verification"]["clean"] is True


def test_a_member_with_another_current_version_is_left_alone(central):
    """AC: BSA-AC-1325 - test 2 of 3: same groupId but a different installed version is not the same release family."""
    for n in (CORE, API):
        central.published[n] = ["2.14.1", "2.15.0", "2.25.4", "2.25.5"]
    plans = plans_for((CORE, "2.14.1", "2.25.4"), (API, "2.15.0", "2.25.5"))
    remediate.verify(plans)
    got = {p["component"]: p for p in plans}
    assert (got[CORE]["safe_version"], got[API]["safe_version"]) == ("2.25.4", "2.25.5")
    assert "family" not in got[CORE]["verification"] and "family" not in got[API]["verification"]


def test_a_version_missing_for_one_member_is_not_forced_on_the_family(central):
    """AC: BSA-AC-1325 - test 3 of 3: the family target must be published for EVERY member, else each keeps its own verified candidate."""
    central.published[CORE] = ["2.14.1", "2.25.4", "2.25.5"]
    central.published[API] = ["2.14.1", "2.25.4"]                                    # 2.25.5 is not published for log4j-api
    plans = plans_for((CORE, "2.14.1", "2.25.5"), (API, "2.14.1", "2.25.4"))
    remediate.verify(plans)
    got = {p["component"]: p for p in plans}
    assert (got[CORE]["safe_version"], got[API]["safe_version"]) == ("2.25.5", "2.25.4")
    fam = got[CORE]["verification"]["family"]
    assert fam["aligned"] is False and "not (verifiably) published" in fam["reason"] and API in fam["reason"]


def test_a_family_target_with_an_advisory_is_not_forced_either(central):
    """AC: BSA-AC-1325 - the family target is re-verified against OSV: an advisory on it for one member keeps the members apart."""
    for n in (CORE, API):
        central.published[n] = ["2.14.1", "2.25.4", "2.25.5"]
    central.dirty[(CORE, "2.25.5")] = ["GHSA-zzzz-zzzz-zzzz"]
    plans = plans_for((CORE, "2.14.1", "2.25.4"), (API, "2.14.1", "2.25.5"))
    remediate.verify(plans)
    got = {p["component"]: p for p in plans}
    assert (got[CORE]["safe_version"], got[API]["safe_version"]) == ("2.25.4", "2.25.5")
    assert got[CORE]["verification"]["family"]["aligned"] is False and "not verified clean" in got[CORE]["verification"]["family"]["reason"]


# ============================================================================================ AC-1326 relocation
def test_a_relocation_in_the_last_published_pom_is_recorded_on_the_plan(central):
    """AC: BSA-AC-1326 - test 1 of 2: mysql:mysql-connector-java's last POM (8.0.33) points to com.mysql:mysql-connector-j; the plan says so."""
    central.published["mysql:mysql-connector-java"] = ["8.0.19", "8.0.28", "8.0.33"]
    central.poms["mysql:mysql-connector-java:8.0.33"] = RELOCATED_POM
    plans = plans_for(("mysql:mysql-connector-java", "8.0.19", "8.0.28"))
    remediate.verify(plans)
    rel = plans[0]["relocation"]
    assert rel["to"] == "com.mysql:mysql-connector-j" and "reverse-DNS" in rel["message"] and rel["from_version"] == "8.0.33"
    assert (plans[0]["status"], plans[0]["safe_version"], plans[0]["verification"]["exists"]) == ("upgrade", "8.0.28", True)   # a published candidate stays


@pytest.mark.parametrize("pom_text", [
    "<project><groupId>x</groupId><artifactId>y</artifactId></project>",                                                                       # none declared
    "<project><distributionManagement><relocation><groupId>../../evil</groupId></relocation></distributionManagement></project>",              # path trick
    "<project><distributionManagement><relocation><message>moved</message></relocation></distributionManagement></project>",                    # to itself
    '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY e "x">]><project/>',                                                                           # DOCTYPE
])
def test_no_or_unusable_relocation_is_not_recorded(central, pom_text):
    """AC: BSA-AC-1326 - a relocation is recorded only when a published POM declares a plain successor coordinate (nothing is invented)."""
    central.published["org.example:lib"] = ["1.0", "1.1"]
    central.poms["org.example:lib:1.1"] = pom_text
    plans = plans_for(("org.example:lib", "1.0", "1.1"))
    remediate.verify(plans)
    assert "relocation" not in plans[0]


def test_apply_blocked_names_the_new_coordinate(tmp_path):
    """AC: BSA-AC-1326 - test 2 of 2: a version that is not published under the old coordinate is blocked, naming the coordinate to switch to."""
    text = pom(dep("mysql", "mysql-connector-java", "8.0.19"))
    (tmp_path / "pom.xml").write_text(text, encoding="utf-8", newline="")
    plan = {"component": "mysql:mysql-connector-java", "ecosystem": "Maven", "current_version": "8.0.19", "safe_version": "8.2.0", "status": "upgrade",
            "files": ["pom.xml"], "clears": ["GHSA-0000"], "uncleared": [], "major_bump": False,
            "relocation": {"to": "com.mysql:mysql-connector-j", "message": "moved to reverse-DNS coordinates"},
            "verification": {"clean": None, "exists": False}}
    out = patch.apply(str(tmp_path), [plan], approved=True, token=patch.approval_digest([plan]))
    r = out["results"][0]
    assert r["status"] == "blocked" and "com.mysql:mysql-connector-j" in r["detail"] and "switch the dependency" in r["detail"]
    assert (tmp_path / "pom.xml").read_text(encoding="utf-8") == text


def test_the_report_lists_what_the_registry_said_about_unpublished_and_relocated_plans(central):
    """AC: BSA-AC-1324 - the plan that vanished from the upgrade table is accounted for in the report (never silently dropped)."""
    central.published["log4j:log4j"] = ["1.2.17"]
    central.published["mysql:mysql-connector-java"] = ["8.0.19", "8.0.28", "8.0.33"]
    central.poms["mysql:mysql-connector-java:8.0.33"] = RELOCATED_POM
    plans = plans_for(("log4j:log4j", "1.2.14", "2.0"), ("mysql:mysql-connector-java", "8.0.19", "8.0.28"))
    remediate.verify(plans)
    md = report.project_md({"name": "demo", "source": "x", "plans": plans, "vulns": [], "components": [], "metrics": {}})
    sect = md.split("## Maven Central check of the plan")[1]
    assert "| log4j:log4j | 1.2.14 | 2.0 |" in sect and "NOT APPLICABLE - 2.0 is not published" in sect
    assert "coordinate relocated to com.mysql:mysql-connector-j" in sect and "declared by the POM of 8.0.33" in sect
    assert "| mysql:mysql-connector-java | 8.0.19 | 8.0.28 |" in sect and "NOT APPLICABLE - 8.0.28" not in sect     # a published candidate stays applicable


# ============================================================================================ the registry client itself
def test_registry_reads_metadata_in_full_or_says_it_could_not(central):
    """AC: BSA-AC-1324 - 'published' / 'not published' are claimed only for a complete, matching maven-metadata.xml; everything else is None."""
    central.published["org.example:lib"] = ["1.0", "2.0"]
    lst = maven_registry.listing("org.example:lib")
    assert (lst.state, lst.has("2.0"), lst.has("3.0"), lst.last()) == ("ok", True, False, "2.0")
    assert maven_registry.listing("org.example:missing").has("1.0") is None                          # 404: not on Central -> unverifiable
    central.down.add("org.example:flaky")
    central.published["org.example:flaky"] = ["1.0"]
    assert maven_registry.listing("org.example:flaky").has("1.0") is None                            # 503 -> unreachable
    bad = maven_registry.parse_metadata("org.example:lib", metadata_xml("org.other:thing", ["1.0"]))
    assert bad.state == maven_registry.UNREADABLE and "another coordinate" in bad.reason            # a mirror answering for another artifact
    assert maven_registry.parse_metadata("org.example:lib", '<?xml version="1.0"?><!DOCTYPE m [<!ENTITY e "x">]><metadata/>').state == maven_registry.UNREADABLE


@pytest.mark.parametrize("name", ["../../etc:passwd", "org.ok:a/b", "org.ok", "org.ok:a b", ":a", "org.ok:"])
def test_registry_never_builds_a_url_from_a_non_plain_coordinate(central, name):
    """AC: BSA-AC-1324 - path-trick / malformed coordinates are unreadable before any request is made."""
    assert maven_registry.listing(name).has("1.0") is None and central.calls == []


def test_definite_answers_are_cached_and_unreadable_ones_are_retried(central):
    """AC: BSA-AC-1324 - one request per coordinate per process for definite answers; an outage is not remembered as a fact."""
    central.published["org.example:lib"] = ["1.0"]
    maven_registry.listing("org.example:lib")
    maven_registry.listing("org.example:lib")
    assert len([u for u in central.calls if u.endswith("/lib/maven-metadata.xml")]) == 1
    central.down.add("org.example:lib2")
    central.published["org.example:lib2"] = ["1.0"]
    assert maven_registry.listing("org.example:lib2").state == maven_registry.UNREADABLE
    central.down.clear()
    assert maven_registry.listing("org.example:lib2").state == maven_registry.OK


def test_graph_budget_constants_are_the_documented_ones():
    """AC: BSA-AC-1322 - the documented limits (150 graph lookups, 24 levels, 5 parents recorded) are the code's limits."""
    import inspect
    assert inspect.signature(maven_graph.expand).parameters["max_calls"].default == 150
    assert (maven_graph.MAX_DEPTH, maven_graph.MAX_PARENTS) == (24, 5)
