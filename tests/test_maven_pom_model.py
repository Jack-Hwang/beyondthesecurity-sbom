"""Maven pom model: ${property}, parent chain, dependencyManagement and BOM versions resolve; what cannot resolve is named.

Origin (2026-12-12 finance-Java demo, defect T3): a pom whose versions are written as ${properties} scanned as
"0 components, 0 vulnerabilities" while the same 20 dependencies written as literals gave 151 advisories.  Every test here
is offline: parents and BOMs come from files under tmp_path or from an injected fetcher; nothing opens a socket.
"""
from __future__ import annotations

import os
from typing import Dict, List, Optional

import pytest

from bts_sbom import osvscanner
from bts_sbom._internal import maven_pom
from bts_sbom._internal.manifests import extra


@pytest.fixture(autouse=True)
def _private_osv_db(tmp_path_factory, monkeypatch):
    """Offline scans read the local advisory DB: every test gets its own empty one (never the developer's ./bts_sbom_osv_local.db)."""
    from bts_sbom._internal import osv_local_db
    monkeypatch.setattr(osv_local_db, "DB_PATH", str(tmp_path_factory.mktemp("osvdb") / "osv_local.db"))


def _w(path, text: str) -> str:
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(str(path), "w", encoding="utf-8") as fh:
        fh.write(text)
    return str(path)


def dep(g: str, a: str, v: Optional[str] = None, scope: str = "", extra_xml: str = "") -> str:
    return "<dependency><groupId>%s</groupId><artifactId>%s</artifactId>%s%s%s</dependency>" % (
        g, a, ("<version>%s</version>" % v) if v is not None else "", ("<scope>%s</scope>" % scope) if scope else "", extra_xml)


def pom(deps: str = "", props: str = "", parent: str = "", mgmt: str = "", gav=("org.demo", "app", "1.0"), extra_xml: str = "") -> str:
    g, a, v = gav
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n<modelVersion>4.0.0</modelVersion>\n'
            "%s<groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version>\n<properties>%s</properties>\n"
            "%s<dependencies>%s</dependencies>\n%s</project>\n") % (
        parent, g, a, v, props, ("<dependencyManagement><dependencies>%s</dependencies></dependencyManagement>" % mgmt) if mgmt else "", deps, extra_xml)


def parent_ref(g="org.demo", a="parent", v="1.0", rel: Optional[str] = None) -> str:
    r = "" if rel is None else ("<relativePath>%s</relativePath>" % rel)
    return "<parent><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version>%s</parent>" % (g, a, v, r)


def served(docs: Dict[str, str]):
    """A fetcher over {coordinate 'g:a:v': pom text}; records every URL asked for."""
    calls: List[str] = []

    def fetch(url: str) -> Optional[str]:
        calls.append(url)
        for key, text in docs.items():
            g, a, v = key.split(":")
            if url == maven_pom.central_pom_url(g, a, v):
                return text
        return None
    fetch.calls = calls                                           # type: ignore[attr-defined]
    return fetch


def by_name(res: "maven_pom.PomResult") -> Dict[str, "maven_pom.ResolvedDep"]:
    return {d.name: d for d in res.deps}


# ============================================================================================ AC-1319 resolution paths
def test_literal_version_stays_literal():
    """AC: BSA-AC-1319 - path 1 of 7: a literal version is taken as written and said to be literal."""
    res = maven_pom.resolve_pom(pom(dep("g", "a", "1.2.3")))
    d = by_name(res)["g:a"]
    assert (d.version, d.how, d.reason) == ("1.2.3", "literal", "")


def test_property_version_is_interpolated():
    """AC: BSA-AC-1319 - path 2 of 7: ${property} is read from the pom's own <properties>; the evidence names the property."""
    res = maven_pom.resolve_pom(pom(dep("g", "a", "${a.version}"), props="<a.version>5.2.8.RELEASE</a.version>"))
    d = by_name(res)["g:a"]
    assert (d.version, d.how, d.version_expr) == ("5.2.8.RELEASE", "property", "${a.version}")
    assert "${a.version}" in d.evidence[0] and "5.2.8.RELEASE" in d.evidence[0]


def test_nested_property_resolves_and_a_cycle_does_not_hang():
    """AC: BSA-AC-1319 - path 3 of 7: a property defined through another property resolves; a cycle terminates unresolved."""
    ok = maven_pom.resolve_pom(pom(dep("g", "a", "${outer}"), props="<outer>${inner}</outer><inner>${base}.1</inner><base>2.7</base>"))
    assert by_name(ok)["g:a"].version == "2.7.1"
    loop = maven_pom.resolve_pom(pom(dep("g", "a", "${x}"), props="<x>${y}</x><y>${x}</y>"))
    d = by_name(loop)["g:a"]
    assert d.version == "" and "does not resolve" in d.reason


def test_project_version_builtin_is_resolved_in_the_childs_context(tmp_path):
    """AC: BSA-AC-1319 - path 4 of 7: a parent property is inherited and ${project.version} means the CHILD's version (Maven's order)."""
    _w(tmp_path / "pom.xml", pom(props="<lib.version>${project.version}</lib.version><shared>9.9</shared>", gav=("org.demo", "parent", "1.0")))
    child = pom(dep("g", "lib", "${lib.version}") + dep("g", "other", "${shared}"), parent=parent_ref(rel=None),
                gav=("org.demo", "child", "7.7"))
    res = maven_pom.resolve_pom(child, str(tmp_path / "child" / "pom.xml"))
    got = by_name(res)
    assert got["g:lib"].version == "7.7" and got["g:other"].version == "9.9"
    assert res.chain == ["org.demo:child:7.7", "org.demo:parent:1.0"] and res.missing == []


def test_parent_dependency_management_supplies_an_omitted_version(tmp_path):
    """AC: BSA-AC-1319 - path 5 of 7: a dependency without <version> takes it from the parent's dependencyManagement."""
    _w(tmp_path / "pom.xml", pom(mgmt=dep("g", "managed", "${mv}"), props="<mv>3.4.5</mv>", gav=("org.demo", "parent", "1.0")))
    res = maven_pom.resolve_pom(pom(dep("g", "managed"), parent=parent_ref(), gav=("org.demo", "child", "2.0")),
                                str(tmp_path / "child" / "pom.xml"))
    d = by_name(res)["g:managed"]
    assert (d.version, d.how) == ("3.4.5", "managed") and "dependencyManagement" in d.evidence[0]


def test_imported_bom_supplies_an_omitted_version_and_first_import_wins():
    """AC: BSA-AC-1319 - path 6 of 7: scope=import/type=pom BOMs feed dependencyManagement (BOM interpolated in ITS context, first import wins)."""
    bom1 = pom(mgmt=dep("g", "lib", "${bom.lib}"), props="<bom.lib>1.5</bom.lib>", gav=("org.bom", "one", "1"))
    bom2 = pom(mgmt=dep("g", "lib", "9.9") + dep("g", "only2", "2.2"), gav=("org.bom", "two", "1"))
    imp = lambda a: dep("org.bom", a, "1", scope="import", extra_xml="<type>pom</type>")       # noqa: E731
    fetch = served({"org.bom:one:1": bom1, "org.bom:two:1": bom2})
    res = maven_pom.resolve_pom(pom(dep("g", "lib") + dep("g", "only2"), mgmt=imp("one") + imp("two")), ctx=maven_pom.PomContext(fetch))
    got = by_name(res)
    assert got["g:lib"].version == "1.5" and "imported BOM org.bom:one:1" in got["g:lib"].evidence[0]
    assert got["g:only2"].version == "2.2"
    assert res.fetches == 2


def test_child_override_beats_parent_for_properties_and_management(tmp_path):
    """AC: BSA-AC-1319 - path 7 of 7: the child's property and the child's explicit managed entry win over the parent's."""
    _w(tmp_path / "pom.xml", pom(props="<x>1</x>", mgmt=dep("g", "m", "1.0"), gav=("org.demo", "parent", "1.0")))
    child = pom(dep("g", "p", "${x}") + dep("g", "m"), props="<x>2</x>", mgmt=dep("g", "m", "2.0"), parent=parent_ref())
    got = by_name(maven_pom.resolve_pom(child, str(tmp_path / "c" / "pom.xml")))
    assert got["g:p"].version == "2" and got["g:m"].version == "2.0"


def test_dependency_management_entries_are_a_version_source_not_components():
    """AC: BSA-AC-1319 - only the pom's own <dependencies> are components (managed entries used to be listed as components)."""
    res = maven_pom.resolve_pom(pom(dep("g", "used"), mgmt=dep("g", "used", "1.0") + dep("g", "unused", "2.0")))
    assert sorted(by_name(res)) == ["g:used"]


def test_property_pom_resolves_to_the_same_20_coordinates_as_its_literal_twin():
    """AC: BSA-AC-1319 - the measured defect: 20 literal dependencies vs the same 20 written as ${properties} (20 of 20 identical)."""
    coords = [("org.example", "lib%02d" % i, "%d.%d.%d" % (1 + i % 5, i, 3)) for i in range(20)]
    literal = pom("".join(dep(g, a, v) for g, a, v in coords))
    twin = pom("".join(dep(g, a, "${ver.%s}" % a) for g, a, v in coords), props="".join("<ver.%s>%s</ver.%s>" % (a, v, a) for g, a, v in coords))
    a = sorted((d.name, d.version) for d in maven_pom.resolve_pom(literal).deps)
    b = sorted((d.name, d.version) for d in maven_pom.resolve_pom(twin).deps)
    assert len(a) == 20 and a == b and all(v for _, v in b)


def test_profile_and_plugin_dependencies_are_flagged_not_dropped():
    """AC: BSA-AC-1319 - dependencies declared in a profile or a build plugin stay visible, labelled with where they are declared."""
    extra_xml = ("<profiles><profile><id>fast</id><dependencies>%s</dependencies></profile></profiles>"
                 "<build><plugins><plugin><artifactId>maven-x-plugin</artifactId><dependencies>%s</dependencies></plugin></plugins></build>"
                 % (dep("g", "inprofile", "1.0"), dep("g", "inplugin", "2.0")))
    got = by_name(maven_pom.resolve_pom(pom(dep("g", "main", "3.0"), extra_xml=extra_xml)))
    assert got["g:main"].where == "dependencies"
    assert got["g:inprofile"].where == "profile:fast" and "profile fast" in got["g:inprofile"].evidence[0]
    assert got["g:inplugin"].where.startswith("plugin:org.apache.maven.plugins:maven-x-plugin")


def test_parse_pom_xml_keeps_the_resolved_only_contract():
    """AC: BSA-AC-1319 - the compatibility entry point returns resolved dependencies only (an unresolved one has no version to report)."""
    text = pom(dep("g", "ok", "${v}") + dep("g", "lost", "${nowhere}"), props="<v>1.0</v>")
    names = [p.name for p in extra.parse_pom_xml(text)]
    assert names == ["g:ok"]


# ============================================================================================ AC-1320 unresolved dependencies
@pytest.mark.parametrize("version, needle", [
    ("${nowhere}", "not defined"),
    ("[1.0,2.0)", "range"),
    ("(,1.0]", "range"),
    ("LATEST", "meta version"),
    ("RELEASE", "meta version"),
])
def test_unresolved_versions_carry_a_named_reason(version, needle):
    """AC: BSA-AC-1320 - reasons 1-5 of 6: undefined property, two kinds of range, LATEST, RELEASE are unresolved WITH a reason."""
    d = by_name(maven_pom.resolve_pom(pom(dep("g", "a", version))))["g:a"]
    assert d.version == "" and not d.resolved and needle in d.reason and d.how == "unresolved"
    assert d.version_expr == version


def test_a_version_pinned_in_brackets_is_exact_and_a_profile_only_property_is_named():
    """AC: BSA-AC-1320 - '[1.5]' is an exact pin (resolved); reason 6 of 6: a property defined only in a profile says so."""
    ok = by_name(maven_pom.resolve_pom(pom(dep("g", "a", "[1.5]"))))["g:a"]
    assert ok.version == "1.5"
    extra_xml = "<profiles><profile><id>qa</id><properties><only.here>4.0</only.here></properties></profile></profiles>"
    d = by_name(maven_pom.resolve_pom(pom(dep("g", "a", "${only.here}"), extra_xml=extra_xml)))["g:a"]
    assert d.version == "" and "profile(s) qa" in d.reason


def test_unreachable_parent_and_bom_leave_the_dependency_unresolved_with_the_reason(tmp_path):
    """AC: BSA-AC-1320 - an unreachable parent/BOM is recorded as missing and the dependency that needed it stays unresolved (offline)."""
    text = pom(dep("g", "managed"), parent=parent_ref("org.remote", "corp-parent", "9.1"),
               mgmt=dep("org.bom", "big", "3", scope="import", extra_xml="<type>pom</type>"))
    res = maven_pom.resolve_pom(text, str(tmp_path / "pom.xml"))
    d = by_name(res)["g:managed"]
    assert d.version == "" and "no <version>" in d.reason and "offline" in d.reason
    assert any("org.remote:corp-parent:9.1" in m for m in res.missing) and any("org.bom:big:3" in m for m in res.missing)


def _scan(path: str, **kw) -> dict:
    return osvscanner.OsvScanner(offline=True, **kw).scan(path)


def test_scanner_keeps_an_unresolved_dependency_as_a_component_with_an_empty_version(tmp_path):
    """AC: BSA-AC-1320 - the scan keeps it (version "" + reason), counts it in version_unresolved and says the data is incomplete."""
    _w(tmp_path / "pom.xml", pom(dep("g", "known", "1.0") + dep("g", "lost", "${nowhere}") + dep("g", "ranged", "[1,2)")))
    native = _scan(str(tmp_path))
    pk = {p["package"]["name"]: p for r in native["results"] for p in r["packages"]}
    assert sorted(pk) == ["g:known", "g:lost", "g:ranged"]                                   # 0 silently dropped
    assert pk["g:lost"]["package"]["version"] == "" and pk["g:lost"]["query_status"] == "version_unresolved"
    assert "nowhere" in pk["g:lost"]["version_reason"] and pk["g:lost"]["version_expr"] == "${nowhere}"
    assert native["scan_status"]["version_unresolved"] == 2
    assert native["completeness"]["data_status"] == "query_missing"
    assert native["completeness"]["vulnerability_presence"] != "none"
    row = next(r for r in native["completeness"]["resolution"]["per_component"] if r["identity"]["name"] == "g:lost")
    assert "${nowhere}" in row["reason"]


def test_all_unresolved_pom_is_not_an_empty_project(tmp_path):
    """AC: BSA-AC-1320 - the exact measured failure: every version a missing property -> the scan must NOT read as '0 components'."""
    _w(tmp_path / "pom.xml", pom(dep("g", "a", "${v1}") + dep("g", "b", "${v2}")))
    native = _scan(str(tmp_path))
    assert native["scan_status"]["packages"] == 2 and native["scan_status"]["version_unresolved"] == 2
    assert native["completeness"]["data_status"] != "complete"


@pytest.mark.parametrize("body", ["<project><dependencies><dependency>", '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><project/>',
                                  "<notapom/>"])
def test_malformed_pom_is_a_parse_failure_not_an_empty_project(tmp_path, body):
    """AC: BSA-AC-1320 - a pom that cannot be parsed (broken XML, DOCTYPE/ENTITY, not a <project>) is parse_failed, never 'no components'."""
    _w(tmp_path / "pom.xml", body)
    native = _scan(str(tmp_path))
    assert native["completeness"]["data_status"] == "parse_failed"
    assert native["completeness"]["parse"]["failed"]


# ============================================================================================ AC-1321 fetch discipline
def test_offline_context_reads_nothing_outside_the_tree(tmp_path):
    """AC: BSA-AC-1321 - case 1 of 5: with no fetcher a remote parent is 'not available' - no URL is built, no version guessed."""
    text = pom(dep("g", "a", "${from.parent}"), parent=parent_ref("org.remote", "p", "1"))
    res = maven_pom.resolve_pom(text, str(tmp_path / "pom.xml"), ctx=maven_pom.PomContext(fetcher=None))
    assert res.fetches == 0 and by_name(res)["g:a"].version == ""
    assert "offline" in res.missing[0]


def test_remote_parent_is_read_only_through_the_injected_fetcher():
    """AC: BSA-AC-1321 - the parent's properties arrive via the fetcher (Maven Central URL shape) and are then used."""
    parent = pom(props="<corp.ver>6.6</corp.ver>", gav=("org.remote", "p", "1"))
    fetch = served({"org.remote:p:1": parent})
    res = maven_pom.resolve_pom(pom(dep("g", "a", "${corp.ver}"), parent=parent_ref("org.remote", "p", "1")), ctx=maven_pom.PomContext(fetch))
    assert by_name(res)["g:a"].version == "6.6" and res.fetches == 1
    assert fetch.calls == ["https://repo1.maven.org/maven2/org/remote/p/1/p-1.pom"]


def test_fetch_budget_is_capped_at_40_per_scan():
    """AC: BSA-AC-1321 - case 2 of 5: 50 distinct BOM imports cost at most 40 fetches; the rest are named as budget-exhausted."""
    imports = "".join(dep("org.bom", "b%02d" % i, "1", scope="import", extra_xml="<type>pom</type>") for i in range(50))
    fetch = served({})
    ctx = maven_pom.PomContext(fetch)
    res = maven_pom.resolve_pom(pom(dep("g", "a", "1"), mgmt=imports), ctx=ctx)
    assert len(fetch.calls) == 40 == ctx.fetches == maven_pom.DEFAULT_MAX_FETCHES
    assert any("budget (40) exhausted" in m for m in res.missing)


@pytest.mark.parametrize("g, a, v", [("../../etc", "passwd", "1"), ("org.ok", "a/b", "1"), ("org.ok", "a", "1/../../x"),
                                     ("org.ok", "a b", "1"), ("org.ok", "a", "1?x=y#frag")])
def test_path_trick_coordinates_are_refused_before_any_fetch(g, a, v):
    """AC: BSA-AC-1321 - case 3 of 5: a coordinate that is not plain [A-Za-z0-9_.-] never reaches a URL."""
    assert not maven_pom.plain_coordinate(g, a, v)
    fetch = served({})
    res = maven_pom.resolve_pom(pom(dep("x", "y", "1"), parent=parent_ref(g, a, v)), ctx=maven_pom.PomContext(fetch))
    assert fetch.calls == [] and any("refused" in m for m in res.missing)


def test_a_parent_version_that_is_still_a_placeholder_is_never_fetched():
    """AC: BSA-AC-1321 - case 3 of 5 (placeholder form): a '${...}' parent version builds no URL and is named in `missing`."""
    fetch = served({})
    res = maven_pom.resolve_pom(pom(dep("x", "y", "1"), parent=parent_ref("org.ok", "a", "${revision}")), ctx=maven_pom.PomContext(fetch))
    assert fetch.calls == [] and any("parent version is a property" in m for m in res.missing)


def test_doctype_in_a_fetched_or_local_pom_is_refused():
    """AC: BSA-AC-1321 - case 4 of 5: safe_xml's DOCTYPE/ENTITY refusal applies to fetched parents and to the pom itself."""
    evil = '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY e SYSTEM "file:///etc/passwd">]><project><groupId>org.remote</groupId><artifactId>p</artifactId><version>1</version></project>'
    fetch = served({"org.remote:p:1": evil})
    res = maven_pom.resolve_pom(pom(dep("g", "a", "${x}"), parent=parent_ref("org.remote", "p", "1")), ctx=maven_pom.PomContext(fetch))
    assert len(fetch.calls) == 1 and any("unparseable" in m for m in res.missing)
    assert maven_pom.resolve_pom(evil).error


def test_parent_whose_coordinates_do_not_match_is_not_trusted(tmp_path):
    """AC: BSA-AC-1321 - case 5 of 5: ../pom.xml belonging to ANOTHER artifact is not the declared parent (no property is borrowed from it)."""
    _w(tmp_path / "pom.xml", pom(props="<stolen>6.6</stolen>", gav=("org.other", "unrelated", "9")))
    res = maven_pom.resolve_pom(pom(dep("g", "a", "${stolen}"), parent=parent_ref("org.demo", "parent", "1.0")), str(tmp_path / "c" / "pom.xml"))
    assert by_name(res)["g:a"].version == "" and res.chain == ["org.demo:app:1.0"]


def test_dry_run_reads_nothing_outside_the_tree(tmp_path):
    """AC: BSA-AC-1321 - a dry run is discovery only: even an ONLINE scanner builds no URL (no parent POM, no deps.dev graph)."""
    fetch, graph_calls = served({"org.remote:p:1": pom(props="<v>1.0</v>", gav=("org.remote", "p", "1"))}), []
    _w(tmp_path / "pom.xml", pom(dep("g", "a", "${v}"), parent=parent_ref("org.remote", "p", "1")))
    sc = osvscanner.OsvScanner(offline=False, pom_fetcher=fetch, graph_fetcher=lambda u: graph_calls.append(u), transitive=True)
    native = sc.scan(str(tmp_path), dry_run=True)
    assert fetch.calls == [] and graph_calls == []
    assert native["scan_status"]["maven_transitive"]["mode"] == "offline"


# ============================================================================================ AC-1322 transitive expansion
def dd(root, tree):
    """A deps.dev ':dependencies' document for `root` ((name, version)) over tree {(name, version): [children]}."""
    keys, idx, edges, queue = [root], {root: 0}, [], [root]
    while queue:
        cur = queue.pop(0)
        for child in tree.get(cur, []):
            if child not in idx:
                idx[child] = len(keys)
                keys.append(child)
                queue.append(child)
            edges.append({"fromNode": idx[cur], "toNode": idx[child], "requirement": "x"})
    direct = set(tree.get(root, []))
    nodes = [{"versionKey": {"system": "MAVEN", "name": n, "version": v}, "bundled": False,
              "relation": "SELF" if i == 0 else ("DIRECT" if (n, v) in direct else "INDIRECT"), "errors": []}
             for i, (n, v) in enumerate(keys)]
    return {"nodes": nodes, "edges": edges}


def graphs(docs):
    """{(name, version): document} -> fetch_json that records the URLs it was asked for."""
    from bts_sbom._internal import maven_graph
    table = {maven_graph.graph_url(n, v): d for (n, v), d in docs.items()}
    calls: List[str] = []

    def fetch_json(url):
        calls.append(url)
        return table.get(url)
    fetch_json.calls = calls                                       # type: ignore[attr-defined]
    return fetch_json


def D(name, version, scope="compile", excl=()):
    from bts_sbom._internal import maven_graph
    return maven_graph.Direct(name, version, scope, list(excl))


def test_expansion_adds_the_closure_with_depth_and_parents():
    """AC: BSA-AC-1322 - test 1 of 6: a -> b -> c adds b (depth 1) and c (depth 2), each with its parent and the declared dependency it came through."""
    from bts_sbom._internal import maven_graph
    root = ("g:a", "1")
    fetch = graphs({root: dd(root, {root: [("g:b", "1")], ("g:b", "1"): [("g:c", "1")]})})
    exp = maven_graph.expand([D("g:a", "1")], fetch)
    got = {t.name: t for t in exp.added}
    assert sorted(got) == ["g:b", "g:c"] and (got["g:b"].depth, got["g:c"].depth) == (1, 2)
    assert got["g:b"].parents == ["g:a@1"] and got["g:c"].parents == ["g:b@1"] and got["g:c"].via == ["g:a"]
    assert exp.expanded == ["g:a"] and exp.failed == [] and exp.calls == 1
    assert maven_graph.APPROXIMATION in exp.notes                  # the approximation is always stated


def test_nearest_wins_keeps_one_version_per_artifact():
    """AC: BSA-AC-1322 - test 2 of 6: x:1.0 at depth 1 beats x:2.0 at depth 2 (a plain union of closures would list both versions)."""
    from bts_sbom._internal import maven_graph
    a, b = ("g:a", "1"), ("g:b", "1")
    docs = {a: dd(a, {a: [("g:x", "1.0")]}), b: dd(b, {b: [("g:y", "1")], ("g:y", "1"): [("g:x", "2.0")]})}
    exp = maven_graph.expand([D("g:a", "1"), D("g:b", "1")], graphs(docs))
    xs = [t for t in exp.added if t.name == "g:x"]
    assert [t.version for t in xs] == ["1.0"] and exp.mediated == 1
    union = {(n, v) for doc in docs.values() for n, v in ((nd["versionKey"]["name"], nd["versionKey"]["version"]) for nd in doc["nodes"])
             if n == "g:x"}
    assert len(union) == 2                                          # what the unmediated union over-counts: 2 versions of one artifact


def test_a_declared_version_beats_a_transitive_one():
    """AC: BSA-AC-1322 - test 2b: a dependency declared by the pom itself is nearest (level 0): its version is never replaced and it is not 'added'."""
    from bts_sbom._internal import maven_graph
    a = ("g:a", "1")
    exp = maven_graph.expand([D("g:a", "1"), D("g:lib", "2.0")], graphs({a: dd(a, {a: [("g:lib", "1.0")]}), ("g:lib", "2.0"): dd(("g:lib", "2.0"), {})}))
    assert [t.name for t in exp.added] == [] and exp.mediated == 1


def test_exclusions_prune_the_subtree_wildcards_included():
    """AC: BSA-AC-1322 - test 3 of 6: <exclusion> removes the artifact AND what only it pulled in; '*' wildcards work."""
    from bts_sbom._internal import maven_graph
    a = ("g:a", "1")
    tree = {a: [("g:keep", "1"), ("org.bad:evil", "1")], ("org.bad:evil", "1"): [("g:only-via-evil", "1")]}
    docs = {a: dd(a, tree)}
    pruned = maven_graph.expand([D("g:a", "1", excl=[("org.bad", "evil")])], graphs(docs))
    assert [t.name for t in pruned.added] == ["g:keep"]
    wild = maven_graph.expand([D("g:a", "1", excl=[("org.bad", "*")])], graphs(docs))
    assert [t.name for t in wild.added] == ["g:keep"]
    everything = maven_graph.expand([D("g:a", "1", excl=[("*", "*")])], graphs(docs))
    assert everything.added == []


def test_only_shipped_scopes_are_expanded():
    """AC: BSA-AC-1322 - test 4 of 6: compile/runtime/empty scope are expanded; test/provided/system are not shipped and are named, not looked up."""
    from bts_sbom._internal import maven_graph
    ok = [D("g:c", "1", "compile"), D("g:r", "1", "runtime"), D("g:n", "1", "")]
    skipped = [D("g:t", "1", "test"), D("g:p", "1", "provided"), D("g:s", "1", "system")]
    fetch = graphs({(d.name, d.version): dd((d.name, d.version), {(d.name, d.version): [(d.name + "-dep", "1")]}) for d in ok + skipped})
    exp = maven_graph.expand(ok + skipped, fetch)
    assert sorted(t.name for t in exp.added) == ["g:c-dep", "g:n-dep", "g:r-dep"]
    assert len(exp.skipped_scope) == 3 and any("g:t (scope test)" in s for s in exp.skipped_scope)
    assert len(fetch.calls) == 3


def test_a_node_reached_by_two_parents_records_both_and_unresolved_directs_are_not_expanded():
    """AC: BSA-AC-1322 - test 5 of 6: shared transitive artifact lists both parents (<= 5); a direct with no resolved version is never looked up."""
    from bts_sbom._internal import maven_graph
    a, b = ("g:a", "1"), ("g:b", "1")
    docs = {a: dd(a, {a: [("g:shared", "1")]}), b: dd(b, {b: [("g:shared", "1")]})}
    fetch = graphs(docs)
    exp = maven_graph.expand([D("g:a", "1"), D("g:b", "1"), D("g:lost", "")], fetch)
    shared = next(t for t in exp.added if t.name == "g:shared")
    assert sorted(shared.parents) == ["g:a@1", "g:b@1"] and sorted(shared.via) == ["g:a", "g:b"]
    assert len(fetch.calls) == 2


@pytest.mark.parametrize("doc", [None, {"error": "version not found"}, {"nodes": "x", "edges": []}, {"nodes": [], "edges": []},
                                 {"nodes": [{"versionKey": {"name": "g:a", "version": "1"}, "relation": "INDIRECT"}], "edges": []}])
def test_a_graph_that_cannot_be_read_is_named_never_silently_complete(doc):
    """AC: BSA-AC-1322 - test 6 of 6: no/erroneous/malformed graph -> the dependency is in `failed` and the others still expand."""
    from bts_sbom._internal import maven_graph
    ok = ("g:ok", "1")
    fetch = graphs({ok: dd(ok, {ok: [("g:child", "1")]}), ("g:a", "1"): doc})
    exp = maven_graph.expand([D("g:a", "1"), D("g:ok", "1")], fetch)
    assert [t.name for t in exp.added] == ["g:child"] and exp.expanded == ["g:ok"]
    assert len(exp.failed) == 1 and exp.failed[0].startswith("g:a@1:")


def test_lookup_budget_names_what_it_did_not_look_up():
    """AC: BSA-AC-1322 - the graph lookup budget (150 by default) is a stated limit: the overflow is `failed`, not silently skipped."""
    from bts_sbom._internal import maven_graph
    directs = [D("g:d%02d" % i, "1") for i in range(5)]
    exp = maven_graph.expand(directs, graphs({}), max_calls=3)
    assert exp.calls == 3 and len([f for f in exp.failed if "budget (3) exhausted" in f]) == 2


# ============================================================================================ AC-1323 scan_status.maven_transitive
def _online_scanner(tmp_path, body: str, *, docs=None, transitive=True, **kw):
    """A scanner whose OSV queries are answered locally (no socket) and whose deps.dev/POM sources are injected."""
    _w(tmp_path / "pom.xml", body)
    sc = osvscanner.OsvScanner(offline=kw.pop("offline", False), transitive=transitive, graph_fetcher=graphs(docs or {}),
                               pom_fetcher=kw.pop("pom_fetcher", served({})))
    sc._query_package = lambda name, version, eco: ([], "queried_online") if version else ([], "version_unresolved")     # type: ignore[method-assign]
    return sc


def test_transitive_off_by_default_is_recorded_as_not_requested(tmp_path):
    """AC: BSA-AC-1323 - mode 1 of 4: without --transitive the scan says 'not_requested' (the SBOM is direct-only) - and nothing is looked up."""
    sc = _online_scanner(tmp_path, pom(dep("g", "a", "1") + dep("g", "b", "2")), transitive=False)
    native = sc.scan(str(tmp_path))
    m = native["scan_status"]["maven_transitive"]
    assert (m["mode"], m["poms"], m["declared"], m["added"]) == ("not_requested", 1, 2, 0)
    assert sc.graph_fetcher.calls == []                             # type: ignore[attr-defined]


def test_transitive_offline_is_recorded_as_offline_not_as_complete(tmp_path):
    """AC: BSA-AC-1323 - mode 2 of 4: --transitive on an offline scan expands nothing and says 'offline'."""
    sc = _online_scanner(tmp_path, pom(dep("g", "a", "1")), offline=True)
    native = sc.scan(str(tmp_path))
    assert native["scan_status"]["maven_transitive"]["mode"] == "offline" and native["scan_status"]["maven_transitive"]["added"] == 0
    assert sc.graph_fetcher.calls == []                             # type: ignore[attr-defined]


def test_transitive_partial_when_one_graph_failed_or_a_version_is_unresolved(tmp_path):
    """AC: BSA-AC-1323 - mode 3 of 4: one unreadable graph OR one unresolved direct makes the closure 'partial', never 'complete'."""
    a = ("g:a", "1")
    sc = _online_scanner(tmp_path, pom(dep("g", "a", "1") + dep("g", "b", "2")), docs={a: dd(a, {a: [("g:child", "1")]})})
    m = sc.scan(str(tmp_path))["scan_status"]["maven_transitive"]
    assert m["mode"] == "partial" and m["added"] == 1 and len(m["failed"]) == 1 and "g:b@2" in m["failed"][0]
    assert "approximation" in m
    sc2 = _online_scanner(tmp_path, pom(dep("g", "a", "1") + dep("g", "lost", "${nowhere}")), docs={a: dd(a, {a: [("g:child", "1")]})})
    m2 = sc2.scan(str(tmp_path))["scan_status"]["maven_transitive"]
    assert m2["mode"] == "partial" and m2["unresolved_direct"] == 1


def test_transitive_complete_adds_components_with_relationship_and_depth(tmp_path):
    """AC: BSA-AC-1323 - mode 4 of 4: every declared dependency's graph read -> 'complete' (+ approximation text); the added components are transitive."""
    a = ("g:a", "1")
    sc = _online_scanner(tmp_path, pom(dep("g", "a", "1")), docs={a: dd(a, {a: [("g:b", "2")], ("g:b", "2"): [("g:c", "3")]})})
    native = sc.scan(str(tmp_path))
    m = native["scan_status"]["maven_transitive"]
    assert (m["mode"], m["declared"], m["expanded"], m["added"]) == ("complete", 1, 1, 2) and "nearest-wins" in m["approximation"]
    pk = {p["package"]["name"]: p for r in native["results"] for p in r["packages"]}
    assert sorted(pk) == ["g:a", "g:b", "g:c"] and native["scan_status"]["packages"] == 3
    assert pk["g:b"]["identity"]["relationship"] == "transitive" and pk["g:a"]["identity"]["relationship"] == "direct"
    assert pk["g:c"]["identity"]["purl"] == "pkg:maven/g/c@3"
    assert any("maven transitive:" in n and "approximation" in n for n in native["notes"])


# ============================================================================================ AC-1321 confinement of local parents
def _parent_and_child(tmp_path, *, rel="../elsewhere/pom.xml"):
    """repo/pom.xml (child) whose <relativePath> points at ../elsewhere/pom.xml (a matching POM outside the repo)."""
    _w(tmp_path / "elsewhere" / "pom.xml", pom(props="<stolen>6.6</stolen>", gav=("org.demo", "parent", "1.0")))
    child = pom(dep("g", "a", "${stolen}"), parent=parent_ref("org.demo", "parent", "1.0", rel=rel), gav=("org.demo", "child", "2.0"))
    _w(tmp_path / "repo" / "pom.xml", child)
    return child, str(tmp_path / "repo" / "pom.xml")


def test_relative_path_outside_the_allowed_roots_is_not_read(tmp_path):
    """AC: BSA-AC-1321 - a scanned repository is untrusted: its <relativePath> may not make the resolver read a POM elsewhere on the machine."""
    child, path = _parent_and_child(tmp_path)
    ctx = maven_pom.PomContext()
    ctx.roots = [str(tmp_path / "repo")]
    res = maven_pom.resolve_pom(child, path, ctx=ctx)
    d = by_name(res)["g:a"]
    assert d.version == "" and any("points outside the scanned tree (not read)" in m for m in res.missing)
    assert "points outside the scanned tree" in d.reason or "not read" in d.reason
    assert by_name(maven_pom.resolve_pom(child, path, ctx=maven_pom.PomContext()))["g:a"].version == "6.6"      # library use is unrestricted


def test_scanner_confines_local_parents_to_the_scanned_tree_or_its_git_work_tree(tmp_path):
    """AC: BSA-AC-1321 - scanning a module folder: ../pom.xml is read only when it lies inside the enclosing git work tree."""
    _w(tmp_path / "work" / "pom.xml", pom(props="<lib.version>3.1</lib.version>", gav=("org.demo", "parent", "1.0")))
    _w(tmp_path / "work" / "module" / "pom.xml", pom(dep("g", "lib", "${lib.version}"), parent=parent_ref("org.demo", "parent", "1.0"),
                                                      gav=("org.demo", "module", "1.0")))
    got = lambda native: {p["package"]["name"]: p["package"]["version"] for r in native["results"] for p in r["packages"]}      # noqa: E731
    assert got(_scan(str(tmp_path / "work" / "module"))) == {"g:lib": ""}                    # no .git around: the parent is outside the scanned tree
    os.makedirs(str(tmp_path / "work" / ".git"))
    assert got(_scan(str(tmp_path / "work" / "module"))) == {"g:lib": "3.1"}                 # inside the git work tree: read
    assert got(_scan(str(tmp_path / "work"))) == {"g:lib": "3.1"}                            # the whole project: always read


def test_a_reused_scanner_keeps_no_allowed_root_of_an_earlier_scan(tmp_path):
    """AC: BSA-AC-1321 - the folders a local parent may be read from belong to ONE scan: repo B scanned after repo A by the same scanner object cannot reach into A."""
    _w(tmp_path / "a" / "pom.xml", pom(props="<lib.version>3.1</lib.version>", gav=("org.demo", "parent", "1.0")))
    _w(tmp_path / "b" / "pom.xml", pom(dep("g", "lib", "${lib.version}"), parent=parent_ref("org.demo", "parent", "1.0", rel="../a/pom.xml"),
                                        gav=("org.demo", "child", "1.0")))
    got = lambda native: {p["package"]["name"]: p["package"]["version"] for r in native["results"] for p in r["packages"]}      # noqa: E731
    sc = osvscanner.OsvScanner(offline=True)
    assert got(sc.scan(str(tmp_path / "a"))) == {}                                           # A declares no dependency; its folder was an allowed root for that scan
    assert got(sc.scan(str(tmp_path / "b"))) == {"g:lib": ""}                                # B's <relativePath> leads into A: not read, although A was scanned just before
    assert got(osvscanner.OsvScanner(offline=True).scan(str(tmp_path / "b"))) == {"g:lib": ""}    # exactly what a fresh scanner answers


def test_oss_dependency_scan_resolves_property_versions_and_warns_about_what_it_cannot(tmp_path):
    """AC: BSA-AC-1319 - the OSS dependency scan uses the same model: a ${property} version is listed with its version, an unresolved one is a named WARNING."""
    from bts_sbom._internal import oss_dependency
    _w(tmp_path / "pom.xml", pom(dep("g", "viaprop", "${v}") + dep("g", "lost", "${nowhere}"), props="<v>4.5</v>"))
    report = oss_dependency.scan(str(tmp_path))
    items = {i.oss_name: i.version for i in report.items if i.extra.get("manager") == "maven"}
    assert items == {"g:viaprop": "4.5"}                                                     # unresolved is not listed ...
    assert any("g:lost ${nowhere}" in w and "no resolved version" in w for w in report.warnings)   # ... and is never silent (AC-1320)


def test_oss_dependency_scan_confines_local_parents_too(tmp_path):
    """AC: BSA-AC-1321 - the OSS dependency scan applies the same <relativePath> rule: a parent outside the scanned tree is not read."""
    from bts_sbom._internal import oss_dependency
    child, _ = _parent_and_child(tmp_path)
    report = oss_dependency.scan(str(tmp_path / "repo"))
    assert [i for i in report.items if i.extra.get("manager") == "maven"] == []
    assert any("g:a ${stolen}" in w for w in report.warnings)
