"""Defects found on real GitHub / ghcr.io data (2026-12-25).  AC: BSA-AC-1401..1405."""
from __future__ import annotations

import json
import re

from bts_sbom import osvscanner
from bts_sbom._internal import osv_client
from bts_sbom_app import engine, exploit, imagescan, net, osv, remediate, sbom_import, snippet, spdx3, versions, watch


def test_distro_packages_are_queried_by_release_and_source_name_and_keep_their_installed_version(tmp_path):
    """AC: BSA-AC-1401 - 102 image packages were never queried: the purl type "deb"/"apk" is not an OSV ecosystem."""
    inv = {"components": [{"name": "libssl3", "version": "3.0.11-1+b1", "source": "openssl", "source_version": "3.0.11-1",
                           "ecosystem": "debian:12", "purl": "pkg:deb/debian/libssl3@3.0.11-1+b1"}]}
    path = tmp_path / "bom.cdx.json"
    path.write_text(json.dumps(imagescan.engine_sbom(inv)), encoding="utf-8")
    [p] = osvscanner._parse_sbom(str(path))
    assert (p["ecosystem"], p["query_name"], p["query_version"]) == ("Debian:12", "openssl", "3.0.11-1")
    assert (p["name"], p["version"]) == ("libssl3", "3.0.11-1+b1")


def test_distro_advisory_ids_are_read_as_their_cve():
    """AC: BSA-AC-1401 - 433 findings were "not a CVE" because the id is DEBIAN-CVE-... / ALPINE-CVE-..."""
    assert exploit._cve_of({"id": "DEBIAN-CVE-2023-4911"}) == "CVE-2023-4911"
    assert exploit._cve_of({"id": "ALPINE-CVE-2025-15467"}) == "CVE-2025-15467"
    assert exploit._cve_of({"id": "DLA-4990-1"}) is None


def test_spdx3_timestamp_has_the_only_form_the_schema_accepts():
    """AC: BSA-AC-1401 - the official 3.0.1 JSON schema rejected "+00:00"."""
    doc = spdx3.document({"name": "x", "components": []})
    stamps = re.findall(r'"created": "([^"]+)"', json.dumps(doc))
    assert stamps and all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", s) for s in stamps), stamps


def test_shared_boilerplate_is_not_a_copied_snippet(tmp_path):
    """AC: BSA-AC-1401 - one real file gave 503 matches and unrelated code 6: a few shared lines are not evidence."""
    ref, target = tmp_path / "ref", tmp_path / "target"
    ref.mkdir(), target.mkdir()
    head = "import os\nimport sys\nimport logging\n"                 # under the 5-line floor
    (ref / "a.py").write_text(head + "def alpha(q):\n    return sorted(q, key=str.lower)\n", encoding="utf-8")
    (target / "b.py").write_text(head + "class Beta:\n    total = 0\n\n    def add(self, n):\n        self.total += n * n\n", encoding="utf-8")
    index = snippet.build_index([{"root": str(ref), "name": "ref", "version": "1"}])
    assert snippet.scan_tree(index, str(target)).matches == []


# ------------------------------------------------------------------------------------------------ OSV pagination (AC-1402)
def test_every_page_of_an_osv_answer_is_read_and_a_failed_page_is_unknown(monkeypatch):
    """AC: BSA-AC-1402 - Debian:12 linux has 12,326 advisories in 7 pages; only the first 3,000 were read."""
    pages = {None: {"vulns": [{"id": "A"}], "next_page_token": "t1"}, "t1": {"next_page_token": "t2"}, "t2": {"vulns": [{"id": "B"}]}}
    monkeypatch.setattr(osv_client.time, "sleep", lambda s: None)
    monkeypatch.setattr(osv_client, "_post_json", lambda url, payload, timeout=15: (200, pages[payload.get("page_token")]))
    raw, ok = osv_client.OsvClient().query_package_raw("linux", "6.1.20-1", "Debian:12")
    assert ok and [v["id"] for v in raw] == ["A", "B"]                     # an empty middle page is followed too

    def second_page_down(url, payload, timeout=15):
        if payload.get("page_token"):
            raise OSError("reset")
        return 200, pages[None]
    monkeypatch.setattr(osv_client, "_post_json", second_page_down)
    assert osv_client.OsvClient().query_package_raw("linux", "6.1.20-1", "Debian:12") == ([], False)


def test_batch_lookup_never_reads_a_half_paged_answer_as_clean(monkeypatch):
    """AC: BSA-AC-1402 - an empty first page with a token, then a failure, used to come back as [] = "no advisories"."""
    def fake(url, *, body=None, **kw):
        if url.endswith("/querybatch"):
            return {"results": [{"next_page_token": "x"}]}
        return {"vulns": [], "next_page_token": "y"} if not body.get("page_token") else None
    monkeypatch.setattr(net, "http_json", fake)
    assert osv.query_batch([("PyPI", "p", "1.0")]) == {("PyPI", "p", "1.0"): None}


# ------------------------------------------------------------------------------------------------ distro packages (AC-1403)
def _advisory():
    def entry(release, fixed):
        return {"package": {"ecosystem": "Debian:" + release, "name": "openssl"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}
    return {"id": "DEBIAN-CVE-2023-5678", "affected": [entry("13", "3.0.12-2"), entry("12", "3.0.13-1~deb12u1")]}


def test_distro_fixed_version_comes_from_the_installed_release_and_is_ordered_by_dpkg_rules():
    """AC: BSA-AC-1403 - 433 real distro findings had no fixed version ("debian" was compared with "Debian:12")."""
    assert engine.fixed_versions(_advisory(), "openssl", "Debian:12", "3.0.11-1~deb12u2") == (["3.0.13-1~deb12u1"], True)
    assert versions.compare("2.36-9+deb12u1", "2.36-9+deb12u10", "dpkg") == -1       # the generic rules said "equal"
    assert versions.compare("1.0~rc1", "1.0", "dpkg") == -1 and versions.compare("1:1.0", "2.0", "dpkg") == 1
    assert versions.compare("1.36.1-r9", "1.36.1-r10", "apk") == -1 and versions.compare("1.0_p1", "1.0", "apk") == 1


def test_distro_scan_plan_verification_and_watch_all_ask_for_the_source_package(tmp_path, monkeypatch):
    """AC: BSA-AC-1403 - the binary name (libssl3) has no advisories: a re-check reported "resolved" / "verified clean"."""
    inv = {"components": [{"name": "libssl3", "version": "3.0.11-1~deb12u2", "source": "openssl",
                           "source_version": "3.0.11-1~deb12u2", "ecosystem": "debian:12",
                           "purl": "pkg:deb/debian/libssl3@3.0.11-1~deb12u2"}]}
    bom = tmp_path / "bom.cdx.json"
    bom.write_text(json.dumps(imagescan.engine_sbom(inv)), encoding="utf-8")
    scanner = osvscanner.OsvScanner()
    monkeypatch.setattr(scanner, "_query_package",
                        lambda n, v, e: ([_advisory()] if (n, e) == ("openssl", "Debian:12") else [], "queried_online"))
    ana = engine.analyze(str(bom), scanner=scanner)
    [comp], [found] = ana["components"], ana["vulns"]
    assert (comp["name"], comp["query_name"]) == ("libssl3", "openssl")
    assert (found["package"], found["fixed_version"]) == ("libssl3", "3.0.13-1~deb12u1")

    asked = []
    monkeypatch.setattr(remediate.osv, "query_batch", lambda coords: asked.extend(coords) or {c: [] for c in coords})
    remediate.verify(remediate.plan(ana["components"], ana["vulns"]))
    assert asked == [("Debian:12", "openssl", "3.0.13-1~deb12u1")]

    queried = []
    res = watch.rematch_project("img", {"name": "img", "components": ana["components"], "vulns": ana["vulns"]},
                                query_fn=lambda n, v, e: (queried.append((n, v, e)) or [_advisory()], True))
    assert queried == [("openssl", "3.0.11-1~deb12u2", "Debian:12")] and res["resolved_vulns"] == [] and res["new_vulns"] == []


# ------------------------------------------------------------------------------------------------ watch (AC-1404)
def test_watch_keeps_the_findings_of_what_it_could_not_check():
    """AC: BSA-AC-1404 - with OSV unreachable the deployed watch reported the stored CVE as resolved."""
    stored = [{"name": "requests", "version": "2.19.0", "ecosystem": "pypi"},
              {"name": "libssl3", "version": "3.0.11-1", "ecosystem": "Debian:12"},       # stored by an older scan
              {"name": "zlib", "version": "1.2.11", "ecosystem": "generic"}]
    vulns = [{"id": "CVE-%d" % n, "package": c["name"], "version": c["version"], "ecosystem": c["ecosystem"],
              "severity": "HIGH", "cvss": 7.5} for n, c in enumerate(stored, 2001)]
    res = watch.rematch_project("p", {"name": "p", "components": stored, "vulns": vulns},
                                query_fn=lambda n, v, e: (None, False), local_db_fn=lambda n, v, e: None)
    assert res["resolved_vulns"] == [] and res["components_checked"] == 0
    assert {u["name"]: u["reason"] for u in res["unmeasured"]} == {
        "requests": "osv_unreachable_no_local_db", "libssl3": "source_package_unknown", "zlib": "no_advisory_ecosystem"}


# ------------------------------------------------------------------------------------------------ supplier SBOMs (AC-1405)
def test_imported_components_are_filed_under_the_names_advisories_use():
    """AC: BSA-AC-1405 - jackson-databind 2.10.1 answered 0 advisories; with its group it answers 15."""
    purls = ["pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.10.1", "pkg:npm/%40babel/core@7.0.0",
             "pkg:composer/symfony/http-kernel@5.0.0", "pkg:golang/github.com/gin-gonic/gin@v1.6.0",
             "pkg:deb/debian/libssl3@3.0.15-1?arch=amd64&distro=debian-12&upstream=openssl",
             "pkg:apk/alpine/busybox-binsh@1.36.1-r29?distro=alpine-3.20.3&upstream=busybox",
             "pkg:deb/ubuntu/bash@5.1-6ubuntu1?distro=ubuntu-22.04"]
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"tools": [{"name": "syft"}]},
           "components": [{"type": "library", "name": p.split("/")[-1].split("@")[0], "version": p.split("@")[1].split("?")[0],
                           "purl": p} for p in purls]}
    comps = sbom_import.import_sbom(doc)["components"]
    assert [(c["ecosystem"], c.get("query_name") or c["name"]) for c in comps] == [
        ("Maven", "com.fasterxml.jackson.core:jackson-databind"), ("npm", "@babel/core"), ("Packagist", "symfony/http-kernel"),
        ("Go", "github.com/gin-gonic/gin"), ("Debian:12", "openssl"), ("Alpine:v3.20", "busybox"), ("Ubuntu:22.04", "bash")]
    assert [c["name"] for c in comps[4:]] == ["libssl3", "busybox-binsh", "bash"]        # the listed package stays the binary

    no_source = dict(doc, metadata={}, components=[doc["components"][-1]])
    rec = sbom_import.import_sbom(no_source)
    assert "query_name" not in rec["components"][0] and any("no source package" in g for g in rec["import_gaps"])
