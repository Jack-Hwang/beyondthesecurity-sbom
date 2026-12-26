"""Operating-system packages of a container image: rpm, distroless and Wolfi inventories, the full SBOM, end of life
and the CVEs a distribution advisory lists as upstream.  AC: BSA-AC-1461..1464, BSA-AC-1472, BSA-AC-1477."""
from __future__ import annotations

import datetime
import io
import json
import sqlite3
import struct
import tarfile

import pytest

from bts_sbom import osvscanner
from bts_sbom._internal import distro_advisories
from bts_sbom_app import engine, exploit, fleet, imagescan, os_eol, pipeline, sbom, sbom_import, triage

NAME, VERSION, RELEASE, EPOCH, ARCH, SOURCERPM = 1000, 1001, 1002, 1003, 1022, 1044


def _tar(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _image(folder, layer: dict) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    manifest = [{"Config": "cfg.json", "Layers": ["l0/layer.tar"]}]
    path = folder / "image.tar"
    path.write_bytes(_tar({"manifest.json": json.dumps(manifest).encode(), "cfg.json": b'{"history": []}', "l0/layer.tar": _tar(layer)}))
    return str(path)


def _rpmdb(folder, packages) -> bytes:
    def header(fields):
        entries, store = [], bytearray()
        for tag, value in fields:
            off = len(store)
            if isinstance(value, int):
                store += struct.pack(">I", value)
                entries.append((tag, 4, off))
            else:
                store += value.encode() + b"\0"
                entries.append((tag, 6, off))
        out = struct.pack(">II", len(entries), len(store))
        return out + b"".join(struct.pack(">iIII", t, typ, off, 1) for t, typ, off in entries) + bytes(store)

    folder.mkdir(parents=True, exist_ok=True)
    db = str(folder / "rpmdb.sqlite")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
    con.executemany("INSERT INTO Packages (blob) VALUES (?)", [(header(p),) for p in packages])
    con.commit()
    con.close()
    with open(db, "rb") as fh:
        return fh.read()


OPENSSL_LIBS = [(NAME, "openssl-libs"), (VERSION, "3.0.7"), (RELEASE, "24.el9"), (EPOCH, 1), (ARCH, "x86_64"),
                (SOURCERPM, "openssl-3.0.7-24.el9.src.rpm")]


def _rpm_image(tmp_path, os_release: bytes, packages=(OPENSSL_LIBS,)) -> str:
    db = _rpmdb(tmp_path / "db", packages)
    return _image(tmp_path / "img", {"etc/os-release": os_release, "var/lib/rpm/rpmdb.sqlite": db})


def _props(item) -> dict:
    return {p["name"]: p["value"] for p in item.get("properties") or []}


def test_the_image_sbom_lists_every_package_and_marks_the_ones_nothing_answers_for(tmp_path):
    """AC: BSA-AC-1461 - Fedora packages were left out of bom.cdx.json entirely, so the SBOM read as complete."""
    db = _rpmdb(tmp_path / "db", [[(NAME, "bash"), (VERSION, "5.2.26"), (RELEASE, "3.fc39"), (ARCH, "x86_64")],
                                  [(NAME, "gpg-pubkey"), (VERSION, "18b8e74c"), (RELEASE, "62f2920f")]])
    path = _image(tmp_path / "img", {"etc/os-release": b'ID=fedora\nVERSION_ID=39\n', "var/lib/rpm/rpmdb.sqlite": db,
                                     "app/node_modules/leftpad/package.json": b'{"name": "leftpad", "version": "1.3.0"}'})
    inv = imagescan.inspect(path)
    doc = imagescan.full_sbom(inv, "img")
    by_name = {c["name"]: c for c in doc["components"]}
    assert sorted(by_name) == ["bash", "leftpad"]                                   # the signing key is not a package
    assert _props(by_name["bash"])["bts-sbom:advisory-database"] == "none" and "Fedora" in _props(by_name["bash"])["bts-sbom:advisory-gap"]
    assert "bts-sbom:advisory-database" not in _props(by_name["leftpad"])
    meta = _props(doc["metadata"])
    assert meta["bts-sbom:advisory-lookup"] == "not-performed" and meta["bts-sbom:packages-without-advisory-database"] == "1"
    assert "vulnerabilities" not in doc and sbom.validate_cyclonedx(doc) == []
    assert [c["name"] for c in imagescan.engine_sbom(inv)["components"]] == ["leftpad"]
    assert imagescan.summary(inv)["unchecked"] == 1 and any("Fedora" in line for line in inv["not_measured"])


def test_an_rpm_image_is_asked_under_source_and_binary_name_and_finds_the_source_advisory(tmp_path, monkeypatch):
    """AC: BSA-AC-1462 - 0% of rpm packages were looked up; Red Hat files under both names and two repositories."""
    path = _rpm_image(tmp_path, b'ID="rhel"\nVERSION_ID="9.3"\n')
    inv = imagescan.inspect(path)
    [comp] = inv["components"]
    assert (comp["ecosystem"], comp["source"], comp["source_version"]) == ("red hat:9", "openssl", "1:3.0.7-24.el9")
    assert comp["purl"] == ("pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rhel-9.3&epoch=1"
                            "&upstream=openssl-3.0.7-24.el9.src.rpm")
    bom = tmp_path / "bom.cdx.json"
    bom.write_text(json.dumps(imagescan.engine_sbom(inv)), encoding="utf-8")
    [p] = osvscanner._parse_sbom(str(bom))
    repos = ["Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream"]
    assert p["ecosystem"] == "Red Hat:enterprise_linux:9"
    assert sorted(map(tuple, p["osv_queries"])) == sorted((r, n, "1:3.0.7-24.el9") for r in repos for n in ("openssl", "openssl-libs"))

    advisory = {"id": "RHSA-2024:0001", "upstream": ["CVE-2024-1111", "CVE-2024-2222"], "affected": [
        {"package": {"ecosystem": repos[0], "name": "openssl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-25.el9_3"}]}]}]}
    scanner = osvscanner.OsvScanner()
    monkeypatch.setattr(scanner, "_query_package",
                        lambda n, v, e: ([advisory] if (n, e) == ("openssl", repos[0]) else [], "queried_online"))
    ana = engine.analyze(str(bom), scanner=scanner)
    [found] = ana["vulns"]
    assert (found["package"], found["fixed_version"]) == ("openssl-libs", "1:3.0.7-25.el9_3")
    assert found["upstream"] == ["CVE-2024-1111", "CVE-2024-2222"]


def test_rpm_purls_and_other_distributions_get_their_own_databases(tmp_path):
    """AC: BSA-AC-1462 - AlmaLinux lists binary names, Rocky source names; the others are a named gap, not "clean"."""
    alma = distro_advisories.queries_from_purl("pkg:rpm/almalinux/python3-libs@3.9.18-3.el9?distro=almalinux-9.4&upstream="
                                               "python3.9-3.9.18-3.el9.src.rpm")
    assert alma["queries"] == [("AlmaLinux:9", "python3-libs", "3.9.18-3.el9"), ("AlmaLinux:9", "python3.9", "3.9.18-3.el9")]
    rocky = distro_advisories.queries_from_purl("pkg:rpm/rocky/bash@5.1.8-9.el9?distro=rocky-9.3")
    assert rocky["queries"] == [("Rocky Linux:9", "bash", "5.1.8-9.el9")]
    for distro in ("fedora-39", "amzn-2023", "ol-9", "photon-5.0", "centos-stream-9", "sles-15.5"):
        got = distro_advisories.queries_from_purl("pkg:rpm/x/bash@1-1?distro=" + distro)
        assert got["queries"] == [] and got["gap"], distro

    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "openssl-libs", "version": "3.0.7-24.el9",
         "purl": "pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?distro=rhel-9.3&upstream=openssl-3.0.7-24.el9.src.rpm"},
        {"type": "library", "name": "bash", "version": "5.2-1.fc39", "purl": "pkg:rpm/fedora/bash@5.2-1.fc39?distro=fedora-39"}]}
    back = {c["name"]: c for c in sbom_import.import_sbom(doc)["components"]}
    assert back["openssl-libs"]["ecosystem"] == "Red Hat:enterprise_linux:9" and len(back["openssl-libs"]["osv_queries"]) == 4
    assert back["bash"]["query_gap"] and "osv_queries" not in back["bash"]


def test_distroless_status_d_and_wolfi_apk_packages_are_inventoried_and_queried(tmp_path):
    """AC: BSA-AC-1463 - a distroless image reported 0 packages as if measured."""
    distroless = _image(tmp_path / "a", {
        "usr/lib/os-release": b'ID=debian\nVERSION_ID="12"\n',
        "var/lib/dpkg/status.d/libssl3": b"Package: libssl3\nVersion: 3.0.11-1~deb12u2\nSource: openssl\n",
        "var/lib/dpkg/status.d/libssl3.md5sums": b"0123  usr/lib/x86_64-linux-gnu/libssl.so.3\n",
        "var/lib/dpkg/status.d/tzdata": b"Package: tzdata\nVersion: 2024a-0+deb12u1\n"})
    inv = imagescan.inspect(distroless)
    assert sorted((c["ecosystem"], c["name"]) for c in inv["components"]) == [("debian:12", "libssl3"), ("debian:12", "tzdata")]
    assert not inv["errors"]
    queries = {c["name"]: c["osv_queries"] for c in imagescan.engine_sbom(inv)["components"]}
    assert queries["libssl3"] == [["Debian:12", "openssl", "3.0.11-1~deb12u2"]]

    wolfi = _image(tmp_path / "b", {"etc/os-release": b"ID=wolfi\nVERSION_ID=20230201\n",
                                    "usr/lib/apk/db/installed": b"P:libcrypto3\nV:3.3.1-r0\no:openssl\nA:x86_64\n\n"})
    inv = imagescan.inspect(wolfi)
    [comp] = inv["components"]
    assert comp["purl"] == "pkg:apk/wolfi/libcrypto3@3.3.1-r0?distro=wolfi-20230201&upstream=openssl"
    assert imagescan.engine_sbom(inv)["components"][0]["osv_queries"] == [["Wolfi", "openssl", "3.3.1-r0"]]
    assert inv["os_support"]["state"] == "rolling" and not inv["findings"]


def test_a_distribution_without_a_readable_package_database_is_a_gap_not_zero_packages(tmp_path):
    """AC: BSA-AC-1463 - openSUSE keeps its ndb in usr/lib/sysimage/rpm: nothing was read and nothing said so."""
    suse = imagescan.inspect(_image(tmp_path / "a", {"etc/os-release": b'ID="opensuse-leap"\nVERSION_ID="15.6"\n',
                                                     "usr/lib/sysimage/rpm/Packages.db": b"ndb"}))
    assert any(f["id"] == "IMG-RPM-UNSUPPORTED" for f in suse["findings"]) and suse["errors"]
    bare = imagescan.inspect(_image(tmp_path / "b", {"etc/os-release": b'ID=debian\nVERSION_ID="12"\n'}))
    assert any("no package database" in e for e in bare["errors"])


def test_an_end_of_life_release_is_a_finding_and_never_reads_as_clean(tmp_path):
    """AC: BSA-AC-1464 - Alpine 3.20 (support ended 2026-04-01) scanned as a clean image."""
    apk = b"P:musl\nV:1.2.5-r0\nA:x86_64\n\n"
    old = _image(tmp_path / "a", {"etc/os-release": b"ID=alpine\nVERSION_ID=3.20.3\n", "lib/apk/db/installed": apk})
    inv = imagescan.inspect(old)
    [finding] = [f for f in inv["findings"] if f["id"] == "IMG-OS-EOL"]
    assert "2026-04-01" in finding["title"] and "endoflife.date" in finding["evidence"]
    rec = pipeline.run_project(old, work_root=str(tmp_path / "work"), offline=True, use_llm=False, online_license=False,
                               run_proposals=False)
    from bts_sbom_app import gaps
    assert any(g["code"] == "image_os_end_of_life" for g in gaps.of(rec))
    detail = [g["detail"] for g in gaps.of(rec) if g["code"] == "data_status:query_missing"]
    offline_unqueried = any(c.get("query_status") in ("not_queried", "unqueried", "offline_no_data") for c in rec["components"])
    assert detail and (offline_unqueried or "out of security support" in detail[0])
    assert rec["engine"]["vulnerability_presence"] != "none"

    current = imagescan.inspect(_image(tmp_path / "b", {"etc/os-release": b'ID=debian\nVERSION_ID="13"\n',
                                                        "var/lib/dpkg/status": b"Package: x\nStatus: install ok installed\nVersion: 1\n"}))
    assert current["os_support"]["state"] == "supported" and not current["findings"]
    unknown = imagescan.inspect(_image(tmp_path / "c", {"etc/os-release": b'ID=debian\nVERSION_ID="99"\n',
                                                        "var/lib/dpkg/status": b"Package: x\nStatus: install ok installed\nVersion: 1\n"}))
    assert unknown["os_support"]["state"] == "unverified" and any("지원 종료 여부는 확인하지 못했다" in s for s in unknown["not_measured"])
    stated = os_eol.support_status("fedora", "99", support_end="2026-01-01", today=datetime.date(2026, 12, 26))
    assert stated["state"] == "end_of_life" and stated["source"] == "os-release SUPPORT_END"
    assert os_eol.support_status("debian", "11", today=datetime.date(2026, 8, 31))["state"] == "supported"


def test_upstream_cves_drive_kev_and_search_but_one_cve_never_closes_a_multi_cve_advisory():
    """AC: BSA-AC-1472"""
    multi = {"id": "RHSA-2024:0001", "aliases": [], "upstream": ["CVE-2024-1111", "CVE-2024-2222"], "package": "openssl",
             "ecosystem": "Red Hat:enterprise_linux:9", "version": "1"}
    single = {"id": "DEBIAN-CVE-2023-4863", "aliases": [], "upstream": ["CVE-2023-4863"], "package": "libwebp",
              "ecosystem": "Debian:12", "version": "1"}
    table = {"CVE-2024-1111": {"epss": 0.9, "kev": False, "source": "offline-table"},
             "CVE-2024-2222": {"epss": 0.1, "kev": True, "source": "offline-table"}}
    summary = exploit.enrich_vulns([multi], offline=True, fallback_fn=lambda cve: table.get(cve, {}))
    assert multi["exploit"]["kev"] is True and multi["exploit"]["epss"] == 0.9 and summary["kev_ids"] == ["CVE-2024-2222"]

    note = "false positive: the affected code is not built"
    def decision(key):
        return {key: {"status": "false-positive", "justification": triage.JUSTIFICATIONS[0], "note": note}}

    assert triage.decide(multi, decision("CVE-2024-1111")) is None                      # one of two CVEs: not closed
    assert triage.decide(multi, decision("RHSA-2024:0001"))["state"] == "not_affected"  # the advisory itself can be
    assert triage.decide(single, decision("CVE-2023-4863"))["state"] == "not_affected"
    hit = fleet.affected({"p": {"name": "p", "components": [], "vulns": [multi]}}, vuln_id="CVE-2024-2222")
    assert [r["project"] for r in hit["projects"]] == ["p"]


def test_alpine_edge_is_a_named_gap_not_a_clean_answer_from_a_release_that_does_not_exist(tmp_path):
    """AC: BSA-AC-1475 - edge reports VERSION_ID 3.x_alphaYYYYMMDD; matching "Alpine:v3.x" answers 0, which read as clean."""
    apk = b"P:musl\nV:1.2.5-r9\nA:x86_64\no:musl\n\n"
    inv = imagescan.inspect(_image(tmp_path / "a", {"etc/os-release": b"ID=alpine\nVERSION_ID=3.24.0_alpha20261201\n",
                                                    "lib/apk/db/installed": apk}))
    [comp] = inv["components"]
    assert comp["ecosystem"] == "alpine" and comp["advisory"]["queries"] == []
    assert inv["os_support"]["state"] == "rolling" and not inv["findings"]
    assert any("edge" in line for line in inv["not_measured"]) and imagescan.engine_sbom(inv)["components"] == []
    assert distro_advisories.advisory_queries("alpine", "3.22.0_alpha20250108", "musl", "1.2.5-r9")["gap"]
    assert distro_advisories.advisory_queries("alpine", "3.21.3", "musl", "1.2.5-r9")["queries"] == [("Alpine:v3.21", "musl", "1.2.5-r9")]


@pytest.mark.parametrize("distro, version, covered", [
    ("debian", "6", False), ("debian", "7", True), ("ubuntu", "12.04", False), ("ubuntu", "14.04", True),
    ("ubuntu", "17.10", False), ("ubuntu", "23.04", False), ("ubuntu", "23.10", True), ("ubuntu", "24.10", True),
    ("ubuntu", "25.04", True), ("alpine", "3.1.4", False), ("alpine", "3.2.0", True), ("rhel", "4.9", True),
    ("rhel", "5.11", True), ("centos", "4.9", True),
    ("opensuse-leap", "42.3", False), ("opensuse", "13.2", False), ("opensuse-leap", "15.6", True),
    ("azurelinux", "1.0", False), ("azurelinux", "3.0", True), ("mageia", "1", False), ("mageia", "9", True),
])
def test_a_release_the_advisory_database_holds_nothing_for_is_a_gap_with_no_query(distro, version, covered):
    """AC: BSA-AC-1477 - api.osv.dev holds 0 records for the uncovered ones, so their 0 read as a clean image; a release
    with even a few records (Ubuntu 23.10, 24.10, 25.04) is still asked, so those findings are not lost."""
    got = distro_advisories.advisory_queries(distro, version, "openssl", "1.0.1e-2")
    assert (bool(got["queries"]), bool(got["gap"])) == (covered, not covered), got


def test_a_release_missing_from_the_support_table_is_never_a_clean_scan(tmp_path, world):
    """AC: BSA-AC-1477 - Debian sid states no VERSION_ID: 0 answers for a release nobody can name read as clean."""
    from bts_sbom_app import gaps
    status = b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1-1\n"

    def run(name, os_release):
        path = _image(tmp_path / name, {"etc/os-release": os_release, "var/lib/dpkg/status": status})
        return pipeline.run_project(path, work_root=str(tmp_path / (name + "-work")), use_llm=False, online_license=False,
                                    run_proposals=False)

    listed = b'ID=debian\nVERSION_ID="13"\nSUPPORT_END=2999-12-31\n'          # supported whatever the day it runs
    assert run("a", listed)["engine"]["data_status"] == "complete"
    sid = run("b", b"ID=debian\n")
    assert sid["engine"]["data_status"] == "query_missing" and sid["engine"]["vulnerability_presence"] != "none"
    [detail] = [g["detail"] for g in gaps.of(sid) if g["code"] == "data_status:query_missing"]
    assert "not in the support table" in detail


def test_a_missing_package_database_is_the_reason_given_not_an_unreadable_input(tmp_path):
    """AC: BSA-AC-1463 - the gap said parts could not be read when the image simply had no package database."""
    from bts_sbom_app import gaps

    def why(name, layer):
        rec = pipeline.run_project(_image(tmp_path / name, layer), work_root=str(tmp_path / (name + "-work")), offline=True,
                                   use_llm=False, online_license=False, run_proposals=False)
        [detail] = [g["detail"] for g in gaps.of(rec) if g["code"] == "data_status:query_missing"]
        return detail

    assert "no operating-system package database" in why("bare", {"etc/os-release": b'ID=debian\nVERSION_ID="12"\n'})
    assert "could not be read" in why("ndb", {"etc/os-release": b'ID="opensuse-leap"\nVERSION_ID="15.6"\n',
                                              "usr/lib/sysimage/rpm/Packages.db": b"ndb"})


@pytest.mark.parametrize("version, repositories", [
    ("2.1", ["2.1::as"]), ("4.9", ["4::as"]), ("5.11", ["5::server", "5::client"]), ("7.9", ["7::server"]),
    ("9.4", ["9::baseos", "9::appstream"]),
])
def test_each_rhel_release_is_asked_where_its_advisories_are_filed(version, repositories):
    """AC: BSA-AC-1462 - RHEL 4 asked under ::server answered 0 while ::as held its advisories; RHEL 5 ::client holds
    advisories ::server does not."""
    got = distro_advisories.advisory_queries("rhel", version, "openssl", "0.9.8e-1.el5")
    assert sorted({eco for eco, _n, _v in got["queries"]}) == sorted("Red Hat:enterprise_linux:" + r for r in repositories)


@pytest.mark.parametrize("distro, version, ended", [
    ("rhel", "4.9", "2012-02-29"), ("fedora", "35", "2022-12-13"), ("sles", "15", "2019-12-31"),
    ("sles", "11.4", "2019-03-31"), ("amzn", "2017.09", "2023-12-31"), ("debian", "2.0", "1999-02-15"),
    ("debian", "3.0", "2006-06-30"),
])
def test_an_old_release_is_in_the_support_table(distro, version, ended):
    """AC: BSA-AC-1464 - SLES states VERSION_ID="15" for its first release; its line is 15.0."""
    got = os_eol.support_status(distro, version, today=datetime.date(2026, 12, 27))
    assert (got["state"], got["date"]) == ("end_of_life", ended), got


def test_a_release_with_no_announced_end_is_supported_not_unknown():
    """AC: BSA-AC-1464 - Photon 5.0 has no end date yet: that is in support, not a release the table cannot judge."""
    got = os_eol.support_status("photon", "5.0", today=datetime.date(2026, 12, 27))
    assert got["state"] == "supported" and not got["date"] and "no end of support announced" in got["source"]
