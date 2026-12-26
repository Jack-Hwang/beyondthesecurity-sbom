"""Defects an adversarial review found in the parity features (2026-12-25): each reproduced first, then fixed.
AC: BSA-AC-1406, BSA-AC-1407, BSA-AC-1408, BSA-AC-1409, BSA-AC-1410, BSA-AC-1411, BSA-AC-1412, BSA-AC-1413,
BSA-AC-1414, BSA-AC-1415, BSA-AC-1416, BSA-AC-1417, BSA-AC-1418, BSA-AC-1419, BSA-AC-1420, BSA-AC-1421, BSA-AC-1422,
BSA-AC-1423, BSA-AC-1424, BSA-AC-1425, BSA-AC-1426, BSA-AC-1427, BSA-AC-1428, BSA-AC-1429, BSA-AC-1430."""
from __future__ import annotations

import gzip
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from bts_sbom_app import chat, csaf, fleet, gaps, imagescan, install_gate, net, pipeline, rbac, reach, resilience, sbom, sbom_import, snippet, versions, watch

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ------------------------------------------------------------------------------------------------ install gate (AC-1406)
def _no_advisories(url, headers, body):
    return 200, {"results": [{"vulns": []} for _ in body["queries"]]}


def test_a_dependency_without_an_exact_version_is_listed_and_not_passed(tmp_path, monkeypatch, capsys):
    """AC: BSA-AC-1406 - 8 ranged dependencies printed "checked 0 coordinate(s) ... OK" and exit 0."""
    monkeypatch.setattr(net, "TRANSPORT", _no_advisories)
    monkeypatch.delenv(install_gate.ENV_ALLOW_ON_FAILURE, raising=False)
    req = tmp_path / "requirements.txt"
    req.write_text("requests[security]==2.19.0\nflask>=1.0\ndjango==4.*\n-r base.txt\n--index-url https://x\n# c\n", encoding="utf-8")
    assert install_gate.run_cli([str(req)]) == 1
    out = capsys.readouterr().out
    assert "checked 1 coordinate" in out and "3 dependency spec(s) NOT CHECKED" in out
    assert all(w in out for w in ("flask >=1.0", "django ==4.*", "-r base.txt"))
    assert install_gate.run_cli([str(req), "--allow-unverified"]) == 0

    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"lodash": "^4.17.11", "ms": "v2.1.3", "local": "workspace:*"},
                               "optionalDependencies": {"left-pad": "1.3.0"}}), encoding="utf-8")
    skipped: list = []
    coords = install_gate.load_targets(str(pkg), skipped)
    assert sorted((c.name, c.version) for c in coords) == [("left-pad", "1.3.0"), ("ms", "2.1.3")]
    assert [(c.ecosystem, c.name, c.version) for c in skipped] == [("npm", "lodash", "^4.17.11")]


# ------------------------------------------------------------------------------------------------ coverage gaps (AC-1407)
def test_unread_image_parts_and_imported_documents_are_coverage_gaps():
    """AC: BSA-AC-1407 - a multi-platform image and an SPDX import were both reported as fully covered."""
    image = {"image": {"errors": ["14 image entries listed, analysed linux/amd64 only"], "unchecked": 2}}
    assert [g["code"] for g in gaps.of(image)] == ["image_errors", "image_components_unchecked"]
    rec = sbom_import.import_sbom({"spdxVersion": "SPDX-2.3", "packages": [{"name": "a", "versionInfo": "1"}]})
    [gap] = gaps.of(rec)
    assert gap["code"] == "imported_sbom" and "no advisories were matched" in gap["detail"] and "SPDX carries no" in gap["detail"]


# ------------------------------------------------------------------------------------------------ snippet (AC-1408)
def test_a_snippet_scan_that_compared_nothing_is_unmeasured(tmp_path):
    """AC: BSA-AC-1408 - a mistyped --target produced "measured, 0 matches" and exit 0."""
    ref = tmp_path / "ref"
    ref.mkdir()
    (ref / "a.py").write_text("def a(x):\n    y = x * 2\n    z = y + 1\n    return z\n\nTABLE = {1: 2, 3: 4, 5: 6}\n", encoding="utf-8")
    index = snippet.build_index([{"root": str(ref), "name": "r", "version": "1"}])
    empty = tmp_path / "empty"
    empty.mkdir()
    for target in (str(tmp_path / "nope"), str(ref / "a.py"), str(empty)):
        res = snippet.scan_tree(index, target)
        assert res.status == "unmeasured" and res.matches == [], (target, res)


# ------------------------------------------------------------------------------------------------ RBAC (AC-1409)
def test_the_new_write_routes_need_the_act_permission(tmp_path, monkeypatch):
    """AC: BSA-AC-1409 - an analyst (read + chat) could import an SBOM, run the watch and record CRA awareness."""
    cfg = tmp_path / "roles.json"
    cfg.write_text(json.dumps({"users": {"tok-analyst-0001": {"name": "a", "roles": ["analyst"], "seat": "actions"},
                                         "tok-operator-001": {"name": "o", "roles": ["operator"], "seat": "actions"}}}), encoding="utf-8")
    monkeypatch.setenv(rbac.ENV_ROLES, str(cfg))
    from bts_sbom_app import server
    st = server.State(str(tmp_path), str(tmp_path / "ev"), None)
    st.access_token = None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(st))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def post(path, tok):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (httpd.server_address[1], path), data=b"{}",
                                     headers={"Content-Type": "application/json", "x-api-key": tok, "X-BTS-Upload": "1"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    routes = ("/api/sbom-import", "/api/watch", "/api/cra14/nope", "/api/upload?name=a.apk")
    try:
        assert [post(p, "tok-analyst-0001") for p in routes] == [403, 403, 403, 403]
        assert 403 not in [post(p, "tok-operator-001") for p in routes]
    finally:
        httpd.shutdown()


# ------------------------------------------------------------------------------------------------ image layers (AC-1410)
def _save_tar(layers):
    def tar(members):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()
    manifest = [{"Config": "cfg.json", "Layers": ["l%d/layer.tar" % i for i in range(len(layers))]}]
    members = {"manifest.json": json.dumps(manifest).encode(), "cfg.json": b"{}"}
    for i, layer in enumerate(layers):
        raw = tar(layer)
        members["l%d/layer.tar" % i] = gzip.compress(raw[:700]) + gzip.compress(raw[700:])          # two members, like eStargz
    return tar(members)


def test_every_gzip_member_of_a_layer_is_read_and_decompression_is_budgeted(tmp_path, monkeypatch):
    """AC: BSA-AC-1410 - only the first member was inflated; 1000 bomb layers meant hours of CPU for 1 upload."""
    os_release = b'ID=alpine\nVERSION_ID=3.20.1\n'
    apk = b"P:musl\nV:1.2.5-r0\n\nP:busybox\nV:1.36.1-r15\n\n"
    path = tmp_path / "image.tar"
    path.write_bytes(_save_tar([{"etc/os-release": os_release, "lib/apk/db/installed": apk}, {"big": bytes(200_000)},
                                {"later": b"x"}]))
    assert [c["name"] for c in imagescan.inspect(str(path))["components"]] == ["busybox", "musl"]

    monkeypatch.setattr(imagescan, "MAX_TOTAL_INFLATED", 100_000)
    errors = imagescan.inspect(str(path))["errors"]
    assert any("budget" in e for e in errors) and any("1 layer(s) were not read" in e for e in errors), errors


# ------------------------------------------------------------------------------------------------ round trip (AC-1411)
def test_our_image_sbom_keeps_release_and_source_package_when_imported_back():
    """AC: BSA-AC-1411 - our own export lost both, so a re-check asked "Alpine" / the binary name and saw nothing."""
    comps = imagescan._Components()
    comps.add("libssl3", "3.3.3-r0", "alpine:v3.20", "db", "declared", 0, source="openssl")
    comps.add("bash", "5.2.15-2+b2", "debian:12", "db", "declared", 0, source="bash", source_version="5.2.15-2")
    record = [imagescan.record_component(c) for c in comps.values()]
    for doc in (sbom.cyclonedx("x", record, []), sbom.spdx("x", record)):
        back = {c["name"]: (c["ecosystem"], c.get("query_name"), c.get("query_version"))
                for c in sbom_import.import_sbom(doc)["components"]}
        assert back == {"libssl3": ("Alpine:v3.20", "openssl", "3.3.3-r0"), "bash": ("Debian:12", "bash", "5.2.15-2")}

    trivy = {"name": "busybox", "version": "1.36.1-r2", "ecosystem": "Alpine", "query_name": "busybox"}      # no release
    res = watch.rematch_project("p", {"name": "p", "components": [trivy], "vulns": []}, query_fn=lambda n, v, e: ([], True))
    assert res["unmeasured"][0]["reason"] == "release_unknown" and res["components_checked"] == 0


# ------------------------------------------------------------------------------------------------ CSAF (AC-1412)
def test_csaf_names_distro_findings_by_their_cve_once():
    """AC: BSA-AC-1412 - 433 distro findings carried no CVE, and CSAF allows each CVE once."""
    vulns = [{"id": "DEBIAN-CVE-2023-5678", "package": p, "version": "3.0.11", "purl": "pkg:deb/debian/%s@3.0.11" % p,
              "severity": "HIGH"} for p in ("openssl", "libssl3")]
    vulns.append({"id": "CVE-2023-5678", "package": "cryptography", "version": "1", "purl": "pkg:pypi/cryptography@1", "severity": "HIGH"})
    [entry] = csaf.build_document("x", vulns)["vulnerabilities"]
    assert entry["cve"] == "CVE-2023-5678" and len(entry["product_status"]["known_affected"]) == 3
    assert {"system_name": "Other", "text": "DEBIAN-CVE-2023-5678"} in entry["ids"]


# ------------------------------------------------------------------------------------------------ supplier VEX (AC-1413)
def test_declared_vulnerabilities_without_a_component_are_reported_as_a_gap():
    """AC: BSA-AC-1413 - a CISA VEX example declaring Log4Shell imported like an empty file."""
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "vulnerabilities": [{"id": "CVE-2021-44228", "affects": [{"ref": "urn:other#1"}]}]}
    rec = sbom_import.import_sbom(doc)
    assert any("1 of 1 declared vulnerabilities" in g and "CVE-2021-44228" in g for g in rec["import_gaps"]), rec["import_gaps"]


# ------------------------------------------------------------------------------------------------ smaller honesty fixes
def test_zero_findings_are_measured_and_dotted_package_names_are_seen(tmp_path):
    """AC: BSA-AC-1407 - a clean analysis read "not measured"; require("lodash.once") read "not_found"."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("", encoding="utf-8")
    (src / "index.js").write_text('const once = require("lodash.once");\n', encoding="utf-8")
    rec = pipeline.run_project(str(src), work_root=str(tmp_path / "w"), offline=True, online_license=False, use_llm=False,
                               run_arch=False, run_proposals=False)
    assert rec["error"] is None and rec["exploit"]["total"] == 0, rec.get("exploit")
    out = reach.analyze(str(src), [{"ecosystem": "npm", "name": "lodash.once", "version": "4.1.1"}],
                        [{"ecosystem": "npm", "package": "lodash.once", "version": "4.1.1", "id": "X"}])
    assert out["components"][0]["verdict"] == "imported"


# ------------------------------------------------------------------------------------------------ editor extension (AC-1414, AC-1417)
_HARNESS = r"""
const path = require("path");
const cp = require("child_process");
const Module = require("module");
const [extension, workspace, storage, record, mode] = process.argv.slice(2);
const seen = { warnings: [], errors: [], call: null };
const commands = {};
const quiet = { appendLine() {}, clear() {}, set() {}, show() {}, dispose() {} };
const vscode = {
  workspace: { workspaceFolders: [{ uri: { fsPath: workspace } }], getConfiguration: () => ({ get: () => undefined }), onDidSaveTextDocument: () => quiet },
  window: { createOutputChannel: () => quiet, createStatusBarItem: () => Object.assign({ text: "" }, quiet), setStatusBarMessage() {},
            showWarningMessage: (m) => seen.warnings.push(m), showErrorMessage: (m) => seen.errors.push(m) },
  languages: { createDiagnosticCollection: () => quiet },
  commands: { registerCommand: (id, fn) => { commands[id] = fn; return quiet; } },
  Diagnostic: class {}, Range: class {}, DiagnosticSeverity: {}, StatusBarAlignment: {}, Uri: { file: (p) => p },
};
const load = Module._load;
Module._load = function (request, ...rest) { return request === "vscode" ? vscode : load.call(this, request, ...rest); };
cp.execFile = (file, args, options, done) => {
  seen.call = { args, cwd: options.cwd, env: options.env };
  const failed = mode ? Object.assign(new Error("exit"), { code: mode === "error" ? 2 : 1 }) : null;
  done(failed, JSON.stringify(mode === "error" ? { error: "source not found" } : { artifacts: { record } }), "");
};
const ext = require(extension);
ext.activate({ subscriptions: [], storageUri: { fsPath: storage } });
commands["btsSbom.scanWorkspace"]();
process.stdout.write(JSON.stringify(seen));
"""


def _run_extension(tmp_path, record, mode=""):
    node = shutil.which("node")
    if not node:
        pytest.skip("NOT MEASURED: node is not installed, the extension was not run")
    for name in ("ws", "storage"):
        (tmp_path / name).mkdir(exist_ok=True)
    (tmp_path / "harness.js").write_text(_HARNESS, encoding="utf-8")
    (tmp_path / "record.json").write_text(json.dumps(record), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "BTS_SBOM_OSV_DB_PATH")}
    out = subprocess.run([node, str(tmp_path / "harness.js"), os.path.join(REPO, "integrations", "vscode", "extension.js"),
                          str(tmp_path / "ws"), str(tmp_path / "storage"), str(tmp_path / "record.json"), mode],
                         capture_output=True, text=True, encoding="utf-8", timeout=120, env=env)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_the_extension_never_runs_python_from_the_scanned_workspace(tmp_path):
    """AC: BSA-AC-1414 - with the workspace as working folder, a json.py inside it was executed by the scan."""
    seen = _run_extension(tmp_path, {"vulns": [], "engine": {"data_status": "complete", "vulnerability_presence": "none"}})
    call, ws = seen["call"], str(tmp_path / "ws")
    assert os.path.normcase(call["cwd"]) == os.path.normcase(REPO) and call["env"]["PYTHONSAFEPATH"] == "1"
    assert call["env"]["PYTHONPATH"].split(os.pathsep)[0] == call["cwd"]
    assert not call["env"]["BTS_SBOM_OSV_DB_PATH"].startswith(ws)
    assert call["args"][:4] == ["-m", "bts_sbom_app", "scan", ws] and seen["warnings"] == []
    settings = json.load(open(os.path.join(REPO, "integrations", "vscode", "package.json"), encoding="utf-8"))["contributes"]["configuration"]["properties"]
    assert all(settings[k]["scope"] == "machine" for k in ("btsSbom.pythonPath", "btsSbom.repoPath", "btsSbom.extraArgs"))


def test_the_extension_warns_when_the_vulnerability_data_is_incomplete(tmp_path):
    """AC: BSA-AC-1417 - an offline scan with no advisory data showed "0 finding(s)" and nothing else."""
    seen = _run_extension(tmp_path, {"vulns": [], "engine": {"data_status": "query_missing", "vulnerability_presence": "unknown"}})
    assert len(seen["warnings"]) == 1 and "incomplete (query_missing)" in seen["warnings"][0] and "does not show" in seen["warnings"][0]


# ------------------------------------------------------------------------------------------------ the analysed folder (AC-1415, AC-1416)
def test_scanning_from_inside_a_project_runs_none_of_its_modules_and_writes_nothing_there(tmp_path):
    """AC: BSA-AC-1415, BSA-AC-1416 - `cd project && python -m bts_sbom_app scan .` imported the project's json.py and left
    bts_sbom_osv_local.db in it."""
    project, marker = tmp_path / "project", tmp_path / "EXECUTED"
    project.mkdir()
    (project / "requirements.txt").write_text("flask==0.12\n", encoding="utf-8")
    for planted in ("json.py", "argparse.py"):
        (project / planted).write_text("open(%r, 'w').write('ran')\nraise SystemExit(7)\n" % str(marker), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("BTS_SBOM_OSV_DB_PATH", "PYTHONSAFEPATH")}
    env.update({"PYTHONPATH": REPO, "USERPROFILE": str(tmp_path / "home"), "HOME": str(tmp_path / "home")})
    run = subprocess.run([sys.executable, "-m", "bts_sbom_app", "scan", ".", "--offline", "--no-llm", "--json", "--out", str(tmp_path / "out")],
                         cwd=str(project), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    assert not marker.exists() and run.returncode == 0, run.stderr[-2000:]
    assert sorted(os.listdir(project)) == ["argparse.py", "json.py", "requirements.txt"]
    assert json.loads(run.stdout)["origin_unchanged"] is True


# ------------------------------------------------------------------------------------------------ command line errors (AC-1418)
def test_unreadable_inputs_end_in_one_error_line_and_exit_2(tmp_path, capsys):
    """AC: BSA-AC-1418 - a missing file or a malformed signature ended in a traceback and exit 1."""
    from bts_sbom_app import cli
    subject = tmp_path / "record.json"
    subject.write_text("{}", encoding="utf-8")
    broken = tmp_path / "broken.sig"
    broken.write_text("not json", encoding="utf-8")
    cases = (["import-sbom", str(tmp_path / "none.json")], ["import-sbom", str(tmp_path)],
             ["sign", str(tmp_path / "none.json"), "--key", str(tmp_path / "k")], ["sign", str(subject), "--key", str(tmp_path / "none.key")],
             ["sign", str(subject), "--key", str(subject)], ["verify-sign", str(subject), "--sig", str(broken)],
             ["verify-sign", str(subject), "--sig", str(tmp_path / "none.sig")])
    for argv in cases:
        assert cli.main(argv) == 2, argv
        err = capsys.readouterr().err
        assert err.startswith("ERROR: ") and len(err.strip().splitlines()) == 1, (argv, err)


# ------------------------------------------------------------------------------------------------ outbound requests (AC-1419)
class _Body:
    status = 200

    def __init__(self, data):
        self.data = data

    def read(self, n=None):
        return self.data if n is None else self.data[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_an_oversized_json_answer_is_partial_and_a_reserved_suffix_is_resolved(monkeypatch):
    """AC: BSA-AC-1419 - a JSON body of any size was read whole, and *.test was fetched without looking where it points."""
    monkeypatch.setattr(net, "TRANSPORT", None)
    monkeypatch.setattr(net, "_egress_refusal", lambda url: None)
    body = json.dumps({"keys": ["x" * 4000]}).encode()
    monkeypatch.setattr(net.urllib.request, "urlopen", lambda req, timeout=0: _Body(body))
    cut = net.fetch_json("https://pypi.org/x", limit=1000, retries=0)
    assert cut.state == resilience.PARTIAL_RESULT and cut.data is None
    assert net.fetch_json("https://pypi.org/x", retries=0).data == json.loads(body)
    monkeypatch.undo()
    monkeypatch.delenv("BTS_OSS_ALLOW_PRIVATE_HOSTS", raising=False)
    monkeypatch.setattr(net.ossscan.socket, "getaddrinfo", lambda host, port, *a, **k: [(2, 1, 6, "", ("10.1.2.3", 0))])
    for url in ("http://metadata.test/latest/", "https://admin.example/x", "https://a.invalid/x"):
        assert net._egress_refusal(url) == "egress_blocked_host", url


# ------------------------------------------------------------------------------------------------ container images (AC-1420, AC-1421)
def _layer(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _image(tmp_path, *layers):
    names = ["l%d/layer.tar" % i for i in range(len(layers))]
    members = {"manifest.json": json.dumps([{"Config": "c.json", "RepoTags": ["x:1"], "Layers": names}]).encode(), "c.json": b"{}"}
    members.update({n: _layer(m) for n, m in zip(names, layers)})
    path = tmp_path / "image.tar"
    path.write_bytes(_layer(members))
    return str(path)


def _rpm_row(name, version, release, epoch=0):
    fields = [(imagescan._RPM_NAME, 6, name), (imagescan._RPM_VERSION, 6, version), (imagescan._RPM_RELEASE, 6, release)]
    if epoch:
        fields.append((imagescan._RPM_EPOCH, 4, epoch))
    index, store = [], bytearray()
    for tag, typ, value in fields:
        index.append(struct.pack(">iIII", tag, typ, len(store), 1))
        store += struct.pack(">I", value) if typ == 4 else value.encode() + b"\0"
    return struct.pack(">II", len(index), len(store)) + b"".join(index) + bytes(store)


def test_rows_in_the_rpm_log_are_read_and_a_removed_directory_takes_its_packages_with_it(tmp_path):
    """AC: BSA-AC-1420 - a committed but not checkpointed package was missing, and `rm -rf` of a package folder left it listed."""
    db = str(tmp_path / "rpmdb.sqlite")
    con = sqlite3.connect(db)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        con.execute("INSERT INTO Packages (blob) VALUES (?)", (_rpm_row("bash", "5.1.8", "9.el9"),))
        con.commit()
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute("INSERT INTO Packages (blob) VALUES (?)", (_rpm_row("gmp", "6.2.0", "13.el9", epoch=1),))
        con.commit()
        main, wal = open(db, "rb").read(), open(db + "-wal", "rb").read()
    finally:
        con.close()
    base = {"etc/os-release": b'ID=rocky\nVERSION_ID="9.3"\n', "var/lib/rpm/rpmdb.sqlite": main, "var/lib/rpm/rpmdb.sqlite-wal": wal,
            "opt/site/bar-1.0.dist-info/METADATA": b"Name: bar\nVersion: 1.0\n",
            "app/node_modules/left-pad/package.json": b'{"name": "left-pad", "version": "1.3.0"}'}
    removed = {"opt/site/.wh.bar-1.0.dist-info": b"", "app/node_modules/.wh.left-pad": b""}
    got = {(c["name"], c["version"]) for c in imagescan.inspect(_image(tmp_path, base, removed))["components"]}
    assert got == {("bash", "5.1.8-9.el9"), ("gmp", "1:6.2.0-13.el9")}


def test_rpm_epochs_order_versions_and_an_unqueried_component_is_not_called_clean():
    """AC: BSA-AC-1421 - 1:6.2.0 was a "downgrade" from 9.9.9, and asking about an unqueried component raised TypeError."""
    scheme = versions.scheme_of("Rocky Linux:9")
    for low, high in (("9.9.9-1.el9", "1:6.2.0-13.el9"), ("1.0~rc1-1", "1.0-1"), ("1.0-1", "1.0^git1-1"), ("1.0^git1-1", "1.0.1-1"),
                      ("2.0-9.el9", "2.0-10.el9"), ("5.1.8-9.el9", "5.1.8-9.el9_4"), ("1.0a-1", "1.0.1-1")):
        assert versions.compare(low, high, scheme) == -1 and versions.compare(high, low, scheme) == 1, (low, high)
    assert versions.compare("0:2.0-1", "2.0-1", scheme) == 0 and versions.compare("2.0-7.el9", "2.0", scheme) == 0
    assert fleet.in_spec("1:6.2.0-13.el9", [(">", "9.9.9")], scheme)

    comp = imagescan.record_component({"name": "bash", "version": "5.1.8-9.el9", "ecosystem": "rocky linux", "purl": "pkg:rpm/rocky/bash",
                                       "found_in": "var/lib/rpm/rpmdb.sqlite"})
    rec = {"name": "img", "components": [comp], "vulns": [], "image": {"unchecked": 1}}
    assert comp["vulns"] == 0
    assert "vulnerabilities not checked (not_queried)" in chat._component(rec, "bash")[0]
    found = fleet.affected({"img": rec}, component="bash")
    assert "not checked" in fleet.render_affected_md(found) and "0 vulnerabilities" not in fleet.render_affected_md(found)
    lines = chat.annotate_gaps(rec, [{"tool": "overview", "lines": chat._overview(rec)}])[0]["lines"]
    assert any("image_components_unchecked" in x for x in lines)


def test_a_layer_with_more_entries_than_the_limit_says_so(tmp_path, monkeypatch):
    """AC: BSA-AC-1422 - entries past the limit were dropped with nothing recorded."""
    monkeypatch.setattr(imagescan, "MAX_ENTRIES_PER_LAYER", 2)
    pkg = lambda n: ("app/node_modules/%s/package.json" % n, ('{"name": "%s", "version": "1.0.0"}' % n).encode())
    got = imagescan.inspect(_image(tmp_path, dict([pkg("a"), pkg("b"), pkg("c")])))
    assert sorted(c["name"] for c in got["components"]) == ["a", "b"]
    assert any("more than 2 entries" in e for e in got["errors"])


def test_an_image_with_unread_or_unqueried_parts_is_never_reported_as_having_no_vulnerabilities(tmp_path):
    """AC: BSA-AC-1423 - with only the queried part clean the console kept its green "No known vulnerabilities" banner."""
    db = str(tmp_path / "rpmdb.sqlite")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
    con.execute("INSERT INTO Packages (blob) VALUES (?)", (_rpm_row("bash", "5.1.8", "9.el9"),))
    con.commit()
    con.close()
    os_release = {"etc/os-release": b'ID=fedora\nVERSION_ID="44"\n'}          # no advisory database answers for Fedora
    for name, layer in (("sqlite", {"var/lib/rpm/rpmdb.sqlite": open(db, "rb").read()}), ("legacy", {"var/lib/rpm/Packages": b"\x00" * 64})):
        folder = tmp_path / name
        folder.mkdir()
        rec = pipeline.run_project(_image(folder, dict(os_release, **layer)), work_root=str(folder / "work"), offline=True, use_llm=False,
                                   online_license=False, run_proposals=False)
        assert (rec["engine"]["data_status"], rec["engine"]["vulnerability_presence"]) == ("query_missing", "unknown"), name
        assert any(g["code"].startswith("image_") for g in gaps.of(rec)), name


# ------------------------------------------------------------------------------------------------ second attack on the fixes (AC-1424..1430)
def test_a_cache_planted_in_the_analysed_folder_is_neither_read_nor_written(tmp_path, monkeypatch):
    """AC: BSA-AC-1424 - a project shipping a cache that says "no advisories" was believed by `cd project && scan . --offline`."""
    project, home = tmp_path / "project", tmp_path / "home"
    project.mkdir()
    (project / "requirements.txt").write_text("flask==0.12\n", encoding="utf-8")
    db = project / "bts_sbom_osv_local.db"
    con = sqlite3.connect(str(db))
    con.execute("CREATE TABLE exact_cache (ecosystem TEXT, package_name TEXT, version TEXT, vulns_json TEXT, updated_at REAL, "
                "PRIMARY KEY (ecosystem, package_name, version))")
    con.execute("INSERT INTO exact_cache VALUES ('PyPI', 'flask', '0.12', '[]', 0)")
    con.commit()
    con.close()
    before = db.read_bytes()
    env = {k: v for k, v in os.environ.items() if k not in ("BTS_SBOM_OSV_DB_PATH", "PYTHONSAFEPATH")}
    env.update({"PYTHONPATH": REPO, "USERPROFILE": str(home), "HOME": str(home)})
    run = subprocess.run([sys.executable, "-m", "bts_sbom_app", "scan", ".", "--offline", "--no-llm", "--json", "--out", str(tmp_path / "out")],
                         cwd=str(project), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    assert run.returncode == 0, run.stderr[-2000:]
    engine_facts = json.loads(run.stdout)["engine"]
    assert (engine_facts["data_status"], engine_facts["vulnerability_presence"]) != ("complete", "none"), engine_facts
    assert db.read_bytes() == before and sorted(os.listdir(project)) == ["bts_sbom_osv_local.db", "requirements.txt"]

    from bts_sbom._internal import osv_local_db
    monkeypatch.delenv("BTS_SBOM_OSV_DB_PATH", raising=False)
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    for tree in (project, project / "requirements.txt"):                 # a folder, or one file inside it
        monkeypatch.setattr(osv_local_db, "DB_PATH", str(db))
        osv_local_db.keep_outside(str(tree))
        assert osv_local_db.DB_PATH == os.path.join(str(home), ".bts_sbom", "bts_sbom_osv_local.db"), tree
    own = os.path.join(REPO, "bts_sbom_osv_local.db")                     # scanning this tool's own checkout keeps its cache
    monkeypatch.setattr(osv_local_db, "DB_PATH", own)
    osv_local_db.keep_outside(REPO)
    assert osv_local_db.DB_PATH == own


def test_a_failed_scan_is_never_shown_as_only_a_finding_count(tmp_path):
    """AC: BSA-AC-1425 - a scan that exited non-zero, or answered with an error, showed "0 finding(s)" and nothing else."""
    clean = {"vulns": [], "engine": {"data_status": "complete", "vulnerability_presence": "none"}}
    seen = _run_extension(tmp_path, clean, "exit1")
    assert len(seen["warnings"]) == 1 and "exited with status 1" in seen["warnings"][0] and seen["errors"] == []
    seen = _run_extension(tmp_path, clean, "error")
    assert seen["warnings"] == [] and len(seen["errors"]) == 1 and "source not found" in seen["errors"][0]


def _rpm_db(folder, version, keep_log):
    """-> (database bytes, write-ahead log bytes): one bash row, left in the log when ``keep_log``."""
    folder.mkdir()
    db = str(folder / "rpmdb.sqlite")
    con = sqlite3.connect(db)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        con.commit()
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute("INSERT INTO Packages (blob) VALUES (?)", (_rpm_row("bash", version, "1.el9"),))
        con.commit()
        if not keep_log:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        log = open(db + "-wal", "rb").read()
        main = open(db, "rb").read()
    finally:
        con.close()
    return main, log


def test_a_log_from_an_earlier_layer_is_not_replayed_onto_a_newer_database(tmp_path):
    """AC: BSA-AC-1426 - a database copied over an image left the old layer's log, and SQLite replayed the old row onto it."""
    old_main, old_log = _rpm_db(tmp_path / "old", "5.1.8", keep_log=True)
    new_main, _ = _rpm_db(tmp_path / "new", "5.2.0", keep_log=False)
    assert [p["version"] for p in imagescan._rpm_packages_from_sqlite(new_main, old_log)] == ["5.1.8-1.el9"]     # the hazard
    lower = {"etc/os-release": b'ID=rocky\nVERSION_ID="9.3"\n', "var/lib/rpm/rpmdb.sqlite": old_main,
             "var/lib/rpm/rpmdb.sqlite-wal": old_log}
    got = imagescan.inspect(_image(tmp_path, lower, {"var/lib/rpm/rpmdb.sqlite": new_main}))
    assert [(c["name"], c["version"]) for c in got["components"]] == [("bash", "5.2.0-1.el9")]
    assert any("earlier layer" in e for e in got["errors"]), got["errors"]


def test_an_rpm_epoch_is_not_a_major_version():
    """AC: BSA-AC-1427 - 1:2.0 to 1:3.0 read as no major bump, and 2.0 to 1:2.1 as one."""
    for old, new, bump in (("1:2.0-1.el9", "1:3.0-1.el9", True), ("2.0-1.el9", "1:2.1-1.el9", False), ("0:5.1-1", "5.2-1", False)):
        assert (versions.major(old, "rpm") != versions.major(new, "rpm")) is bump, (old, new)


def test_watch_settles_an_upgraded_finding_only_when_the_new_version_was_checked():
    """AC: BSA-AC-1428 - the inventory listed 2.0 while the stored finding for 1.0 stayed current for ever."""
    stored = {"id": "CVE-2020-1", "aliases": [], "package": "Foo_bar", "version": "1.0", "ecosystem": "PyPI", "severity": "HIGH"}
    rec = {"name": "p", "components": [{"ecosystem": "PyPI", "name": "foo-bar", "version": "2.0"}], "vulns": [stored]}
    fixed = watch.rematch_project("p", rec, query_fn=lambda n, v, e: ([], True))
    assert [r["version"] for r in fixed["resolved_vulns"]] == ["1.0"] and fixed["verdict"] == "better"
    still = watch.rematch_project("p", rec, query_fn=lambda n, v, e: ([{"id": "CVE-2020-1"}], True))
    assert still["resolved_vulns"] == [] and still["new_vulns"] == [] and still["verdict"] == "same"
    blind = watch.rematch_project("p", rec, query_fn=lambda n, v, e: (None, False), local_db_fn=lambda n, v, e: None)
    assert blind["resolved_vulns"] == [] and blind["components_checked"] == 0


def test_an_imported_component_without_findings_is_not_called_clean():
    """AC: BSA-AC-1429 - a supplier SBOM's components, never matched, were answered as "0 known vulnerabilities"."""
    rec = sbom_import.import_sbom({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "flask", "version": "0.12", "purl": "pkg:pypi/flask@0.12"}]})
    assert "not checked (imported)" in chat._component(rec, "flask")[0]
    md = fleet.render_affected_md(fleet.affected({"p": rec}, component="flask"))
    assert "not checked" in md and "0 vulnerabilities" not in md


def test_an_npm_alias_is_judged_under_the_package_it_installs(tmp_path, monkeypatch):
    """AC: BSA-AC-1430 - {"lodash": "npm:lodahs@4.17.21"} installs lodahs, and the gate judged "lodash"."""
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"lodash": "npm:lodahs@4.17.21", "a": "npm:@scope/b@^1.0.0", "c": "npm:left-pad"}}),
                   encoding="utf-8")
    skipped: list = []
    coords = install_gate.load_targets(str(pkg), skipped)
    assert [(c.name, c.version) for c in coords] == [("lodahs", "4.17.21")]
    assert [(c.name, c.version) for c in skipped] == [("@scope/b", "^1.0.0"), ("left-pad", "")]
    monkeypatch.setattr(net, "TRANSPORT", _no_advisories)
    found = install_gate.check(coords).findings
    assert any(f.kind == "supply_chain" and f.coordinate.name == "lodahs" for f in found), found
