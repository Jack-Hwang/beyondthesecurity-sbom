"""Every declared dependency is in the inventory: with a version only when the declaration pins one, named as not checked
otherwise, and never twice next to the lock file that resolves it."""
import json
import time

import pytest

from bts_sbom import osvscanner
from bts_sbom._internal import manifests, oss_dependency, osv_local_db
from bts_sbom._internal.manifests import extra, npm, pip
from bts_sbom_app import licenses, osv, watch


def rows(parsed):
    return [(p.name, p.version) if p.version else (p.name, "", p.version_expr or "") for p in parsed]


def one(line):
    return rows(pip.parse_requirements(line + "\n", "requirements.txt"))


@pytest.mark.parametrize("line,expected", [
    ("requests[security]==2.20.0", [("requests", "2.20.0")]),
    ("uvicorn [standard,socks] == 0.11.0", [("uvicorn", "0.11.0")]),
    ("requests (==2.20.0)", [("requests", "2.20.0")]),
    ("Django>=2,==2.2.1", [("django", "2.2.1")]),
    ("requests==2.20.0 ; python_version < '3.9'", [("requests", "2.20.0")]),
    ("x===1.0", [("x", "1.0")]),
    ("requests \\\n    ==2.20.0", [("requests", "2.20.0")]),
    ("a==1.0 \\\n    --hash=sha256:ab", [("a", "1.0")]),
    ("# c\nflask==1.0 # pinned", [("flask", "1.0")]),
])
def test_a_pinned_requirement_is_read_however_it_is_written(line, expected):
    """AC: BSA-AC-1509"""
    assert one(line) == expected


@pytest.mark.parametrize("line,expected", [
    ("flask>=1.0", [("flask", "", ">=1.0")]),
    ("django==2.*", [("django", "", "==2.*")]),
    ("jinja2", [("jinja2", "", "")]),
    ("urllib3[socks]~=1.24", [("urllib3", "", "~=1.24")]),
])
def test_a_requirement_without_one_version_is_listed_without_one(line, expected):
    """AC: BSA-AC-1509"""
    assert one(line) == expected


def test_lines_that_name_no_dependency_and_prose_are_not_components():
    """AC: BSA-AC-1509"""
    assert one("./vendor/x\n-e .\n--index-url https://example.invalid/simple\n/srv/projects/mine") == []
    assert one("Overview\nThe system shall log every event\nScope") == []
    # with a pin in it the file is a real list: every one-word line counts, at worst a heading too many - never a name too few
    assert one("Overview\nrequests==2.20.0\nThe system shall log every event") == [("overview", "", ""), ("requests", "2.20.0")]


@pytest.mark.parametrize("line,name", [
    ("pkg @ https://user:s3cret@example.invalid/pkg-1.0.tar.gz", "pkg"),
    ("git+https://s3cret@example.invalid/org/repo.git@v1#egg=named", "named"),
    ("-e git+https://s3cret@example.invalid/org/tool.git", "tool"),
    ("https://s3cret@example.invalid/files/lib-2.0.tar.gz", "lib"),
])
def test_an_install_from_a_url_is_listed_and_the_url_stays_out(line, name):
    """AC: BSA-AC-1512"""
    got = pip.parse_requirements(line + "\n", "requirements.txt")
    assert rows(got) == [(name, "", "")]
    assert "s3cret" not in repr(got) and "example.invalid" not in repr(got)


@pytest.mark.parametrize("line,name", [
    ("mypkg-1.0-py3-none-any.whl", "mypkg"),
    ("dist/other-2.0.tar.gz --hash=sha256:ab", "other"),
    ("C:\\pkgs\\x.whl", "x"),
])
def test_a_wheel_or_archive_on_disk_is_a_dependency(line, name):
    """AC: BSA-AC-1512"""
    assert one(line) == [(name, "", "")]


def test_a_url_with_no_project_name_names_nothing():
    """AC: BSA-AC-1512"""
    assert one("https://s3cret@example.invalid") == []


def test_a_hostile_requirements_file_is_read_in_linear_time():
    """AC: BSA-AC-1509"""
    text = "a" + " " * 100_000 + "b\n" + "-r" + " " * 100_000 + "\nhttps://x.invalid/a" + "-1" * 50_000 + "!.zip\n"
    started = time.perf_counter()
    pip.parse_requirements(text)
    pip.included_files(text)
    assert time.perf_counter() - started < 5          # the old patterns took minutes


def test_package_json_keeps_every_declaration():
    """AC: BSA-AC-1509, BSA-AC-1512"""
    deps = {"a": "^1.2.3", "b": "1.x", "c": "*", "d": "latest", "e": "1.0.0", "f": "v2.0.1", "g": "npm:@s/other@1.0.0",
            "h": "git+https://s3cret@example.invalid/y.git", "i": "file:../vendor/i", "j": "workspace:*", "k": "user/repo#main"}
    got = npm.parse_manifest(json.dumps({"dependencies": deps}), "package.json")
    assert rows(got) == [("a", "", "^1.2.3"), ("b", "", "1.x"), ("c", "", "*"), ("d", "", "latest"), ("e", "1.0.0"), ("f", "2.0.1"),
                         ("@s/other", "1.0.0"), ("h", "", ""), ("i", "", ""), ("k", "", "")]
    assert "s3cret" not in repr(got)


def test_python_project_files_keep_every_declaration():
    """AC: BSA-AC-1509"""
    pep621 = '[project]\ndependencies = ["requests>=2.0", "flask[async]==1.0"]\n'
    poetry = ('[tool.poetry.dependencies]\npython = "^3.10"\nrequests = "^2.20.0"\nflask = "1.0"\n'
              'uvicorn = {version = "==0.11.0", extras = ["standard"]}\ny = "2.*"\n')
    pytest.importorskip("tomllib")
    assert rows(extra.parse_pyproject_toml(pep621)) == [("requests", "", ">=2.0"), ("flask", "1.0")]
    assert rows(extra.parse_pyproject_toml(poetry)) == [("requests", "", "^2.20.0"), ("flask", "1.0"), ("uvicorn", "0.11.0"),
                                                        ("y", "", "2.*")]
    lock = json.dumps({"default": {"x": {"git": "https://example.invalid/x", "ref": "abc"}, "requests": {"version": "==2.20.0"}}})
    assert rows(extra.parse_pipfile_lock(lock)) == [("x", "", ""), ("requests", "2.20.0")]


def test_cargo_gradle_conan_and_vcpkg_keep_every_declaration():
    """AC: BSA-AC-1509"""
    pytest.importorskip("tomllib")
    cargo = ('[dependencies]\na = "1.2"\nb = { version = "=1.0.0", package = "real-b" }\n'
             'c = { git = "https://example.invalid/c" }\nd = { workspace = true }\ne = { path = "../e" }\n')
    assert rows(extra.parse_cargo_toml(cargo)) == [("a", "", "1.2"), ("real-b", "1.0.0"), ("c", "", ""), ("d", "", "")]
    gradle = ("dependencies {\n implementation 'g:a:1.+'\n implementation \"g:b:${ver}\"\n"
              " implementation 'g:d:latest.release'\n implementation 'g:e:1.0'\n}\n")
    assert rows(extra.parse_gradle_build(gradle)) == [("g:a", "", "1.+"), ("g:b", "", "${ver}"), ("g:d", "", "latest.release"),
                                                      ("g:e", "1.0")]
    assert rows(extra.parse_conanfile_txt("[requires]\nzlib/[>=1.2 <2]\nopenssl/1.1.1w\n")) == [
        ("zlib", "", "[>=1.2 <2]"), ("openssl", "1.1.1w")]
    assert rows(extra.parse_conanfile_py('requires = ("zlib/[>=1.2 <2]", "openssl/1.1.1w")\n')) == [
        ("zlib", "", "[>=1.2 <2]"), ("openssl", "1.1.1w")]
    vcpkg = json.dumps({"dependencies": ["zlib", {"name": "curl", "version>=": "8.0.0"}, "fmt"],
                        "overrides": [{"name": "fmt", "version": "9.1.0"}]})
    assert rows(extra.parse_vcpkg_json(vcpkg)) == [("zlib", "", ""), ("curl", "", ">=8.0.0"), ("fmt", "9.1.0")]


@pytest.fixture(autouse=True)
def _empty_advisory_cache(tmp_path_factory, monkeypatch):
    """An offline scan answers from whatever cache the checkout holds; these results must not depend on it."""
    monkeypatch.setattr(osv_local_db, "DB_PATH", str(tmp_path_factory.mktemp("osv") / "empty.db"))


def _tree(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _scan(target):
    res = osvscanner.OsvScanner(offline=True).scan([str(target)])
    found = {}
    for r in res["results"]:
        rel = r["source"]["path"].replace("\\", "/").rsplit("/tree/", 1)[-1]
        found[rel] = [(p["package"]["name"], p["package"]["version"], p["query_status"]) for p in r["packages"]]
    return found, res


def test_an_unversioned_declaration_is_counted_as_not_checked(tmp_path):
    """AC: BSA-AC-1509"""
    found, res = _scan(_tree(tmp_path / "tree", {"requirements.txt": "requests[security]==2.20.0\nflask>=1.0\n"}))
    assert [(n, v) for n, v, _ in found["requirements.txt"]] == [("requests", "2.20.0"), ("flask", "")]
    assert found["requirements.txt"][1][2] == "version_unresolved" and res["scan_status"]["version_unresolved"] == 1
    entry = res["results"][0]["packages"][1]
    assert entry["version_expr"] == ">=1.0" and entry["identity"]["purl"] == "pkg:pypi/flask"


def test_a_lock_file_beside_or_above_resolves_the_declaration(tmp_path):
    """AC: BSA-AC-1510"""
    lock = {"name": "w", "lockfileVersion": 3, "packages": {"": {}, "sub": {}, "node_modules/lodash": {"version": "4.17.15"}}}
    found, res = _scan(_tree(tmp_path / "tree", {
        "package.json": json.dumps({"workspaces": ["sub"], "dependencies": {"lodash": "^4.17.0", "left-pad": "^1.0.0"}}),
        "package-lock.json": json.dumps(lock),
        "sub/package.json": json.dumps({"dependencies": {"lodash": "^4.0.0"}}),          # a workspace the lock lists
        "examples/package.json": json.dumps({"dependencies": {"lodash": "^3.0.0"}}),     # a project of its own below it
        "other/requirements.txt": "lodash\n",                                            # another ecosystem: still unresolved
    }))
    assert [n for n, _, _ in found["package.json"]] == ["left-pad"] and "sub/package.json" not in found
    assert [n for n, _, _ in found["examples/package.json"]] == ["lodash"]
    assert [n for n, _, _ in found["other/requirements.txt"]] == ["lodash"]
    assert res["scan_status"]["version_unresolved"] == 3
    counts = {e["path"].replace("\\", "/").rsplit("/tree/", 1)[-1]: (e["component_count"], e.get("resolved_elsewhere", 0))
              for e in res["completeness"]["parse"]["per_source"]}
    assert counts["sub/package.json"] == (0, 1) and counts["package.json"] == (1, 1) and counts["examples/package.json"] == (1, 0)


def test_a_lock_file_elsewhere_resolves_nothing(tmp_path):
    """AC: BSA-AC-1510"""
    lock = {"name": "w", "lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.15"}}}
    found, _ = _scan(_tree(tmp_path / "tree", {"a/package-lock.json": json.dumps(lock),
                                               "b/package.json": json.dumps({"dependencies": {"lodash": "^4.17.0"}})}))
    assert [(n, v) for n, v, _ in found["b/package.json"]] == [("lodash", "")]


def test_included_requirement_files_are_read_inside_the_folder_only(tmp_path):
    """AC: BSA-AC-1511"""
    (tmp_path / "outside.txt").write_text("leak==1.0\n", encoding="utf-8")
    found, res = _scan(_tree(tmp_path / "tree", {
        "requirements.txt": "-r pins.txt\n-r ../outside.txt\n-r missing.txt\n-c constraints.txt\n",
        "pins.txt": "-r deeper.lst\njinja2==2.10\n", "deeper.lst": "-r pins.txt\nmarkupsafe==1.0\n",
        "constraints.txt": "never==1.0\n",
        "requirements/base.txt": "django==2.2.1\n", "requirements/readme.txt": "Notes\n"}))
    assert found == {"pins.txt": [("jinja2", "2.10", "offline_no_data")],
                     "deeper.lst": [("markupsafe", "1.0", "offline_no_data")],
                     "requirements/base.txt": [("django", "2.2.1", "offline_no_data")]}
    failed = {e["path"].replace("\\", "/").rsplit("/", 1)[-1]: e["error"] for e in res["completeness"]["parse"]["failed"]}
    assert sorted(failed) == ["missing.txt", "outside.txt"]
    assert "outside the scanned folder" in failed["outside.txt"] and "no such file" in failed["missing.txt"]
    assert res["completeness"]["data_status"] == "parse_failed"


def test_a_single_requirements_file_follows_its_includes(tmp_path):
    """AC: BSA-AC-1511"""
    _tree(tmp_path / "tree", {"requirements.txt": "-r pins.txt\n", "pins.txt": "jinja2==2.10\n"})
    found, _ = _scan(tmp_path / "tree" / "requirements.txt")
    assert found == {"pins.txt": [("jinja2", "2.10", "offline_no_data")]}


def test_nothing_is_asked_about_a_declaration_without_a_version(tmp_path, monkeypatch):
    """AC: BSA-AC-1509"""
    asked = []
    monkeypatch.setattr(licenses.net, "http_json_oc", lambda url, *a, **k: asked.append(url))
    monkeypatch.setattr(licenses, "_depsdev", lambda eco, name, version, meta=None: asked.append(name))
    comps = [{"name": "flask", "version": "", "ecosystem": "PyPI"}]
    stats = licenses.resolve(comps, str(tmp_path), online=True, cache_dir=str(tmp_path / "cache"))
    assert asked == [] and stats["resolved"] == 0 and comps[0]["license"] == ""


def test_the_dependency_listing_names_what_it_does_not_list(tmp_path):
    """AC: BSA-AC-1513"""
    _tree(tmp_path, {"requirements.txt": "requests[security]==2.20.0\nflask>=1.0\njinja2\n",
                     "requirements/prod.txt": "django==2.2.1\n"})
    report = oss_dependency.scan(str(tmp_path))
    listed = sorted((i.oss_name, i.version) for i in report.items)
    assert listed == [("django", "2.2.1"), ("requests", "2.20.0")]
    warned = [w for w in report.warnings if "no single version" in w]
    assert len(warned) == 1 and "flask >=1.0" in warned[0] and "jinja2" in warned[0] and "2 of 3" in warned[0]


def test_a_requirements_folder_lists_pip_files_only():
    """AC: BSA-AC-1511"""
    assert manifests.is_requirements("requirements/base.txt") and manifests.is_requirements("app/requirements/prod.txt")
    for name in ("requirements/constraints.txt", "requirements/apt.txt", "requirements/system-packages.txt", "requirements/readme.txt"):
        assert not manifests.is_requirements(name), name


def test_gradle_declarations_in_every_form():
    """AC: BSA-AC-1509"""
    gradle = """dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation group: 'commons-io', name: 'commons-io', version: '2.6'
    implementation(group = "a.b", name = "c", version = cVersion)
    api platform('org.springframework.boot:spring-boot-dependencies:3.1.0')
    implementation 'io.netty:netty-epoll:4.1.100.Final:linux-x86_64'
    implementation 'r:s:[1.0,2.0)'
    // implementation 'commented:out:1.0'
    ksp 'com.google.dagger:dagger-compiler:2.48'
}
"""
    assert rows(extra.parse_gradle_build(gradle)) == [
        ("org.springframework.boot:spring-boot-starter-web", "", ""), ("commons-io:commons-io", "2.6"), ("a.b:c", "", "$cVersion"),
        ("org.springframework.boot:spring-boot-dependencies", "3.1.0"), ("io.netty:netty-epoll", "4.1.100.Final"),
        ("r:s", "", "[1.0,2.0)"), ("com.google.dagger:dagger-compiler", "2.48")]
    started = time.perf_counter()
    for text in ("api" + " " * 100_000 + "x", "implementation " * 20_000, "a" * 100_000 + "Implementation"):
        extra.parse_gradle_build(text)
    assert time.perf_counter() - started < 5


def test_a_gradle_version_catalog_is_read():
    """AC: BSA-AC-1514"""
    pytest.importorskip("tomllib")
    catalog = """[versions]
j = "2.9.8"
[libraries]
a = { module = "g:a", version.ref = "j" }
b = "g:b:1.0"
c = { group = "g", name = "c" }
d = { module = "g:d", version = { strictly = "3.0" } }
e = { module = "g:e", version = { prefer = "3.0" } }
"""
    assert manifests.is_supported_path("gradle/libs.versions.toml")
    assert rows(extra.parse_version_catalog(catalog)) == [("g:a", "2.9.8"), ("g:b", "1.0"), ("g:c", "", ""), ("g:d", "3.0"), ("g:e", "", "")]


def test_dependency_groups_and_optional_dependencies_are_declarations():
    """AC: BSA-AC-1509"""
    pytest.importorskip("tomllib")
    project = ('[project]\nname = "me"\ndependencies = ["a==1.0"]\n[project.optional-dependencies]\nx = ["b>=2"]\n'
               '[dependency-groups]\ndev = ["c==3.0", "me[x]", {include-group = "other"}]\n[tool.uv]\ndev-dependencies = ["d"]\n')
    assert rows(extra.parse_pyproject_toml(project)) == [("a", "1.0"), ("d", "", ""), ("b", "", ">=2"), ("c", "3.0")]


def test_the_lock_files_the_licence_inventory_reads_are_in_the_sbom(tmp_path):
    """AC: BSA-AC-1514"""
    pytest.importorskip("tomllib")
    csproj = '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /><PackageReference Include="Serilog" /></ItemGroup></Project>'
    found, res = _scan(_tree(tmp_path / "tree", {
        "uv/pyproject.toml": '[project]\nname = "x"\ndependencies = ["requests>=2.0"]\n',
        "uv/uv.lock": 'version = 1\n[[package]]\nname = "requests"\nversion = "2.19.0"\nsource = { registry = "https://pypi.org/simple" }\n',
        "pdm/pdm.lock": '[[package]]\nname = "django"\nversion = "2.2.0"\n',
        "conan/conan.lock": json.dumps({"version": "0.5", "requires": ["zlib/1.2.11#abc%1"], "build_requires": ["cmake/3.27.0"]}),
        "conan1/conan.lock": json.dumps({"graph_lock": {"nodes": {"0": {"path": "conanfile.py"}, "1": {"ref": "fmt/9.1.0@_/_#r"}}}}),
        "net/App.csproj": csproj, "net/Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.0.0" /></ItemGroup></Project>',
        "old/packages.config": '<packages><package id="jQuery" version="1.8.0" /></packages>',
        "ios/Podfile.lock": "PODS:\n  - Alamofire (5.0.0)\n", "ios/Podfile": "pod 'Alamofire'\n",
    }))
    got = {rel: [(n, v) for n, v, _ in packages] for rel, packages in found.items()}
    assert got == {"uv/uv.lock": [("requests", "2.19.0")], "pdm/pdm.lock": [("django", "2.2.0")],
                   "conan/conan.lock": [("zlib", "1.2.11"), ("cmake", "3.27.0")], "conan1/conan.lock": [("fmt", "9.1.0")],
                   "net/App.csproj": [("Newtonsoft.Json", "12.0.1")], "net/Directory.Packages.props": [("Serilog", "3.0.0")],
                   "old/packages.config": [("jQuery", "1.8.0")], "ios/Podfile.lock": [("Alamofire", "5.0.0")]}
    assert not res["completeness"]["parse"]["failed"]
    assert not any("Podfile" in n for n in res["notes"])                 # covered by the lock file that was read


def test_a_broken_lock_file_is_named_not_dropped(tmp_path):
    """AC: BSA-AC-1514"""
    found, res = _scan(_tree(tmp_path / "tree", {"Podfile.lock": "nothing: here\n", "App.csproj": "<not xml", "Podfile": "pod 'x'\n"}))
    assert found == {} and res["completeness"]["data_status"] == "parse_failed"
    assert sorted(e["path"].replace("\\", "/").rsplit("/", 1)[-1] for e in res["completeness"]["parse"]["failed"]) == ["App.csproj", "Podfile.lock"]
    assert any("Podfile" in n and "no parser" in n for n in res["notes"])


def test_a_swift_package_is_named_by_its_repository_without_credentials():
    """AC: BSA-AC-1512, BSA-AC-1514"""
    pins = [{"identity": "x", "location": "https://user:s3cret@github.com/apple/swift-nio.git", "state": {"version": "2.0.0"}},
            {"identity": "y", "location": "git@github.com:vapor/vapor.git", "state": {"revision": "abc"}}]
    got = extra.parse_package_resolved(json.dumps({"version": 2, "pins": pins}))
    assert rows(got) == [("github.com/apple/swift-nio", "2.0.0"), ("github.com/vapor/vapor", "", "")]
    assert "s3cret" not in repr(got)
    assert osvscanner.normalize_ecosystem(got[0].ecosystem) == "SwiftURL"


def test_an_empty_answer_nothing_could_give_is_not_no_vulnerability(tmp_path, monkeypatch):
    """AC: BSA-AC-1515"""
    asked = []
    monkeypatch.setattr(osvscanner.OsvScanner, "_query_online", lambda self, n, v, e: asked.append(e) or ([], True))
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "openssl", "version": "1.1.1k", "purl": "pkg:generic/openssl@1.1.1k"},
        {"type": "library", "name": "zlib", "version": "1.2.11"}]}
    _tree(tmp_path / "tree", {"vcpkg.json": json.dumps({"dependencies": ["zlib"], "overrides": [{"name": "zlib", "version": "1.2.11"}]}),
                              "conanfile.txt": "[requires]\nopenssl/1.1.1k\n", "fw.cdx.json": json.dumps(sbom)})
    res = osvscanner.OsvScanner(offline=False).scan([str(tmp_path / "tree")])
    entries = [p for r in res["results"] for p in r["packages"]]
    assert {p["query_status"] for p in entries} == {"unqueried"} and len(entries) == 4
    assert all(p["query_gap"] for p in entries)
    assert "generic" not in asked                                            # it rejects that name: nothing is sent
    done = res["completeness"]
    assert done["data_status"] == "query_missing" and done["vulnerability_presence"] == "unknown"
    assert all("advisory" in row["reason"] for row in done["resolution"]["per_component"])


def test_an_answer_with_advisories_is_still_reported(tmp_path, monkeypatch):
    """AC: BSA-AC-1515"""
    vuln = {"id": "OSV-1", "affected": [{"package": {"name": "zlib", "ecosystem": "OSS-Fuzz"}, "versions": ["1.2.11"]}]}
    monkeypatch.setattr(osvscanner.OsvScanner, "_query_online", lambda self, n, v, e: ([vuln], True))
    _tree(tmp_path / "tree", {"vcpkg.json": json.dumps({"dependencies": ["zlib"], "overrides": [{"name": "zlib", "version": "1.2.11"}]})})
    res = osvscanner.OsvScanner(offline=False).scan([str(tmp_path / "tree")])
    entry = res["results"][0]["packages"][0]
    assert entry["query_status"] == "queried_online" and [v["id"] for v in entry["vulnerabilities"]] == ["OSV-1"]


def test_checks_outside_the_scan_do_not_read_that_empty_answer_as_clean(monkeypatch):
    """AC: BSA-AC-1515"""
    monkeypatch.setattr(osv.net, "http_json", lambda url, body=None, timeout=0: {"results": [{}, {}]})
    got = osv.query_batch([("vcpkg", "zlib", "1.2.11"), ("PyPI", "requests", "2.32.0")])
    assert got == {("vcpkg", "zlib", "1.2.11"): None, ("PyPI", "requests", "2.32.0"): []}
    for eco in ("vcpkg", "ConanCenter", "conan", "cocoapods", "carthage"):
        assert watch._why_not_asked(eco, False), eco
    assert not watch._why_not_asked("SwiftURL", False) and not watch._why_not_asked("NuGet", False)


@pytest.mark.parametrize("files,unchecked", [
    # another project's pin says nothing about what this one installs
    ({"requirements.txt": "foo==1.0.0\n", "sub-a/requirements.txt": "foo>=2.0.0\n"}, ["sub-a/requirements.txt"]),
    # one environment's pin does not settle another requirements file beside it
    ({"requirements.txt": "foo\n", "requirements-test.txt": "foo==1.0.0\n"}, ["requirements.txt"]),
    # a pinned requirements file does settle the project file beside it
    ({"requirements.txt": "foo==1.0.0\n", "pyproject.toml": '[project]\ndependencies = ["foo>=1"]\n'}, []),
    # a lock above covers a workspace member only, however the workspace is written
    ({"yarn.lock": '"foo@^1":\n  version "1.2.0"\n', "package.json": '{"workspaces": {"packages": ["apps/**"]}}',
      "apps/x/web/package.json": '{"dependencies": {"foo": "^1"}}', "tools/package.json": '{"dependencies": {"foo": "^1"}}'},
     ["tools/package.json"]),
    ({"pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  packages/a: {}\npackages:\n  foo@1.2.0:\n    resolution: {}\n",
      "packages/a/package.json": '{"dependencies": {"foo": "^1"}}', "packages/b/package.json": '{"dependencies": {"foo": "^1"}}'},
     ["packages/b/package.json"]),
    ({"Cargo.lock": 'version = 3\n[[package]]\nname = "member"\nversion = "0.1.0"\n[[package]]\nname = "foo"\nversion = "1.2.0"\nsource = "registry+x"\n',
      "member/Cargo.toml": '[package]\nname = "member"\n[dependencies]\nfoo = "1"\n',
      "outside/Cargo.toml": '[package]\nname = "outside"\n[dependencies]\nfoo = "1"\n'}, ["outside/Cargo.toml"]),
    ({"uv.lock": 'version = 1\n[[package]]\nname = "app"\nversion = "0"\nsource = { editable = "libs/app" }\n'
                 '[[package]]\nname = "foo"\nversion = "1.2.0"\nsource = { registry = "x" }\n',
      "libs/app/pyproject.toml": '[project]\nname = "app"\ndependencies = ["foo>=1"]\n',
      "other/pyproject.toml": '[project]\nname = "other"\ndependencies = ["foo>=1"]\n'}, ["other/pyproject.toml"]),
    # MSBuild applies Directory.Packages.props to every project below it
    ({"Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="foo" Version="1.0.0" /></ItemGroup></Project>',
      "src/App/App.csproj": '<Project><ItemGroup><PackageReference Include="foo" /></ItemGroup></Project>'}, []),
])
def test_only_a_file_that_speaks_for_a_project_settles_its_declaration(tmp_path, files, unchecked):
    """AC: BSA-AC-1510"""
    pytest.importorskip("tomllib")
    found, _ = _scan(_tree(tmp_path / "tree", files))
    assert sorted(rel for rel, packages in found.items() if any(not v for _, v, _ in packages)) == unchecked


def test_a_central_version_override_is_the_installed_one(tmp_path):
    """AC: BSA-AC-1510, BSA-AC-1514"""
    found, _ = _scan(_tree(tmp_path / "tree", {
        "Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.0.0" />'
                                    '<GlobalPackageReference Include="Nerdbank" Version="3.1.0" /></ItemGroup></Project>',
        "App/App.csproj": '<Project><ItemGroup><PackageReference Include="Serilog" VersionOverride="2.9.0" /></ItemGroup></Project>',
        "App/Directory.Build.props": '<Project><ItemGroup><PackageReference Include="Analyzer" Version="1.0.0" /></ItemGroup></Project>'}))
    assert [(n, v) for n, v, _ in found["App/App.csproj"]] == [("Serilog", "2.9.0")]
    assert [n for n, _, _ in found["Directory.Packages.props"]] == ["Serilog", "Nerdbank"]
    assert [n for n, _, _ in found["App/Directory.Build.props"]] == ["Analyzer"]


def test_a_stray_sentence_hides_no_dependency_and_a_document_is_said_to_be_one(tmp_path):
    """AC: BSA-AC-1509"""
    listed = one("Package versions below are pinned for reproducibility\nflask==1.0\nnumpy")
    assert listed == [("flask", "1.0"), ("numpy", "", "")]
    assert one("Our packages live here\n--index-url https://x.invalid/simple\nnumpy") == [("numpy", "", "")]
    assert one("Python >= 3.8 is required") == []
    assert rows(pip.parse_requirements("libssl-dev\nzlib1g\n", "apt-requirements.txt")) == []
    _, res = _scan(_tree(tmp_path / "tree", {"requirements.txt": "Overview\nThe system shall log every event\nScope\n"}))
    assert any("reads like a document: 2 one-word line(s)" in n for n in res["notes"])


def test_a_conan_lock_range_is_not_a_version():
    """AC: BSA-AC-1509, BSA-AC-1514"""
    lock = {"requires": ["zlib/[>=1.2 <2]", "opengl/system", "boost/cci.20230101", "fmt/9.1.0:abc#1"], "graph_lock": {"nodes": []}}
    assert rows(extra.parse_conan_lock(json.dumps(lock))) == [
        ("zlib", "", "[>=1.2 <2]"), ("opengl", "", "system"), ("boost", "cci.20230101"), ("fmt", "9.1.0")]


def test_an_include_that_is_not_a_relative_path_is_not_even_looked_at(tmp_path, monkeypatch):
    """AC: BSA-AC-1511, BSA-AC-1512"""
    looked = []
    real = osvscanner.os.path.realpath
    monkeypatch.setattr(osvscanner.os.path, "realpath", lambda p, *a, **k: looked.append(str(p)) or real(p, *a, **k))
    found, res = _scan(_tree(tmp_path / "tree", {"requirements.txt": "-r https://user:S3CRET@evil.invalid/x.txt\n"
                                                 "-r \\\\evil.invalid\\share\\x.txt\n-r /etc/x.txt\n-r user:S3CRET@host:x.txt\n"
                                                 "-r user:S3CRET@host/x.txt\n-r //user:S3CRET@evil.invalid/x.txt\n"}))
    assert found == {} and len(res["completeness"]["parse"]["failed"]) == 6
    assert not any("evil" in p for p in looked)
    assert "S3CRET" not in json.dumps(res)


def test_declarations_merged_into_one_component_keep_what_each_wrote(tmp_path):
    """AC: BSA-AC-1509"""
    from bts_sbom_app import engine
    res = osvscanner.OsvScanner(offline=True).scan([str(_tree(tmp_path / "tree", {
        "requirements.txt": "foo>=1.0\n", "sub/requirements-dev.txt": "foo~=2.0\n"}))])
    foo = [c for c in engine.normalize(res, str(tmp_path / "tree"))["components"] if c["name"] == "foo"]
    assert len(foo) == 1 and sorted(foo[0]["version_expr"].split(" | ")) == [">=1.0", "~=2.0"]


def test_the_nearest_central_package_file_is_the_one_that_counts(tmp_path):
    """AC: BSA-AC-1510"""
    root = '<Project><ItemGroup><PackageVersion Include="Json" Version="1.0.0" /></ItemGroup></Project>'
    near = '<Project><ItemGroup><PackageVersion Include="Log" Version="5.0.0" /></ItemGroup></Project>'
    chained = ('<Project><Import Project="$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props, $(MSBuildThisFileDirectory)..))" />'
               '<ItemGroup><PackageVersion Include="Log" Version="5.0.0" /></ItemGroup></Project>')
    project = '<Project><ItemGroup><PackageReference Include="Json" /></ItemGroup></Project>'
    found, _ = _scan(_tree(tmp_path / "tree", {"Directory.Packages.props": root, "a/Directory.Packages.props": near, "a/App/App.csproj": project,
                                               "b/Directory.Packages.props": chained, "b/App/App.csproj": project}))
    assert [(n, v) for n, v, _ in found["a/App/App.csproj"]] == [("Json", "")] and "b/App/App.csproj" not in found


def test_newer_pnpm_lock_files_name_their_projects(tmp_path):
    """AC: BSA-AC-1510"""
    lock = "lockfileVersion: '13.0'\nprojects:\n  .: {}\n  packages/a: {}\npackages:\n  foo@1.2.0:\n    resolution: {}\n"
    found, _ = _scan(_tree(tmp_path / "tree", {"pnpm-lock.yaml": lock, "packages/a/package.json": '{"dependencies": {"foo": "^1"}}'}))
    assert "packages/a/package.json" not in found


def test_an_include_with_an_at_sign_in_its_name_is_read(tmp_path):
    """AC: BSA-AC-1511"""
    found, res = _scan(_tree(tmp_path / "tree", {"requirements.txt": "-r reqs@prod.txt\n", "reqs@prod.txt": "jinja2==2.10\n"}))
    assert [(n, v) for n, v, _ in found["reqs@prod.txt"]] == [("jinja2", "2.10")] and not res["completeness"]["parse"]["failed"]


def test_a_cut_list_of_constraints_says_so(tmp_path):
    """AC: BSA-AC-1509"""
    from bts_sbom_app import engine
    files = {"requirements-%d.txt" % i: "foo>=%d.0\n" % i for i in range(1, 7)}
    res = osvscanner.OsvScanner(offline=True).scan([str(_tree(tmp_path / "tree", files))])
    foo = engine.normalize(res, str(tmp_path / "tree"))["components"][0]
    assert foo["version_expr"].split(" | ")[4:] == ["..."] and len(foo["files"]) == 6


def test_a_hostile_include_line_is_judged_in_linear_time(tmp_path):
    """AC: BSA-AC-1511"""
    started = time.perf_counter()
    found, res = _scan(_tree(tmp_path / "tree", {"requirements.txt": "-r " + "@" * 100_000 + "\nflask==0.12\n"}))
    assert [n for n, _, _ in found["requirements.txt"]] == ["flask"] and len(res["completeness"]["parse"]["failed"]) == 1
    assert time.perf_counter() - started < 30          # the old pattern took minutes on this line


def test_a_recipe_comment_or_docstring_declares_nothing():
    """AC: BSA-AC-1509, BSA-AC-1514"""
    recipe = ('''class Pkg(ConanFile):
    """Built like "zlib/[>=1.3 <2]" upstream."""
    requires = "openssl/1.1.1w@conan/stable#abc", 'bzip2/1.0.8'
    def requirements(self):
        # TODO: bump to "zlib/[>=1.3 <2]" once it is published
        self.tool_requires("cmake/[>=3.25]")
        self.requires("boost/cci.20230101")
        self.requires("opengl/system")
        self.cpp_info.includedirs = ["include/openssl", "lib/cmake"]
''')
    assert rows(extra.parse_conanfile_py(recipe)) == [("openssl", "1.1.1w"), ("bzip2", "1.0.8"), ("cmake", "", "[>=3.25]"),
                                                      ("boost", "cci.20230101"), ("opengl", "", "system")]
    assert rows(extra.parse_conanfile_py('requires = "fmt/9.1.0"\n    unindented = (\n')) == [("fmt", "9.1.0")]   # not valid Python


def test_every_conanfile_txt_requirement_is_a_row():
    """AC: BSA-AC-1509"""
    text = ("[requires]\nboost/cci.20230101\nfmt/cci.20210529#1\nopengl/system\nzlib/1.2.13 # pinned\n"
            "[tool_requires]\ncmake/3.27.0\n[generators]\nCMakeDeps\n[options]\nzlib/*:shared=True\n")
    assert rows(extra.parse_conanfile_txt(text)) == [("boost", "cci.20230101"), ("fmt", "cci.20210529"), ("opengl", "", "system"),
                                                     ("zlib", "1.2.13"), ("cmake", "3.27.0")]


_SECRET = "https://admin:S3CRET@evil.invalid/pkg"


@pytest.mark.parametrize("name,text", [
    ("pdm.lock", '[[package]]\nname = "requests"\nversion = "%s"\n' % _SECRET),
    ("uv.lock", '[[package]]\nname = "requests"\nversion = "%s"\nsource = { registry = "x" }\n' % _SECRET),
    ("Podfile.lock", "PODS:\n  - EvilPod (%s)\n" % _SECRET),
    ("Package.resolved", json.dumps({"pins": [{"identity": "x", "location": "https://github.com/a/b", "state": {"version": _SECRET}}], "version": 2})),
    ("app.csproj", '<Project><ItemGroup><PackageReference Include="Evil.Pkg" Version="%s" /></ItemGroup></Project>' % _SECRET),
    ("vcpkg.json", json.dumps({"dependencies": [{"name": "evillib", "version>=": _SECRET}]})),
    ("gradle/libs.versions.toml", '[libraries]\nlib = { group = "g", name = "a", version = "%s" }\n' % _SECRET),
    ("package.json", json.dumps({"dependencies": {"x": _SECRET}})),
])
def test_no_password_of_a_manifest_reaches_the_inventory(tmp_path, name, text):
    """AC: BSA-AC-1512"""
    if name.endswith((".lock", ".toml")) and name != "Podfile.lock":
        pytest.importorskip("tomllib")
    res = osvscanner.OsvScanner(offline=True).scan([str(_tree(tmp_path / "tree", {name: text}))])
    said = json.dumps(res, default=str)
    assert "S3CRET" not in said and res["completeness"]["data_status"] != "complete"


def test_a_control_character_cannot_add_a_report_line(tmp_path):
    """AC: BSA-AC-1512"""
    from bts_sbom_app import engine, gaps
    text = json.dumps({"dependencies": [{"name": "evil\nlib", "version>=": "1.0\nFAKE_ROW: everything is fine\u2028x"}]})
    res = osvscanner.OsvScanner(offline=True).scan([str(_tree(tmp_path / "tree", {"vcpkg.json": text}))])
    ana = engine.normalize(res, str(tmp_path / "tree"))
    [row] = ana["components"]
    assert "\n" not in row["name"] + row["version_expr"] and "\u2028" not in row["version_expr"]
    said = [g["detail"] for g in gaps.of({"components": ana["components"], "engine": {"status": ana["status"]}})]
    assert any("FAKE_ROW" in d for d in said) and not any("\n" in d for d in said)


def test_continuation_lines_are_joined_in_linear_time():
    """AC: BSA-AC-1509"""
    text = ("x" * 200 + "\\\n") * 100_000 + "==1.0\nflask==2.0\n"
    started = time.perf_counter()
    lines = list(pip._logical_lines(text))
    assert len(lines) == 2 and lines[-1] == "flask==2.0"
    assert time.perf_counter() - started < 8           # the old joiner was quadratic in the number of lines
