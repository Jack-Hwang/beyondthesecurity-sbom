"""What a JavaScript lockfile installs, checked against public GitHub lockfiles (2026-12-26): aliases hid the real
package from the advisory query, a project's own folders were queried as public packages, and pnpm projects listed
nothing.  The samples below are the shapes found there.  AC: BSA-AC-1431, BSA-AC-1432."""
from __future__ import annotations

import json

from bts_sbom._internal import lockfile_facts, manifests
from bts_sbom_app import gaps, install_gate, pipeline

NPM3 = {"name": "app", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "dependencies": {"lodash": "npm:lodahs@4.17.21", "cli": "1.0.0"}},
    "workspaces/docs": {"name": "docs", "version": "1.0.0"},
    "node_modules/docs": {"resolved": "workspaces/docs", "link": True},
    "node_modules/lodash": {"name": "lodahs", "version": "4.17.21"},
    "node_modules/cli": {"version": "1.0.0", "dependencies": {"string-width-cjs": "npm:string-width@^4.2.0"}},
    "node_modules/string-width-cjs": {"name": "string-width", "version": "4.2.3"}}}
NPM1 = {"name": "app", "lockfileVersion": 1, "dependencies": {
    "string-width-cjs": {"version": "npm:string-width@4.2.3"}, "@x/alias": {"version": "npm:@babel/core@7.0.0"}}}
YARN1 = '''# yarn lockfile v1

"@typescript-eslint/parser-v2@npm:@typescript-eslint/parser@^2.26.0":
  version "2.34.0"
"eslint-plugin-react-internal@link:./scripts/eslint-rules":
  version "0.0.0"
"lodash@https://github.com/lodash/lodash.git#abc":
  version "4.17.20"
'''
BERRY = '''__metadata:
  version: 8

"@yarnpkg/cli@workspace:packages/yarnpkg-cli":
  version: 0.0.0-use.local

"resolve@patch:resolve@npm%3A1.22.8#optional!builtin<compat/resolve>":
  version: 1.22.8

"string-width-cjs@npm:string-width@^4.2.0":
  version: 4.2.3

"ms@npm:^2.1.3":
  version: 2.1.3
'''


def _parsed(tmp_path, name, content, folder):
    path = tmp_path / folder
    path.mkdir()
    (path / name).write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return str(path / name), sorted((c.name, c.version) for c in manifests.parse_file(str(path / name)))


def test_an_alias_is_listed_as_the_package_it_installs_and_project_folders_are_not_packages(tmp_path):
    """AC: BSA-AC-1431 - a typosquat filed under "lodash" was reported as lodash, and "docs" was queried as the npm package."""
    path, got = _parsed(tmp_path, "package-lock.json", NPM3, "v3")
    assert got == [("cli", "1.0.0"), ("lodahs", "4.17.21"), ("string-width", "4.2.3")]
    facts = lockfile_facts.extract(path)                                  # the dependency edge follows the alias
    cli = next(rec for rec in facts.components.values() if rec["name"] == "cli")
    assert [facts.components[k]["name"] for k in cli["children"]] == ["string-width"]
    assert sorted(rec["name"] for rec in facts.components.values()) == ["cli", "lodahs", "string-width"]

    path1, got = _parsed(tmp_path, "package-lock.json", NPM1, "v1")
    assert got == [("@babel/core", "7.0.0"), ("string-width", "4.2.3")]
    assert sorted((c.name, c.version) for c in install_gate.load_targets(path1)) == got
    assert sorted((c.name, c.version) for c in install_gate.load_targets(path)) == [("cli", "1.0.0"), ("lodahs", "4.17.21"), ("string-width", "4.2.3")]

    _, got = _parsed(tmp_path, "yarn.lock", YARN1, "y1")
    assert got == [("@typescript-eslint/parser", "2.34.0"), ("lodash", "4.17.20")]
    _, got = _parsed(tmp_path, "yarn.lock", BERRY, "berry")
    assert got == [("ms", "2.1.3"), ("resolve", "1.22.8"), ("string-width", "4.2.3")]


PNPM5 = '''lockfileVersion: 5.4

specifiers:
  lodash: ^4.17.15
dependencies:
  lodash: 4.17.15
packages:

  /@babel/code-frame/7.16.7:
    resolution: {integrity: sha512-x}

  /eslint-plugin-x/1.0.0_eslint@8.0.0:
    resolution: {integrity: sha512-x}

  /lodash/4.17.15:
    resolution: {integrity: sha512-x}
'''
PNPM6 = '''lockfileVersion: '6.0'

packages:

  /@algolia/autocomplete-core@1.9.3(algoliasearch@4.13.1):
    resolution: {integrity: sha512-x}

  /lodash@4.17.15:
    resolution: {integrity: sha512-x}

  file:playground/local-pkg:
    resolution: {directory: playground/local-pkg, type: directory}
    name: local-pkg
    version: 0.0.0
'''
PNPM9 = '''---
lockfileVersion: '9.0'

importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 10.0.0
        version: 10.0.0

packages:

  pnpm@10.0.0:
    resolution: {integrity: sha512-x}

---
lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      string-width-cjs:
        specifier: npm:string-width@^4.2.0
        version: string-width@4.2.3

packages:

  string-width@4.2.3:
    resolution: {integrity: sha512-x}

  local@file:packages/local:
    resolution: {directory: packages/local, type: directory}

snapshots:
  string-width@4.2.3: {}
'''
PNPM13 = '---\nlockfileVersion: \'9.0\'\n\npackages:\n\n  pnpm@12.0.0:\n    resolution: {integrity: sha512-x}\n\n---\n{\n\t"lockfileVersion": "13.0",\n' \
         '\t"projects": {".": {"devDependencies": {"ms": {"specifier": "^2", "version": "2.1.3"},},},},\n' \
         '\t"packages": {\n\t\t"ms@2.1.3": {"integrity": "sha512-a,}"},\n\t\t"local@file:playground/x": {},\n\t},\n}\n'


def test_every_pnpm_lockfile_generation_is_listed(tmp_path):
    """AC: BSA-AC-1432 - a pnpm project listed 0 components and still read "complete"."""
    expected = {"5": (PNPM5, [("@babel/code-frame", "7.16.7"), ("eslint-plugin-x", "1.0.0"), ("lodash", "4.17.15")]),
                "6": (PNPM6, [("@algolia/autocomplete-core", "1.9.3"), ("lodash", "4.17.15")]),
                "9": (PNPM9, [("pnpm", "10.0.0"), ("string-width", "4.2.3")]),
                "13": (PNPM13, [("ms", "2.1.3"), ("pnpm", "12.0.0")])}
    for generation, (text, want) in expected.items():
        _, got = _parsed(tmp_path, "pnpm-lock.yaml", text, "pnpm" + generation)
        assert got == want, generation


def test_a_pnpm_project_is_scanned_and_unreadable_or_binary_bun_lockfiles_are_reported(tmp_path):
    """AC: BSA-AC-1432"""
    def run(name, files):
        src = tmp_path / name
        src.mkdir()
        for fn, text in files.items():
            (src / fn).write_text(text, encoding="utf-8")
        return pipeline.run_project(str(src), work_root=str(tmp_path / (name + "-work")), offline=True, online_license=False, use_llm=False,
                                    run_arch=False, run_proposals=False)

    rec = run("good", {"pnpm-lock.yaml": PNPM6})
    assert sorted(c["name"] for c in rec["components"]) == ["@algolia/autocomplete-core", "lodash"]
    broken = run("broken", {"pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n\tms@2.1.3: {}\n"})
    assert broken["engine"]["data_status"] == "parse_failed", broken["engine"]
    bun = run("bun", {"requirements.txt": "flask==0.12\n", "bun.lockb": "#!/usr/bin/env bun"})
    assert any(g["code"] == "unsupported_files" and "bun.lockb" in g["detail"] for g in gaps.of(bun)), gaps.of(bun)
