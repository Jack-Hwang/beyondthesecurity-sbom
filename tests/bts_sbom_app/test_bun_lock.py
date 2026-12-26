"""Bun's text lockfile: comments and trailing commas, workspaces, aliases, nested versions, git and local sources.
The shapes follow real bun.lock files (lockfileVersion 1).  AC: BSA-AC-1476."""
from __future__ import annotations

import base64

import pytest

from bts_sbom._internal import bunlock, lockfile_facts, manifests
from bts_sbom._internal.oss_manifests_extra import parse_bun_lock
from bts_sbom_app import patch, pipeline


def _sri(byte: int) -> str:
    return "sha512-" + base64.b64encode(bytes([byte]) * 64).decode()


BUN = '''{
  "lockfileVersion": 1,
  // a line comment, and a block comment below
  /* bun writes JSON with comments and trailing commas */
  "workspaces": {
    "": {
      "name": "shop",
      "dependencies": { "express": "^4.18.2", "local-ui": "workspace:*", "sw": "npm:string-width@^4", },
      "devDependencies": { "@types/node": "^20", },
    },
    "packages/local-ui": { "name": "local-ui", "dependencies": { "debug": "^4" }, },
  },
  "packages": {
    "express": ["express@4.18.2", "", { "dependencies": { "debug": "2.6.9" } }, "%s"],
    "express/debug": ["debug@2.6.9", "", {}, "%s"],
    "debug": ["debug@4.3.4", "", {}, "%s"],
    "@types/node": ["@types/node@20.11.0", "", {}, "%s"],
    "sw": ["string-width@4.2.3", "", {}, "%s"],
    "tool": ["tool@github:acme/tool#1f2e3d4", { }, "acme-tool-1f2e3d4"],
    "local-ui": ["local-ui@workspace:packages/local-ui"],
  },
}
''' % (_sri(1), _sri(2), _sri(3), _sri(4), _sri(5))


def test_every_registry_package_is_listed_with_its_relationship_and_hash(tmp_path):
    """AC: BSA-AC-1476"""
    path = tmp_path / "bun.lock"
    path.write_text(BUN, encoding="utf-8")
    got = {(p.name, p.version): p.relationship for p in manifests.parse_file(str(path))}
    assert got == {("express", "4.18.2"): "direct", ("debug", "2.6.9"): "transitive", ("debug", "4.3.4"): "direct",
                   ("@types/node", "20.11.0"): "direct", ("string-width", "4.2.3"): "direct",   # the alias names its package
                   ("tool", ""): "transitive"}                                                  # git source: no registry version
    facts = lockfile_facts.extract(str(path))
    hashed = {k for k, v in facts.components.items() if v["hashes"]}
    assert hashed == {("express", "4.18.2"), ("debug", "2.6.9"), ("debug", "4.3.4"), ("@types/node", "20.11.0"),
                      ("string-width", "4.2.3")}
    assert facts.components[("express", "4.18.2")]["hashes"] == [{"alg": "SHA-512", "content": "01" * 64}]
    assert facts.components[("express", "4.18.2")]["children"] == [("debug", "2.6.9")]     # the nested copy, not 4.3.4
    rows = {(r["name"], r["version"]): r for r in parse_bun_lock(BUN)}
    assert rows[("express", "4.18.2")]["depends_on"] == ["pkg:npm/debug@2.6.9"] and rows[("debug", "4.3.4")]["direct"] is True


def test_a_scan_lists_the_bun_project_and_a_broken_lockfile_is_a_parse_failure(tmp_path):
    """AC: BSA-AC-1476 - a bun project was a coverage gap only; a file that is not a bun lockfile must not read as a short one."""
    def run(name, text):
        src = tmp_path / name
        src.mkdir()
        (src / "package.json").write_text('{"name": "shop", "dependencies": {"express": "^4.18.2"}}', encoding="utf-8")
        (src / "bun.lock").write_text(text, encoding="utf-8")
        return pipeline.run_project(str(src), work_root=str(tmp_path / (name + "-work")), offline=True, online_license=False,
                                    use_llm=False, run_arch=False, run_proposals=False)

    rec = run("good", BUN)
    by_key = {(c["name"], c["version"]): c for c in rec["components"]}
    assert ("express", "4.18.2") in by_key and ("debug", "2.6.9") in by_key
    broken = run("broken", '{"lockfileVersion": 1, "packages": {"express": {"version": "4.18.2"}}}')
    assert broken["engine"]["data_status"] == "parse_failed", broken["engine"]
    with pytest.raises(ValueError):
        bunlock.read("{}")
    with pytest.raises(ValueError):
        bunlock.read('{"lockfileVersion": 1, "packages": {"x": ["x@1.0.0"]} /* never closed')


def test_the_patcher_edits_package_json_of_a_bun_project_with_an_override(tmp_path):
    """AC: BSA-AC-1476 - bun reads npm "overrides"; the transitive pin must not go to a yarn or pnpm key."""
    (tmp_path / "package.json").write_text('{"name": "shop", "dependencies": {"express": "^4.18.2"}}\n', encoding="utf-8")
    (tmp_path / "bun.lock").write_text(BUN, encoding="utf-8")
    assert patch._lock_flavor(str(tmp_path), "package.json") == "bun"
    text, n, note = patch.edit_package_json((tmp_path / "package.json").read_text(encoding="utf-8"), "debug", "4.3.4",
                                            lock_flavor="bun")
    assert n == 1 and '"overrides"' in text and "overrides" in note
    assert patch._targets_for({"files": ["bun.lock"]}, str(tmp_path)) == [("package.json", "package.json")]


@pytest.mark.parametrize("version", [0, 2, 3])
def test_every_lockfile_version_bun_writes_reads_the_same_way(version):
    """AC: BSA-AC-1476 - Bun 1.1.39 wrote 0 and 1.4 writes 2, or 3 with nested overrides: the entries did not change."""
    assert bunlock.read(BUN.replace('"lockfileVersion": 1', '"lockfileVersion": %d' % version)) == bunlock.read(BUN)


@pytest.mark.parametrize("version", ["4", "999", "-1", "true", "1.0", '"1"', "null"])
def test_a_lockfile_version_this_reader_has_not_seen_is_a_parse_failure(version):
    """AC: BSA-AC-1476 - an unseen layout must not be read as a shorter list that looks complete."""
    with pytest.raises(ValueError, match="lockfile version"):
        bunlock.read(BUN.replace('"lockfileVersion": 1', '"lockfileVersion": %s' % version))


def test_packages_without_a_workspaces_table_are_a_parse_failure():
    """AC: BSA-AC-1476 - without it every package read as transitive, the direct ones included."""
    for table in ("", '"workspaces": {},', '"workspaces": [],'):
        with pytest.raises(ValueError, match="workspaces"):
            bunlock.read('{"lockfileVersion": 1, %s "packages": {"x": ["x@1.0.0", "", {}, ""]}}' % table)
    assert bunlock.read('{"lockfileVersion": 1, "packages": {}}') == {"entries": {}, "roots": []}
