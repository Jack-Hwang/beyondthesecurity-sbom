"""Gradle version catalog consistency (round 58 - the validation direction over the inventory
direction AC-1514 already covers, clean-room): gradle/libs.versions.toml is parsed with the
stdlib tomllib and checked for internal consistency - a library or plugin whose version is a
version.ref pointing at a key that does not exist in [versions] is a broken reference (Gradle
would fail the build), a bundle listing a library name that does not exist in [libraries] is
a broken bundle, declared [versions] keys that no version.ref references are counted unused
as data, and libraries carrying an inline version instead of a version.ref are counted
inline_version as data (not an error - Gradle allows both). The check reads the catalog only
and mutates nothing; fixing a broken reference stays the operator's edit.
AC: BSA-AC-1573.
"""
from __future__ import annotations

import json
import os
import tomllib
from typing import Any, Dict, List, Optional, Tuple

_CATALOG = os.path.join("gradle", "libs.versions.toml")


def parse_catalog(path: str) -> Optional[Dict[str, Any]]:
    """The parsed [versions]/[libraries]/[plugins]/[bundles] tables; None when unreadable."""
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (tomllib.TOMLDecodeError, OSError):
        return None


def _version_ref(entry: Any) -> Optional[str]:
    """The version.ref target of a library/plugin entry - TOML dotted keys arrive nested
    as {"version": {"ref": ...}}."""
    if not isinstance(entry, dict):
        return None
    v = entry.get("version")
    if isinstance(v, dict):
        ref = v.get("ref")
        return str(ref) if ref else None
    return None


def check(root: str) -> Dict[str, Any]:
    """Check a project tree's gradle/libs.versions.toml for internal consistency."""
    path = os.path.join(root, _CATALOG)
    if not os.path.isfile(path):
        return {"status": "not_present", "reason": "no %s in this tree" % _CATALOG}
    catalog = parse_catalog(path)
    if catalog is None:
        return {"status": "unmeasured", "reason": "TOML unparseable - one clean error, no guessing"}
    versions = set(catalog.get("versions") or {})
    libraries = catalog.get("libraries") or {}
    plugins = catalog.get("plugins") or {}
    bundles = catalog.get("bundles") or {}
    broken_refs: List[Dict[str, str]] = []
    broken_bundle: List[Dict[str, str]] = []
    inline_version: List[str] = []
    ref_targets: set = set()
    for table, label in ((libraries, "library"), (plugins, "plugin")):
        for name, entry in sorted(table.items()):
            ref = _version_ref(entry)
            if ref is not None:
                ref_targets.add(ref)
                if ref not in versions:
                    broken_refs.append({"kind": label, "name": name, "ref": ref})
            elif isinstance(entry, dict) and entry.get("version"):
                inline_version.append("%s:%s" % (label, name))
    for bundle_name, members in sorted(bundles.items()):
        for member in members:
            if str(member) not in libraries:
                broken_bundle.append({"bundle": str(bundle_name), "member": str(member)})
    unused = sorted(versions - ref_targets)
    broken = len(broken_refs) + len(broken_bundle)
    return {"status": "measured", "path": _CATALOG,
            "versions_count": len(versions), "libraries_count": len(libraries),
            "plugins_count": len(plugins), "bundles_count": len(bundles),
            "broken_refs": broken_refs, "broken_bundle": broken_bundle,
            "unused_versions": unused, "inline_version": inline_version,
            "broken": broken,
            "verdict": "broken" if broken else "ok",
            "note": "missing version.ref는 Gradle 빌드 실패로 이어지는 깨진 참조다 - unused_versions와 "
                    "inline_version은 오류가 아니라 데이터다. 이 검사는 카탈로그를 읽을 뿐 고치지 않는다 - "
                    "수정은 운영자의 편집이다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# Gradle 버전 카탈로그 정합성\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Gradle 버전 카탈로그 정합성\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# Gradle 버전 카탈로그 정합성 [O]", ""]
    lines += ["- 판정: **%s** — versions %d · libraries %d · plugins %d · bundles %d" % (
        res["verdict"], res["versions_count"], res["libraries_count"],
        res["plugins_count"], res["bundles_count"])]
    if res["broken_refs"]:
        lines += ["", "**깨진 version.ref (빌드 실패)**"]
        lines += ["- %s %s → versions[%s] 없음" % (b["kind"], b["name"], b["ref"])
                  for b in res["broken_refs"][:10]]
    if res["broken_bundle"]:
        lines += ["", "**깨진 번들 멤버**"]
        lines += ["- bundle %s → libraries[%s] 없음" % (b["bundle"], b["member"])
                  for b in res["broken_bundle"][:10]]
    if res["unused_versions"]:
        lines += ["", "- 미참조 versions(데이터): %s" % ", ".join(res["unused_versions"][:10])]
    if res["inline_version"]:
        lines.append("- inline_version(데이터): %s" % ", ".join(res["inline_version"][:10]))
    if res["broken"] == 0:
        lines.append("- 깨진 참조 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "gradle_catalog.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "gradle_catalog.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
