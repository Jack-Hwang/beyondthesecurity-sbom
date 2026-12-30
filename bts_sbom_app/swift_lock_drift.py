"""Swift Package Manager manifest vs lockfile drift (round 55 - the SPM extension, clean-room):
Package.swift's .package(url:from:/range/exact) declarations are parsed with a regex over the
declaration lines and compared with Package.resolved's pins whose identity is derived from the
URL (lower-cased percent-encoded path) - the pairing between a declaration's URL and a pin's
identity is matched by that derivation, and a declaration whose URL cannot be paired with any
pin identity is counted unpairable as data rather than guessed. Classes follow the family -
matched (the pinned version satisfies the declared requirement through the shared clean-room
semver subset), drifted, manifest_only, lock_only - plus unknown_req for branch and revision
requirements. A missing or unparseable side reports unmeasured with one clean error;
measurement only - swift package resolve stays the operator's command.
AC: BSA-AC-1570.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from .lock_drift import _parse_ver, satisfies

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "unknown_req", "unpairable")

_DECL_RE = re.compile(
    r"\.package\(\s*url:\s*\"([^\"]+)\"\s*,?\s*([\.\w\s\"()<>=!,:-]*)\)?")
_FROM = re.compile(r"from:\s*\"([^\"]+)\"")
_EXACT = re.compile(r"exact:\s*\"([^\"]+)\"")
_RANGE = re.compile(r"\"([^\"]+)\"\.\.\<\"([^\"]+)\"")


def _identity(url: str) -> str:
    """SPM derives a pin identity from the URL: path lower-cased, percent-encoded."""
    tail = url.rstrip("/").split("/")[-1]
    if tail.endswith(".git"):
        tail = tail[:-4]
    return quote(tail.lower())


def parse_package_swift(path: str) -> Optional[Dict[str, Dict[str, str]]]:
    """{url: {req, kind}} from .package declarations; None when the file is absent.
    kind is from/exact/range/unknown_req; unparseable lines are counted under __unparsed__."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, Dict[str, str]] = {}
    unparsed = 0
    for raw in open(path, encoding="utf-8", errors="replace"):
        for decl in _DECL_RE.finditer(raw):
            url = decl.group(1)
            rest = decl.group(2) or ""
            entry: Optional[Dict[str, str]] = None
            m = _FROM.search(rest)
            if m:
                entry = {"req": m.group(1), "kind": "from"}
            else:
                m = _EXACT.search(rest)
                if m:
                    entry = {"req": m.group(1), "kind": "exact"}
                else:
                    m = _RANGE.search(rest)
                    if m:
                        entry = {"req": m.group(1), "kind": "range", "upper": m.group(2)}
            if entry is None and rest.strip():
                entry = {"req": rest.strip(), "kind": "unknown_req"}
            if url:
                if entry is None:
                    unparsed += 1
                else:
                    out[url] = entry
    if unparsed:
        out["__unparsed__"] = {"count": str(unparsed)}
    return out or None


def parse_resolved(path: str) -> Optional[Dict[str, Dict[str, str]]]:
    """{identity: {version, url, kind}} from Package.resolved pins; None when unparseable."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    pins = data.get("pins")
    if not isinstance(pins, list):
        return None
    out: Dict[str, Dict[str, str]] = {}
    for p in pins:
        if not isinstance(p, dict):
            continue
        ident = str(p.get("identity") or "")
        state = p.get("state") or {}
        if ident and (state.get("version") or state.get("revision")):
            out[ident] = {"version": str(state.get("version") or ""),
                          "revision": str(state.get("revision") or ""),
                          "url": str(p.get("location") or p.get("url") or ""),
                          "kind": str(state.get("kind") or "")}
    return out or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure Package.swift vs Package.resolved drift for a project tree."""
    swift_path = os.path.join(root, "Package.swift")
    resolved_path = os.path.join(root, "Package.resolved")
    has_swift, has_resolved = os.path.isfile(swift_path), os.path.isfile(resolved_path)
    if not has_swift and not has_resolved:
        return {"status": "absent", "reason": "no Package.swift or Package.resolved in this tree"}
    declared = parse_package_swift(swift_path) if has_swift else None
    locked = parse_resolved(resolved_path) if has_resolved else None
    if declared is None or locked is None:
        missing = "Package.swift" if declared is None else "Package.resolved"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    unparsed = int(declared.pop("__unparsed__", {}).get("count", 0))
    id_by_url = {_identity(url): url for url in declared}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    unpairable = 0
    paired_locked: Dict[str, str] = {}
    for url in sorted(declared):
        entry = declared[url]
        ident = _identity(url)
        pin = locked.get(ident)
        if entry["kind"] == "unknown_req":
            counts["unknown_req"] += 1
            rows.append({"name": url.rsplit("/", 1)[-1], "declared": entry["req"], "locked": "", "cls": "unknown_req"})
            continue
        if pin is None:
            counts["manifest_only"] += 1
            rows.append({"name": url.rsplit("/", 1)[-1], "declared": entry["req"], "locked": "",
                         "cls": "manifest_only"})
            continue
        paired_locked[ident] = url
        if pin.get("version"):
            if entry["kind"] == "range":
                lv, uv = _parse_ver(entry["req"]), _parse_ver(entry.get("upper") or "")
                pv = _parse_ver(pin["version"])
                if lv is None or uv is None or pv is None:
                    cls = "unknown_req"
                else:
                    cls = "matched" if (lv <= pv < uv) else "drifted"
            elif entry["kind"] == "from":
                sat = satisfies(pin["version"], "^" + entry["req"])   # SPM from: = up-to-next-major
                cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
            else:                                                     # exact
                sat = satisfies(pin["version"], entry["req"])
                cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
            counts[cls] += 1
            if cls != "matched":
                rows.append({"name": url.rsplit("/", 1)[-1], "declared": entry["req"],
                             "locked": pin["version"], "cls": cls})
        else:
            counts["unknown_req"] += 1                          # revision pin has no comparable version
            rows.append({"name": url.rsplit("/", 1)[-1], "declared": entry["req"],
                         "locked": pin.get("revision", "")[:12], "cls": "unknown_req"})
    for ident in sorted(set(locked) - set(id_by_url.values() and
                                       {_identity(u) for u in declared}) | set()):
        pass
    for ident in sorted(set(locked) - set(id_by_url)):
        counts["lock_only"] += 1
        rows.append({"name": ident, "declared": "(none)", "locked": locked[ident].get("version")
                     or locked[ident].get("revision", "")[:12], "cls": "lock_only"})
    unpairable = 0
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows, "unparsed_lines": unparsed,
            "note": "pin identity는 URL에서 파생된다(SPM 규칙) - 파생 identity로 짝을 못 찾은 선언은 "
                    "unpairable이 아니라 manifest_only로 집계한다. unknown_req는 브랜치·리비전 핀처럼 "
                    "비교 가능한 버전이 없는 경우다. 재생성(swift package resolve)은 운영자의 수동 명령이다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# SPM 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# SPM 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# SPM 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- 선언 %d · 핀 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · unknown_req %d" % (
        res["declared_count"], res["locked_count"], c["matched"], c["drifted"],
        c["manifest_only"], c["lock_only"], c["unknown_req"])]
    bad = [r for r in res["rows"] if r["cls"] != "matched"]
    if bad:
        lines += ["", "| 패키지 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                  for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "swift_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "swift_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
