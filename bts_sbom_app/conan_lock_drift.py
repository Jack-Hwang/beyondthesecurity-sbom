"""Conan manifest vs lockfile drift (round 65 - the C/C++ package manager extension matching
this tool's embedded targets, clean-room): a conanfile's [requires] section (conanfile.txt
lines) or conanfile.py requires attribute (regex over the declaration lines) is compared with
conan.lock's requires list. Conan refs are name/version[@user/channel] and lock entries may
carry a #revision suffix - both sides normalise to name/version before comparison, the
user/channel and revision being measured data that is stripped, not ignored. Classes follow
the family - matched (exact normalised ref), drifted (same name, different version),
manifest_only, lock_only; a ref with no version segment counts unparsed as data. A missing or
unparseable side reports unmeasured with one clean error; measurement only - conan install
stays the operator's command.
AC: BSA-AC-1583.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple


def normalise_ref(ref: str) -> Tuple[str, str]:
    """("name", "version") from a conan ref name/version[@user/channel][#revision]."""
    ref = ref.strip().split("#", 1)[0]
    parts = ref.split("/")
    if len(parts) >= 2:
        return (parts[0].strip(), parts[1].split("@")[0].strip())
    return (parts[0].strip(), "")


def parse_conanfile_txt(path: str) -> Optional[List[str]]:
    """Raw refs from a conanfile.txt [requires] section; None when the file is absent."""
    if not os.path.isfile(path):
        return None
    out: List[str] = []
    section = False
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            section = line == "[requires]"
            continue
        if section:
            out.append(line)
    return out or None


def parse_conanfile_py(path: str) -> Optional[List[str]]:
    """Raw refs from conanfile.py requires = declarations; None when the file is absent."""
    if not os.path.isfile(path):
        return None
    out: List[str] = []
    for raw in open(path, encoding="utf-8", errors="replace"):
        for m in re.finditer(r"requires\s*[=+]\s*[\"\']([^\"\']+)[\"\']", raw):
            out.append(m.group(1))
    return out or None


def parse_conan_lock(path: str) -> Optional[List[str]]:
    """Raw refs from conan.lock requires list; None when absent or unparseable."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    reqs = data.get("requires")
    if not isinstance(reqs, list):
        return None
    return [str(r) for r in reqs if r] or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure conanfile vs conan.lock drift for a project tree."""
    candidates = ["conanfile.txt", "conanfile.py"]
    manifest_refs: Optional[List[str]] = None
    manifest_file = ""
    for cand in candidates:
        parsed = (parse_conanfile_txt if cand.endswith(".txt") else parse_conanfile_py)(
            os.path.join(root, cand))
        if parsed:
            manifest_refs = parsed
            manifest_file = cand
            break
    lock_refs = parse_conan_lock(os.path.join(root, "conan.lock"))
    if manifest_refs is None and lock_refs is None:
        return {"status": "absent", "reason": "no conanfile or conan.lock in this tree"}
    if manifest_refs is None or lock_refs is None:
        missing = "conanfile" if manifest_refs is None else "conan.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    declared = {normalise_ref(r): r for r in manifest_refs}
    locked = {normalise_ref(r): r for r in lock_refs}
    locked_by_name: Dict[str, Tuple[str, str]] = {}
    for (lname, lver), raw in locked.items():
        locked_by_name.setdefault(lname, (lver, raw))
    rows: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {"matched": 0, "drifted": 0, "manifest_only": 0,
                              "lock_only": 0, "unparsed": 0}
    for (name, ver), raw in sorted(declared.items()):
        lraw = locked.get((name, ver))
        if lraw is not None:
            counts["matched"] += 1
            continue
        same_name = locked_by_name.get(name)
        if same_name is not None:
            lver, lraw2 = same_name
            counts["drifted"] += 1
            rows.append({"ref": raw, "declared": ver or "?", "locked": lver or lraw2,
                         "cls": "drifted"})
            continue
        counts["manifest_only"] += 1
        rows.append({"ref": raw, "declared": ver or "?", "locked": "", "cls": "manifest_only"})
    for (name, ver), raw in sorted(locked.items()):
        if (name, ver) not in declared and (name, "") not in declared:
            if not ver:
                counts["unparsed"] += 1
                continue
            counts["lock_only"] += 1
            rows.append({"ref": raw, "declared": "(none)", "locked": ver, "cls": "lock_only"})
    return {"status": "measured", "manifest_file": manifest_file,
            "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Conan 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Conan 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Conan 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- %s: 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d" % (
        res["manifest_file"], res["declared_count"], res["locked_count"],
        c["matched"], c["drifted"], c["manifest_only"], c["lock_only"])]
    bad = [r for r in res["rows"] if r["cls"] != "matched"]
    if bad:
        lines += ["", "| 참조 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["ref"], r["declared"], r["locked"] or "-", r["cls"])
                  for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", "user/channel과 #revision은 측정 데이터로 정규화해 name/version만 비교한다. "
              "드리프트는 실측이지 강제가 아니다 - 재생성(conan install)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "conan_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "conan_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
