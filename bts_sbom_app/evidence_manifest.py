"""Evidence folder integrity manifest (round 30 - in-toto-style evidence manifests and the
drift-gate pattern, clean-room): every JSON artifact of a project's evidence folder is
inventoried with its role (record, cdx, spdx, vex, prev, other), SHA-256 digest, size and
mtime, and required roles are named when absent. Run with a previous manifest as the
baseline, the new manifest is compared into exactly 3 drift classes - changed artifacts
with both digests shown, new artifacts, and artifacts missing since the baseline - so
evidence tampering or refresh is observed, not hidden. The manifest is an observation and
not a signature; signing an artifact stays the attest verb's operator-launched job.
AC: BSA-AC-1545.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

_ROLES = ("record", "cdx", "spdx", "vex", "prev")
_REQUIRED = ("record",)


def _role_of(fn: str) -> str:
    if fn.endswith(".prev.json"):
        return "prev"
    if fn.endswith(".cdx.json"):
        return "cdx"
    if fn.endswith(".spdx.json"):
        return "spdx"
    if fn.endswith(".vex.json"):
        return "vex"
    if fn.endswith(".json"):
        return "record"
    return "other"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inventory(project_dir: str) -> Dict[str, Any]:
    """Inventory every JSON artifact of a project folder with digests and roles."""
    if not os.path.isdir(project_dir):
        return {"status": "not_present", "path": project_dir,
                "reason": "project folder does not exist"}
    files: List[Dict[str, Any]] = []
    roles_present = {r: 0 for r in _ROLES}
    other_count = 0
    for fn in sorted(os.listdir(project_dir)):
        p = os.path.join(project_dir, fn)
        if not os.path.isfile(p) or not fn.endswith(".json"):
            continue
        role = _role_of(fn)
        if role in roles_present:
            roles_present[role] += 1
        else:
            other_count += 1
        st = os.stat(p)
        files.append({"file": fn, "role": role, "sha256": _sha256(p),
                      "size": st.st_size,
                      "mtime": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%dT%H:%M:%S")})
    missing_required = [r for r in _REQUIRED if roles_present[r] == 0]
    return {"status": "ok" if files or not missing_required else "empty",
            "path": project_dir, "files": files, "artifact_count": len(files),
            "roles": roles_present, "other_count": other_count,
            "missing_required": missing_required}


def compare(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """3 drift classes: changed (both digests), new, missing. Anything else is unchanged."""
    old = {f["file"]: f for f in baseline.get("files", [])}
    new = {f["file"]: f for f in current.get("files", [])}
    changed, added, gone = [], [], []
    for fn in sorted(set(old) & set(new)):
        if old[fn]["sha256"] != new[fn]["sha256"]:
            changed.append({"file": fn, "old_sha256": old[fn]["sha256"],
                            "new_sha256": new[fn]["sha256"]})
    for fn in sorted(set(new) - set(old)):
        added.append(fn)
    for fn in sorted(set(old) - set(new)):
        gone.append(fn)
    return {"changed": changed, "new": added, "missing": gone,
            "changed_count": len(changed), "new_count": len(added), "missing_count": len(gone),
            "drift": bool(changed or added or gone)}


def manifest(project_dir: str, baseline_path: Optional[str] = None) -> Dict[str, Any]:
    """Inventory + optional baseline comparison; the output becomes the next baseline."""
    cur = inventory(project_dir)
    if cur["status"] != "ok":
        return cur
    cur["generated_at"] = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    if baseline_path:
        try:
            with open(baseline_path, encoding="utf-8") as fh:
                base = json.load(fh)
        except (OSError, ValueError) as e:
            cur["drift"] = {"error": "baseline unreadable: %s" % e}
            cur["note"] = ("매니페스트는 관측이지 서명이 아니다 - 산출물 서명은 attest 동사가 "
                           "운영자 발사로 수행한다.")
            return cur
        cur["drift"] = compare(base, cur)
    else:
        cur["drift"] = None
    notes = ["매니페스트는 관측이지 서명이 아니다 - 산출물 서명은 attest 동사가 운영자 발사로 수행한다."]
    if baseline_path is None:
        notes.append("베이스라인 없음 - 이 매니페스트가 다음 실행의 비교 원본이 된다.")
    cur["note"] = " ".join(notes)
    return cur


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] in ("not_present", "empty"):
        return "# 증거 매니페스트\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 증거 매니페스트 [O]", ""]
    lines += ["- %s: 산출물 %d개 (record %d · cdx %d · spdx %d · vex %d · prev %d · other %d)" % (
        os.path.basename(res["path"].rstrip("\\/")) or res["path"], res["artifact_count"],
        res["roles"]["record"], res["roles"]["cdx"], res["roles"]["spdx"],
        res["roles"]["vex"], res["roles"]["prev"], res["other_count"])]
    if res["missing_required"]:
        lines.append("- **필수 역할 누락: %s**" % ", ".join(res["missing_required"]))
    d = res.get("drift")
    if d is None:
        lines.append("- 베이스라인 없음 - 이 매니페스트가 다음 실행의 비교 원본이 된다")
    elif "error" in d:
        lines.append("- 베이스라인 읽기 실패: %s" % d["error"])
    else:
        lines.append("- 드리프트: changed %d · new %d · missing %d" % (
            d["changed_count"], d["new_count"], d["missing_count"]))
        for c in d["changed"][:10]:
            lines.append("  - changed %s: %s… → %s…" % (c["file"], c["old_sha256"][:12], c["new_sha256"][:12]))
        for fn in d["new"][:10]:
            lines.append("  - new %s" % fn)
        for fn in d["missing"][:10]:
            lines.append("  - missing %s" % fn)
    lines += ["", "| 파일 | 역할 | sha256(12) | 크기 |", "|---|---|---|---|"]
    lines += ["| %s | %s | %s… | %d |" % (f["file"], f["role"], f["sha256"][:12], f["size"])
              for f in res["files"][:20]]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "evidence_manifest.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "evidence_manifest.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
