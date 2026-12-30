"""Helm chart manifest vs lockfile drift (round 53 - the Kubernetes supply-chain extension,
clean-room): Chart.yaml's dependencies section (a small YAML subset parsed by indentation:
dependencies at column 0, dash entries at 2 with name/repository/version keys at 4) is
compared with Chart.lock's dependencies pins which carry the resolved version AND the
repository sha256 digest. Classes follow the family - matched, drifted, manifest_only,
lock_only - plus digest_absent for lock entries without a digest, counted separately
because a pin without a digest cannot support integrity verification and is never guessed
into matched or drifted. Digest PRESENCE is measured; digest VERIFICATION (recomputing the
hash) is out of scope and stated so. A missing or unparseable side reports unmeasured with
one clean error; measurement only - helm dependency update stays the operator's command.
AC: BSA-AC-1568.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_NAME_RE = re.compile(r"^(\s{4})name:\s*(.+)$")
_VER_RE = re.compile(r"^(\s{4})(version|repository):\s*(.+)$")
_ENTRY_RE = re.compile(r"^(\s{2})-\s+")


def parse_chart_yaml(path: str) -> Optional[Dict[str, Dict[str, str]]]:
    """{name: {repository, version}} from Chart.yaml dependencies; None when unparseable/absent."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, Dict[str, str]] = {}
    section = None
    current: Optional[str] = None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if re.match(r"^\S", line):
            section = "dependencies" if line.strip() == "dependencies:" else None
            current = None
            continue
        if section != "dependencies" or not line.strip():
            continue
        if re.match(r"^\s{2}-", line):
            nm = re.match(r"^\s{2}-\s*name:\s*(.+)$", line)
            current = nm.group(1).strip() if nm else "__new__"
            if current != "__new__":
                out[current] = {}
            continue
        nm = _NAME_RE.match(line)
        if nm and current == "__new__":
            current = nm.group(2).strip()
            out[current] = {}
            continue
        kv = _VER_RE.match(line)
        if kv and current and current != "__new__":
            out[current][kv.group(2)] = kv.group(3).strip().strip('"')
    return out or None


def parse_chart_lock(path: str) -> Optional[Dict[str, Dict[str, str]]]:
    """{name: {version, repository, digest}} from Chart.lock; None when unparseable/absent."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    out: Dict[str, Dict[str, str]] = {}
    for dep in data.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("name"):
            out[str(dep["name"])] = {k: str(dep.get(k) or "") for k in ("version", "repository", "digest")}
    return out or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure Chart.yaml vs Chart.lock drift for a chart directory."""
    yaml_path, lock_path = os.path.join(root, "Chart.yaml"), os.path.join(root, "Chart.lock")
    has_yaml, has_lock = os.path.isfile(yaml_path), os.path.isfile(lock_path)
    if not has_yaml and not has_lock:
        return {"status": "absent", "reason": "no Chart.yaml or Chart.lock in this tree"}
    declared = parse_chart_yaml(yaml_path) if has_yaml else None
    locked = parse_chart_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        missing = "Chart.yaml" if declared is None else "Chart.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {"matched": 0, "drifted": 0, "manifest_only": 0,
                              "lock_only": 0, "digest_absent": 0}
    for name in sorted(declared):
        want = declared[name].get("version", "")
        lv = locked.get(name)
        if lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": want, "locked": "", "cls": "manifest_only",
                         "digest": ""})
            continue
        digest = lv.get("digest", "")
        if not digest:
            counts["digest_absent"] += 1
        if want and lv.get("version") == want:
            counts["matched"] += 1
        else:
            counts["drifted"] += 1
            rows.append({"name": name, "declared": want or "(any)", "locked": lv.get("version", ""),
                         "cls": "drifted", "digest": digest[:12]})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        digest = locked[name].get("digest", "")
        if not digest:
            counts["digest_absent"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name].get("version", ""),
                     "cls": "lock_only", "digest": digest[:12]})
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Helm 차트 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Helm 차트 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Helm 차트 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · digest_absent %d" % (
        res["declared_count"], res["locked_count"], c["matched"], c["drifted"],
        c["manifest_only"], c["lock_only"], c["digest_absent"])]
    bad = [r for r in res["rows"] if r["cls"] != "matched"]
    if bad:
        lines += ["", "| 차트 | 선언 | 락 | 다이제스트 | 분류 |", "|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-",
                                                  r["digest"] or "-", r["cls"]) for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", "digest_absent는 락 핀에 sha256 다이제스트가 없어 무결성 검증 근거가 없는 경우다 - "
              "다이제스트 존재는 실측이지만 재계산 검증은 범위 밖이다. 드리프트는 실측이지 강제가 아니다 - "
              "재생성(helm dependency update)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "helm_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "helm_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
