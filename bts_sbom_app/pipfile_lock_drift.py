"""Pipfile manifest vs lockfile drift (round 51 - the Python-family extension completing
requirements.txt plus Pipfile coverage, clean-room): Pipfile's [packages] and
[dev-packages] tables (stdlib tomllib; string specifiers and {version=} shapes) are compared
with Pipfile.lock's default and develop pins whose version values carry a == prefix that is
stripped as measured data before comparison. Classes follow the family - matched through
the shared clean-room semver subset, drifted, manifest_only, lock_only - plus unknown_req
for file/path editable requirements. A missing or unparseable side reports unmeasured with
one clean error; measurement only - pipenv install stays the operator's command.
AC: BSA-AC-1566.
"""
from __future__ import annotations

import json
import os
import tomllib
from typing import Any, Dict, Optional, Tuple

from .lock_drift import satisfies

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "unknown_req")


def _req_of(spec: Any) -> Optional[str]:
    if isinstance(spec, str):
        return spec[2:] if spec.startswith("==") else spec
    if isinstance(spec, dict):
        if spec.get("path") or spec.get("file") or spec.get("git"):
            return None
        v = spec.get("version")
        if not v:
            return None
        v = str(v)
        return v[2:] if v.startswith("==") else v
    if spec is True:
        return "*"
    return None


def parse_pipfile(path: str) -> Optional[Dict[str, Optional[str]]]:
    """{package: constraint-or-None} from Pipfile [packages]/[dev-packages]; None when unparseable."""
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (tomllib.TOMLDecodeError, OSError):
        return None
    out: Dict[str, Optional[str]] = {}
    for section in ("packages", "dev-packages"):
        for name, spec in (data.get(section) or {}).items():
            out[name] = _req_of(spec)
    return out or None


def parse_pipfile_lock(path: str) -> Optional[Dict[str, str]]:
    """{package: version} from Pipfile.lock default/develop, the == prefix stripped; None when unparseable."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    out: Dict[str, str] = {}
    for section in ("default", "develop"):
        for name, entry in (data.get(section) or {}).items():
            if isinstance(entry, dict) and entry.get("version"):
                v = str(entry["version"])
                out[name] = v[2:] if v.startswith("==") else v
    return out or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure Pipfile vs Pipfile.lock drift for a project tree."""
    toml_path, lock_path = os.path.join(root, "Pipfile"), os.path.join(root, "Pipfile.lock")
    has_toml, has_lock = os.path.isfile(toml_path), os.path.isfile(lock_path)
    if not has_toml and not has_lock:
        return {"status": "absent", "reason": "no Pipfile or Pipfile.lock in this tree"}
    declared = parse_pipfile(toml_path) if has_toml else None
    locked = parse_pipfile_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        missing = "Pipfile" if declared is None else "Pipfile.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(declared):
        req = declared[name]
        lv = locked.get(name)
        if req is None:
            counts["unknown_req"] += 1
            rows.append({"name": name, "declared": "(file/path/git)", "locked": lv or "", "cls": "unknown_req"})
        elif lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": req, "locked": "", "cls": "manifest_only"})
        else:
            sat = satisfies(lv, req)
            cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
            counts[cls] += 1
            if cls != "matched":
                rows.append({"name": name, "declared": req, "locked": lv, "cls": cls})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name], "cls": "lock_only"})
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Pipfile 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Pipfile 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Pipfile 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · unknown_req %d" % (
        res["declared_count"], res["locked_count"], c["matched"], c["drifted"],
        c["manifest_only"], c["lock_only"], c["unknown_req"])]
    bad = [r for r in res["rows"] if r["cls"] != "matched"]
    if bad:
        lines += ["", "| 패키지 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                  for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", "Pipfile.lock의 version 값은 == 접두를 측정 데이터로 제거하고 비교한다. "
              "unknown_req는 file/path/git 요구로 비교 가능한 버전이 없는 것 - 별도 집계한다. "
              "드리프트는 실측이지 강제가 아니다 - 재생성(pipenv install)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "pipfile_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "pipfile_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
