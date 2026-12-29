"""Cargo manifest vs lockfile drift (round 34 - the Rust extension of the lock-drift axis,
clean-room; the spec holds no Cargo.lock coverage before this): Cargo.toml's [dependencies]
and [dev-dependencies] tables (parsed with the stdlib tomllib; string, {version=} and
workspace=true shapes) are compared with Cargo.lock's [[package]] entries. The measured
classes follow the family: matched (the locked version satisfies the declared clean-room
semver subset reused from the npm/pip lane), drifted, manifest_only and lock_only, plus
unknown_req for path/git/workspace requirements that carry no comparable version - counted
separately, never guessed. A missing or unparseable side reports unmeasured with one clean
error; measurement only, regeneration stays the operator's command.
AC: BSA-AC-1549.
"""
from __future__ import annotations

import json
import os
import tomllib
from typing import Any, Dict, List, Optional, Tuple

from .lock_drift import _parse_ver

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "unknown_req")


def satisfies_cargo(version: str, req: str) -> Optional[bool]:
    """Clean-room cargo requirement subset: bare = implicit caret, ^ with 0-major bumps the
    MINOR (rust's 0.x convention: ^0.8 means <0.9, not <1.0), ~ bumps minor (or major when
    x-only), >= < > exact and * as in the shared subset. None when unparseable."""
    version = _parse_ver(version)
    if version is None:
        return None
    req = (req or "").strip()
    if not req or req == "*":
        return True
    if req.startswith("^") or (req and req[0].isdigit()):
        base = _parse_ver(req[1:] if req.startswith("^") else req)
        if base is None:
            return None
        if version < base:
            return False
        if base[0] == 0:
            nxt = (0, base[1] + 1, 0)                       # rust 0.x: ^0.8 -> <0.9
        else:
            nxt = (base[0] + 1, 0, 0)
        return version < nxt
    if req.startswith("~"):
        base = _parse_ver(req[1:])
        if base is None:
            return None
        if version < base:
            return False
        nxt = (base[0], base[1] + 1, 0) if "." in req[1:] else (base[0] + 1, 0, 0)
        return version < nxt
    if req.startswith(">="):
        base = _parse_ver(req[2:])
        return None if base is None else version >= base
    if req[0] in "<>":
        base = _parse_ver(req[1:])
        if base is None:
            return None
        return version > base if req[0] == ">" else version < base
    base = _parse_ver(req)
    return None if base is None else version == base


def _req_of(spec: Any) -> Optional[str]:
    """The version requirement a Cargo.toml entry declares: None when not comparable."""
    if isinstance(spec, str):
        return spec
    if isinstance(spec, dict):
        if spec.get("workspace") is True:
            return None
        v = spec.get("version")
        return str(v) if v else None
    return None


def parse_cargo_toml(path: str) -> Optional[Dict[str, Optional[str]]]:
    """{crate: requirement-or-None} from [dependencies] and [dev-dependencies]; None when unparseable."""
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (tomllib.TOMLDecodeError, OSError):
        return None
    out: Dict[str, Optional[str]] = {}
    for section in ("dependencies", "dev-dependencies"):
        for name, spec in (data.get(section) or {}).items():
            out[name] = _req_of(spec)
    return out or None


def parse_cargo_lock(path: str) -> Optional[Dict[str, str]]:
    """{crate: version} from Cargo.lock [[package]] tables; None when unparseable."""
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (tomllib.TOMLDecodeError, OSError):
        return None
    out: Dict[str, str] = {}
    for pkg in data.get("package") or []:
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
            out[str(pkg["name"])] = str(pkg["version"])
    return out or None


def _cargo_req(req: str) -> str:
    """Cargo semantics: a bare version means ^caret (unlike npm where it means exact)."""
    if not req or req[0] in "><*~^":
        return req
    return "^" + req


def analyse(root: str) -> Dict[str, Any]:
    """Measure Cargo.toml vs Cargo.lock drift for a project tree."""
    toml_path, lock_path = os.path.join(root, "Cargo.toml"), os.path.join(root, "Cargo.lock")
    has_toml, has_lock = os.path.isfile(toml_path), os.path.isfile(lock_path)
    if not has_toml and not has_lock:
        return {"status": "absent", "reason": "no Cargo.toml or Cargo.lock in this tree"}
    declared = parse_cargo_toml(toml_path) if has_toml else None
    locked = parse_cargo_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        if declared is None and locked is None:
            return {"status": "unmeasured",
                    "reason": "Cargo.toml and Cargo.lock both unparseable - one clean error, no guessing"}
        missing = "Cargo.toml" if declared is None else "Cargo.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(declared):
        req = declared[name]
        lv = locked.get(name)
        if req is None:
            counts["unknown_req"] += 1
            rows.append({"name": name, "declared": "(workspace/path/git)", "locked": lv or "",
                         "cls": "unknown_req"})
            continue
        if lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": req, "locked": "", "cls": "manifest_only"})
            continue
        sat = satisfies_cargo(lv, _cargo_req(req))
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
        return "# Cargo 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Cargo 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Cargo 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · unknown_req %d" % (
        res["declared_count"], res["locked_count"], c["matched"], c["drifted"],
        c["manifest_only"], c["lock_only"], c["unknown_req"])]
    bad = res["rows"]
    if bad:
        lines += ["", "| 크레이트 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                  for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", "unknown_req는 path·git·workspace 의존으로 비교 가능한 버전이 없는 것 - 조작하지 않고 "
              "별도 집계한다. 드리프트는 실측이지 강제가 아니다 - 재생성(cargo update 등)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "cargo_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "cargo_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
