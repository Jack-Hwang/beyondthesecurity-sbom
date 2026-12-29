"""Composer manifest vs lockfile drift (round 37 - the PHP extension completing the
lock-drift family across npm, pip, Maven, Gradle, Cargo and Composer, clean-room): a
composer.json's require and require-dev constraints are compared with composer.lock's
packages and packages-dev pins. composer.lock versions carry a leading v (v1.2.3) which is
stripped as measured data before comparison; composer constraints reuse the shared
clean-room semver subset (^, ~, >=, <, >, exact, *); non-vendor requirements (php, ext-*,
lib-*) are counted as platform_req and never guessed matched or drifted because they are
environment requirements, not packages. Classes: matched, drifted, manifest_only, lock_only,
platform_req. A missing or unparseable side reports unmeasured with one clean error;
measurement only - composer update stays the operator's command.
AC: BSA-AC-1552.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from .lock_drift import satisfies

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "platform_req")


def _is_platform(name: str) -> bool:
    return name == "php" or name.startswith(("ext-", "lib-", "php-"))


def parse_composer_json(path: str) -> Optional[Dict[str, str]]:
    """{vendor/pkg: constraint} from require and require-dev; None when unparseable."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    out: Dict[str, str] = {}
    for section in ("require", "require-dev"):
        for name, constraint in (data.get(section) or {}).items():
            out[name] = str(constraint)
    return out or None


def parse_composer_lock(path: str) -> Optional[Dict[str, str]]:
    """{vendor/pkg: version} from packages and packages-dev, the leading v stripped; None when unparseable."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    out: Dict[str, str] = {}
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
                v = str(pkg["version"])
                out[str(pkg["name"])] = v[1:] if v.startswith("v") else v
    return out or None


def _composer_constraint(c: str) -> str:
    """Composer tilde semantics differ from npm: ~1.2 means <2.0 (like caret), only a
    3-component tilde means npm's <1.3. Translate 2-component tildes to caret for the
    shared subset; everything else passes through."""
    if c.startswith("~") and len(c[1:].split(".")) == 2:
        return "^" + c[1:]
    return c


def analyse(root: str) -> Dict[str, Any]:
    """Measure composer.json vs composer.lock drift for a project tree."""
    json_path, lock_path = os.path.join(root, "composer.json"), os.path.join(root, "composer.lock")
    has_json, has_lock = os.path.isfile(json_path), os.path.isfile(lock_path)
    if not has_json and not has_lock:
        return {"status": "absent", "reason": "no composer.json or composer.lock in this tree"}
    declared = parse_composer_json(json_path) if has_json else None
    locked = parse_composer_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        missing = "composer.json" if declared is None else "composer.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(declared):
        constraint = declared[name]
        if _is_platform(name):
            counts["platform_req"] += 1
            rows.append({"name": name, "declared": constraint, "locked": "", "cls": "platform_req"})
            continue
        lv = locked.get(name)
        if lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": constraint, "locked": "", "cls": "manifest_only"})
            continue
        sat = satisfies(lv, _composer_constraint(constraint))
        cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
        counts[cls] = counts.get(cls, 0) + 1
        if cls != "matched":
            rows.append({"name": name, "declared": constraint, "locked": lv, "cls": cls})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name], "cls": "lock_only"})
    drift = sum(v for k, v in counts.items() if k not in ("matched", "platform_req"))
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows, "drift_total": drift}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Composer 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Composer 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Composer 매니페스트↔락 드리프트 [O]", ""]
    lines += ["- 선언 %d · 락 %d → matched %d · drifted %d · manifest_only %d · lock_only %d · platform_req %d" % (
        res["declared_count"], res["locked_count"], c["matched"], c["drifted"],
        c["manifest_only"], c["lock_only"], c["platform_req"])]
    bad = [r for r in res["rows"] if r["cls"] not in ("matched", "platform_req")]
    if bad:
        lines += ["", "| 패키지 | 선언 | 락 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["name"], r["declared"], r["locked"] or "-", r["cls"])
                  for r in bad[:20]]
    else:
        lines.append("- 비매치 없음 [O]")
    lines += ["", "platform_req(php, ext-*)는 환경 요구지 패키지가 아니다 - matched도 drifted도 아닌 "
              "별도 집계다. composer.lock의 v 접두사는 측정 데이터로 제거하고 비교한다. 드리프트는 "
              "실측이지 강제가 아니다 - 재생성(composer update)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "composer_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "composer_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
