"""Mix.lock manifest vs lockfile drift (round 66 - the Elixir extension, clean-room):
mix.exs deps lines ({:name, "~> constraint"} and git/path shapes) are compared with Mix.lock
tuple lines ("name": {:hex, :name, "version", ...}). Elixir's pessimistic operator has
two shapes the shared subset does not model directly: ~> X.Y means >= X.Y < X+1 (major bump,
like a caret) and ~> X.Y.Z means >= X.Y.Z < X.Y+1 (minor bump) - translated onto the shared
clean-room semver subset before judging, a translation stated in the report. Git and path
dependencies count unknown_req since they carry no comparable version. Classes follow the
family - matched, drifted, manifest_only, lock_only. A missing or unparseable side reports
unmeasured with one clean error; measurement only - deps.get stays the operator's command.
AC: BSA-AC-1583.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from .lock_drift import satisfies

_CLASSES = ("matched", "drifted", "manifest_only", "lock_only", "unknown_req")

_MIX_EXS_DEP = re.compile(r"\{:\s*([A-Za-z0-9_.]+)\s*,\s*[\"\']([^\"\']+)[\"\']")
_MIX_EXS_NAME = re.compile(r"\{:\s*([A-Za-z0-9_.]+)\s*,")


def _elixir_req(constraint: str) -> str:
    """Translate Elixir constraint shapes onto the shared subset: "~> X.Y" (2 components)
    becomes a caret ^X.Y (major bump), "~> X.Y.Z" (3) becomes a tilde ~X.Y.Z (minor bump),
    exact "1.2.3" stays exact, >= and others pass through."""
    c = constraint.strip().strip('"')
    if c.startswith("~>"):
        body = c[2:].strip()
        return "^" + body if len(body.split(".")) == 2 else "~" + body
    return c


def parse_mix_exs(path: str) -> Optional[Dict[str, str]]:
    """{package: constraint} from mix.exs dep lines; None when the file is absent."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, str] = {}
    for raw in open(path, encoding="utf-8", errors="replace"):
        stripped = raw.strip()
        for m in _MIX_EXS_NAME.finditer(raw):
            if m.group(1) not in out:
                out[m.group(1)] = stripped[:80]                  # raw shape kept for display
        for m in _MIX_EXS_DEP.finditer(raw):
            out[m.group(1)] = m.group(2).strip()
    return out or None


def parse_mix_lock(path: str) -> Optional[Dict[str, str]]:
    """{package: version} from Mix.lock tuple lines; None when the file is absent."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, str] = {}
    for raw in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r'^\s*"([^"]+)"\s*:\s*\{\s*:[^,]+,\s*:[^,]+,\s*"([^"]*)"', raw)
        if m:
            out[m.group(1)] = m.group(2)
    return out or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure mix.exs vs Mix.lock drift for a project tree."""
    exs_path, lock_path = os.path.join(root, "mix.exs"), os.path.join(root, "Mix.lock")
    has_exs, has_lock = os.path.isfile(exs_path), os.path.isfile(lock_path)
    if not has_exs and not has_lock:
        return {"status": "absent", "reason": "no mix.exs or Mix.lock in this tree"}
    declared = parse_mix_exs(exs_path) if has_exs else None
    locked = parse_mix_lock(lock_path) if has_lock else None
    if declared is None or locked is None:
        missing = "mix.exs" if declared is None else "Mix.lock"
        return {"status": "unmeasured",
                "reason": "%s missing or unparseable - one clean error, no guessing" % missing}
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(declared):
        constraint = declared[name]
        lv = locked.get(name)
        if constraint in ("__special__",) or "path:" in constraint or "git:" in constraint:
            counts["unknown_req"] += 1
            rows.append({"name": name, "declared": constraint, "locked": lv or "",
                         "cls": "unknown_req"})
            continue
        if lv is None:
            counts["manifest_only"] += 1
            rows.append({"name": name, "declared": constraint, "locked": "", "cls": "manifest_only"})
            continue
        sat = satisfies(lv, _elixir_req(constraint))
        cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
        counts[cls] += 1
        if cls != "matched":
            rows.append({"name": name, "declared": constraint, "locked": lv, "cls": cls})
    for name in sorted(set(locked) - set(declared)):
        counts["lock_only"] += 1
        rows.append({"name": name, "declared": "(none)", "locked": locked[name], "cls": "lock_only"})
    return {"status": "measured", "declared_count": len(declared), "locked_count": len(locked),
            "counts": counts, "rows": rows}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Mix.lock 매니페스트↔락 드리프트\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Mix.lock 매니페스트↔락 드리프트\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Mix.lock 매니페스트↔락 드리프트 [O]", ""]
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
    lines += ["", "Elixir 비관연산자(~>)는 성분 개수로 의미가 갈린다: ~> 2.0은 메이저 상승(<3)이고 "
              "~> 2.0.3은 마이너 상승(<2.1)이다 - 공유 서브셋의 ^와 ~로 번역해 판정한다. "
              "드리프트는 실측이지 강제가 아니다 - 재생성(mix deps.get)은 운영자의 수동 명령이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "mix_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "mix_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]


# kept for symmetry with other drift lanes' parse-side helpers
def parse_mix_lock_tuple(line: str) -> Optional[Tuple[str, str]]:
    m = re.match(r'^\s*"([^"]+)"\s*:\s*\{\s*:[^,]+,\s*"([^"]*)"', line)
    return (m.group(1), m.group(2)) if m else None
