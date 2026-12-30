"""pnpm lockfile self-consistency drift (round 42 - completing the npm lock family across
package-lock, yarn and pnpm, clean-room): pnpm-lock.yaml v6+ records each direct dependency's
specifier AND its resolved version in the same file, so the drift is measured within the
lock itself - a specifier whose resolved version no longer satisfies it means the manifest
was edited without a re-install. The lock's small YAML subset is parsed by indentation rules
(dependencies/devDependencies at column 0, package names at 2, specifier/version keys at 4)
which covers the common layout without a YAML library; keys that cannot be parsed are
counted unparsed and never guessed. Classes: matched, drifted, unknown_req (workspace: and
link: specifiers), unparsed (line-shape violations, counted as data). Measurement only -
pnpm install stays the operator's command.
AC: BSA-AC-1557.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from .lock_drift import satisfies

_CLASSES = ("matched", "drifted", "unknown_req", "unparsed")
_SPEC_RE = re.compile(r"^(\s{4})(specifier|version):\s*(.+)$")
_NAME_RE = re.compile(r"^(\s{2})([^\s#][^:]*):\s*$")
_SECTION_RE = re.compile(r"^(dependencies|devDependencies|optionalDependencies):\s*$")


def parse_pnpm_lock(path: str) -> Optional[Dict[str, Dict[str, str]]]:
    """{name: {specifier, version}} from the direct-dependency sections; None when absent.
    Keys whose shape the indent rules cannot read are recorded under '__unparsed__'."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, Dict[str, str]] = {}
    unparsed = 0
    section = None
    current: Optional[str] = None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if not line.strip() or line.strip().startswith("#"):
            continue
        if re.match(r"^\S", line):                            # column 0
            m = _SECTION_RE.match(line)
            if m:
                section = m.group(1)
                current = None
            else:
                section = None                                # packages/lockfileVersion/etc.
            continue
        nm = _NAME_RE.match(line)
        if nm and section:
            current = nm.group(2).strip()
            out[current] = {}
            continue
        sm = _SPEC_RE.match(line)
        if sm and section and current:
            out[current][sm.group(2)] = sm.group(3).strip().strip('"')
            continue
        if line.strip():
            unparsed += 1
    if unparsed:
        out["__unparsed__"] = {"count": str(unparsed)}
    return out or None


def analyse(root: str) -> Dict[str, Any]:
    """Measure specifier-vs-version self-consistency inside a pnpm-lock.yaml."""
    lock_path = os.path.join(root, "pnpm-lock.yaml")
    if not os.path.isfile(lock_path):
        return {"status": "absent", "reason": "no pnpm-lock.yaml in this tree"}
    lock = parse_pnpm_lock(lock_path)
    if lock is None:
        return {"status": "unmeasured",
                "reason": "pnpm-lock.yaml missing or empty - one clean error, no guessing"}
    unparsed_lines = int(lock.pop("__unparsed__", {}).get("count", 0))
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for name in sorted(lock):
        entry = lock[name]
        spec, ver = entry.get("specifier"), entry.get("version")
        if not spec or not ver:
            counts["unparsed"] += 1
            rows.append({"name": name, "specifier": spec or "?", "version": ver or "?", "cls": "unparsed"})
            continue
        if spec.startswith(("workspace:", "link:")):
            counts["unknown_req"] += 1
            rows.append({"name": name, "specifier": spec, "version": ver, "cls": "unknown_req"})
            continue
        sat = satisfies(ver, spec)
        cls = "unknown_req" if sat is None else ("matched" if sat else "drifted")
        counts[cls] += 1
        if cls != "matched":
            rows.append({"name": name, "specifier": spec, "version": ver, "cls": cls})
    return {"status": "measured", "entries": len(lock), "counts": counts, "rows": rows,
            "unparsed_lines": unparsed_lines,
            "note": "pnpm-lock.yaml는 직접 의존성의 specifier와 version을 같은 파일에 적는다 - 매니페스트를 "
                    "고쳐도 재설치하지 않으면 이 자기일치가 깨진다. 인덴트 규칙으로 읽지 못한 줄은 guessed가 "
                    "아니라 unparsed로 데이터 집계한다. 재설치(pnpm install)는 운영자의 수동 명령이다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# pnpm 락 자기일치\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# pnpm 락 자기일치\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# pnpm 락 자기일치 [O]", ""]
    lines += ["- 항목 %d개 → matched %d · drifted %d · unknown_req %d · unparsed %d" % (
        res["entries"], c["matched"], c["drifted"], c["unknown_req"], c["unparsed"])]
    bad = [r for r in res["rows"] if r["cls"] != "matched"]
    if bad:
        lines += ["", "| 패키지 | specifier | version | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["name"], r["specifier"], r["version"], r["cls"])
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

    p1 = os.path.join(out_dir, "pnpm_lock_drift.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "pnpm_lock_drift.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
