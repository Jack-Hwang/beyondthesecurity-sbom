"""Polyglot drift summary (round 44 - real repositories are polyglot, one tree may hold a
package.json AND a Cargo.toml AND a requirements.txt at once, so the six lock-drift lanes
are run together and tabulated into one measured table): each lane's own analyse function
is consumed unchanged (npm and pip via lock_drift, Maven and Gradle via jvm_lock_drift,
Cargo, Composer, yarn and pnpm via their own modules) and the summary reports per ecosystem
the lane status (measured, unmeasured with its reason, or absent with no files to measure),
matched, drifted and the other measured classes plus a per-ecosystem drift total. The
summary adds no new verdicts and guesses nothing - it aggregates the lanes that already
measure, naming absent ecosystems rather than skipping them silently. Measurement only -
each lane's regeneration stays the operator's command.
AC: BSA-AC-1559.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from . import cargo_lock_drift, composer_lock_drift, jvm_lock_drift, lock_drift, pnpm_lock_drift, yarn_lock_drift


def _counts_of(res: Dict[str, Any]) -> Dict[str, Any]:
    if res.get("status") == "measured" and "counts" in res:
        c = res["counts"]
        return {"matched": c.get("matched", 0), "drifted": c.get("drifted", 0),
                "other": sum(v for k, v in c.items() if k not in ("matched", "drifted")
                             and isinstance(v, int))}
    if res.get("status") == "measured" and isinstance(res.get("unpinned"), int):
        return {"matched": res.get("pinned", 0), "drifted": 0, "other": res["unpinned"]}
    return {}


def summarise(root: str) -> Dict[str, Any]:
    """Run every drift lane on one tree and tabulate per ecosystem."""
    ecosystems: List[Dict[str, Any]] = []

    npm_pip = lock_drift.analyse_project(root)
    for e in npm_pip.get("ecosystems", []):
        row = {"lane": "lock-drift", "ecosystem": e["ecosystem"], **e}
        if e.get("status") == "measured":
            row.update(_counts_of(e))
        ecosystems.append(row)

    jvm = jvm_lock_drift.analyse_project(root)
    for e in jvm.get("ecosystems", []):
        row = {"lane": "jvm-lock-drift", "ecosystem": e["ecosystem"], **e}
        if e.get("status") == "measured":
            row.update(_counts_of(e))
        ecosystems.append(row)

    cargo = cargo_lock_drift.analyse(root)
    row = {"lane": "cargo-lock-drift", "ecosystem": "cargo", "status": cargo.get("status"),
           "reason": cargo.get("reason", "")}
    row.update(_counts_of(cargo) if cargo.get("status") == "measured" else {})
    ecosystems.append(row)

    composer = composer_lock_drift.analyse(root)
    row = {"lane": "composer-lock-drift", "ecosystem": "composer", "status": composer.get("status"),
           "reason": composer.get("reason", "")}
    row.update(_counts_of(composer) if composer.get("status") == "measured" else {})
    ecosystems.append(row)

    for lane, eco, fn in (("yarn-lock-drift", "yarn", yarn_lock_drift.analyse),
                          ("pnpm-lock-drift", "pnpm", pnpm_lock_drift.analyse)):
        r = fn(root)
        row = {"lane": lane, "ecosystem": eco, "status": r.get("status"),
               "reason": r.get("reason", "")}
        row.update(_counts_of(r) if r.get("status") == "measured" else {})
        ecosystems.append(row)

    measured = [e for e in ecosystems if e.get("status") == "measured"]
    # a lane that reports unmeasured because its MANIFEST is absent is simply absent here
    manifests = {"npm": "package.json", "pip": "requirements.txt", "maven": "pom.xml",
                 "gradle": "build.gradle", "composer": "composer.json"}
    for e in ecosystems:
        manifest = manifests.get(e["ecosystem"])
        if e.get("status") == "unmeasured" and manifest and not os.path.isfile(os.path.join(root, manifest)):
            e["status"] = "absent"
            e["reason"] = "no %s in this tree" % manifest
    drift_total = sum(e.get("drifted", 0) + e.get("other", 0) for e in measured)
    return {"root": root, "ecosystems": ecosystems,
            "measured_count": len(measured),
            "absent_count": sum(1 for e in ecosystems if e.get("status") == "absent"),
            "unmeasured_count": sum(1 for e in ecosystems if e.get("status") == "unmeasured"),
            "drift_total": drift_total,
            "note": "요약은 기존 레인의 집계일 뿐 새 판정이 없다 - absent 생태계는 조용히 건너뛰지 않고 "
                    "이름을 붙여 보고한다. 실제 저장소는 폴리글랏이다 - npm과 Cargo와 requirements가 "
                    "한 트리에 공존한다. 각 레인의 재생성은 운영자의 수동 명령이다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 폴리글랏 드리프트 요약 [O]", ""]
    lines += ["- 측정 %d 생태계 · absent %d · unmeasured %d · **드리프트 합계 %d**" % (
        res["measured_count"], res["absent_count"], res["unmeasured_count"], res["drift_total"])]
    lines += ["", "| 생태계 | 레인 | 상태 | matched | drifted | 기타 |", "|---|---|---|---|---|---|"]
    for e in res["ecosystems"]:
        if e.get("status") == "measured":
            lines.append("| %s | %s | measured | %d | %d | %d |" % (
                e["ecosystem"], e["lane"], e.get("matched", 0), e.get("drifted", 0), e.get("other", 0)))
        elif e.get("status") == "absent":
            lines.append("| %s | %s | absent - | - | - |" % (e["ecosystem"], e["lane"]))
        else:
            reason = e.get("reason", "")
            lines.append("| %s | %s | unmeasured (%s) | - | - | - |" % (
                e["ecosystem"], e["lane"], reason[:40]))
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "drift_summary.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "drift_summary.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
