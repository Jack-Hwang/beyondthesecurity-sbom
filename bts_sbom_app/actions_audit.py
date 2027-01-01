"""GitHub Actions supply-chain pinning and token posture audit (round 74 - the axis
GitHub's own Well-Architected Actions security guidance and the Aug 2025 Actions policy
changelog name: pin third-party actions to a FULL-LENGTH commit SHA because tags and
branches are mutable references a compromised dependency can retarget, set
persist-credentials false on checkout because the default true leaves the GITHUB_TOKEN in
the runner filesystem for later steps, and apply minimum permissions; clean-room,
REPORT-ONLY and distinct from AC-1471's workflow-gate which owns the untrusted-context
lens - pull_request_target/workflow_run triggers, PR-controlled expressions, curl-to-shell
- while this audit owns the PINNING and TOKEN POSTURE axes): a tree's
.github/workflows/*.yml/.yaml files are parsed with the shared indentation subset parser
and every `uses:` reference classified - a full 40-hex SHA is honoured, a 7..39 hex
short SHA is pinned-but-weak (its own rule), any tag or branch reference is a finding,
docker:// images with a mutable tag are findings, and local ./ actions are counted as
data (not auditable); a workflow without a top-level permissions block and one granting
broad scopes (write-all read-all contents write) are findings; a checkout step whose
persist-credentials is not explicitly false is a finding because the default is true.
Every finding carries its workflow file, job and step index, rule id and trimmed detail.
Changing workflows is the operator's action.
AC: BSA-AC-1593.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from .k8s_audit import parse_manifest

_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_SHORT_SHA = re.compile(r"^[0-9a-f]{7,39}$")
_DOCKER = re.compile(r"^docker://")
_LOCAL = re.compile(r"^(\./|\.\./)")

_RULES = [
    ("GA-NOT-SHA-PINNED", "action pinned to a mutable tag or branch"),
    ("GA-SHORT-SHA", "action pinned to a short SHA (not full length)"),
    ("GA-DOCKER-UNPINNED", "container action with a mutable tag"),
    ("GA-NO-PERMISSIONS", "workflow without a top-level permissions block"),
    ("GA-BROAD-PERMISSIONS", "broad GITHUB_TOKEN scopes"),
    ("GA-PERSIST-CREDENTIALS", "checkout persist-credentials not explicitly false"),
]


def _workflow_files(root: str) -> List[str]:
    base = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(base):
        return []
    return [os.path.join(base, fn) for fn in sorted(os.listdir(base))
            if fn.endswith((".yml", ".yaml"))]


def audit(root: str) -> Dict[str, Any]:
    """Audit workflow pinning and token posture (report-only)."""
    if not os.path.isdir(root):
        return {"status": "not_present", "reason": "tree %r does not exist" % root}
    files = _workflow_files(root)
    if not files:
        return {"status": "unmeasured", "reason": "no .github/workflows/*.yml in this tree"}
    findings: List[Dict[str, Any]] = []
    non_workflow = 0
    steps_seen = 0

    def _add(rule: str, wf: str, where: str, detail: str) -> None:
        findings.append({"rule": rule, "file": wf, "where": where, "detail": detail[:90]})

    for path in files:
        wf = os.path.relpath(path, root).replace("\\", "/")
        docs = parse_manifest(path)
        for doc in docs:
            if not isinstance(doc, dict) or "jobs" not in doc:
                non_workflow += 1
                continue
            if not isinstance(doc.get("permissions"), dict) and "permissions" not in doc:
                _add("GA-NO-PERMISSIONS", wf, "workflow", "no top-level permissions block")
            else:
                perms = doc.get("permissions")
                if isinstance(perms, dict):
                    for key, val in perms.items():
                        if str(val).lower() in ("write-all", "read-all") or (
                                key == "contents" and str(val).lower() == "write"):
                            _add("GA-BROAD-PERMISSIONS", wf, "workflow",
                                 "permissions.%s = %s" % (key, val))
            jobs = doc.get("jobs") or {}
            if not isinstance(jobs, dict):
                continue
            for job_name, job in jobs.items():
                if not isinstance(job, dict):
                    continue
                for si, step in enumerate(job.get("steps") or [], 1):
                    if not isinstance(step, dict):
                        continue
                    steps_seen += 1
                    uses = str(step.get("uses") or "")
                    if not uses:
                        continue
                    where = "job %s step %d" % (job_name, si)
                    # token posture first: a fully SHA-pinned checkout still leaks the
                    # token when persist-credentials is left at its default true; the
                    # shared parser yields booleans as strings, so compare by text
                    pc = (step.get("with") or {}).get("persist-credentials")
                    if uses.startswith("actions/checkout@") and str(pc).lower() != "false":
                        _add("GA-PERSIST-CREDENTIALS", wf, where,
                             "checkout persist-credentials %s (default true)"
                             % ("absent" if pc is None else pc))
                    if _LOCAL.match(uses):
                        continue                       # local action: data, not auditable
                    if _DOCKER.match(uses):
                        image = uses[len("docker://"):]
                        if ":" not in image.rsplit("/", 1)[-1] or \
                                image.rsplit(":", 1)[-1] in ("latest", ""):
                            _add("GA-DOCKER-UNPINNED", wf, where, uses[:60])
                        continue
                    if "@" not in uses:
                        _add("GA-NOT-SHA-PINNED", wf, where, uses[:60] + " (no ref)")
                        continue
                    ref = uses.split("@", 1)[1]
                    if _FULL_SHA.match(ref):
                        continue
                    if _SHORT_SHA.match(ref):
                        _add("GA-SHORT-SHA", wf, where, "%s @%s (short sha)" % (uses.split("@")[0], ref))
                    else:
                        _add("GA-NOT-SHA-PINNED", wf, where, "%s @%s (mutable ref)" % (uses.split("@")[0], ref))
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["rule"]] = counts.get(f["rule"], 0) + 1
    counts["non_workflow"] = non_workflow
    counts["steps"] = steps_seen
    return {"status": "measured", "tree": os.path.basename(os.path.abspath(root)),
            "workflows": len(files), "finding_count": len(findings),
            "findings": findings, "counts": counts,
            "note": "이 감사는 핀·토큰 자세의 관측이지 워크플로 수정의 명령이 아니다 - Dependabot 갱신과 "
                    "permissions 정비는 운영자가 한다. AC-1471(workflow-gate)이 pull_request_target "
                    "신뢰경계·run 블록 주입 렌즈를 담당하고 이 감사는 핀·토큰 자세 축을 다룬다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# GitHub Actions 감사\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# GitHub Actions 감사\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# GitHub Actions 감사 (핀·토큰 자세) [O]", ""]
    lines += ["- 트리 %s: 워크플로 %d개 → 발견 %d건" % (
        res["tree"], res["workflows"], res["finding_count"])]
    if res["findings"]:
        lines += ["", "| 룰 | 파일 | 위치 | 상세 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (f["rule"], f["file"], f["where"], f["detail"])
                  for f in res["findings"][:25]]
        if len(res["findings"]) > 25:
            lines.append("- 외 %d건" % (len(res["findings"]) - 25))
    else:
        lines.append("- 발견 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "actions_audit.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "actions_audit.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
