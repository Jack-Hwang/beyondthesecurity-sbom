"""The workflow hardening gate (round 7 - the StepSecurity/Socket-shaped supply-chain check
this tool lacked): every GitHub Actions workflow under ``.github/workflows`` is scanned line
by line for the measured shapes behind the known CI supply-chain incidents - actions pinned
to a mutable ref instead of a commit SHA, ``pull_request_target`` combined with a checkout of
the attacker-controlled PR head, secrets exposed into jobs that can run untrusted code,
self-hosted runners on untrusted triggers, and fetch-piped-to-shell blocks inside ``run:``.
No YAML library is needed: the signals are line-level patterns, measured and reported with
file and line evidence; a workflow matching nothing produces no finding, and a tree without
workflows says the surface is absent. ``--fail-on-high`` turns the report into a CI gate.
Defence perspective only: the deliverable is the finding list, never an exploit.
AC: BSA-AC-1452.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

_SKIP_DIRS = {".git", "node_modules", "__pycache__"}

_SHA40 = re.compile(r"uses:\s*\S+@([0-9a-fA-F]{40})\b")
_USES = re.compile(r"uses:\s*(\S+)@(\S+)")
_PR_TARGET = re.compile(r"on:\s*$|pull_request_target", re.I)
_RUN_LINE = re.compile(r"^\s*-?\s*run:\s*(.*)$")
_FETCH_PIPE = re.compile(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba)?sh", re.I)
_SECRET_USE = re.compile(r"secrets\.\w+")
_PR_HEAD = re.compile(r"github\.event\.pull_request|refs/pull/")
_SELF_HOSTED = re.compile(r"runs-on:\s*\S*self-hosted", re.I)


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _iter_workflows(root: str) -> List[str]:
    wf = os.path.join(root, ".github", "workflows")
    out: List[str] = []
    if os.path.isdir(wf):
        for fn in sorted(os.listdir(wf)):
            p = os.path.join(wf, fn)
            if os.path.isfile(p) and fn.endswith((".yml", ".yaml")):
                out.append(p)
    return out


def scan(root: str) -> Dict[str, Any]:
    """Score every workflow file; measured line signals only, every finding carries file+line."""
    files = _iter_workflows(root)
    data: Dict[str, Any] = {"root": root, "workflows": len(files), "measured": bool(files),
                            "findings": [], "gaps": []}
    for path in files:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError as exc:
            data["gaps"].append("%s unreadable: %s" % (rel, str(exc)[:80]))
            continue
        in_pr_target_job = False
        for i, ln in enumerate(lines):
            m = _USES.search(ln)
            if m:
                if not _SHA40.search(ln):                        # pinned to a branch/tag, not a commit SHA
                    sev = "HIGH" if in_pr_target_job else "MEDIUM"
                    data["findings"].append({"path": rel, "line": i + 1, "severity": sev,
                                             "rule": "unpinned-action",
                                             "evidence": "%s@%s — 커밋 SHA 고정 아님" % (m.group(1), m.group(2))[:100]})
            if "pull_request_target" in ln:
                in_pr_target_job = True
                data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                         "rule": "pull-request-target-trigger",
                                         "evidence": ln.strip()[:100]})
            if _PR_HEAD.search(ln) and ("checkout" in ln.lower() or "ref:" in ln):
                data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                         "rule": "pr-head-checkout",
                                         "evidence": ln.strip()[:100]})
            if in_pr_target_job and _SECRET_USE.search(ln):
                data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                         "rule": "secret-in-untrusted-context",
                                         "evidence": ln.strip()[:100]})
            if _SELF_HOSTED.search(ln) and in_pr_target_job:
                data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                         "rule": "self-hosted-on-untrusted",
                                         "evidence": ln.strip()[:100]})
            rm = _RUN_LINE.match(ln)
            if rm and _FETCH_PIPE.search(rm.group(1)):
                data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                         "rule": "fetch-pipe-shell",
                                         "evidence": rm.group(1).strip()[:100]})
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    data["findings"].sort(key=lambda f: (order.get(f["severity"], 9), f["path"], f["line"]))
    if not files:
        data["note"] = ".github/workflows가 없다 — 이 저장소에는 워크플로 공격 표면이 관찰되지 않는다(표면 부재 관찰, 0건)."
    return data


def render_md(data: Dict[str, Any]) -> str:
    lines = ["# 워크플로 하드닝 게이트 [O]", ""]
    if not data.get("measured"):
        lines.append("- " + str(data.get("note") or "워크플로가 이 트리에 없다 — 0건은 표면 부재 관찰이다."))
        return "\n".join(lines) + "\n"
    fnd = data.get("findings") or []
    lines.append("- 워크플로 %d개 · 발견 %d건 (오프라인 라인 신호 기준, 라인·파일 근거 동봉)" % (
        data["workflows"], len(fnd)))
    if fnd:
        lines += ["", "| 심각도 | 규칙 | 위치 | 근거 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s:%s | %s |" % (f["severity"], f["rule"], f["path"], f["line"],
                                                str(f["evidence"]).replace("|", "\\|")[:90]) for f in fnd[:20]]
        if len(fnd) > 20:
            lines.append("- 외 %d건 (workflow_gate.json)" % (len(fnd) - 20))
    else:
        lines.append("- 알려진 위험 형태 불일치(0건 [O])")
    lines += ["", "규칙: SHA 미고정 uses·pull_request_target+PR head 체크아웃·비신뢰 문맥 시크릿 노출·"
              "self-hosted 비신뢰 트리거·curl|sh. 방어 관점만: 산출물은 이 목록이다."]
    return "\n".join(lines) + "\n"


def write_report(data: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    p1 = os.path.join(out_dir, "workflow_gate.md")
    _write(p1, render_md(data))
    p2 = os.path.join(out_dir, "workflow_gate.json")
    _write(p2, json.dumps(data, ensure_ascii=False, indent=1))
    return [p1, p2]


def high_count(data: Dict[str, Any]) -> int:
    return sum(1 for f in data.get("findings") or [] if f.get("severity") == "HIGH")
