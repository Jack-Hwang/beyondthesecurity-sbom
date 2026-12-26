"""The workflow hardening gate (round 7 - the StepSecurity/Socket-shaped supply-chain check
this tool lacked): every GitHub Actions workflow under ``.github/workflows`` is scanned line
by line for the measured shapes behind the known CI supply-chain incidents - actions pinned
to a mutable ref instead of a commit SHA, ``pull_request_target`` combined with a checkout of
the attacker-controlled PR head, secrets exposed into jobs that can run untrusted code,
self-hosted runners on untrusted triggers, and fetch-piped-to-shell blocks inside ``run:``.
No YAML library is needed: the signals are line-level patterns, measured and reported with
file and line evidence; a workflow matching nothing produces no finding, and a tree without
workflows says the surface is absent. ``--fail-on-high`` turns the report into a CI gate.

AC-1471 replaces the first-pass heuristics with a careful, indentation-aware reader: comment
text (``#`` outside quotes) is stripped before any pattern runs, so a comment mentioning
``pull_request_target`` yields nothing; the untrusted-trigger context is read from the
workflow's own ``on:`` block alone (string, flow-list or block-map/sequence form) rather than
from a per-line flag that never reset; ``run:`` block scalars (``|``/``>``) are read line by
line for curl-to-shell, not just single-line ``run:`` steps; an expression inside ``run`` built
from PR/issue-controlled fields (``github.event.issue.title``/``body``, the pull request's
title/body/head ref/head label, a comment/review body, a push's head commit message, a
discussion, ``github.head_ref``) is HIGH; and a ``secrets.*`` reference is HIGH only when the
same job has checked out PR head content, or the secret is interpolated into a shell in a
workflow an untrusted trigger runs - otherwise MEDIUM, so a standard labeler workflow's
``secrets.GITHUB_TOKEN`` passed through ``with:`` is no longer a false HIGH.
Defence perspective only: the deliverable is the finding list, never an exploit.
AC: BSA-AC-1452, BSA-AC-1471.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_SKIP_DIRS = {".git", "node_modules", "__pycache__"}

_SHA40 = re.compile(r"uses:\s*\S+@([0-9a-fA-F]{40})\b")
_USES = re.compile(r"uses:\s*(\S+)@(\S+)")
_RUN_KEY = re.compile(r"^\s*-?\s*run:\s*(.*)$")
# chomp (+/-) and explicit indentation digit may appear in either order per the YAML spec
_BLOCK_SCALAR = re.compile(r"^[|>][+\-\d]*$")
_MAX_FOLD_CHARS = 4000
_FETCH_PIPE = re.compile(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba)?sh", re.I)
_SECRET_USE = re.compile(r"secrets\.\w+")
_PR_HEAD = re.compile(r"github\.event\.pull_request|refs/pull/")
_SELF_HOSTED = re.compile(r"runs-on:\s*\S*self-hosted", re.I)
_ON_KEY = re.compile(r"^[\"']?on[\"']?\s*:\s*(.*)$")
_TRIGGER_TOKEN = re.compile(r"\b(pull_request_target|workflow_run)\b")
_JOBS_KEY = re.compile(r"^jobs\s*:\s*(.*)$")
_JOB_NAME = re.compile(r"^(\s+)([^\s:#][^:]*):\s*(.*)$")
_EXPR_SPAN = re.compile(r"\$\{\{([^}]*)\}\}")
_PR_CONTROLLED = re.compile(
    r"(?:github\.event\.)?(?:issue\.(?:title|body)|"
    r"pull_request\.(?:title|body|head\.ref|head\.label)|"
    r"comment\.body|review\.body|head_commit\.message|discussion(?:\.\w+)?)|"
    r"github\.head_ref",
    re.I)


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


def _strip_comment(line: str) -> str:
    """Drop a trailing ``#`` comment, but leave ``#`` inside a quoted string alone."""
    out = []
    in_s = False
    in_d = False
    n = len(line)
    for i, c in enumerate(line):
        if in_s:
            out.append(c)
            if c == "'":
                in_s = False
        elif in_d:
            out.append(c)
            if c == '"' and (i == 0 or line[i - 1] != "\\"):
                in_d = False
        elif c == "'":
            in_s = True
            out.append(c)
        elif c == '"':
            in_d = True
            out.append(c)
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        else:
            out.append(c)
    return "".join(out)


def _leading_spaces(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _untrusted_triggers(lines: List[str]) -> Tuple[bool, List[Tuple[int, str]]]:
    """Read ONLY the workflow's own ``on:`` block (every form - scalar, flow list, block map
    or sequence) and report which untrusted triggers it declares, with the line each was found
    on. A mention of ``pull_request_target`` anywhere else in the file (a comment, an ``if:``
    condition, a job name) never counts."""
    for i, ln in enumerate(lines):
        m = _ON_KEY.match(ln)
        if not m:
            continue
        base_indent = _leading_spaces(ln)
        trailing = m.group(1).strip()
        spans = [(i, trailing)] if trailing else []
        if not trailing:
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                if nxt.strip() == "":
                    j += 1
                    continue
                if _leading_spaces(nxt) <= base_indent:
                    break
                spans.append((j, nxt))
                j += 1
        hits = [(ln_no, tm.group(1)) for ln_no, text in spans for tm in _TRIGGER_TOKEN.finditer(text)]
        return (bool(hits), hits)
    return (False, [])


def _job_spans(lines: List[str]) -> List[Tuple[int, int]]:
    """[(start, end), ...] - one half-open line-index span per top-level job under ``jobs:``."""
    jobs_idx = None
    for i, ln in enumerate(lines):
        if _leading_spaces(ln) == 0 and _JOBS_KEY.match(ln):
            jobs_idx = i
            break
    if jobs_idx is None:
        return []
    job_indent = None
    starts: List[int] = []
    for i in range(jobs_idx + 1, len(lines)):
        ln = lines[i]
        if ln.strip() == "":
            continue
        indent = _leading_spaces(ln)
        if indent == 0:
            break
        if job_indent is None:
            job_indent = indent
        if indent == job_indent and _JOB_NAME.match(ln):
            starts.append(i)
    return [(s, starts[k + 1] if k + 1 < len(starts) else len(lines)) for k, s in enumerate(starts)]


def _job_has_pr_head_checkout(lines: List[str], span: Tuple[int, int]) -> bool:
    s, e = span
    return any(_PR_HEAD.search(lines[i]) and ("checkout" in lines[i].lower() or "ref:" in lines[i])
               for i in range(s, e))


def scan(root: str) -> Dict[str, Any]:
    """Score every workflow file; measured line signals only, every finding carries file+line."""
    files = _iter_workflows(root)
    data: Dict[str, Any] = {"root": root, "workflows": len(files), "measured": bool(files),
                            "findings": [], "gaps": []}
    for path in files:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw_lines = fh.read().splitlines()
        except OSError as exc:
            data["gaps"].append("%s unreadable: %s" % (rel, str(exc)[:80]))
            continue
        lines = [_strip_comment(ln) for ln in raw_lines]
        untrusted, trigger_hits = _untrusted_triggers(lines)
        for ln_no, trig in trigger_hits:
            rule = "pull-request-target-trigger" if trig == "pull_request_target" else "workflow-run-trigger"
            data["findings"].append({"path": rel, "line": ln_no + 1, "severity": "HIGH", "rule": rule,
                                     "evidence": lines[ln_no].strip()[:100]})
        spans = _job_spans(lines)
        job_checkout = [_job_has_pr_head_checkout(lines, sp) for sp in spans]

        def _job_checked_out(i: int) -> bool:
            for (s, e), chk in zip(spans, job_checkout):
                if s <= i < e:
                    return chk
            return False

        run_base_indent: Optional[int] = None
        # a folded (`>`) block scalar joins its lines with spaces per the YAML spec, so
        # "curl http://x\n| sh" across two lines is ONE logical command at runtime - a
        # per-line-only check would never see the pipe next to the curl and miss it (AC-1471:
        # "curl-to-shell inside multi-line run blocks shall be found"). run_fold_buf accumulates
        # the folded paragraph so far; run_fold_hit stops re-reporting the same block every line.
        run_is_folded = False
        run_fold_buf = ""
        run_fold_hit = False
        for i, ln in enumerate(lines):
            indent = _leading_spaces(ln)
            run_content: Optional[str] = None
            in_block_continuation = False
            if run_base_indent is not None:
                if ln.strip() == "":
                    in_block_continuation = True
                    run_fold_buf = ""  # a blank line ends a folded paragraph (becomes a literal \n)
                elif indent > run_base_indent:
                    run_content = ln.strip()
                    in_block_continuation = True
                else:
                    run_base_indent = None
                    run_is_folded = False
                    run_fold_buf = ""
                    run_fold_hit = False
            if not in_block_continuation:
                rm = _RUN_KEY.match(ln)
                if rm:
                    trailing = rm.group(1).strip()
                    if trailing == "" or _BLOCK_SCALAR.match(trailing):
                        run_base_indent = indent
                        run_is_folded = trailing.startswith(">")
                        run_fold_buf = ""
                        run_fold_hit = False
                    else:
                        run_content = trailing

            m = _USES.search(ln)
            if m and not _SHA40.search(ln):
                sev = "HIGH" if untrusted else "MEDIUM"
                data["findings"].append({"path": rel, "line": i + 1, "severity": sev,
                                         "rule": "unpinned-action",
                                         "evidence": "%s@%s — 커밋 SHA 고정 아님" % (m.group(1), m.group(2))[:100]})
            if _PR_HEAD.search(ln) and ("checkout" in ln.lower() or "ref:" in ln):
                data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                         "rule": "pr-head-checkout",
                                         "evidence": ln.strip()[:100]})
            if _SECRET_USE.search(ln):
                checked_out = _job_checked_out(i)
                if checked_out or (run_content is not None and untrusted):
                    sev = "HIGH"
                    rule = "secret-in-untrusted-context"
                elif untrusted:
                    sev = "MEDIUM"
                    rule = "secret-in-untrusted-context"
                else:
                    sev = "MEDIUM"
                    rule = "secret-reference"
                data["findings"].append({"path": rel, "line": i + 1, "severity": sev, "rule": rule,
                                         "evidence": ln.strip()[:100]})
            if _SELF_HOSTED.search(ln) and untrusted:
                data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                         "rule": "self-hosted-on-untrusted",
                                         "evidence": ln.strip()[:100]})
            if run_content is not None:
                if run_is_folded and run_base_indent is not None:
                    if len(run_fold_buf) <= _MAX_FOLD_CHARS:
                        run_fold_buf = (run_fold_buf + " " + run_content) if run_fold_buf else run_content
                    if not run_fold_hit and _FETCH_PIPE.search(run_fold_buf):
                        run_fold_hit = True
                        data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                                 "rule": "fetch-pipe-shell",
                                                 "evidence": run_fold_buf[:100]})
                elif _FETCH_PIPE.search(run_content):
                    data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                             "rule": "fetch-pipe-shell",
                                             "evidence": run_content[:100]})
                for em in _EXPR_SPAN.finditer(run_content):
                    if _PR_CONTROLLED.search(em.group(1)):
                        data["findings"].append({"path": rel, "line": i + 1, "severity": "HIGH",
                                                 "rule": "pr-controlled-expression-in-run",
                                                 "evidence": em.group(0)[:100]})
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
    lines += ["", "규칙: SHA 미고정 uses·pull_request_target/workflow_run 트리거·PR head 체크아웃·"
              "비신뢰 문맥 시크릿 노출(체크아웃 또는 셸 보간 시 HIGH, 그 외 MEDIUM)·self-hosted 비신뢰 트리거·"
              "run 블록(단일행·블록 스칼라 모두)의 curl|sh·run 안 PR/이슈 통제 표현식. 방어 관점만: 산출물은 이 목록이다."]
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
