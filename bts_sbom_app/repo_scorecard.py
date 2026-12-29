"""Repository security scorecard (round 19 - OpenSSF Scorecard convergence, clean-room):
a local checkout is assessed against the offline-checkable subset of the Scorecard check
catalogue - 13 checks measured from the tree (workflows, policy files, manifests, git
history) and 7 API-dependent checks reported as unmeasured rather than guessed. Every
measured check carries its counts and named evidence; an aggregate score is computed both
renormalised over measurable weight and strict over all weight, and the report states the
score is a clean-room approximation of the official Scorecard, not that number.
AC: BSA-AC-1534.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
from typing import Any, Dict, List, Optional

# clean-room weight approximation of the published risk levels: Critical=10, High=8, Medium=5, Low=3
_WEIGHT = {"critical": 10, "high": 8, "medium": 5, "low": 3}
_CHECKS = [
    # (name, risk, offline-measurable?)
    ("binary_artifacts", "high", True),
    ("branch_protection", "high", False),
    ("ci_tests", "low", True),
    ("cii_best_practices", "low", False),
    ("code_review", "high", False),
    ("contributors", "low", False),
    ("dangerous_workflow", "critical", True),
    ("dependency_update_tool", "high", True),
    ("fuzzing", "medium", True),
    ("license", "low", True),
    ("maintained", "high", True),
    ("packaging", "medium", True),
    ("pinned_dependencies", "medium", True),
    ("sast", "medium", True),
    ("sbom", "medium", True),
    ("security_policy", "medium", True),
    ("signed_releases", "high", False),
    ("token_permissions", "high", True),
    ("vulnerabilities", "high", False),
    ("webhooks", "critical", False),
]
_UNMEASURABLE = [c[0] for c in _CHECKS if not c[2]]

_BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".a", ".lib", ".bin", ".o", ".obj", ".woff2"}
_SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build"}
_SAST_TOOLS = re.compile(r"codeql|sonarqube|sonarcloud|semgrep|bandit|coverity|clang-analyzer|brakeman|gosec|snyk", re.I)
_TEST_CMDS = re.compile(r"\b(pytest|unittest|go test|npm (run )?test|yarn test|mvn test|gradle (test|check)|tox|cargo test|make test)\b", re.I)
_SBOM_TOOLS = re.compile(r"\b(syft|cyclonedx|cyclonedx-|spdx|sbom)\b", re.I)
_FUZZ_TOOLS = re.compile(r"\b(oss-fuzz|clusterfuzzlite|atheris|go-fuzz|libfuzzer|afl)\b", re.I)
_USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", re.M)
_SHA_PIN = re.compile(r"@[0-9a-f]{40}$|@sha256:[0-9a-f]{64}$|^docker://.*@sha256:")
_DANGEROUS = re.compile(r"pull_request_target")
_UNTRUSTED_REF = re.compile(r"ref:\s*\$\{\{\s*github\.event\.(pull_request|issue)", re.I)
_LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENSE-MIT", "COPYING", "COPYING.md", "LICENCE")
_MAINTAINED_DAYS = 90


def _find_workflows(root: str) -> List[str]:
    wf = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(wf):
        return []
    return sorted(os.path.join(wf, f) for f in os.listdir(wf) if f.endswith((".yml", ".yaml")))


def _read(p: str) -> str:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _check(name: str, risk: str, status: str, value: Any, evidence: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"name": name, "risk": risk, "weight": _WEIGHT[risk], "status": status,
            "value": value, "evidence": evidence or []}


def _measured_workflow_checks(root: str, workflows: List[str]) -> List[Dict[str, Any]]:
    texts = {w: _read(w) for w in workflows}
    # token permissions: top-level or job-level permissions block; write-all is a violation
    declared = 0
    write_all = []
    for w, t in texts.items():
        if re.search(r"^permissions:", t, re.M) or re.search(r"^\s{2,}permissions:\s*\S", t, re.M):
            declared += 1
        if re.search(r"^permissions:\s*write-all", t, re.M):
            write_all.append(os.path.relpath(w, root).replace(os.sep, "/"))
    tp = _check("token_permissions", "high",
                "pass" if declared and not write_all else ("fail" if write_all or workflows and not declared else "unmeasured"),
                "%d of %d workflows declare a permissions block, %d write-all" % (declared, len(texts), len(write_all)),
                write_all)
    # pinned dependencies: uses: refs pinned by full sha or digest
    pinned = unpinned = 0
    unpinned_names: List[str] = []
    for t in texts.values():
        for m in _USES_LINE.finditer(t):
            ref = m.group(1)
            if _SHA_PIN.search(ref):
                pinned += 1
            else:
                unpinned += 1
                unpinned_names.append(ref)
    pin_ratio = round(pinned / (pinned + unpinned), 2) if pinned + unpinned else None
    pd = _check("pinned_dependencies", "medium",
                "pass" if pin_ratio == 1.0 else ("fail" if pin_ratio is not None else "unmeasured"),
                "%d pinned of %d action refs, ratio %s" % (pinned, pinned + unpinned, pin_ratio),
                unpinned_names[:10])
    # dangerous workflow: pull_request_target + untrusted ref checkout
    dangerous: List[str] = []
    for w, t in texts.items():
        if _DANGEROUS.search(t) and _UNTRUSTED_REF.search(t):
            dangerous.append(os.path.relpath(w, root).replace(os.sep, "/"))
    dw = _check("dangerous_workflow", "critical",
                "pass" if workflows and not dangerous else ("fail" if dangerous else "unmeasured"),
                "%d of %d workflows combine pull_request_target with an untrusted ref checkout" % (len(dangerous), len(texts)),
                dangerous)
    blob = "\n".join(texts.values())
    sast = _check("sast", "medium", ("pass" if _SAST_TOOLS.search(blob) else "fail") if workflows else "unmeasured",
                  "%d of %d workflows name a static analysis tool" % (len(_SAST_TOOLS.findall(blob)), len(texts)))
    ci = _check("ci_tests", "low", ("pass" if _TEST_CMDS.search(blob) else "fail") if workflows else "unmeasured",
                "%d test runner mentions in %d workflows" % (len(_TEST_CMDS.findall(blob)), len(texts)))
    fz = _check("fuzzing", "medium", ("pass" if _FUZZ_TOOLS.search(blob) else "fail") if workflows else "unmeasured",
                "%d fuzzing tool mentions in %d workflows" % (len(_FUZZ_TOOLS.findall(blob)), len(texts)))
    sbom = _check("sbom", "medium", ("pass" if _SBOM_TOOLS.search(blob) else "fail") if workflows else "unmeasured",
                  "%d SBOM tool mentions in %d workflows" % (len(_SBOM_TOOLS.findall(blob)), len(texts)))
    return [tp, pd, dw, sast, ci, fz, sbom]


def _last_commit_days(root: str) -> Optional[int]:
    try:
        out = subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=root,
                             capture_output=True, text=True, timeout=30)
        if out.returncode != 0 or not out.stdout.strip():
            return None
        ts = int(out.stdout.strip())
        return max(0, (datetime.datetime.now() - datetime.datetime.fromtimestamp(ts)).days)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def _measured_tree_checks(root: str) -> List[Dict[str, Any]]:
    # binary artifacts
    binaries: List[str] = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in _SKIP_DIRS]
        for fn in fns:
            if os.path.splitext(fn)[1].lower() in _BINARY_EXTS:
                binaries.append(os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/"))
    ba = _check("binary_artifacts", "high", "fail" if binaries else "pass",
                "%d committed binaries" % len(binaries), binaries[:10])
    # dependency update tool
    dut_files = [f for f in ("dependabot.yml", "dependabot.yaml") if os.path.isfile(os.path.join(root, ".github", f))]
    if os.path.isfile(os.path.join(root, "renovate.json")) or os.path.isfile(os.path.join(root, "renovate.json5")):
        dut_files.append("renovate")
    dut = _check("dependency_update_tool", "high", "pass" if dut_files else "fail",
                 "%d update tool manifests" % len(dut_files), dut_files)
    # security policy
    sp_paths = [os.path.join(root, d, "SECURITY.md") for d in (".", ".github", "docs")]
    sp_hits = [p for p in sp_paths if os.path.isfile(p)]
    sp = _check("security_policy", "medium", "pass" if sp_hits else "fail",
                "%d SECURITY.md locations" % len(sp_hits),
                [os.path.relpath(p, root).replace(os.sep, "/") for p in sp_hits])
    # license
    lic = [f for f in os.listdir(root) if f.upper() in _LICENSE_NAMES] if os.path.isdir(root) else []
    li = _check("license", "low", "pass" if lic else "fail", "%d licence files at root" % len(lic), lic)
    # packaging manifests
    pkgs = [f for f in ("pyproject.toml", "setup.py", "setup.cfg", "package.json", "Cargo.toml", "go.mod", "pom.xml")
            if os.path.isfile(os.path.join(root, f))]
    pk = _check("packaging", "medium", "pass" if pkgs else "fail",
                "%d package manifests" % len(pkgs), pkgs)
    # maintained: days since last commit, unmeasured without git
    days = _last_commit_days(root)
    mt = _check("maintained", "high",
                "pass" if days is not None and days <= _MAINTAINED_DAYS else ("fail" if days is not None else "unmeasured"),
                "last commit %s days ago (threshold %d)" % (days, _MAINTAINED_DAYS))
    return [ba, dut, sp, li, pk, mt]


def assess(root: str) -> Dict[str, Any]:
    """Assess a local checkout against the offline-checkable Scorecard subset."""
    root = os.path.abspath(root)
    workflows = _find_workflows(root)
    checks = _measured_workflow_checks(root, workflows) + _measured_tree_checks(root)
    by_name = {c["name"]: c for c in checks}
    for name, risk in ((n, dict((cn, r) for cn, r, _ in _CHECKS)[n]) for n in _UNMEASURABLE):
        by_name.setdefault(name, _check(name, risk, "unmeasured",
                                        "requires repository API access - not measurable offline"))
    ordered = [by_name[c[0]] for c in _CHECKS]
    measured = [c for c in ordered if c["status"] != "unmeasured"]
    passed = [c for c in measured if c["status"] == "pass"]
    failed = [c for c in measured if c["status"] == "fail"]
    w_all = sum(c["weight"] for c in ordered)
    w_meas = sum(c["weight"] for c in measured)
    w_pass = sum(c["weight"] for c in passed)
    score_renorm = round(10.0 * w_pass / w_meas, 1) if w_meas else None
    score_strict = round(10.0 * w_pass / w_all, 1) if w_all else None
    return {
        "root": root,
        "checks": ordered,
        "measured_count": len(measured), "passed_count": len(passed), "failed_count": len(failed),
        "unmeasured_names": [c["name"] for c in ordered if c["status"] == "unmeasured"],
        "score_renormalised": score_renorm, "score_strict": score_strict,
        "weight": {"all": w_all, "measured": w_meas, "passed": w_pass},
        "workflows_scanned": len(workflows),
        "note": "본 점수는 공식 Scorecard의 클린룸 근사다 - 공식 점수가 아니다. API 필요 7체크는 "
                "unmeasured이며 재정규화 점수는 이를 제외해 낙관적이다 - 엄격 점수를 함께 본다.",
    }


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 저장소 보안 스코어카드 [O]", ""]
    lines += ["- 측정 %d / 통과 %d / 실패 %d / 미측정 %d (workflow %d개 스캔)" % (
        res["measured_count"], res["passed_count"], res["failed_count"],
        len(res["unmeasured_names"]), res["workflows_scanned"])]
    lines += ["- 점수: 재정규화 %.1f / 10 · 엄격 %.1f / 10 (미측정을 0으로)" % (
        res["score_renormalised"], res["score_strict"]), ""]
    lines += ["| 체크 | 위험도 | 상태 | 측정값 |", "|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s |" % (c["name"], c["risk"], c["status"], c["value"]) for c in res["checks"]]
    lines += ["", "미측정: %s" % ", ".join(res["unmeasured_names"])]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "repo_scorecard.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "repo_scorecard.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
