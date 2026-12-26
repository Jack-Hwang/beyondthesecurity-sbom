"""The fix-PR pack (commercial parity round 4 - the Snyk/Mend daily-use feature this tool
lacked): from one analysed record's remediation plans it generates the ready-to-USE pull
request content - per upgrade a titled PR body (why: the resolved advisory ids, what: the
exact manifest edit per ecosystem, verification: the tool's own measured verify result,
rollback: the revert command), a rollup for the family-aligned batch, and the branch
commands. What stays deliberately HUMAN is pressing the button: nothing is pushed, no
forge is contacted - the pack says so in every document (the HITL boundary, unchanged).
A plan whose verification failed or whose candidate does not exist is marked as such and
never presented as a clean upgrade.
AC: BSA-AC-1444.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional, Tuple

# (target file, edit, local command). Maven: `versions:set` would change the PROJECT's own version, so the dependency goal
# `versions:use-dep-version` is the one that applies.
_EDIT_SPEC = {
    "pypi": ("requirements.txt / pyproject.toml", "`<pkg>==<CURRENT>` → `<pkg>==<SAFE>`", 'pip install "<pkg>==<SAFE>"'),
    "npm": ("package.json + lockfile", '"dependencies.<pkg>": "<CURRENT>" → "^<SAFE>"', "npm install <pkg>@<SAFE>"),
    "maven": ("pom.xml", "<dependency> <version> <CURRENT> → <SAFE> (버전이 ${property} 선언이면 그 property를 수정)",
              'mvn versions:use-dep-version -Dincludes="<pkg>" -DdepVersion=<SAFE> -DforceVersion=true'),
    "composer": ("composer.json + composer.lock", '"<pkg>": "<CURRENT>" → "<SAFE>"', "composer update <pkg>"),
    "go": ("go.mod", "require <pkg> <CURRENT> → <SAFE>", "go get <pkg>@<SAFE>"),
}
# A transitive package is not declared in the manifest: pin it where the ecosystem allows instead of adding it as direct.
_TRANSITIVE_SPEC = {
    "npm": ("package.json + lockfile", '"overrides": {"<pkg>": "<SAFE>"} 추가 (yarn은 "resolutions")', "npm install"),
    "maven": ("pom.xml", "<dependencyManagement>에 <pkg>의 <version> <SAFE> 고정", 'mvn dependency:tree -Dincludes="<pkg>"'),
    # Composer has no overrides key; a lock-only update keeps it transitive. ``-W`` moves what the package depends on,
    # never what constrains it - ``why-not`` names those
    "composer": ("composer.lock", "전이 의존성 <pkg> <CURRENT> → <SAFE> 이상 (composer.json은 그대로). 상위 패키지 제약이 "
                 "막으면 `composer why-not <pkg> <SAFE>`로 찾아 그 패키지를 올림", "composer update <pkg> -W"),
}
# npm packages installed by another manager: its own lockfile is what has to move (npm would write a second one).
_JS_LOCKS = {"yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm", "bun.lock": "bun", "bun.lockb": "bun"}
_JS_OVERRIDE = {"yarn": '"resolutions": {"<pkg>": "<SAFE>"}', "pnpm": '"pnpm": {"overrides": {"<pkg>": "<SAFE>"}}',
                "bun": '"overrides": {"<pkg>": "<SAFE>"}'}
# Go's standard library and toolchain are not modules in go.mod: the toolchain that BUILDS the binary is what changes.
_GO_TOOLCHAIN = ("go.mod", "`toolchain` 지시자 → <SAFE> 이상, 그 툴체인으로 다시 빌드", "go get toolchain@<SAFE>")


def _versions_for(eco: str, name: str, cur: str, safe: str) -> Tuple[str, str]:
    """Versions as the ecosystem's own tools write them: Go needs the v prefix, its stdlib/toolchain the go prefix."""
    if eco != "go":
        return cur, safe
    if name in ("stdlib", "toolchain"):
        return tuple("go" + v.lstrip("v") if v and not v.startswith("go") else v for v in (cur, safe))  # type: ignore
    return tuple("v" + v if v and not v.startswith("v") else v for v in (cur, safe))  # type: ignore


def _js_manager(files: List[str]) -> str:
    """The package manager whose lockfile lists the component; npm when no other lockfile is recorded."""
    for f in files or []:
        manager = _JS_LOCKS.get(os.path.basename(str(f)).lower())
        if manager:
            return manager
    return "npm"


def _edit_for(eco: str, name: str, relationship: str, cur: str, safe: str,
              files: Optional[List[str]] = None) -> Tuple[str, str, str]:
    manager = _js_manager(files or []) if eco == "npm" else ""
    if eco == "go" and name in ("stdlib", "toolchain"):
        spec = _GO_TOOLCHAIN
    elif relationship == "transitive" and eco in _TRANSITIVE_SPEC:
        spec = _TRANSITIVE_SPEC[eco]
    else:
        spec = _EDIT_SPEC.get(eco, ("매니페스트/잠금파일", "%s → %s" % (cur or "?", safe or "?"),
                                    "패키지 매니저의 표준 upgrade 명령"))
    if manager not in ("", "npm"):                   # edit package.json as stated, then let that manager relock
        spec = ((spec[0], _JS_OVERRIDE[manager] + " 추가", manager + " install") if relationship == "transitive"
                else (spec[0], spec[1], manager + " install"))
    pkg = "*:" + name if eco == "maven" and ":" not in name else name      # a bare artifactId is not a groupId
    fill = lambda s: s.replace("<pkg>", pkg if "-Dincludes" in s else name).replace("<CURRENT>", cur or "?").replace(
        "<SAFE>", safe or "?")
    location, edit, cmd = spec
    return location, fill(edit), fill(cmd)


_UNSAFE_PATH_CHARS = str.maketrans({c: "_" for c in '<>:"/\\|?*'})


def _slug(name: str) -> str:
    """A component name turned into one path segment on every OS. A Maven name is ``groupId:artifactId`` (the
    colon is how ``remediate.py`` itself tells Maven apart) - on Windows that colon reads as a drive separator
    and ``os.makedirs`` raises ``NotADirectoryError`` for it, same as the other reserved characters."""
    return (name or "pkg").translate(_UNSAFE_PATH_CHARS)


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _eco(p: Dict[str, Any]) -> str:
    eco = str(p.get("ecosystem") or "").lower()
    return "go" if eco == "golang" else eco


def _verify_line(p: Dict[str, Any]) -> str:
    v = p.get("verification") or {}
    method = str(v.get("method") or "not_run")
    clean = v.get("clean")
    parts = ["검증: method=%s" % method]
    if clean is True:
        parts.append("clean=True(재스캔 잔여 0건)")
    elif clean is False:
        parts.append("clean=False(잔여 %s) — 이 PR은 미해결 사항을 명시해야 한다" % (v.get("residual") or "?"))
    else:
        parts.append("clean=미측정 — 머지 전 재스캔 필수")
    if v.get("exists") is False:
        parts.append("후보 버전 미게재 확인 — 이 계획은 실행 불가")
    return ", ".join(parts)


def pr_body(rec: Dict[str, Any], p: Dict[str, Any], *, branch_prefix: str = "bts-sbom/fix") -> Dict[str, Any]:
    """One upgrade's PR title + body, from the plan's measured fields only."""
    name = str(p.get("component") or "")
    eco = _eco(p)
    cur, safe = _versions_for(eco, name, str(p.get("current_version") or ""), str(p.get("safe_version") or ""))
    relationship = str(p.get("relationship") or "")
    n_resolved = len(p.get("clears") or [])
    n_remaining = len(p.get("uncleared") or [])
    title = "fix(deps): upgrade %s %s → %s (%s, %d advisory 해소)" % (
        name, cur or "?", safe or "?", eco, n_resolved)
    location, edit, cmd = _edit_for(eco, name, relationship, cur, safe, p.get("files"))
    sev = str(p.get("max_severity") or "UNKNOWN")
    risk = str(p.get("breaking_risk") or "low")
    vulns = {str(v.get("id")): v for v in rec.get("vulns") or []}
    lines = [
        "## Why",
        "- 이 업그레이드는 %d개 어드바이저리를 해소한다: %s" % (n_resolved, ", ".join(sorted(p.get("clears") or [])) or "—"),
        "- 최고 심각도 **%s** (CVSS %s)" % (sev, p.get("max_cvss") if p.get("max_cvss") is not None else "미측정"),
    ]
    if n_remaining:
        lines.append("- ⚠️ 해소되지 않는 %d건이 남는다: %s — 본문에 명시됐으므로 리뷰어가 알 수 있다" % (
            n_remaining, ", ".join(sorted(p.get("uncleared") or []))))
    lines += ["", "## What",
              "- 대상 파일: `%s`" % location,
              "- 의존 관계: %s" % {"direct": "직접", "transitive": "전이(매니페스트에 직접 선언 없음)"}.get(relationship, "미측정"),
              "- 변경: %s" % edit,
              "- 로컬 확인: `%s`" % cmd,
              "- %s위험도: **%s** (%s)" % ("메이저 범프 — " if p.get("major_bump") else "", risk,
                                          "메이저 버전 이동" if p.get("major_bump") else "같은 메이저 내 패치")]
    files = p.get("files") or []
    if files:
        lines.append("- 기록된 관련 파일: %s" % ", ".join("`%s`" % f for f in files[:6]))
    lines += ["", "## Verification", "- " + _verify_line(p)]
    lines += ["", "## Rollback",
              "```bash", "git revert <merge-commit>   # 또는 %s 브랜치 삭제" % branch_prefix, "```",
              "", "---",
              "이 원고는 bts-sbom이 분석 레코드의 측정값으로 생성했다. **발사(브랜치·커밋·PR 생성)는 사람 몫이다** —",
              "도구는 어디에도 푸시하지 않는다(HITL 경계). 라이선스 변경 여부는 업그레이드 후 재스캔 diff로 확인한다."]
    return {"component": name, "ecosystem": eco, "title": title, "resolved": n_resolved,
            "remaining": n_remaining, "breaking_risk": risk, "status": str(p.get("status") or ""),
            "current": cur, "safe": safe,
            "body": "\n".join(lines) + "\n"}


def pr_pack(rec: Dict[str, Any], out_dir: str, *, branch_prefix: str = "bts-sbom/fix") -> Dict[str, Any]:
    """Generate the fix-PR pack for every upgrade plan; no_fix plans are listed, not dressed up."""
    plans = [p for p in rec.get("plans") or [] if p.get("status") == "upgrade"]
    no_fix = [p for p in rec.get("plans") or [] if p.get("status") != "upgrade"]
    os.makedirs(out_dir, exist_ok=True)
    entries: List[Dict[str, Any]] = []
    for i, p in enumerate(sorted(plans, key=lambda x: (str(x.get("max_severity")) not in ("CRITICAL",), x.get("component") or "")), 1):
        e = pr_body(rec, p, branch_prefix=branch_prefix)
        slug = _slug(str(p.get("component") or "pkg"))
        d = os.path.join(out_dir, slug)
        _write(os.path.join(d, "PR_BODY.md"), e["body"])
        e["path"] = os.path.join(d, "PR_BODY.md")
        entries.append(e)
    idx = ["# 수정 PR 원고 묶음 — %s" % rec.get("name", ""),
           "작성: %s · 발사는 사람 몫(도구는 푸시하지 않는다)" % datetime.datetime.now().astimezone().isoformat(timespec="seconds"), ""]
    if entries:
        idx += ["| # | 패키지 | 업그레이드 | 해소/잔여 | 위험 | PR 원고 |", "|---|---|---|---|---|---|"]
        idx += ["| %d | %s | %s→%s | %d/%d | %s | `%s` |" % (
            i, e["component"], e["current"] or "?", e["safe"] or "?", e["resolved"], e["remaining"], e["breaking_risk"],
            os.path.relpath(e["path"], out_dir).replace(os.sep, "/")) for i, e in enumerate(entries, 1)]
    if no_fix:
        idx += ["", "## no_fix — 업그레이드 계획이 없는 발견 (%d건)" % len(no_fix)]
        idx += ["- %s (%s): 수정 버전 미확보 — 원인은 계획의 uncleared/verification 참조" % (
            p.get("component"), p.get("current_version")) for p in no_fix[:10]]
    idx += ["", "## 브랜치 명령 (사람이 실행 — HITL)", "```bash",
            "git checkout -b %s/<패키지>" % branch_prefix,
            "# PR_BODY.md 의 What 절을 적용 → 로컬 재스캔 → diff로 라이선스 변동 확인 → 커밋·푸시·PR 생성", "```"]
    p1 = os.path.join(out_dir, "rollup.md")
    _write(p1, "\n".join(idx) + "\n")
    p2 = os.path.join(out_dir, "fixpr.json")
    data = {"project": rec.get("name", ""), "branch_prefix": branch_prefix,
            "prs": [{k: e[k] for k in ("component", "ecosystem", "title", "resolved", "remaining", "breaking_risk", "status", "path")} for e in entries],
            "no_fix": len(no_fix), "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds")}
    _write(p2, json.dumps(data, ensure_ascii=False, indent=1))
    return {"project": rec.get("name", ""), "prs": len(entries), "no_fix": len(no_fix),
            "artifacts": [p1, p2] + [e["path"] for e in entries]}
