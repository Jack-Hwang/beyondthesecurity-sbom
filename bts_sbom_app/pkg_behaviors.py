"""The package-behavior audit (commercial-parity: the install-script attack class that
Socket.dev/Snyk class tools treat as first-class): every ``package.json`` in the measured
source tree is read for lifecycle scripts, and the commands inside them are matched against
offline patterns for the known install-time attack shapes - network fetch piped into a shell,
``eval``/``node -e`` execution, base64-obfuscated payloads, remote ``npx`` resolution, plain-HTTP
downloads, and the deprecated auto-running ``prepublish`` hook. Everything is measured from the
tree; a tree with no manifests reports that explicitly instead of 0 findings as a clean bill.

AC-1470 widens the surface: lifecycle scripts of INSTALLED node_modules packages (scoped and
nested trees included) are scanned too and labelled "dependency" vs the project's own "project"
scripts - a dependency's postinstall is exactly where real install-script attacks land, and the
old code skipped node_modules outright. A lifecycle script that shells out to a local file
(``node x.js``) has that file read and scanned under the same rules, bounded by file count and
size caps that are named when hit. A package.json that declares dependencies with no node_modules
tree on disk is reported as "dependency scripts not measured", never folded into a clean 0.
Python's ``setup.py`` (its own install-time hook mechanism - arbitrary code at import time plus
``cmdclass`` overrides) is scanned under the same offline patterns.
Defence perspective only: the output is the finding list, never an attack.
AC: BSA-AC-1438, BSA-AC-1470.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", "dist", "build"}
_MAX_FILES = 2000
_MAX_SCRIPT_CHARS = 4000
_MAX_INVOKED_FILES = 200
_MAX_INVOKED_BYTES = 200_000
_MAX_SETUPPY_BYTES = 200_000
_MAX_GYP_BYTES = 200_000

# (rule id, severity, regex over the script text) - offline patterns, no network, no execution
_RULES = [
    ("fetch-pipe-shell", "HIGH",
     re.compile(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba)?sh", re.I)),
    ("eval-exec", "HIGH", re.compile(r"\beval\s*\(|node\s+(-e|--eval)\b", re.I)),
    ("base64-obfuscated", "HIGH",
     re.compile(r"(base64\s+(-d|--decode)|fromCharCode|Buffer\.from\([^)]*['\"]base64['\"]\))[^|;&]*\|\s*(ba)?sh|"
                r"atob\s*\(", re.I)),
    ("powershell-encoded", "HIGH", re.compile(r"powershell\b[^|;&]*-enc(odedcommand)?\b", re.I)),
    ("remote-npx", "MEDIUM", re.compile(r"\bnpx\s+(--yes\s+)?(@?[\w@/.\-]+)@(latest|\d|git\b|https?:)")),  # noqa: W605
    ("plain-http-download", "MEDIUM", re.compile(r"(curl|wget)\s+http://", re.I)),
    ("git-remote-script", "MEDIUM", re.compile(r"git\+https?://|git clone\b", re.I)),
]
# the hooks that run automatically on install (npm docs): prepublish is deprecated and runs on `npm install` of a git dep
_AUTO_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_DEPRECATED_HOOKS = ("prepublish",)
# a lifecycle script shelling out to a local file - that file is followed and scanned too
# (node x.js, sh/bash/zsh x.sh, and a bare ./x.sh / ../x.sh direct execution)
_NODE_INVOKE = re.compile(r"\bnode\s+([^\s|;&><]+\.(?:js|cjs|mjs))\b")
_SH_INVOKE = re.compile(r"\b(?:sh|bash|zsh)\s+([^\s|;&><]+\.sh)\b")
_BARE_SH_INVOKE = re.compile(r"(?:^|[\s;&|(])(\.{1,2}/[^\s|;&><]+\.sh)\b")
_INVOKE_RULES = (_NODE_INVOKE, _SH_INVOKE, _BARE_SH_INVOKE)
_CMDCLASS_RE = re.compile(r"\bcmdclass\s*=")
_GYP_ACTION_RE = re.compile(r"[\"']actions?[\"']\s*:")


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _inside(real_root: str, path: str) -> bool:
    try:
        return os.path.commonpath([real_root, os.path.realpath(path)]) == real_root
    except (OSError, ValueError):
        return False


def _iter_manifests(root: str):
    """Yield (kind, in_node_modules, path) for every package.json / setup.py / binding.gyp
    under root. node_modules (nested and scoped packages included) is walked, not skipped -
    that is the AC-1470 fix. ``followlinks=True`` so a yarn/pnpm layout (``node_modules/<pkg>``
    is itself a symlink into a flat store, or symlinked peer deps inside it) is actually
    descended into - the realpath bookkeeping below both breaks symlink cycles (so a tree that
    links back on itself cannot loop forever) and refuses to follow a symlink that points
    outside the analysed tree (the same sandboxing _scan_invoked_script applies to a followed
    ``node x.js`` target). Bounded by _MAX_FILES as a hard safety net; the caller applies its
    own (overridable) cap on top and marks the result truncated.
    """
    n = 0
    try:
        real_root = os.path.realpath(root)
    except OSError:
        return
    seen_real_dirs = {real_root}
    for dp, dns, fns in os.walk(root, followlinks=True):
        kept = []
        for d in sorted(dns):
            if d in _SKIP_DIRS:
                continue
            try:
                real_child = os.path.realpath(os.path.join(dp, d))
            except OSError:
                continue
            if real_child in seen_real_dirs:
                continue  # already visited: symlink cycle, or two paths converging on one dir
            try:
                inside = os.path.commonpath([real_root, real_child]) == real_root
            except ValueError:
                inside = False
            if not inside:
                continue  # never follow a symlink out of the analysed tree
            seen_real_dirs.add(real_child)
            kept.append(d)
        dns[:] = kept
        rel = os.path.relpath(dp, root)
        in_deps = "node_modules" in (rel.split(os.sep) if rel != "." else [])
        for filename, kind in (("package.json", "npm"), ("setup.py", "setup"), ("binding.gyp", "gyp")):
            if filename not in fns:
                continue
            n += 1
            if n > _MAX_FILES:
                return
            path = os.path.join(dp, filename)
            # a FILE symlink can point anywhere on the host (a cloned repository keeps them): never read outside the tree
            if os.path.islink(path) and not _inside(real_root, path):
                kind = "outside"
            yield (kind, in_deps and kind != "setup", path)


def script_risks(scripts: Dict[str, Any], path: str, origin: str = "project") -> List[Dict[str, Any]]:
    """The findings for one manifest's ``scripts`` object; measured patterns only, no execution.
    ``origin`` is "project" (the analysed project's own package.json) or "dependency" (a package
    installed under node_modules) - the AC-1470 label so a vendored postinstall is never read as
    the project's own script.
    """
    out: List[Dict[str, Any]] = []
    for hook, body in sorted((scripts or {}).items()):
        if not isinstance(body, str) or not body.strip():
            continue
        text = body[:_MAX_SCRIPT_CHARS]
        for rule, sev, rx in _RULES:
            m = rx.search(text)
            if m:
                out.append({"path": path, "script": hook, "severity": sev, "rule": rule, "origin": origin,
                            "evidence": text[max(0, m.start() - 20):m.end() + 40][:120]})
        if hook in _DEPRECATED_HOOKS:
            out.append({"path": path, "script": hook, "severity": "MEDIUM", "rule": "deprecated-prepublish",
                        "origin": origin,
                        "evidence": "prepublish runs on install of git dependencies (deprecated hook)"})
        elif hook in _AUTO_HOOKS and rule_free(text) and len(text) > 0:
            out.append({"path": path, "script": hook, "severity": "INFO", "rule": "auto-run-hook", "origin": origin,
                        "evidence": text[:120]})
    return out


def rule_free(text: str) -> bool:
    return not any(rx.search(text) for _, _, rx in _RULES)


def _scan_invoked_script(invoked: str, pkg_dir: str, root: str, manifest_rel: str, hook: str,
                          origin: str, data: Dict[str, Any]) -> None:
    """Follow a ``node x.js`` lifecycle command to the local file it runs and scan that file's
    text under the same rules - bounded by _MAX_INVOKED_FILES/_MAX_INVOKED_BYTES, and never
    followed outside the analysed tree (path traversal guard)."""
    if data["invoked_scripts_scanned"] + data["invoked_scripts_skipped"] >= _MAX_INVOKED_FILES:
        data["invoked_scripts_skipped"] += 1
        return
    candidate = os.path.normpath(os.path.join(pkg_dir, invoked))
    try:
        real_root = os.path.realpath(root)
        real_candidate = os.path.realpath(candidate)
    except OSError:
        data["invoked_scripts_skipped"] += 1
        return
    try:
        inside = os.path.commonpath([real_root, real_candidate]) == real_root
    except ValueError:
        inside = False
    if not inside or not os.path.isfile(real_candidate):
        data["invoked_scripts_skipped"] += 1
        return
    try:
        if os.path.getsize(real_candidate) > _MAX_INVOKED_BYTES:
            data["invoked_scripts_skipped"] += 1
            return
        with open(real_candidate, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(_MAX_INVOKED_BYTES)
    except OSError:
        data["invoked_scripts_skipped"] += 1
        return
    data["invoked_scripts_scanned"] += 1
    label = "%s -> %s" % (hook, os.path.relpath(real_candidate, root).replace(os.sep, "/"))
    for rule, sev, rx in _RULES:
        m = rx.search(text)
        if m:
            data["findings"].append({"path": manifest_rel, "script": label, "severity": sev, "rule": rule,
                                     "origin": origin,
                                     "evidence": text[max(0, m.start() - 20):m.end() + 40][:120]})


def _audit_package_json(path: str, root: str, in_deps: bool, data: Dict[str, Any]) -> None:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            pkg = json.load(fh)
    except (OSError, ValueError):
        data["unparsed"] += 1
        return
    if in_deps:
        data["dependency_tree_present"] = True
    else:
        deps = pkg.get("dependencies") if isinstance(pkg.get("dependencies"), dict) else {}
        dev_deps = pkg.get("devDependencies") if isinstance(pkg.get("devDependencies"), dict) else {}
        if deps or dev_deps:
            data["dependency_declared"] = True
            # AC-1470 fix: track the DECLARING PROJECT'S OWN directory too, so a monorepo where
            # one sub-project's node_modules is present can no longer mask another sub-project
            # whose dependencies were never installed (see the per-project gap check in audit()).
            proj_rel = os.path.relpath(os.path.dirname(path), root).replace(os.sep, "/")
            if proj_rel not in data["_declaring_dirs"]:
                data["_declaring_dirs"].append(proj_rel)
    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    if not scripts:
        return
    data["manifests"] += 1
    data["dependency_manifests" if in_deps else "project_manifests"] += 1
    data["scripts_seen"] += len(scripts)
    origin = "dependency" if in_deps else "project"
    data["findings"].extend(script_risks(scripts, rel, origin=origin))
    pkg_dir = os.path.dirname(path)
    for hook, body in sorted(scripts.items()):
        if not isinstance(body, str):
            continue
        seen_invoked = set()
        for rx in _INVOKE_RULES:
            for m in rx.finditer(body):
                invoked = m.group(1)
                if invoked in seen_invoked:
                    continue  # e.g. "sh ./x.sh" matches both the sh- and bare-invoke patterns
                seen_invoked.add(invoked)
                _scan_invoked_script(invoked, pkg_dir, root, rel, hook, origin, data)


def _audit_setup_py(path: str, root: str, data: Dict[str, Any]) -> None:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    try:
        size = os.path.getsize(path)
    except OSError:
        data["setup_py_unparsed"] += 1
        return
    if size > _MAX_SETUPPY_BYTES:
        data["setup_py_unparsed"] += 1
        data["gaps"].append("%s: %d바이트 > 한도(%d) — 미측정" % (rel, size, _MAX_SETUPPY_BYTES))
        return
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        data["setup_py_unparsed"] += 1
        return
    data["setup_py_scanned"] += 1
    found_any = False
    for rule, sev, rx in _RULES:
        m = rx.search(text)
        if m:
            found_any = True
            data["findings"].append({"path": rel, "script": "setup.py", "severity": sev, "rule": rule,
                                     "origin": "project",
                                     "evidence": text[max(0, m.start() - 20):m.end() + 40][:120]})
    if not found_any and _CMDCLASS_RE.search(text):
        data["findings"].append({"path": rel, "script": "setup.py", "severity": "INFO",
                                 "rule": "setup-py-cmdclass", "origin": "project",
                                 "evidence": "cmdclass override runs custom code on install/develop"})


def _audit_binding_gyp(path: str, root: str, in_deps: bool, data: Dict[str, Any]) -> None:
    """``binding.gyp`` is node-gyp's own install-time hook mechanism (its ``action`` blocks run
    arbitrary commands during ``npm install`` of a native addon) - scanned under the same
    offline text patterns as setup.py, never parsed as gyp/JS, bounded the same way."""
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    try:
        size = os.path.getsize(path)
    except OSError:
        data["gyp_unparsed"] += 1
        return
    if size > _MAX_GYP_BYTES:
        data["gyp_unparsed"] += 1
        data["gaps"].append("%s: %d바이트 > 한도(%d) — 미측정" % (rel, size, _MAX_GYP_BYTES))
        return
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        data["gyp_unparsed"] += 1
        return
    data["gyp_scanned"] += 1
    origin = "dependency" if in_deps else "project"
    found_any = False
    for rule, sev, rx in _RULES:
        m = rx.search(text)
        if m:
            found_any = True
            data["findings"].append({"path": rel, "script": "binding.gyp", "severity": sev, "rule": rule,
                                     "origin": origin,
                                     "evidence": text[max(0, m.start() - 20):m.end() + 40][:120]})
    if not found_any and _GYP_ACTION_RE.search(text):
        data["findings"].append({"path": rel, "script": "binding.gyp", "severity": "INFO",
                                 "rule": "gyp-action", "origin": origin,
                                 "evidence": "gyp action block runs a command at build/install time"})


def audit(root: str, *, max_files: int = _MAX_FILES) -> Dict[str, Any]:
    """Walk the tree's package.json / setup.py / binding.gyp manifests and score their
    lifecycle scripts."""
    data: Dict[str, Any] = {
        "root": root, "manifests": 0, "project_manifests": 0, "dependency_manifests": 0,
        "scripts_seen": 0, "unparsed": 0, "findings": [], "max_files": max_files, "truncated": False,
        "setup_py_scanned": 0, "setup_py_unparsed": 0, "gyp_scanned": 0, "gyp_unparsed": 0,
        "dependency_declared": False, "dependency_tree_present": False,
        "invoked_scripts_scanned": 0, "invoked_scripts_skipped": 0, "gaps": [],
        "_declaring_dirs": [],
    }
    n = 0
    for kind, in_deps, path in _iter_manifests(root):
        n += 1
        if n > max_files:
            data["truncated"] = True
            break
        if kind == "outside":
            data["gaps"].append("%s: 분석 대상 밖을 가리키는 심볼릭 링크 — 읽지 않았다(미측정)"
                                % os.path.relpath(path, root).replace(os.sep, "/"))
        elif kind == "npm":
            _audit_package_json(path, root, in_deps, data)
        elif kind == "gyp":
            _audit_binding_gyp(path, root, in_deps, data)
        else:
            _audit_setup_py(path, root, data)
    # AC-1470 fix: the gap is checked PER declaring sub-project (its own node_modules sibling),
    # not once globally for the whole tree - a monorepo where package A's node_modules is
    # present must not hide the fact that package B's dependencies were never installed.
    dependency_not_measured = False
    for proj_rel in data.pop("_declaring_dirs"):
        proj_abs = root if proj_rel == "." else os.path.join(root, proj_rel)
        if not os.path.isdir(os.path.join(proj_abs, "node_modules")):
            dependency_not_measured = True
            data["gaps"].append(
                "%s: package.json에 dependencies가 선언되어 있으나 해당 디렉터리의 node_modules가 없다 — "
                "의존성 라이프사이클 스크립트는 0건이 아니라 미측정이다." % proj_rel)
    data["dependency_not_measured"] = dependency_not_measured
    _ORDER = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    data["findings"].sort(key=lambda f: (_ORDER.get(f["severity"], 9), f["path"], f["script"]))
    data["measured"] = True
    return data


def render_md(data: Dict[str, Any]) -> str:
    """The markdown rendering used by the CLI and the attack report."""
    if not data.get("measured"):
        return "\n".join(["# 패키지 라이프사이클 스크립트 감사 [O]", "",
                          "- 소스 트리가 주어지지 않아 측정하지 않았다 — 0건이 아니라 미측정이다.", ""])
    lines = ["# 패키지 라이프사이클 스크립트 감사 [O]", "",
             "- 매니페스트 %d개(프로젝트 %d · 의존성 %d) · setup.py %d개 · binding.gyp %d개 · "
             "스크립트 %d개 · 파싱 실패 %d개%s" % (
        data["manifests"], data.get("project_manifests", 0), data.get("dependency_manifests", 0),
        data.get("setup_py_scanned", 0), data.get("gyp_scanned", 0), data["scripts_seen"], data["unparsed"],
        " · 파일 한도 초과(나머지 미측정)" if data.get("truncated") else "")]
    if data.get("invoked_scripts_scanned") or data.get("invoked_scripts_skipped"):
        lines.append("- node/sh로 호출된 로컬 스크립트 %d개 추적 스캔 · %d개 건너뜀(한도 초과 또는 트리 밖)" % (
            data.get("invoked_scripts_scanned", 0), data.get("invoked_scripts_skipped", 0)))
    # AC-1470 fix: a per-sub-project not-measured gap (see audit()) drives this, not the old
    # whole-tree flags - those stay for callers that rely on them but no longer gate the
    # "0 findings = clean" wording, which is exactly the false-negative a monorepo could cause.
    dep_gap = bool(data.get("dependency_not_measured"))
    for gap in data.get("gaps") or []:
        lines.append("- 미측정: %s" % gap)
    fnd = data.get("findings") or []
    if not fnd:
        if (data["manifests"] == 0 and data.get("setup_py_scanned", 0) == 0
                and data.get("gyp_scanned", 0) == 0 and not dep_gap):
            lines.append("- package.json/setup.py/binding.gyp 매니페스트가 이 트리에 없다 — "
                          "라이프사이클 스크립트 공격 표면 미관찰(0건 = 표면 부재 관찰).")
        elif dep_gap:
            lines.append("- dependencies가 선언되어 있으나 node_modules가 없다 — 0건은 클린이 아니라 의존성 스크립트 미측정이다.")
        else:
            lines.append("- 알려진 공격 패턴 불일치(0건 [O] — 오프라인 패턴 기준)")
    else:
        lines += ["", "| 심각도 | 출처 | 규칙 | 위치 | 스크립트 | 근거 |", "|---|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s | %s | %s |" % (
            f["severity"], f.get("origin", "project"), f["rule"], f["path"], f["script"],
            str(f.get("evidence") or "").replace("|", "\\|")[:100]) for f in fnd[:20]]
        if len(fnd) > 20:
            lines.append("- 외 %d건 (behaviors.json)" % (len(fnd) - 20))
        if dep_gap:
            lines.append("- 참고: dependencies가 선언되어 있으나 node_modules가 없다 — 의존성 스크립트는 이 표와 별개로 미측정이다.")
    lines += ["", "규칙은 오프라인 패턴 기반이다 — 탐지는 의심 등급이며 확정은 사람 몫이다. 방어 관점만: 산출물은 이 목록이다."]
    return "\n".join(lines) + "\n"


def write_report(data: Dict[str, Any], out_dir: str) -> List[str]:
    import json as _json
    os.makedirs(out_dir, exist_ok=True)
    p1 = os.path.join(out_dir, "behaviors.md")
    _write(p1, render_md(data))
    p2 = os.path.join(out_dir, "behaviors.json")
    _write(p2, _json.dumps(data, ensure_ascii=False, indent=1))
    return [p1, p2]
