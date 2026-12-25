"""The package-behavior audit (commercial-parity: the install-script attack class that
Socket.dev/Snyk class tools treat as first-class): every ``package.json`` in the measured
source tree is read for lifecycle scripts, and the commands inside them are matched against
offline patterns for the known install-time attack shapes - network fetch piped into a shell,
``eval``/``node -e`` execution, base64-obfuscated payloads, remote ``npx`` resolution, plain-HTTP
downloads, and the deprecated auto-running ``prepublish`` hook. Everything is measured from the
tree; a tree with no manifests reports that explicitly instead of 0 findings as a clean bill.
Defence perspective only: the output is the finding list, never an attack.
AC: BSA-AC-1438.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

_SKIP_DIRS = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build"}
_MAX_FILES = 2000
_MAX_SCRIPT_CHARS = 4000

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


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _iter_package_json(root: str):
    n = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in _SKIP_DIRS)
        if "package.json" in fns:
            n += 1
            if n > _MAX_FILES:
                return
            yield os.path.join(dp, "package.json")


def script_risks(scripts: Dict[str, Any], path: str) -> List[Dict[str, Any]]:
    """The findings for one manifest's ``scripts`` object; measured patterns only, no execution."""
    out: List[Dict[str, Any]] = []
    for hook, body in sorted((scripts or {}).items()):
        if not isinstance(body, str) or not body.strip():
            continue
        text = body[:_MAX_SCRIPT_CHARS]
        for rule, sev, rx in _RULES:
            m = rx.search(text)
            if m:
                out.append({"path": path, "script": hook, "severity": sev, "rule": rule,
                            "evidence": text[max(0, m.start() - 20):m.end() + 40][:120]})
        if hook in _DEPRECATED_HOOKS:
            out.append({"path": path, "script": hook, "severity": "MEDIUM", "rule": "deprecated-prepublish",
                        "evidence": "prepublish runs on install of git dependencies (deprecated hook)"})
        elif hook in _AUTO_HOOKS and rule_free(text) and len(text) > 0:
            out.append({"path": path, "script": hook, "severity": "INFO", "rule": "auto-run-hook",
                        "evidence": text[:120]})
    return out


def rule_free(text: str) -> bool:
    return not any(rx.search(text) for _, _, rx in _RULES)


def audit(root: str, *, max_files: int = _MAX_FILES) -> Dict[str, Any]:
    """Walk the tree's package.json manifests and score their lifecycle scripts."""
    data: Dict[str, Any] = {"root": root, "manifests": 0, "scripts_seen": 0, "unparsed": 0, "findings": [],
                            "max_files": max_files, "truncated": False}
    n = 0
    for path in _iter_package_json(root):
        n += 1
        if n > max_files:
            data["truncated"] = True
            break
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                pkg = json.load(fh)
        except (OSError, ValueError):
            data["unparsed"] += 1
            continue
        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        if not scripts:
            continue
        data["manifests"] += 1
        data["scripts_seen"] += len(scripts)
        data["findings"].extend(script_risks(scripts, os.path.relpath(path, root).replace(os.sep, "/")))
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
             "- 매니페스트 %d개 · 스크립트 %d개 · 파싱 실패 %d개%s" % (
        data["manifests"], data["scripts_seen"], data["unparsed"],
        " · 파일 한도 초과(나머지 미측정)" if data.get("truncated") else "")]
    fnd = data.get("findings") or []
    if not fnd:
        if data["manifests"] == 0:
            lines.append("- package.json 매니페스트가 이 트리에 없다 — 라이프사이클 스크립트 공격 표면 미관찰(0건 = 표면 부재 관찰).")
        else:
            lines.append("- 알려진 공격 패턴 불일치(0건 [O] — 오프라인 패턴 기준)")
    else:
        lines += ["", "| 심각도 | 규칙 | 위치 | 스크립트 | 근거 |", "|---|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s | %s |" % (f["severity"], f["rule"], f["path"], f["script"],
                                                  str(f.get("evidence") or "").replace("|", "\\|")[:100])
                  for f in fnd[:20]]
        if len(fnd) > 20:
            lines.append("- 외 %d건 (behaviors.json)" % (len(fnd) - 20))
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
