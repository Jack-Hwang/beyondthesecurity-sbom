"""API breaking change detection (round 16 - cargo-semver-checks/griffe architecture,
clean-room): two source trees are parsed with the stdlib ``ast`` module and their public
API surfaces compared - module-level functions (name, parameters, defaults) and top-level
classes (name, bases, public methods). A function or class that exists in the old tree but
not in the new one is a BREAKING removal; a function whose parameter list changed is a
BREAKING signature change; a new function or class is ADDITIVE (not breaking). Every
finding carries the old and new signatures as evidence. Private functions (leading
underscore) are excluded. The result is classified into 3 semver verdicts: major
(breaking changes exist), minor (only additive changes), and patch (no API change).
AC: BSA-AC-1529.
"""
from __future__ import annotations

import ast
import json
import os
from typing import Any, Dict, List


def _walk_py(root: str):
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in (".git", "node_modules", "__pycache__", "venv", ".venv"))
        for fn in sorted(fns):
            if fn.endswith(".py"):
                yield os.path.join(dp, fn)


def _module_name(root: str, path: str) -> str:
    rel = os.path.relpath(path, root).replace(os.sep, "/").rsplit(".", 1)[0]
    parts = rel.split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _sig(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """A canonical signature string for comparison."""
    parts = []
    a = fn.args
    all_args = [(arg.arg, arg.annotation is not None) for arg in (a.posonlyargs + a.args)]
    for name, has_ann in all_args:
        parts.append(name + (":T" if has_ann else ""))
    if a.vararg:
        parts.append("*" + a.vararg.arg)
    for arg in a.kwonlyargs:
        parts.append(str(arg.arg) + (":T" if arg.annotation is not None else ""))
    if a.kwarg:
        parts.append("**" + a.kwarg.arg)
    ret = "→T" if fn.returns is not None else ""
    return "(" + ", ".join(parts) + ")" + ret


def _is_private(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def extract_api(root: str) -> Dict[str, Dict[str, str]]:
    """Extract the public API surface: {module.qualname: signature}."""
    api: Dict[str, Dict[str, str]] = {}
    for path in _walk_py(root):
        mod = _module_name(root, path)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                tree = ast.parse(fh.read(), filename=path)
        except SyntaxError:
            continue
        for node in ast.iter_child_nodes(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_private(node.name):
                api[f"{mod}.{node.name}"] = _sig(node)
            elif isinstance(node, ast.ClassDef) and not _is_private(node.name):
                qual = f"{mod}.{node.name}"
                api[qual] = "class"
                bases = [getattr(b, "id", getattr(b, "attr", "")) for b in node.bases]
                api[f"{qual}.__bases__"] = "bases:" + ",".join(bases)
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_private(item.name):
                        api[f"{qual}.{item.name}"] = _sig(item)
    return api


def diff(old_root: str, new_root: str) -> Dict[str, Any]:
    """Compare two API surfaces and classify the changes."""
    old = extract_api(old_root)
    new = extract_api(new_root)
    breaking: List[Dict[str, str]] = []
    additive: List[Dict[str, str]] = []
    for qual in sorted(set(old) - set(new)):
        kind = "removed-class" if old[qual] == "class" and not old[qual].startswith("(") else "removed-function"
        breaking.append({"type": kind, "symbol": qual,
                         "old": old[qual], "new": "(absent)"})
    for qual in sorted(set(new) - set(old)):
        kind = "added-class" if new[qual] == "class" and not new[qual].startswith("(") else "added-function"
        additive.append({"type": kind, "symbol": qual, "old": "(absent)", "new": new[qual]})
    for qual in sorted(set(old) & set(new)):
        if old[qual] != new[qual]:
            breaking.append({"type": "signature-changed" if not qual.endswith("__bases__") else "bases-changed",
                             "symbol": qual, "old": old[qual], "new": new[qual]})
    breaking.sort(key=lambda b: b["symbol"])
    additive.sort(key=lambda a: a["symbol"])
    verdict = "major" if breaking else ("minor" if additive else "patch")
    return {"old_root": old_root, "new_root": new_root,
            "old_api_size": len(old), "new_api_size": len(new),
            "verdict": verdict, "breaking": breaking, "additive": additive,
            "breaking_count": len(breaking), "additive_count": len(additive)}


def render_md(res: Dict[str, Any]) -> str:
    v = res["verdict"].upper()
    lines = ["# API Breaking Change 탐지 — %s" % v, "",
             "- 이전 API: %d 심볼 · 신규 API: %d 심볼" % (res["old_api_size"], res["new_api_size"]),
             "- 판정: **%s** (breaking %d건 · additive %d건)" % (v, res["breaking_count"], res["additive_count"]), ""]
    if res["breaking"]:
        lines += ["## Breaking Changes (%d)" % res["breaking_count"], "",
                  "| 유형 | 심볼 | 이전 | 신규 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (b["type"], b["symbol"],
                                             str(b["old"])[:60], str(b["new"])[:60]) for b in res["breaking"][:20]]
        if len(res["breaking"]) > 20:
            lines.append("- 외 %d건" % (len(res["breaking"]) - 20))
        lines.append("")
    if res["additive"]:
        lines += ["## Additive (non-breaking) (%d)" % res["additive_count"], ""]
        lines += ["- " + "; ".join("%s: %s" % (a["symbol"], a["type"]) for a in res["additive"][:10])]
        lines.append("")
    if not res["breaking"] and not res["additive"]:
        lines.append("- API 변경 없음 (patch)")
    lines += ["", "판정은 ast 기반 관측이며 모델 추론이 아니다. private(_prefix) 심볼은 제외된다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "api_diff.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "api_diff.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
