"""Environment-mode scanning (round 8 - the "installed truth" mode commercial tools treat as
first-class): instead of trusting manifests and lockfiles, scan what is ACTUALLY installed -
Python packages from ``importlib.metadata`` (this interpreter's environment, the runtime
truth) and Node packages from every ``node_modules`` tree under a root (each folder's own
package.json). The components land in the same record shape every other lane produces, so
advisory lookup, SBOM export and the whole downstream work unchanged. Honesty rules: a
package without licence metadata carries NO licence (never an invented value), an unparseable
package.json is counted as a parse failure, and the Python side always says WHICH environment
it measured (the interpreter, not "the project").
AC: BSA-AC-1455.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_SKIP = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build"}
_MAX_DIRS = 4000


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def scan_python() -> Dict[str, Any]:
    """Every distribution visible to THIS interpreter - the installed truth for the runtime."""
    import importlib.metadata as im
    import sys
    comps: List[Dict[str, Any]] = []
    unparsed = 0
    for dist in im.distributions():
        try:
            meta = dist.metadata
            name = meta.get("Name") or dist.metadata.get("name") or ""
            version = meta.get("Version") or ""
            if not name:
                unparsed += 1
                continue
            lic = str(meta.get("License") or "").strip()
            if not lic:
                for cls in meta.get_all("Classifier") or []:
                    if str(cls).startswith("License ::"):
                        lic = str(cls).split("::")[-1].strip()
                        break
            comps.append({"name": name, "version": version, "ecosystem": "pypi",
                          "purl": "pkg:pypi/%s@%s" % (name.lower().replace("_", "-"), version),
                          "license": lic or "", "relationship": "installed", "depth": 0,
                          "files": [str(dist.locate_file("")) or ""]})
        except Exception:                                         # noqa: BLE001 - one bad dist counted, not fatal
            unparsed += 1
    comps.sort(key=lambda c: str(c["name"]).lower())
    return {"ecosystem": "pypi", "interpreter": sys.executable, "components": comps,
            "unparsed": unparsed, "measured": True}


def scan_node_modules(root: str, *, max_dirs: int = _MAX_DIRS) -> Dict[str, Any]:
    """Every package folder under any ``node_modules`` directory - the installed truth for Node."""
    comps: List[Dict[str, Any]] = []
    unparsed = 0
    n = 0
    found = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in _SKIP or d == "node_modules")
        if os.path.basename(dp) == "node_modules" or "/node_modules/" in dp.replace(os.sep, "/"):
            if "package.json" in fns:
                n += 1
                if n > max_dirs:
                    break
                try:
                    with open(os.path.join(dp, "package.json"), "r", encoding="utf-8", errors="replace") as fh:
                        pkg = json.load(fh)
                    name = str(pkg.get("name") or "")
                    version = str(pkg.get("version") or "")
                    if not name:
                        unparsed += 1
                        continue
                    found += 1
                    lic = pkg.get("license")
                    lic = lic if isinstance(lic, str) else (lic or {}).get("type", "") if isinstance(lic, dict) else ""
                    comps.append({"name": name, "version": version, "ecosystem": "npm",
                                  "purl": "pkg:npm/%s@%s" % (name.lstrip("@"), version) if not name.startswith("@")
                                  else "pkg:npm/%s/%s@%s" % (name.split("/")[0], name.split("/")[1], version),
                                  "license": str(lic or ""), "relationship": "installed", "depth": 1,
                                  "files": [os.path.relpath(dp, root).replace(os.sep, "/")]})
                except (OSError, ValueError):
                    unparsed += 1
    comps.sort(key=lambda c: str(c["name"]).lower())
    return {"ecosystem": "npm", "root": root, "components": comps, "dirs_seen": n,
            "unparsed": unparsed, "measured": found > 0 or n > 0}


def scan(root: Optional[str] = None, *, node: bool = True) -> Dict[str, Any]:
    """Python (always, this interpreter) + Node (when a root is given). One record-shape output."""
    py = scan_python()
    sources: List[Dict[str, Any]] = [{"source": "python-env", "interpreter": py["interpreter"],
                                      "components": len(py["components"]), "unparsed": py["unparsed"]}]
    nm: Optional[Dict[str, Any]] = None
    if node and root and os.path.isdir(root):
        nm = scan_node_modules(root)
        sources.append({"source": "node_modules", "root": nm["root"], "components": len(nm["components"]),
                        "unparsed": nm["unparsed"]})
    comps = py["components"] + (nm["components"] if nm else [])
    dedup: Dict[str, Dict[str, Any]] = {}
    for c in comps:
        dedup.setdefault(c["purl"], c)
    return {"schema": "bts-sbom.env-scan.v1", "components": list(dedup.values()),
            "sources": sources, "unparsed": py["unparsed"] + (nm["unparsed"] if nm else 0),
            "dedup_removed": len(comps) - len(dedup), "measured": True}


def render_md(data: Dict[str, Any]) -> str:
    lines = ["# 환경 모드 스캔 — 설치된 것이 진실이다 [O]", ""]
    for s in data.get("sources") or []:
        lines.append("- %s: 구성요소 %d개 (파싱 실패 %d)%s" % (
            s["source"], s["components"], s["unparsed"],
            " · interpreter=%s" % s.get("interpreter", "") if s["source"] == "python-env" else ""))
    if data.get("dedup_removed"):
        lines.append("- purl 중복 제거 %d건" % data["dedup_removed"])
    lines += ["", "| 패키지 | 버전 | 생태계 | 라이선스 |", "|---|---|---|---|"]
    comps = data.get("components") or []
    lines += ["| %s | %s | %s | %s |" % (c["name"], c["version"], c["ecosystem"], c.get("license") or "(미기록)")
              for c in comps[:30]]
    if len(comps) > 30:
        lines.append("- 외 %d건 (env_scan.json)" % (len(comps) - 30))
    lines += ["", "라이선스 미기록은 관측 그대로다 — 추정하지 않는다. Python 측은 이 명령이 실행된 인터프리터의 환경이다."]
    return "\n".join(lines) + "\n"


def write_report(data: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    p1 = os.path.join(out_dir, "env_scan.md")
    _write(p1, render_md(data))
    p2 = os.path.join(out_dir, "env_scan.json")
    _write(p2, json.dumps(data, ensure_ascii=False, indent=1))
    return [p1, p2]
