"""Shannon entropy secret scanner (round 17 - Gitleaks/TruffleHog's statistical detection,
complementary to the existing pattern-based secretscan): high-entropy strings in source
files are flagged as potential hardcoded secrets that pattern matching would miss. The
scanner measures character-frequency entropy per string literal, thresholds at 4.5 bits
per character (Gitleaks default) for strings of at least 20 characters, and excludes
imports, URLs, file paths, and comments to reduce false positives. Every finding carries
the file, line, entropy value and a truncated preview (never the full secret value).
This is a statistical heuristic, not a pattern match - findings are potential, not confirmed.
AC: BSA-AC-1532.
"""
from __future__ import annotations

import json
import math
import os
import re
from typing import Any, Dict, List, Optional

_SOURCE_EXTS = {".py", ".js", ".ts", ".yaml", ".yml", ".json", ".toml", ".env", ".cfg", ".ini",
                ".sh", ".bash", ".rb", ".go", ".rs", ".java", ".kt", ".php", ".tf"}
_SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build", ".tox"}
_MIN_LEN = 20
_MIN_ENTROPY = 4.5
_MAX_LEN = 200
_MAX_LINE = 500
_EXCLUDE_PAT = re.compile(
    r"^(import |from |# |// |-- |https?://|ftp://|file:///|/[A-Za-z]|"
    r"[A-Za-z]:[/\\]|__|\.\./|\*|\.\.\.)")
_STRING_LIT = re.compile(r'''["']([A-Za-z0-9+/=_\-!@#$%^&*(){}|:;<>,.?~\[\]]{20,200})["']''')
_ENV_ASSIGN = re.compile(r'^\s*[A-Za-z_][A-Za-z0-9_]*\s*[=:]\s*([A-Za-z0-9+/=_\-!@#$%^&*]{20,200})\s*$')


def _entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in freq.values())


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def scan(root: str, *, min_entropy: float = _MIN_ENTROPY, min_len: int = _MIN_LEN,
         max_files: int = 3000) -> Dict[str, Any]:
    """Scan source files for high-entropy strings that may be hardcoded secrets."""
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    n = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in _SKIP_DIRS)
        for fn in sorted(fns):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in _SOURCE_EXTS and fn not in (".env", ".env.local", ".env.production"):
                continue
            n += 1
            if n > max_files:
                break
            path = os.path.join(dp, fn)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        line = line.rstrip("\n")[:_MAX_LINE]
                        if _EXCLUDE_PAT.match(line.strip()):
                            continue
                        candidates = [m.group(1) for m in _STRING_LIT.finditer(line)]
                        em = _ENV_ASSIGN.match(line)
                        if em:
                            candidates.append(em.group(1))
                        for s in candidates:
                            if len(s) < min_len:
                                continue
                            e = _entropy(s)
                            if e >= min_entropy:
                                findings.append({
                                    "file": rel, "line": i,
                                    "entropy": round(e, 2), "length": len(s),
                                    "preview": s[:8] + "…" + s[-4:] if len(s) > 16 else s[:12] + "…",
                                })
            except OSError:
                continue
        if n > max_files:
            break
    findings.sort(key=lambda f: (-f["entropy"], f["file"], f["line"]))
    files_scanned = n
    return {"root": root, "files_scanned": files_scanned, "findings": findings,
            "finding_count": len(findings),
            "threshold": {"min_entropy": min_entropy, "min_length": min_len},
            "note": "Shannon 엔트로피는 통계적 휴리스틱이다 - 적중은 잠재적 시크릿이지 확정이 아니다. "
                    "패턴 매칭(secretscan)과 상호 보완적으로 사용한다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# Shannon 엔트로피 시크릿 스캔 [O]", ""]
    lines += ["- 스캔 파일 %d개 · 발견 %d건 (엔트로피 ≥ %.1f bits/char, 길이 ≥ %d)" % (
        res["files_scanned"], res["finding_count"],
        res["threshold"]["min_entropy"], res["threshold"]["min_length"]), ""]
    if res["findings"]:
        lines += ["| 파일 | 라인 | 엔트로피 | 길이 | 미리보기 |", "|---|---|---|---|---|"]
        lines += ["| %s | %d | %.2f | %d | %s |" % (
            f["file"], f["line"], f["entropy"], f["length"], f["preview"])
            for f in res["findings"][:20]]
        if len(res["findings"]) > 20:
            lines.append("- 외 %d건 (entropy_scan.json)" % (len(res["findings"]) - 20))
    else:
        lines.append("- 고엔트로피 문자열 없음 (0건 [O])")
    lines += ["", "통계적 휴리스틱이지 패턴 매치가 아니다 - 적중은 잠재적 시크릿이며 사람이 확인해야 한다. "
              "패턴 매칭(secretscan)과 상호 보완적으로 사용한다. 전체 시크릿 값은 리포트에 포함되지 않는다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "entropy_scan.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "entropy_scan.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
