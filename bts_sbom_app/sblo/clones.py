"""Line-run clone detection for sblo - the Understand und_lib ``duplicates.py`` algorithm
reimplemented clean-room (R7 re-observation, 2026-12-20).

The original drives Understand's lexer to build per-line normalized text, then grows matches
of >= N identical lines across files (options: min lines, ignore whitespace). Our port keeps
the ALGORITHM and swaps the lexer for a dependency-free normalizer: blank lines and pure
comment lines (# and // and /* */) drop out and internal whitespace collapses - so the same
normalized line sequence produces the same clone groups for C, Python or any text source.
A clone group carries every distinct start location (file:line), the run length, and its
weight (the location count - the original's Match.weight()).
AC: BSA-AC-1340.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Tuple

SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
             "dist-info", ".mypy_cache", ".pytest_cache", "build", ".next", "target",
             "_attic"}
TEXT_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".c", ".h", ".cpp", ".hpp", ".cc",
             ".java", ".kt", ".go", ".rs", ".rb", ".php", ".swift", ".m", ".mm", ".cs",
             ".sql", ".sh", ".gradle", ".dart"}
MAX_FILE_BYTES = 1_048_576                                     # 1MB per file cap

_WS_RE = re.compile(r"\s+")
_LINE_COMMENT_RE = re.compile(r"^\s*(#|//)")
_TRAILING_COMMENT_RE = re.compile(r"\s*(#|//).*$")            # quote-free lines only: a
_BLOCK_OPEN_RE = re.compile(r"/\*")                           # heuristic - the original lexer
_BLOCK_CLOSE_RE = re.compile(r"\*/")                          # was token-exact; strings keep #


def _strip_trailing_comment(line: str) -> str:
    if '"' not in line and "'" not in line:
        return _TRAILING_COMMENT_RE.sub("", line)
    return line


def _normalized_lines(text: str) -> Tuple[List[str], List[int]]:
    """The comparison lines and their real 1-based line numbers: comments and blanks dropped,
    whitespace collapsed (the original's lexer skipped Whitespace/Comment/Newline tokens)."""
    lines: List[str] = []
    numbers: List[int] = []
    in_block = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw
        if in_block:
            m = _BLOCK_CLOSE_RE.search(line)
            if m is None:
                continue
            line = line[m.end():]
            in_block = False
        m = _BLOCK_OPEN_RE.search(line)
        if m is not None and _BLOCK_CLOSE_RE.search(line[m.end():]) is None:
            in_block = True                                      # a block comment opens and stays open
            line = line[:m.start()]
        if _LINE_COMMENT_RE.match(line):
            continue
        line = _strip_trailing_comment(line)
        line = _WS_RE.sub(" ", line).strip()
        if line:
            lines.append(line)
            numbers.append(n)
    return lines, numbers


def iter_source_files(root: str, max_files: int = 2000):
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            if os.path.splitext(fn)[1].lower() not in TEXT_EXTS:
                continue
            full = os.path.join(dp, fn)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                with open(full, encoding="utf-8", errors="strict") as fh:
                    yield os.path.relpath(full, root).replace("\\", "/"), fh.read()
            except (OSError, UnicodeDecodeError):
                continue                                          # unreadable/binary: skipped


def find_clones(root: str, *, min_lines: int = 5, max_files: int = 2000,
                max_groups: int = 100) -> Dict[str, Any]:
    """Group every duplicated normalized-line run of >= min_lines that appears at >= 2
    distinct start locations; maximal runs only (a run contained in a longer one is absorbed)."""
    lines: List[str] = []
    origins: List[Tuple[str, int]] = []                          # comparison ordinal -> (file, real line)
    files_read = 0
    for rel, text in iter_source_files(root, max_files=max_files):
        files_read += 1
        norm, numbers = _normalized_lines(text)
        for ln, real in zip(norm, numbers):
            lines.append(ln)
            origins.append((rel, real))

    # hash every min_lines run; identical runs become match candidates
    runs: Dict[Tuple[str, ...], List[int]] = {}
    if len(lines) >= min_lines:
        for i in range(len(lines) - min_lines + 1):
            runs.setdefault(tuple(lines[i:i + min_lines]), []).append(i)

    # maximal-run bookkeeping: a run key absorbed by a longer reported run is dropped via the
    # used[] mask on the matching ordinals (the original's grow-then-report order)
    used: List[bool] = [False] * len(lines)
    groups: List[Dict[str, Any]] = []
    for key, starts in sorted(runs.items(), key=lambda kv: -len(kv[1])):
        starts = [i for i in starts if not used[i]]
        if len(starts) < 2:
            continue
        # grow the run beyond min_lines while EVERY occurrence keeps matching
        length = min_lines
        locs = sorted({origins[i] for i in starts})
        ordinals = {o: i for i, o in enumerate(origins)}          # ordinal lookup (fixture scale)
        while True:
            expected = lines[starts[0] + length] if starts[0] + length < len(lines) else None
            if expected is None:
                break
            ok = True
            for f, real in locs:
                idx = ordinals.get((f, real))
                if idx is None or idx + length >= len(lines) or lines[idx + length] != expected:
                    ok = False
                    break
            if not ok:
                break
            length += 1
        for i in starts:
            for j in range(i, min(i + length, len(lines))):
                used[j] = True
        if length >= min_lines and len(locs) >= 2:
            groups.append({
                "length": length,
                "weight": len(locs),
                "locations": [{"file": f, "line": real} for f, real in locs],
            })
            if len(groups) >= max_groups:
                break

    groups.sort(key=lambda g: g["length"] * g["weight"], reverse=True)
    return {"groups": groups[:max_groups], "files_read": files_read,
            "truncated": len(groups) >= max_groups, "min_lines": min_lines,
            "note": "라인 정규화 비교 - 공백·주석·빈 줄 제외 (duplicates.py 재구현)",
            "source": "Understand und_lib duplicates.py 알고리즘 클린룸 재구현"}
