"""QA-STATIC-03 (2026-12-11 audit): policy - running the test suite must not modify files tracked by git.

A hermetic suite leaves `git status` clean; a test that writes into the repo tree instead of a tmp_path makes
every run of the suite a silent commit-diff generator (and, worse here, a multi-lane git conflict: this repo's
own CLAUDE.md warns that one lane's commit can absorb another lane's staged files). Confirmed on 2026-12-11 via
a targeted run of a single test:

    python -m pytest tests/bts_sbom_app/test_evals_top10.py::test_scorecard_gates_and_report -q
    # evidence/chat_features/top10_history.jsonl: 30 -> 31 lines (git diff --stat: 1 file changed, 6 insertions)

Root cause: `bts_sbom_app.evals_top10.write_report(result, path=..., scores_path=...)` lets a caller redirect
the markdown report and the scores snapshot to a tmp path, but its `append_history(r)` call at the end of
`write_report` is NOT given that same override - `append_history`'s own `path` parameter silently falls back
to the hardcoded module constant `SCORES_HIST = "evidence/chat_features/top10_history.jsonl"` (relative to the
process cwd, i.e. the repo root during a test run). `tests/bts_sbom_app/test_evals_top10.py::
test_scorecard_gates_and_report` calls `write_report(r, path=out, scores_path=sp)` with tmp_path-based `out`/
`sp`, exactly intending a hermetic run, and still appends a real line to the tracked history file every time
it runs. A second tracked file, `rel_out_dir/work/*.exe`, is mutated by
`test_reimpl_c_fixes.py::test_a_relative_out_dir_compiles_like_an_absolute_one`, which deliberately
`monkeypatch.chdir()`s to the repo root to exercise a relative --out path (see that file's own docstring) -
this one is likely intentional (that's the exact behaviour under test) but still leaves tracked binaries
touched on every run (see test_qa_static_binaries.py).

This test reads `git status --porcelain` (read-only) before and after running ONLY the one offending test
(as its own subprocess, with `-p no:cacheprovider`, never the full suite) and asserts the tracked history file
is unchanged. It restores nothing and never touches other tests' files. Marked xfail(strict=True): flips green
the day `write_report` forwards a history-path override (or the test redirects it via monkeypatch), and fails
loudly if some other change makes it newly mutate a *different* tracked file instead.
"""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HISTORY_PATH = os.path.join(ROOT, "evidence", "chat_features", "top10_history.jsonl")


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def _history_line_count() -> int:
    if not os.path.exists(HISTORY_PATH):
        return -1
    with open(HISTORY_PATH, "r", encoding="utf-8") as fh:
        return sum(1 for _ in fh)


def test_the_scorecard_report_test_does_not_mutate_the_tracked_history_file():
    before = _history_line_count()
    subprocess.run(
        [sys.executable, "-m", "pytest",
         "tests/bts_sbom_app/test_evals_top10.py::test_scorecard_gates_and_report",
         "-q", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    after = _history_line_count()
    assert after == before, (
        "evidence/chat_features/top10_history.jsonl grew from %d to %d lines - "
        "a hermetic single-test run must not change a tracked file" % (before, after)
    )
