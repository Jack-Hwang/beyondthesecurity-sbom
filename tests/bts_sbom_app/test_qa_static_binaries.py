"""QA-STATIC-01 (2026-12-11 audit): policy - no compiled binary artifacts tracked in git.

A tracked .exe/.o/.dll/.so is a supply-chain smell (OpenSSF Scorecard's "Binary-Artifacts" check flags exactly
this): a binary blob in source control cannot be reviewed like text, and nothing proves it was built from the
adjacent .c it sits next to. This repo currently tracks six such files (confirmed via `git ls-files`, 2026-12-11):
rel_out_dir/work/{diff_driver.exe,mycrc.o,orig_mycrc.o,test_mycrc.exe} and
evidence/deepdive/reimpl/zlib-untgz/work/{orig_untgz.o,test_untgz.exe} - all byproducts of the C
reimplementation deep-dive lane (see tests/bts_sbom_app/test_reimpl_c_fixes.py). Two of the six
(rel_out_dir/work/diff_driver.exe, test_mycrc.exe) are also mutated on every test run that exercises the
relative-out-dir path, so the "artifact" is not even stable across runs.

This test reads ONLY `git ls-files` output (read-only git command); it writes nothing and never executes a
binary. Marked xfail(strict=True): it must start passing the moment these binaries are removed/untracked, and
must fail loudly (not silently) if a *new* tracked binary appears before that cleanup happens.
"""
from __future__ import annotations

import os
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BINARY_EXTS = (".exe", ".o", ".obj", ".dll", ".so", ".pyd")


def _tracked_binaries() -> list:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return sorted(p for p in out.splitlines() if p.lower().endswith(BINARY_EXTS))


@pytest.mark.xfail(strict=True, reason="QA-STATIC-01: rel_out_dir/ and evidence/deepdive/.../work/ still carry "
                                        "6 tracked compiled binaries as of 2026-12-11 - remove/untrack them to "
                                        "flip this green.")
def test_no_compiled_binaries_are_tracked_in_git():
    tracked = _tracked_binaries()
    assert tracked == [], "tracked compiled binaries (untrack or .gitignore them): %s" % tracked
