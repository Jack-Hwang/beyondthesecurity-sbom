"""SBLO build watch — the buildspy pattern (compiler wrapper), reimplemented.

Understand watches real builds by replacing the compiler with a wrapper (``buildspy`` ships
gccwrapper.exe/g++wrapper.exe): the build still works, but every compile call is recorded - so the
SBOM lists what the build ACTUALLY compiled, with the real flags and toolchain, instead of what a
manifest declares. SBLO wraps any compiler named on the command line (or via
``CMAKE_C_COMPILER_LAUNCHER``/``CMAKE_CXX_COMPILER_LAUNCHER``), appends a JSONL record, and forwards
the original call unchanged.

Two pieces:
- ``wrap`` - the wrapper entrypoint used as the compiler. Records one JSONL line per invocation
  then execs the real compiler (found from the SBLO_REAL_CC env or argv convention).
- ``records_from_log`` - parse a captured JSONL log into build records for the store.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

LOG_ENV = "SBLO_BUILD_LOG"


def wrap(argv: Optional[List[str]] = None, log_path: Optional[str] = None,
         real_compiler: Optional[str] = None) -> int:
    """The compiler wrapper: record (argv, cwd, toolchain guess, ts) then run the real compiler and
    return its exit code. The real compiler is ``SBLO_REAL_CC`` or the first argv token's basename
    convention (gcc/cc/g++/clang...). Records are appended as JSONL - crash-safe and append-only."""
    argv = list(sys.argv[1:] if argv is None else argv)
    log_path = log_path or os.environ.get(LOG_ENV) or "buildspy.jsonl"
    real = real_compiler or os.environ.get("SBLO_REAL_CC") or argv[0] if argv else "gcc"
    toolchain = os.path.basename(str(real)).lower()
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "toolchain": toolchain,
           "argv": argv, "cwd": os.getcwd()}
    sources = [a for a in argv if a.lower().endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"))]
    rec["sources"] = sources
    outs = [argv[i + 1] for i, a in enumerate(argv) if a == "-o" and i + 1 < len(argv)]
    rec["output"] = outs[0] if outs else None
    rec["flags"] = [a for a in argv if a.startswith("-")][:40]
    parent = os.path.dirname(log_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(log_path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    try:
        p = subprocess.run([str(real)] + argv[1:])
        return p.returncode
    except OSError as exc:
        sys.stderr.write("sblo buildspy: real compiler %r failed: %s\n" % (real, exc))
        return 127


def records_from_log(log_path: str) -> List[Dict[str, Any]]:
    """Parse a captured JSONL log (torn tail lines skipped, never invented)."""
    out: List[Dict[str, Any]] = []
    if not os.path.isfile(log_path):
        return out
    for ln in open(log_path, encoding="utf-8", errors="replace"):
        ln = ln.strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def command_for_cmakes_launcher(real_cc: str) -> List[str]:
    """The CMake integration: set CMAKE_C_COMPILER_LAUNCHER to
    ``<python> -m bts_sbom_app.sblo.buildspy --real <real_cc>`` and every compile is captured
    without touching a Makefile (the buildspy model, CMake flavour)."""
    return [sys.executable, "-m", "bts_sbom_app.sblo.buildspy", "--real", real_cc]


if __name__ == "__main__":
    args = sys.argv[1:]
    real = None
    if args and args[0] == "--real":
        real = args[1]
        args = args[2:]
    if args and args[0] == "--wrap":
        args = args[1:]
    sys.exit(wrap(args, real_compiler=real))
