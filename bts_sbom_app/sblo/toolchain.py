"""SBLO toolchain absorption — Understand's ``conf/understand/compilers/*.cfg`` grammar adopted.

Understand absorbs embedded cross-compilers WITHOUT touching the parser: a plain-text cfg per
toolchain declares the compiler name, which keywords to ignore (intrinsic/builtin macros), inline
assembly spellings and extra file extensions (REA R2-3/R5-8: 77 cfgs shipped — IAR, Green Hills,
Keil, Diab, CUDA, TI CCS, AVR, gnu_gcc...). SBLO adopts the same grammar so a new toolchain is a
cfg text away, and records the toolchain into the SBOM.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

_CFG_DIR = os.path.join(os.path.dirname(__file__), "toolchains")


def parse_cfg(path: str) -> Dict[str, Any]:
    """Parse one toolchain cfg. Grammar (measured from Understand's 77 shipped cfgs):
    ``Compiler: <name>`` / ``Asm: <spelling>()`` / ``Extension: <ext>`` /
    ``Ignore: <keyword>()`` or ``Ignore: <keyword>`` (builtin macros the parser must skip)."""
    cfg: Dict[str, Any] = {"compiler": "", "asm": [], "extensions": [], "ignore": [], "path": path}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            key, _, val = line.partition(":")
            key = key.strip().lower()
            val = val.strip()
            if key == "compiler":
                cfg["compiler"] = val
            elif key == "asm":
                cfg["asm"].append(val)
            elif key == "extension":
                cfg["extensions"].append(val.lstrip("."))
            elif key == "ignore":
                cfg["ignore"].append(val.rstrip("()").strip())
    return cfg


def load_bundled() -> Dict[str, Dict[str, Any]]:
    """All bundled toolchains, keyed by compiler name."""
    out: Dict[str, Dict[str, Any]] = {}
    if os.path.isdir(_CFG_DIR):
        for fn in sorted(os.listdir(_CFG_DIR)):
            if fn.endswith(".cfg"):
                cfg = parse_cfg(os.path.join(_CFG_DIR, fn))
                if cfg["compiler"]:
                    out[cfg["compiler"]] = cfg
    return out


def absorb(source_text: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Apply a toolchain cfg to C/C++ source text: the Ignore keywords are neutralised (replaced by
    a harmless marker the same way Understand's parser skips builtins) and the matched toolchain is
    reported for the SBOM toolchain field. Returns {text, ignored_hits, toolchain}."""
    text = source_text
    hits: List[str] = []
    for kw in cfg.get("ignore") or []:
        if kw in text:
            hits.append(kw)
            for spelling in (kw, kw + "()"):
                text = text.replace(spelling, "/* %s absorbed */" % kw)
    for asm in cfg.get("asm") or []:
        if asm in text:
            hits.append(asm)
    return {"text": text, "ignored_hits": hits, "toolchain": cfg.get("compiler")}
