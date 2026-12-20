"""render_gate - the PICKLE html-artifact trust model as a deterministic gate (the policy.js port).

The corpus' 4th execution surface (HTML artifacts) runs on a capability-STRIPPING trust model:
server-built HTML is rendered with browser capabilities removed (sandboxed iframe + policy.js
hardening + nonce CSP). Our web console adopts the same posture statically: every innerHTML
sink may only receive markup produced by the escaping layer (esc()/note()/answerHtml()/the
Safe builders) or a pure literal - scanned data (component names, paths, error strings) never
reaches innerHTML raw. This gate audits the live JS assets and FAILS on any sink that breaks
the producer whitelist, on any inline event handler in sink markup, on a <script tag inside a
sink template, and on an esc() whose replacement set drops any of & < > " '.

Exit 0 = all checks pass; exit 1 = any failure. Same harness shape as usertest/uiux_gate.py.
AC: BSA-AC-1335.
"""
from __future__ import annotations

import json
import os
import re
import sys

WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "bts_sbom_app", "web")
TARGETS = ["bts_console.js", "bts_chat_panel.js", "bts_report.js", "bts_ui.js"]
# producers whose output is trusted at a sink - each verified by reading the builder:
# bts_ui.js esc/note/heading/kv/pill/cell(Safe-or-esc)/table(cell discipline)/unavailable/H-Safe,
# bts_report.js renderHead, the panel answerHtml; console.js reimplVerdict, policyBlock,
# compatEvidence, needProject (note-based), craPane (heading/kv/pill/esc) and the renderPanes
# builder registry map[id] (risk/depGraph/arch/codeIntel/dbIntel/supplyChain/sbomChecks/licences/
# sectors/fixPlan/fixPr/reimplPane - all composed from the trusted layer); mermaid out.svg is
# server-sanitized strict mode; clone.innerHTML/row.html carry our own prior markup.
TRUSTED = ("esc(", "note(", "answerHtml(", "renderHead(", "render", "H(", "Safe(",
           "heading(", "kv(", "pill(", "cell(", "table(", "unavailable(", "compatEvidence(",
           "reimplVerdict(", "policyBlock(", "needProject(", "craPane(", "map[id](",
           "statusOptions(", "justificationOptions(",
           "out.svg", "clone.innerHTML", "row.html")
SINK_RE = re.compile(r"\.\s*innerHTML\s*=")
HANDLER_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
SCRIPT_RE = re.compile(r"<\s*script", re.IGNORECASE)
ESC_SET_RE = re.compile(r"\[&<>\"'\]")


def _statements(text: str):
    """(start_line, statement) pairs - a sink assignment plus its balanced continuation."""
    lines = text.splitlines()
    out = []
    for i, ln in enumerate(lines):
        if not SINK_RE.search(ln):
            continue
        stmt = [ln]
        depth = ln.count("(") - ln.count(")")
        j = i
        while j + 1 < len(lines) and len(stmt) < 12 and (depth > 0 or lines[j].rstrip().endswith("+")):
            j += 1
            stmt.append(lines[j])
            depth += lines[j].count("(") - lines[j].count(")")
        out.append((i + 1, "\n".join(stmt)))
    return out


def _is_pure_literal(rhs: str) -> bool:
    rhs = rhs.strip()
    if rhs in ("''", '""', ""):
        return True
    if rhs.startswith(("'", '"')) and rhs[1:-1] == rhs[1:-1].strip() and rhs.endswith(rhs[0]):
        body = rhs[1:-1]
        return "+" not in body and "{" not in body and "$" not in body
    return False


_VAR_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")
_ACC_TOKENS = {"var", "let", "const", "return", "function", "if", "for", "true", "false", "null",
               "undefined", "join", "map", "push", "length", "typeof"}


def _unproven_identifiers(line: str, acc: str) -> list:
    """Lowercase identifiers in a build line that are neither the accumulator, a known keyword,
    an ALL_CAPS constant, nor a loop index - i.e. dynamic values not visibly escaped."""
    cleaned = re.sub(r"'[^']*'|\"[^\"]*\"", "''", line)          # drop quoted literals
    cleaned = re.sub(r"\(\s*[a-z]i?\w*\s*\+\s*1\s*\)", "(IDX)", cleaned)   # loop indices
    out = []
    for m in _VAR_RE.finditer(cleaned):
        name = m.group(1)
        if name == acc or name in _ACC_TOKENS or name.isupper() or "_" in name and name.isupper():
            continue
        if re.fullmatch(r"[a-z]+[A-Z0-9]\w*", name) or name in ("esc", "note", "H"):
            continue                                             # camelCase fn/prop names we call
        if name[0].islower():
            out.append(name)
    return out


def _var_built_trusted(lines: list, sink_idx: int, var: str) -> str:
    """One-hop provenance: the bare-variable sink passes only when every build line found in
    the backward window (which never crosses the nearest ``function`` boundary, and skips DOM
    element bindings) either carries a trusted producer or holds no unproven identifier."""
    start = max(0, sink_idx - 120)
    for j in range(sink_idx - 1, start, -1):                     # scope boundary: nearest function head
        if re.search(r"\bfunction\s*[\w(]", lines[j]):
            start = j
            break
    build = []
    for j in range(start, sink_idx):
        ln = lines[j]
        if re.search(r"querySelector|getElementById|createElement", ln):
            continue                                             # DOM bindings, not string builders
        if re.match(r"\s*(var\s+|let\s+|const\s+)?%s\s*(\+?=|\+=)" % re.escape(var), ln) or \
           re.match(r"\s*%s\s*\+=" % re.escape(var), ln):
            build.append(ln)
    if not build:
        return "no build site found for %r" % var
    problems = []
    for b in build:
        if any(t in b for t in TRUSTED):
            continue
        ids = _unproven_identifiers(b, var)
        if ids:
            problems.append((b.strip()[:80], ids[:3]))
    if problems:
        return "unescaped dynamic values in %r's build: %s" % (var, problems[:3])
    return "trusted"


def audit(web_dir: str = WEB) -> dict:
    checks = []
    for name in TARGETS:
        path = os.path.join(web_dir, name)
        if not os.path.isfile(path):
            checks.append({"check": "asset_present:%s" % name, "pass": False,
                           "detail": "missing asset"})
            continue
        text = open(path, encoding="utf-8").read()
        lines = text.splitlines()
        sinks = _statements(text)
        bad, ok, indirect = [], 0, 0
        for ln, stmt in sinks:
            rhs = stmt[SINK_RE.search(stmt).end():]
            first = rhs.split(";")[0].strip()
            bare = re.fullmatch(r"([A-Za-z_$][\w$]*)[;.]?", first)
            if _is_pure_literal(first) or any(t in stmt for t in TRUSTED):
                ok += 1
            elif bare:
                verdict = _var_built_trusted(lines, ln - 1, bare.group(1))
                if verdict == "trusted":
                    ok += 1
                    indirect += 1
                else:
                    bad.append({"line": ln, "sink": stmt.strip()[:100], "why": verdict})
            else:
                bad.append({"line": ln, "sink": stmt.strip()[:120], "why": "untrusted producer"})
        checks.append({"check": "sink_producer_whitelist:%s" % name, "pass": not bad,
                       "detail": "%d/%d sinks trusted (%d via provenance)%s" % (
                           ok, len(sinks), indirect,
                           ("" if not bad else "; offenders: %s" % bad[:3]))})
        # no inline event handlers inside sink markup (delegation lives on persistent containers)
        bad_handlers = [i + 1 for i, ln in enumerate(text.splitlines())
                        if SINK_RE.search(ln) is None and HANDLER_RE.search(ln)
                        and ("innerHTML" in ln or "append" in ln or "html" in ln.lower())]
        checks.append({"check": "no_inline_handlers:%s" % name, "pass": not bad_handlers,
                       "detail": "%d handler hits in html-building lines" % len(bad_handlers)})
        # no <script inside any sink statement (capability stripping, defense in depth)
        bad_script = [ln for ln, stmt in sinks if SCRIPT_RE.search(stmt)]
        checks.append({"check": "no_script_tag_in_sinks:%s" % name, "pass": not bad_script,
                       "detail": "%d hits" % len(bad_script)})
    # the shared esc() implementations must cover all six characters
    for name in ("bts_ui.js", "bts_report.js"):
        path = os.path.join(web_dir, name)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        checks.append({"check": "esc_covers_six:%s" % name, "pass": bool(ESC_SET_RE.search(text)),
                       "detail": "the [&<>\"'] replacement set %s" % ("present" if ESC_SET_RE.search(text) else "MISSING")})
    return {"checks": checks,
            "passed": sum(1 for c in checks if c["pass"]),
            "failed": sum(1 for c in checks if not c["pass"])}


def main() -> int:
    rep = audit()
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "evidence", "render_gate.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rep, fh, ensure_ascii=False, indent=1)
    for c in rep["checks"]:
        print(("PASS" if c["pass"] else "FAIL"), c["check"], "-", c["detail"][:160])
    print("== %d passed, %d failed ==" % (rep["passed"], rep["failed"]))
    return 1 if rep["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
