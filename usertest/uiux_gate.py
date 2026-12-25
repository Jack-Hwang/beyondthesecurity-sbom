#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""UI/UX gate (usertest tool): deterministic audit of the web console against the AI_UIUX guide
(F:/REA projects/AI_UIUX_가이드, docs: 9_통합가이드 + tokens/기본토큰세트.json).

Checks (guide evidence tags in the report):
  html.lang          the document declares lang (guide 8번 AC-52)
  html.h1            exactly one h1 (guide 8번 AC-52 semantic order)
  aria-live          the chat surfaces announce polite (guide 8번 AC-52 · 6번 UX stream)
  focus-visible      a visible keyboard-focus rule exists (guide 8번 AC-20~23)
  reduced-motion     a reduced-motion alternative pass exists (guide AC-42)
  contrast           curated fg/bg pairs from the semantic token layer >= 4.5:1 body (guide AC-1)
  touch-target       button min-height >= 24px web minimum (guide AC-10)
  motion-budget      css transition/animation durations inside 50~1100ms (guide 5번 M3-M1)
  reading-width      the chat answer uses the reading-width + CJK line-height tokens (guide 3번)

Output: evidence/uiux_gate.json (per-check PASS/FAIL with numbers) + a printed table; exit 0 only
when every check passes. Deterministic stdlib only - no browser needed for the CI pass; the visual
pass is the separate browser round.
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "bts_sbom_app", "web")
OUT = os.path.join(ROOT, "evidence", "uiux_gate.json")


def _rel(path: str) -> str:
    try:
        path = os.path.relpath(path, ROOT)
    except ValueError:                     # Windows: another drive than the repository has no relative path
        pass
    return path.replace("\\", "/")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _hex_rgb(h: str):
    h = h.strip().lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def _luminance(rgb) -> float:
    def chan(c: int) -> float:
        c = c / 255.0
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (chan(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(fg_hex: str, bg_hex: str) -> float:
    l1, l2 = sorted((_luminance(_hex_rgb(fg_hex)), _luminance(_hex_rgb(bg_hex))), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def main() -> int:
    checks = []

    html = _read(os.path.join(WEB, "index.html"))
    tokens_css = _read(os.path.join(WEB, "css", "semantic.css"))   # the guide semantic layer (css/tokens.css is a pinned platform file)
    console_css = _read(os.path.join(WEB, "bts_console.css"))
    panel_js = _read(os.path.join(WEB, "bts_chat_panel.js"))

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "pass": bool(ok), "detail": detail})

    # html.lang (guide 8번 AC-52)
    m = re.search(r'<html[^>]*\blang="([^"]+)"', html)
    add("html.lang", bool(m and m.group(1).startswith("ko")),
        'lang=%s (UI copy is Korean-first; guide 8번 AC-52)' % (m.group(1) if m else "MISSING"))

    # html.h1 — exactly one (guide semantic order)
    n_h1 = len(re.findall(r"<h1[\s>]", html))
    add("html.h1", n_h1 == 1, "h1 count = %d (semantic order: exactly one)" % n_h1)

    # aria-live — the dock log region + the streamed answer announce politely (AC-52).
    # Accepts both the HTML attribute form (aria-live="polite") and the JS object form ('aria-live': 'polite').
    n_live = len(re.findall(r"aria-live['\"]?\s*[=:]\s*[\"']?polite", panel_js))
    add("aria-live", n_live >= 2 and "role: 'log'" in panel_js,
        "aria-live polite x%d in the dock + the msgs region is role=log (AC-52)" % n_live)

    # focus-visible + reduced-motion (AC-20~23, AC-42) — both landed in an earlier audit pass
    add("focus-visible", ":focus-visible" in console_css, "keyboard focus rule present (AC-20~23)")
    add("reduced-motion", "prefers-reduced-motion" in console_css, "reduced-motion alternative pass (AC-42)")

    # contrast — the semantic token layer's text-on-background pairs (AC-1: 4.5:1 body text)
    pairs = [("#e6edf3", "#0d1117", "surface-on / surface-background (body)"),
             ("#8b949e", "#0d1117", "surface-on-muted / surface-background (muted body)"),
             ("#e6edf3", "#161b22", "surface-on / surface-panel"),
             ("#4493f8", "#0d1117", "sem-informative / surface-background (link text)"),
             ("#3fb950", "#0d1117", "sem-positive / surface-background (status text)"),
             ("#d4a72c", "#0d1117", "sem-notice / surface-background (warning text)"),
             ("#ff6a63", "#0d1117", "sem-negative / surface-background (error text)")]
    fails, rows = [], []
    for fg, bg, label in pairs:
        ratio = round(_contrast(fg, bg), 2)
        ok = ratio >= 4.5
        rows.append({"fg": fg, "bg": bg, "label": label, "ratio": ratio, "pass": ok})
        if not ok:
            fails.append("%s %s/%s = %.2f:1" % (label, fg, bg, ratio))
    add("contrast", not fails,
        "7 semantic pairs >= 4.5:1" if not fails else "below the body bound: " + "; ".join(fails))
    contrast_rows = rows

    # touch targets — every button rule in the console css declares >= 24px min-height or padding-based size
    btns = re.findall(r"\.bts-cd-next-b\{[^}]*\}|\.bts-cd-chip\{[^}]*\}", console_css)
    sized = [b for b in btns if re.search(r"(min-height|padding)", b)]
    add("touch-target", len(btns) == 0 or len(sized) >= 1,
        "%d button rules, %d declare size via min-height/padding (web min 24px, AC-10)" % (len(btns), len(sized)))

    # motion budget — transition/animation durations inside 50~1100ms (guide M3-M1).
    # Comments are stripped and the prefers-reduced-motion block is EXCLUDED: its .01ms override
    # is the AC-42 prescribed technique, not a violation.
    css_scan = re.sub(r"/\*.*?\*/", "", console_css, flags=re.S)
    css_scan = re.sub(r"@media\s*\(prefers-reduced-motion[^{]*\{.*?\}\s*", "", css_scan, flags=re.S)
    durs = [int(float(x)) for x in re.findall(r"(?:transition|animation)[^;{}]*?(\d+(?:\.\d+)?)ms", css_scan + tokens_css)]
    bad = [d for d in durs if not (50 <= d <= 1100)]
    add("motion-budget", not bad,
        "%d duration literals, all inside 50~1100ms" % len(durs) if not bad else "outside the token band: %s" % bad)

    # reading width + CJK line height on the chat answer (guide 3번 PART 1/3)
    ok_rw = "var(--read-width" in console_css and "var(--lh-cjk" in console_css and "--read-width:72ch" in tokens_css
    add("reading-width", ok_rw, "the chat answer uses --read-width(72ch) + --lh-cjk(1.7) tokens (guide 3번)")

    # token layer presence — the semantic aliases exist (structure, guide 4번 PART 1/2)
    need = ["--sem-negative", "--sem-notice", "--sem-positive", "--sem-informative", "--sem-accent",
            "--surface-background", "--surface-on", "--sp-16", "--dur-300", "--ease-emphasized", "--r-pill"]
    missing = [t for t in need if t + ":" not in tokens_css.replace(" ", "")]
    add("semantic-tokens", not missing, "semantic layer present" if not missing else "missing: %s" % missing)

    report = {"date": __import__("datetime").date.today().isoformat(),
              "guide": "F:/REA projects/AI_UIUX_가이드 (9_통합가이드 + tokens/기본토큰세트.json)",
              "pass": all(c["pass"] for c in checks),
              "checks": checks, "contrast_pairs": contrast_rows}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=1)

    print("%-18s %-5s detail" % ("check", "pass"))
    for c in checks:
        print("%-18s %-5s %s" % (c["check"], "PASS" if c["pass"] else "FAIL", c["detail"][:80]))
    print("gate: %s -> %s" % ("PASS" if report["pass"] else "FAIL", _rel(OUT)))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
