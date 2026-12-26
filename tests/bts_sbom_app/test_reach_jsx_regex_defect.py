"""Reachability (bts_sbom_app/reach.py) adversarial finding: a JSX/TSX closing tag (``</Foo>``) was
misparsed by ``_js_strip_comments``'s regex-literal heuristic. The heuristic treats a bare ``/`` as the
start of a regex literal whenever it follows a character in ``_JS_REGEX_PRECEDING_CHARS`` - which used to
include ``<``. Since every JSX closing tag begins with exactly ``</``, this made the "find the next
unescaped ``/`` (or bail at a newline)" regex-body scanner run starting right after the tag; with no other
``/`` later on the SAME line (a common, compact style: a closing tag followed by a statement on the same
line, or the tag on the file's last line with no trailing newline), the scanner consumed everything to the
end of that line - or, with no newline left either, to end of file - silently blanking a real
``require()``/``import ... from`` call that textually follows a JSX closing tag. That read as a false
``not_found`` for a package that is actually imported: exactly the dangerous "reads as safe" failure class
the honesty contract calls out. Fixed by excluding ``<`` from ``_JS_REGEX_PRECEDING_CHARS`` (a genuine
``a < /regex/`` comparison is vanishingly rare next to a JSX closing tag in any ``.jsx``/``.tsx`` source).
AC: BSA-AC-1466, BSA-AC-1472.
"""
from __future__ import annotations

from bts_sbom_app import reach


def _vuln(id_, package, version, ecosystem, **extra):
    return {"id": id_, "aliases": [], "package": package, "version": version, "ecosystem": ecosystem, **extra}


def _write(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_require_after_jsx_closing_tag_on_same_line_is_still_recognized(tmp_path):
    """The exact adversarial reproduction: a `require()` call that textually follows a JSX closing tag on
    the same line, with no later ``/`` on that line to "close" the falsely-detected regex and no trailing
    newline to make the scanner bail - the worst case, where the old code blanked to EOF."""
    _write(tmp_path, "App.jsx",
          'function App(){ return <div>{flag}</div>; } require("vulnerable-pkg");')
    vulns = [_vuln("CVE-1", "vulnerable-pkg", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_import_after_jsx_closing_tag_multiline_is_still_recognized(tmp_path):
    """A more realistic multi-line React component: the import sits on a LATER line than the JSX closing
    tags, which must not have been blanked away along with everything after them."""
    _write(tmp_path, "App.tsx", (
        "export default function App() {\n"
        "  return (\n"
        "    <div className=\"app\">\n"
        "      <Header/>\n"
        "      <Body>{content}</Body>\n"
        "    </div>\n"
        "  );\n"
        "}\n"
        "require(\"vulnerable-pkg\");\n"
    ))
    vulns = [_vuln("CVE-1", "vulnerable-pkg", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"
    ev = result["components"][0]["evidence"]
    assert any("vulnerable-pkg" in e["text"] for e in ev)


def test_self_closing_jsx_tag_does_not_false_positive_as_regex(tmp_path):
    """A self-closing tag's ``/>`` (not ``</``) was never mis-detected - confirms the fix targets only the
    ``<`` preceding-char case and does not disturb this already-correct path."""
    _write(tmp_path, "App.jsx",
          'function App(){ return <Header foo="1" />; } require("vulnerable-pkg");')
    vulns = [_vuln("CVE-1", "vulnerable-pkg", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_fragment_closing_tag_does_not_swallow_following_code(tmp_path):
    """A React Fragment's shorthand closing tag ``</>`` is the minimal form of the same ``</`` prefix."""
    _write(tmp_path, "App.jsx",
          'function App(){ return <>{flag}</>; } require("vulnerable-pkg");')
    vulns = [_vuln("CVE-1", "vulnerable-pkg", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_real_regex_with_quote_after_paren_still_stripped_safely(tmp_path):
    """Regression guard for the earlier (already-fixed) defect this heuristic also serves: a regex literal
    containing a quote character, preceded by ``(`` (unaffected by removing ``<`` from the set), must still
    be recognized as a regex and not desync the string-stripping pass that runs after it."""
    _write(tmp_path, "clean.js", (
        "const re = (/'/g);\n"
        "require(\"vulnerable-pkg\");\n"
    ))
    vulns = [_vuln("CVE-1", "vulnerable-pkg", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"
