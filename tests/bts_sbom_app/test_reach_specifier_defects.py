"""Reachability (bts_sbom_app/reach.py) specifier-recognition defects found re-reading the AC-1466 diff:
multi-line JS import/export-from and side-effect imports, npm/python subpath specifiers, a JS regex literal
that can swallow code through a stray quote, a template literal's ${...} surviving blanking, and the
google/protobuf over-broad mapping plus the google.cloud dotted-prefix match it was missing.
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


# ------------------------------------------------------------------------------------------------ 1. JS/TS multi-line + side-effect imports
def test_multiline_import_from_is_recognized(tmp_path):
    _write(tmp_path, "app.js", "import {\n  a,\n  b\n} from 'left-pad';\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_multiline_export_from_is_recognized(tmp_path):
    _write(tmp_path, "app.js", "export {\n  c\n} from 'left-pad';\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_side_effect_import_is_recognized(tmp_path):
    _write(tmp_path, "app.js", "import 'core-js/stable';\nconsole.log(1);\n")
    vulns = [_vuln("CVE-1", "core-js", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


# ------------------------------------------------------------------------------------------------ 2. subpath specifiers map to the package
def test_require_subpath_specifier_maps_to_the_package(tmp_path):
    _write(tmp_path, "app.js", "const merge = require('lodash/merge');\n")
    vulns = [_vuln("CVE-1", "lodash", "4.17.11", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "imported"
    assert any(e["identifier"] == "lodash" for e in comp["evidence"])


def test_scoped_subpath_specifier_maps_to_the_scoped_package(tmp_path):
    _write(tmp_path, "app.js", "import x from '@babel/core/lib/index';\n")
    vulns = [_vuln("CVE-1", "@babel/core", "7.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_dunder_import_dotted_subpath_maps_to_the_distribution(tmp_path):
    _write(tmp_path, "app.py", "img = __import__('PIL.Image')\n")
    vulns = [_vuln("CVE-1", "Pillow", "9.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "imported"
    assert any(e["identifier"] == "PIL" for e in comp["evidence"])


def test_importlib_import_module_dotted_subpath_maps_to_the_distribution(tmp_path):
    _write(tmp_path, "app.py", "mod = importlib.import_module('yaml.loader')\n")
    vulns = [_vuln("CVE-1", "PyYAML", "5.3", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "imported"
    assert any(e["identifier"] == "yaml" for e in comp["evidence"])


# ------------------------------------------------------------------------------------------------ 3. JS stripper: regex literals, line-bounded strings, ${} survives
def test_regex_literal_with_embedded_quote_does_not_swallow_the_next_require(tmp_path):
    """The measured bug: a bare `/'/g` regex is mistaken for the start of a string by the comment
    stripper, which then swallows everything - including a real require() - up to the next quote."""
    _write(tmp_path, "app.js", "const s = str.replace(/'/g, \"\");\nconst lp = require(\"left-pad\");\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "imported", "the require() after the regex literal must still be seen"


def test_regex_literal_body_is_not_itself_treated_as_usage(tmp_path):
    """A package name appearing only inside a regex literal's pattern text is not import/usage evidence."""
    _write(tmp_path, "app.js", "const re = /left-pad/;\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "not_found"


def test_template_literal_interpolation_survives_blanking(tmp_path):
    """``${...}`` inside a template literal is real code (it can itself contain a require() call) and must
    not be blanked away along with the surrounding backtick text."""
    _write(tmp_path, "app.js", "const msg = `loaded: ${require('left-pad')}`;\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_single_quote_string_does_not_span_a_newline(tmp_path):
    """An (invalid) unterminated single-quoted string must not swallow the rest of the file looking for its
    closing quote on a later line - it is defensively closed at the newline instead."""
    _write(tmp_path, "app.js", "const bad = 'unterminated\nconst lp = require(\"left-pad\");\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


# ------------------------------------------------------------------------------------------------ 4. protobuf/google: the over-broad mapping, and the dotted-prefix match it needs instead
def test_bare_google_import_no_longer_counts_as_protobuf_usage(tmp_path):
    """The measured regression: mapping protobuf -> ("google.protobuf", "google") made ANY google.* import
    (google-cloud-storage, google-auth, ...) read as protobuf usage."""
    _write(tmp_path, "app.py", "from google.cloud import storage\n")
    vulns = [_vuln("CVE-1", "protobuf", "3.20.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "not_found"


def test_from_google_import_protobuf_still_matches_protobuf(tmp_path):
    _write(tmp_path, "app.py", "from google import protobuf\n")
    vulns = [_vuln("CVE-1", "protobuf", "3.20.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_from_google_cloud_import_storage_matches_google_cloud_storage(tmp_path):
    _write(tmp_path, "app.py", "from google.cloud import storage\n")
    vulns = [_vuln("CVE-1", "google-cloud-storage", "1.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_longer_dotted_usage_matches_a_shorter_registered_name(tmp_path):
    """``google.cloud.storage.blob.Blob(...)`` is a longer dotted token than the mapped import name
    (google.cloud.storage) - the generic scan must match on a dotted PREFIX, not require an exact string."""
    _write(tmp_path, "app.py", "client = google.cloud.storage.blob.Blob(x)\n")
    vulns = [_vuln("CVE-1", "google-cloud-storage", "1.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] in ("imported", "called")
