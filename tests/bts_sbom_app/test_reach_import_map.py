"""Reachability (bts_sbom_app/reach.py) distribution->import-name matching, comment/docstring exclusion,
and import-specifier recognition.
AC: BSA-AC-1466, BSA-AC-1472.
"""
from __future__ import annotations

import os

from bts_sbom_app import reach


def _vuln(id_, package, version, ecosystem, **extra):
    return {"id": id_, "aliases": [], "package": package, "version": version, "ecosystem": ecosystem, **extra}


def _write(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return str(p)


# ------------------------------------------------------------------------------------------------ the mapping table itself
def test_mapping_has_at_least_30_divergent_pairs_including_the_cited_examples():
    """BSA-AC-1466: a mapping of at least 30 divergent pairs shall apply."""
    assert len(reach._DIST_IMPORT_MAP) >= 30
    cited = {
        "pillow": "PIL", "pyyaml": "yaml", "beautifulsoup4": "bs4", "scikit-learn": "sklearn",
        "opencv-python": "cv2", "python-dateutil": "dateutil", "pyjwt": "jwt",
        "python-dotenv": "dotenv", "pycryptodome": "Crypto", "pyopenssl": "OpenSSL",
        "mysqlclient": "MySQLdb", "psycopg2-binary": "psycopg2", "grpcio": "grpc",
        "gitpython": "git", "python-docx": "docx", "djangorestframework": "rest_framework",
        "flask-cors": "flask_cors",
    }
    for dist, imp in cited.items():
        assert imp in reach._DIST_IMPORT_MAP[dist], (dist, imp)
    assert "google.protobuf" in reach._DIST_IMPORT_MAP["protobuf"]


def test_tokens_for_a_pypi_distribution_include_its_import_aliases():
    toks = reach._tokens("pypi", "Pillow")
    assert "PIL" in toks and "Pillow" in toks
    # a non-python ecosystem never consults the python-only map
    assert "PIL" not in reach._tokens("npm", "Pillow")


# ------------------------------------------------------------------------------------------------ Pillow/PIL: the measured defect itself
def test_pillow_distribution_matches_its_pil_import_name(tmp_path):
    """Before AC-1466: Pillow's distribution name never appears in source imported as `from PIL import
    Image`, so the KEV CVE-2023-4863 would have read not_found. After: the import-name alias makes the
    match, with file:line evidence naming PIL as the matched identifier."""
    _write(tmp_path, "app.py", "from PIL import Image\n")
    vulns = [_vuln("CVE-2023-4863", "Pillow", "9.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] in ("imported", "called")
    assert comp["evidence"], "Pillow -> PIL must leave file:line evidence, not read as not_found"
    ev = comp["evidence"][0]
    assert ev["file"] == "app.py" and ev["line"] == 1
    assert ev["identifier"] == "PIL"                                   # the verdict names the matched identifier


def test_pyyaml_distribution_matches_its_yaml_import_name(tmp_path):
    _write(tmp_path, "app.py", "import yaml\nyaml.safe_load('x: 1')\n")
    vulns = [_vuln("CVE-2020-5555", "PyYAML", "5.3", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "called"
    assert any(e["identifier"] == "yaml" for e in comp["evidence"])


# ------------------------------------------------------------------------------------------------ comments/docstrings never count (Python)
def test_python_comment_mention_of_a_package_never_counts(tmp_path):
    _write(tmp_path, "app.py", "# this file talks about requests but never imports it\nx = 1\n")
    vulns = [_vuln("CVE-1", "requests", "2.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "not_found"
    assert comp["evidence"] == []


def test_python_docstring_mention_of_a_package_never_counts(tmp_path):
    _write(tmp_path, "app.py", '"""This module is a lot like requests, see requests.get for inspiration."""\nx = 1\n')
    vulns = [_vuln("CVE-1", "requests", "2.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "not_found"
    assert comp["evidence"] == []
    assert result["scan"]["python_parse_failed"] == []                 # a clean file: no fallback needed


def test_python_syntax_error_falls_back_honestly_and_is_named(tmp_path):
    """A file that cannot be tokenized must never silently vanish from the scan or crash the whole
    analysis - it is named in scan.python_parse_failed, a gap, not a 0."""
    _write(tmp_path, "broken.py", "def f(:\n    this is not valid python at all +++\n")
    vulns = [_vuln("CVE-1", "unused-pkg", "1.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert "broken.py" in result["scan"]["python_parse_failed"]


# ------------------------------------------------------------------------------------------------ importlib.import_module / __import__
def test_importlib_import_module_string_literal_counts_as_an_import_specifier(tmp_path):
    _write(tmp_path, "app.py", "import importlib\nmod = importlib.import_module(\"PIL\")\n")
    vulns = [_vuln("CVE-2023-4863", "Pillow", "9.0.0", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "imported"
    assert any(e["identifier"] == "PIL" and e["kind"] == "import" for e in comp["evidence"])


def test_dunder_import_string_literal_counts_as_an_import_specifier(tmp_path):
    _write(tmp_path, "app.py", "mod = __import__(\"yaml\")\n")
    vulns = [_vuln("CVE-1", "PyYAML", "5.3", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "imported"
    assert any(e["identifier"] == "yaml" for e in comp["evidence"])


def test_an_arbitrary_python_string_literal_never_counts(tmp_path):
    """Only importlib.import_module("x") / __import__("x") let a string literal act as an import - any
    other string, even one that spells the package name, stays inert."""
    _write(tmp_path, "app.py", "msg = \"please install yaml for this feature\"\n")
    vulns = [_vuln("CVE-1", "PyYAML", "5.3", "pypi")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "not_found"


# ------------------------------------------------------------------------------------------------ JS/TS comments never count; string literals only as import specifiers
def test_js_line_comment_mention_never_counts(tmp_path):
    _write(tmp_path, "app.js", "// const x = require('left-pad') -- commented out, must not count\nconst y = 1;\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "not_found"


def test_js_block_comment_mention_never_counts(tmp_path):
    _write(tmp_path, "app.js", "/* require('left-pad') is mentioned here only */\nconst y = 1;\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "not_found"


def test_js_require_string_literal_is_an_import_specifier(tmp_path):
    _write(tmp_path, "app.js", "const lp = require(\"left-pad\");\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["verdict"] == "imported"
    assert any(e["identifier"] == "left-pad" and e["kind"] == "import" for e in comp["evidence"])


def test_js_import_from_string_literal_is_an_import_specifier(tmp_path):
    _write(tmp_path, "app.ts", "import leftPad from \"left-pad\";\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_js_dynamic_import_string_literal_is_an_import_specifier(tmp_path):
    _write(tmp_path, "app.js", "async function f() { await import(\"left-pad\"); }\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "imported"


def test_an_arbitrary_js_string_literal_never_counts(tmp_path):
    _write(tmp_path, "app.js", "const msg = \"left-pad is a popular package\";\n")
    vulns = [_vuln("CVE-1", "left-pad", "1.0.0", "npm")]
    result = reach.analyze(str(tmp_path), [], vulns)
    assert result["components"][0]["verdict"] == "not_found"


# ------------------------------------------------------------------------------------------------ AC-1472: upstream CVEs drive reachability too
def test_derive_cve_ids_includes_the_upstream_list():
    """A distro/GHSA advisory keeps its CVE aliases in `upstream`, not `aliases`/`osv_ids` - AC-1472 requires
    100% of those to drive enrichment; reach.py's native-engine probe must see them too."""
    v = {"id": "GHSA-xxxx-xxxx-xxxx", "aliases": [], "osv_ids": [], "upstream": ["CVE-2014-0160"],
        "package": "openssl", "version": "1.0.1"}
    assert reach._derive_cve_ids(v) == ["CVE-2014-0160"]


def test_native_pass_fires_from_an_upstream_only_cve(tmp_path):
    """End-to-end: a vuln record whose CVE id lives only in `upstream` (never `id`/`aliases`) still drives
    the native C/C++ reachability probe for a CVE the engine actually maps (Heartbleed)."""
    _write(tmp_path, "heartbeat.c",
          "void dtls1_process_heartbeat(char *p) { p[0] = 0; }\n"
          "void mid(char *p) { dtls1_process_heartbeat(p); }\n"
          "int main(void) { char buf[4]; mid(buf); return 0; }\n")
    vulns = [_vuln("GHSA-openssl-heartbleed", "openssl", "1.0.1", "generic", upstream=["CVE-2014-0160"])]
    result = reach.analyze(str(tmp_path), [], vulns)
    comp = result["components"][0]
    assert comp["native"] is not None and comp["native"]["native_verdict"] == "REACHABLE"
    assert comp["verdict"] == "called"
