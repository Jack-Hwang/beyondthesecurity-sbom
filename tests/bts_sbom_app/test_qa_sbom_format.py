"""QA/security track=sbom: SBOM FORMAT CORRECTNESS -- SPDX 2.3 dependency graph is always empty.

Status 2026-12-12: FIXED (QA-SBOM-07) - the analysed application is now the root package of the SPDX graph; this test is the regression guard.

``bts_sbom_app/sbom.py:spdx()`` builds the app-level SPDX 2.3 document for every scan by calling
the core ``bts_sbom.sbom.build_spdx_document(pkgs, rels, ...)`` with
``rels = [(name, c["name"]) for c in components if c.get("relationship") == "direct"]``
(sbom.py:161) where ``name`` is the ROOT/application name (e.g. the project name passed to
``scan --name``). ``build_spdx_document`` resolves relationship endpoints ONLY against the
``packages`` list it was given (bts_sbom/sbom.py:96-105, ``ref_by_name`` keyed by package name) --
and the root/application name is NEVER added to that package list by the caller. So every
relationship tuple's "from" endpoint (the root name) can never resolve, every DEPENDS_ON edge is
therefore unconditionally dropped (bts_sbom/sbom.py:139-146), and the document's own
``comment`` field admits it: ``"... DROPPED unmatched relationships: <root> -> <pkg>, ..."``.

This is 100% reproducible (not data-dependent): ANY call to ``bts_sbom_app.sbom.spdx()`` with at
least one ``relationship == "direct"`` component produces a SPDX document whose
``relationships`` list contains ONLY ``DESCRIBES`` edges (document -> package) and ZERO
``DEPENDS_ON``/``CONTAINS`` edges -- i.e. the dependency graph the NTIA minimum-elements /
CISA / CRA SBOM guidance expects ("declare at least the direct dependencies of the product",
also the product's own `bts_sbom_app/conformance.py:39` hint) is structurally absent from
every SPDX export, even though the SAME scan's CycloneDX export
(`bts_sbom_app/sbom.py:cyclonedx()`, line 97: ``dependencies: [{"ref": root_ref, "dependsOn":
sorted(set(direct))}, ...]``) correctly includes it. The two formats disagree about dependency
structure for identical input, and the SPDX side is always empty.

Measured end to end (2026-12-11) on a 4-component scan (`qa_1211/e2e`): the emitted
`e2e.spdx.json`'s own `comment` field reads "... DROPPED unmatched relationships: e2e ->
cryptography, e2e -> django, e2e -> jinja2, e2e -> requests" -- all four.

Honest scope note: produced in a timeboxed QA pass; this is one format-correctness finding, not
the full independent CycloneDX 1.5/1.6 + SPDX 2.3 schema validator the track asks for -- see the
handback report for what else in TRACK 1 was and was not covered.
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from bts_sbom_app import sbom  # noqa: E402


def test_spdx_export_keeps_the_direct_dependency_graph():
    components = [
        {"name": "django", "version": "2.2.0", "ecosystem": "PyPI", "relationship": "direct", "license": "BSD-3-Clause"},
        {"name": "sqlparse", "version": "0.2.4", "ecosystem": "PyPI", "relationship": "transitive", "license": "BSD-3-Clause"},
    ]
    doc = sbom.spdx("myproj", components)
    rel_types = {r.get("relationshipType") for r in doc.get("relationships") or []}
    assert "DEPENDS_ON" in rel_types, (
        "expected at least one DEPENDS_ON edge for the direct component 'django'; got only %r "
        "(doc comment: %r)" % (rel_types, doc.get("comment"))
    )
