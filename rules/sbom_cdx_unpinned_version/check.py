"""SBOM_CDX_001 - unpinned component version (supply-chain hygiene).

CycloneDX requires a resolvable version for reproducible analysis; "unknown"/"" versions make
dependency-confusion attacks undetectable. Multi-standard: CDX 1.6 + NIST SSDF PW.4.
"""


def ids():
    return ("SBOM_CDX_001", "SBOM_NIST_002_V")


def name(rule_id):
    return ("Published Policies/CycloneDX 1.6/Unpinned Version"
            if rule_id == "SBOM_CDX_001"
            else "Published Policies/NIST SSDF/PW.4 Unpinned Release")


def tags(rule_id):
    return ["Language: sbom", "Standard: CycloneDX 1.6", "Standard: NIST SSDF", "Category: Version"]


def detailed_description(rule_id):
    return ("A component's version is unknown or empty - the SBOM cannot resolve it against "
            "advisory databases, so dependency-confusion detection is impossible for it.")


def test_language():
    return "sbom"


def test_entity():
    source = "\n".join([
        '{"name": "pinned", "version": "1.2.3"}        # clean',
        '{"name": "floating", "version": "unknown"}    # SBLO_Violation',
    ])
    return {"name": "floating", "file": "fixture.bom.json", "version": "unknown", "_source": source}


def check(bom, ent, options=None):
    version = str(ent.get("version") or "").strip()
    if not version or version.lower() in ("unknown", "latest", "*"):
        return [("SBOM_CDX_001", "unpinned version on %s" % ent.get("name", "?"),
                 ent.get("file") or ent.get("name") or "?")]
    return []


def define_options():
    return {"treated_as_unpinned": {"type": "list", "default": ["unknown", "latest", "*"],
                                    "description": "version strings treated as unpinned"}}


def test_global():
    return []
