"""SBOM_SPDX_001 - forbidden license on a component.

Contract (the Understand CodeCheck 9-function shape, adopted): ids/name/tags/detailed_description/
test_language/test_entity/check/define_options/test_global. Multi-standard ids mirror the MISRA
multi-standard pattern - one implementation covers several policy standards.

Fixture honesty: the marker lines (SBLO_Violation) in _source declare the EXPECTED violations - the
uvalid-style harness diffs marked vs actual.
"""

_FORBIDDEN = ("GPL-2.0-only", "GPL-2.0", "SSPL-1.0", "AGPL-3.0-only", "AGPL-3.0")


def ids():
    return ("SBOM_SPDX_001", "SBOM_CDX_LIC_001", "SBOM_NIST_001_L")


def name(rule_id):
    paths = {
        "SBOM_SPDX_001": "Published Policies/SPDX 2.3/Forbidden License Field",
        "SBOM_CDX_LIC_001": "Published Policies/CycloneDX 1.6/License Policy",
        "SBOM_NIST_001_L": "Published Policies/NIST SSDF/License Compliance",
    }
    return paths.get(rule_id, paths["SBOM_SPDX_001"])


def tags(rule_id):
    return ["Language: sbom", "Standard: SPDX 2.3", "Standard: CycloneDX 1.6", "Standard: NIST SSDF",
            "Category: License"]


def detailed_description(rule_id):
    return ("A component carries a license on the forbidden list. The list is policy data "
            "(define_options), defaulting to the strong-copyleft/SSPL family.")


def test_language():
    return "sbom"


def test_entity():
    source = "\n".join([
        '{"name": "libgood", "licenses": "MIT"}            # clean',
        '{"name": "libbad", "licenses": "GPL-2.0-only"}    # SBLO_Violation',
    ])
    ent = {"name": "libbad", "file": "fixture.bom.json", "licenses": "GPL-2.0-only",
           "_source": source}
    return ent


def check(bom, ent, options=None):
    opts = options or {}
    forbidden = tuple(opts.get("forbidden") or _FORBIDDEN)
    licenses = str(ent.get("licenses") or "")
    out = []
    for lic in [x.strip() for x in licenses.replace("OR", ",").replace("AND", ",").split(",") if x.strip()]:
        if lic in forbidden:
            out.append(("SBOM_SPDX_001",
                        "forbidden license %s on %s" % (lic, ent.get("name", "?")),
                        ent.get("file") or ent.get("name") or "?"))
    return out


def define_options():
    return {"forbidden": {"type": "list", "default": list(_FORBIDDEN),
                          "description": "SPDX license ids this policy forbids"}}


def test_global():
    return []
