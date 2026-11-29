"""SBOM_NIST_001 - CVE severity threshold on a component.

The BOM document carries a vulnerabilities map (component name -> [{id, cvss}]); a component whose
worst CVSS crosses the policy threshold violates NIST SSDF PW/PW.4-adjacent guidance and KEV-style
prioritisation. Threshold and the KEV-always-fail switch are policy options.
"""


def ids():
    return ("SBOM_NIST_001",)


def name(rule_id):
    return "Published Policies/NIST SSDF/CVE Severity Threshold"


def tags(rule_id):
    return ["Language: sbom", "Standard: NIST SSDF", "Standard: KEV", "Category: Vulnerability"]


def detailed_description(rule_id):
    return ("A component's worst CVSS crosses the policy threshold, or it appears in the KEV list "
            "when the kev_always option is on.")


def test_language():
    return "sbom"


def test_entity():
    source = "\n".join([
        '{"name": "cleanlib", "vulns": []}                      # clean',
        '{"name": "badlib", "vulns": ["CVE-X cvss 9.8"]}        # SBLO_Violation',
    ])
    return {"name": "badlib", "file": "fixture.bom.json", "_source": source,
            "_bom": {"vulnerabilities": {"badlib": [{"id": "CVE-X", "cvss": 9.8}]}}}


def check(bom, ent, options=None):
    opts = options or {}
    threshold = float(opts.get("cvss_threshold", 9.0))
    kev = bool(opts.get("kev_always", True))
    vulns = (bom.get("vulnerabilities") or {}).get(ent.get("name")) or []
    out = []
    for v in vulns:
        cvss = float(v.get("cvss") or 0)
        in_kev = kev and v.get("kev")
        if cvss >= threshold or in_kev:
            out.append(("SBOM_NIST_001",
                        "%s on %s: cvss %s%s" % (v.get("id", "?"), ent.get("name", "?"), cvss,
                                                 " [KEV]" if in_kev else ""),
                        ent.get("file") or ent.get("name") or "?"))
    return out


def define_options():
    return {"cvss_threshold": {"type": "float", "default": 9.0,
                               "description": "the CVSS score at and above which a CVE violates policy"},
            "kev_always": {"type": "bool", "default": True,
                           "description": "a KEV-listed CVE violates regardless of score"}}


def test_global():
    return []
