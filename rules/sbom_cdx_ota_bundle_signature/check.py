"""SBOM_CDX_003 - deployable script/policy bundle without integrity evidence (the PICKLE HV-12/HV-13 port).

The PICKLE REA corpus shows the production-grade posture: every OTA-deployable script/policy
bundle carries content hashes (chunk SHA-256 manifests) AND a signature/transparency-log
artifact before load. A bundle component whose BOM record carries neither a hash nor any
signature evidence cannot be verified at install time - tampering is undetectable.
Multi-standard: CDX 1.6 component integrity + NIST SSDF PW.4/PW.5.
AC: BSA-AC-1331.
"""


def ids():
    return ("SBOM_CDX_003", "SBOM_NIST_004")


def name(rule_id):
    return ("Published Policies/CycloneDX 1.6/Unsigned Deployable Bundle"
            if rule_id == "SBOM_CDX_003"
            else "Published Policies/NIST SSDF/PW.5 Deployable Bundle Integrity")


def tags(rule_id):
    return ["Language: sbom", "Standard: CycloneDX 1.6", "Standard: NIST SSDF",
            "Category: Integrity", "Source: PICKLE-REA"]


def detailed_description(rule_id):
    return ("A deployable script/policy bundle (.js/.mjs/.ndjson/.policy) has no hash and no "
            "signature evidence in its BOM record - install-time tampering is undetectable "
            "(PICKLE HV-12/HV-13: bundles must carry chunk hashes + signed release artifacts).")


def test_language():
    return "sbom"


def test_entity():
    source = "\n".join([
        '{"file": "policy.js", "lang": "javascript"}                    # SBLO_Violation',
        '{"file": "app.js", "lang": "javascript", "hashes": "sha256:ab"}  # clean',
        '{"file": "lib.py", "lang": "python"}                           # clean (not a bundle ext)',
    ])
    return {"name": "policy.js", "file": "policy.js", "lang": "javascript", "_source": source}


def define_options():
    return {"bundle_exts": [".js", ".mjs", ".cjs", ".ndjson", ".policy"],
            "hash_fields": ["hashes", "sha256", "checksum"]}


def test_global():
    return []


def check(bom, ent, options=None):
    opt = options or {}
    exts = tuple(opt.get("bundle_exts") or [".js", ".mjs", ".cjs", ".ndjson", ".policy"])
    hash_fields = opt.get("hash_fields") or ["hashes", "sha256", "checksum"]
    f = str(ent.get("file") or ent.get("name") or "")
    if not f.lower().endswith(exts):
        return []
    if any(ent.get(k) for k in hash_fields):
        return []
    # a BOM-level signature/attestation block vouches for every component in it
    bom_sig = bom.get("signature") or bom.get("attestation") or bom.get("sigstore")
    if bom_sig:
        return []
    rid = "SBOM_CDX_003"
    return [(rid,
             "deployable bundle '%s' carries no hash or signature evidence - install-time "
             "tampering undetectable (PICKLE HV-12/13: bundle hash manifest + signed release)" % f,
             f)]
