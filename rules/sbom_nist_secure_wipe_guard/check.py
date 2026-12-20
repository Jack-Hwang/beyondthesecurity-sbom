"""SBOM_NIST_005 - credential/key store without a lifecycle wipe guard (the PICKLE D12/HV-10 port).

The PICKLE REA corpus (pattern D12 + HV-10) fixes the invariant: every credential/key store
must have a companion lifecycle wipe path (erase on account_end/logout, keystore alias
destruction). A component whose name indicates it stores credentials/keys/tokens/sessions,
with no wipe/erase/revoke counterpart anywhere in the BOM, leaks those secrets when the
account lifecycle ends.
Multi-standard: NIST SSDF PW.5/PW.9 + CycloneDX 1.6 component data hygiene.
AC: BSA-AC-1331.
"""

import re

_WIPE_RE = re.compile(r"erase|wipe|revoke|destroy|logout|clear[_a-z]*key|rotation", re.I)
_STORE_RE = re.compile(r"credential|secret|token|session|keystore|keychain|api[_a-z]*key|password",
                       re.I)


def ids():
    return ("SBOM_NIST_005",)


def name(rule_id):
    return "Published Policies/NIST SSDF/PW.9 Credential Store Lifecycle Wipe Guard"


def tags(rule_id):
    return ["Language: sbom", "Standard: NIST SSDF", "Category: Secure Lifecycle",
            "Source: PICKLE-REA"]


def detailed_description(rule_id):
    return ("A component that stores credentials/keys/tokens/sessions has no wipe/erase/revoke "
            "counterpart component anywhere in the BOM - secrets survive the account lifecycle "
            "(PICKLE D12/HV-10: account_end must erase the keys, with an accountMismatch guard).")


def test_language():
    return "sbom"


def test_entity():
    source = "\n".join([
        '{"name": "auth_tokens", "file": "auth_tokens.py"}            # SBLO_Violation',
        '{"name": "vault_keys", "file": "vault_keys.py"}              # clean (wipe exists in bom)',
        '{"name": "plain_math", "file": "plain_math.py"}              # clean (not a store)',
    ])
    return {"name": "auth_tokens", "file": "auth_tokens.py", "_source": source,
            "_bom": {"components": [{"name": "auth_tokens"}, {"name": "plain_math"}]}}


def define_options():
    return {"wipe_markers": ["erase", "wipe", "revoke", "destroy", "logout", "rotation"]}


def test_global():
    return []


def check(bom, ent, options=None):
    opt = options or {}
    name = str(ent.get("name") or ent.get("file") or "")
    if not _STORE_RE.search(name):
        return []
    components = (bom or {}).get("components") or []
    others = [str(c.get("name") or "") for c in components if str(c.get("name")) != name]
    if any(_WIPE_RE.search(o) for o in others):
        return []
    return [("SBOM_NIST_005",
             "credential/key store '%s' has no wipe/erase/revoke counterpart in the BOM - "
             "secrets survive the account lifecycle (PICKLE D12/HV-10 wipe guard)" % name,
             str(ent.get("file") or name))]
