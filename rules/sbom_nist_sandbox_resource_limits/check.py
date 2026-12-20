"""SBOM_NIST_006 - script sandbox engine without resource-limit counterparts (the PICKLE GAP-05 port).

The PICKLE REA corpus documents GAP-05 as a real production lesson: their QuickJS sandbox ran
without setMemoryLimit/setMaxStackSize/setInterruptHandler, so a runaway program exhausted
CPU/memory and the watchdog could only report failures, not preempt them. A component whose
name indicates a script sandbox/interpreter/VM runtime, with no resource-limit counterpart
component anywhere in the BOM, carries the same unpreemptable-runaway exposure.
Multi-standard: NIST SSDF PW.9/PW.11 + CycloneDX 1.6.
AC: BSA-AC-1331.
"""

import re

_ENGINE_RE = re.compile(r"sandbox|quickjs|duktape|interpreter|js[_a-z]*engine|wasm|vm_run|evaluat",
                        re.I)
_LIMIT_RE = re.compile(r"memory[_a-z]*limit|stack[_a-z]*limit|interrupt|watchdog|deadline|budget",
                       re.I)


def ids():
    return ("SBOM_NIST_006",)


def name(rule_id):
    return "Published Policies/NIST SSDF/PW.11 Sandbox Resource Limits"


def tags(rule_id):
    return ["Language: sbom", "Standard: NIST SSDF", "Category: Isolation",
            "Source: PICKLE-REA"]


def detailed_description(rule_id):
    return ("A script sandbox/interpreter/VM component has no resource-limit counterpart "
            "(memory limit, stack limit, interrupt handler, watchdog) anywhere in the BOM - "
            "a runaway program cannot be preempted (PICKLE GAP-05 production lesson).")


def test_language():
    return "sbom"


def test_entity():
    source = "\n".join([
        '{"name": "quickjs_host", "file": "quickjs_host.c"}            # SBLO_Violation',
        '{"name": "script_vm", "file": "script_vm.c"}                  # clean (watchdog exists)',
        '{"name": "math_lib", "file": "math_lib.py"}                   # clean (not an engine)',
    ])
    return {"name": "quickjs_host", "file": "quickjs_host.c", "_source": source,
            "_bom": {"components": [{"name": "quickjs_host"}, {"name": "math_lib"}]}}


def define_options():
    return {"limit_markers": ["memory_limit", "stack_limit", "interrupt", "watchdog", "deadline"]}


def test_global():
    return []


def check(bom, ent, options=None):
    opt = options or {}
    name = str(ent.get("name") or ent.get("file") or "")
    if not _ENGINE_RE.search(name):
        return []
    components = (bom or {}).get("components") or []
    others = [str(c.get("name") or "") for c in components if str(c.get("name")) != name]
    if any(_LIMIT_RE.search(o) for o in others):
        return []
    return [("SBOM_NIST_006",
             "sandbox engine '%s' has no memory/stack limit, interrupt handler or watchdog "
             "counterpart in the BOM - runaway programs are unpreemptable (PICKLE GAP-05)" % name,
             str(ent.get("file") or name))]
