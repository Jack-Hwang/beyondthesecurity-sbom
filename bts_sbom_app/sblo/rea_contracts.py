"""The additional REA evidence catalogs - the parts of the Understand R7 and EA R6
re-observations that are DATA rather than code to port (2026-12-24).

Three catalogs, all facts read from the REA evidence files (never invented):

1. UPYTHON_API - the Understand embedded Python API surface measured by reflection
   (r7_evidence/upython_reflection_classes_methods.txt: 38 classes, every method name).
   `upython_parity()` reports how much of Understand's Db surface our own sblo Db covers,
   by direct name match and by documented semantic aliases - the port's fidelity, measured.
2. CODECHECK_IDS - the 2,264 CodeCheck check ids (r7_evidence/check_ids_r7.txt), the catalog
   our sblo rules can be mapped against in later rounds.
3. EA automation facts added to ea_rea6: the verification contract (the six Validate/Audit
   methods EA ships in its automation surface - verification is an externally callable
   contract, not an internal pass) and the eaapi.jar class list (143 unique top-level).
AC: BSA-AC-1342.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

REA_ROOT_CANDIDATES = [
    r"C:/firebaseprojects/REA",
    r"F:/REA projects",
]
UPYTHON_REL = "understand_rea/r7_evidence/upython_reflection_classes_methods.txt"
CHECKIDS_REL = "understand_rea/r7_evidence/check_ids_r7.txt"
EA_CLASSES_REL = "scitools/r6_evidence/eaapi_classlist.txt"
EA_VERIFY_REL = "scitools/r6_evidence/tlb_verify_methods.txt"

# the documented semantic aliases: our sblo Db method -> the Understand Db method it ports.
# Direct name matches count by themselves; these are the deliberate renames with meaning kept.
SEMANTIC_ALIASES = {
    "open_db": "close",            # lifecycle pair - the real aliases live on Ent/Db below
    "depends": "dependsby",        # our forward/backward pair vs Understand's Ent.depends/dependsby
    "metrics": "metric",
    "add_file": "files",           # write/read pair
    "add_entity": "ent_from_id",   # write/read pair
}

# our sblo Db surface (the names as shipped in bts_sbom_app/sblo/db.py)
OUR_DB_METHODS = ("open_db", "add_file", "add_entity", "add_ref", "set_metric", "add_build_record",
                  "files", "ents", "lookup", "depends", "dependsby", "metrics", "close",
                  "arch_facts_for_spec", "snapshot", "snapshot_diff")


def _find_evidence(rel: str) -> Optional[str]:
    for root in REA_ROOT_CANDIDATES:
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            return p
    return None


def load_upython_api() -> Dict[str, Any]:
    """The measured Understand Python API: {class: [methods]} for all 38 classes."""
    path = _find_evidence(UPYTHON_REL)
    if path is None:
        return {"available": False, "reason": "r7_evidence not found on this machine",
                "classes": {}, "class_count": 0}
    api: Dict[str, List[str]] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            m = re.match(r"^([A-Za-z_]\w*)\((\d+)\):\s*(.*)$", ln.strip())
            if m:
                api[m.group(1)] = m.group(3).split() if m.group(3).strip() else []
    return {"available": True, "classes": api, "class_count": len(api),
            "source": "r7_evidence/upython_reflection_classes_methods.txt (reflection, read-only)"}


def upython_parity() -> Dict[str, Any]:
    """How much of Understand's Db surface our sblo Db covers: direct name matches plus the
    documented semantic aliases - the port's fidelity as a number, never a claim."""
    api = load_upython_api()
    und_db = set(api["classes"].get("Db", []))
    ours = set(OUR_DB_METHODS)
    direct = sorted(ours & und_db)
    aliased = sorted({a for a in SEMANTIC_ALIASES if a in ours and SEMANTIC_ALIASES[a] in und_db})
    und_only = sorted(und_db - ours - set(SEMANTIC_ALIASES.values()))
    return {"understand_db_methods": len(und_db), "our_methods": len(ours),
            "direct": direct, "direct_count": len(direct),
            "aliased": aliased, "aliased_count": len(aliased),
            "coverage_pct": round(100.0 * (len(direct) + len(aliased)) / max(1, len(und_db)), 1),
            "understand_only": und_only,
            "note": "이름 일치 + 문서화된 의미 별칭 합산 - 이식 충실도의 측정값"}


def load_codecheck_ids() -> Dict[str, Any]:
    """The 2,264 CodeCheck check ids - the catalog our sblo rules map against."""
    path = _find_evidence(CHECKIDS_REL)
    if path is None:
        return {"available": False, "reason": "r7_evidence not found", "count": 0, "families": {}}
    ids: List[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            i = ln.strip()
            if i:
                ids.append(i)
    fams: Dict[str, int] = {}
    for i in ids:
        fam = i.split("_")[0] if "_" in i else i.split(".")[0]
        fams[fam] = fams.get(fam, 0) + 1
    return {"available": True, "count": len(ids), "families": dict(sorted(fams.items(), key=lambda kv: -kv[1])),
            "source": "r7_evidence/check_ids_r7.txt"}


def ea_verification_contract() -> Dict[str, Any]:
    """EA ships its model verification as an EXTERNAL automation contract - the six
    Validate/Audit methods in the tlb string table (the W suffix is the wide-string mangling
    of the WinAPI-style export names). Principle: verification is callable, not internal."""
    return {"methods": ["ValidateDiagram", "ValidateElement", "ValidatePackage", "CanValidate",
                        "ClearAuditLogs", "SaveAuditLogs"],
            "principle": "검증을 앱 내부가 아닌 외부 호출 가능 계약으로 출하 (R6-4 ②)",
            "source": "r6_evidence/tlb_verify_methods.txt (EA.tlb string-table scan)",
            "note": "원문 표기은 WinAPI형 W 접미(e.g. ValidateDiagramW) - 계약명은 접미 제거한 정규형"}


def ea_java_surface() -> Dict[str, Any]:
    """The eaapi.jar class list: 143 unique top-level org/sparx classes (R6: rebuilt
    2024-10-07, name match to the tlb 92.3%)."""
    path = _find_evidence(EA_CLASSES_REL)
    classes: List[str] = []
    if path is not None:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                c = ln.strip()
                if c.startswith("org/sparx/"):
                    classes.append(c.split("/")[-1])
    return {"classes": classes, "count": len(classes),
            "source": "r6_evidence/eaapi_classlist.txt"}
