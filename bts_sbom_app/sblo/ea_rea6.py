"""The EA R6 re-observation gate (2026-12-20) - the model DB ground truth, the UMLProfile
grammar validator, and the 3-language contract catalog as machine-checkable data.

Source: C:/firebaseprojects/REA/scitools/EA_REA_R6_재관측_7.2.md + r6_evidence/ (47 files).
Three gates: (1) verify_model_tables - our model store's tables against the R6-measured
94 base tables (282 = 94 x base/_original/_replica); (2) validate_umlprofile - the EA
UMLProfile XML grammar shape (Documentation/Content/Stereotypes/AppliesTo/TaggedValues) that
both EA's 33 shipped profiles and our own profiles must satisfy; (3) the 3-language contract
catalog - EA.tlb is the single truth source (360 TypeInfo, 4,784 members; Java 92.3% name
match; .NET GUID-exact; the Interop assembly is a 17KB ROT helper with no caller verification).
AC: BSA-AC-1341.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
from typing import Any, Dict, List, Optional

# The R6-measured base inventory (model_db_tables_r6.txt: unique normalized t_ names,
# 94 base; _original/_replica pairs make 282). Facts from the REA evidence.
EA_MODEL_BASE_TABLES: List[str] = [
    "t_attribute",
    "t_attributeconstraints",
    "t_attributetag",
    "t_authors",
    "t_cardinality",
    "t_category",
    "t_clients",
    "t_complexitytypes",
    "t_connector",
    "t_connectorconstraint",
    "t_connectortag",
    "t_connectortypes",
    "t_constants",
    "t_constrainttypes",
    "t_datatypes",
    "t_diagram",
    "t_diagramlinks",
    "t_diagramobjects",
    "t_diagramtypes",
    "t_document",
    "t_ecf",
    "t_efforttypes",
    "t_files",
    "t_genopt",
    "t_glossary",
    "t_html",
    "t_image",
    "t_implement",
    "t_issues",
    "t_lists",
    "t_mainttypes",
    "t_method",
    "t_metrictypes",
    "t_object",
    "t_objectconstraint",
    "t_objecteffort",
    "t_objectfiles",
    "t_objectmetrics",
    "t_objectproblems",
    "t_objectproperties",
    "t_objectrequires",
    "t_objectresource",
    "t_objectrisks",
    "t_objectscenarios",
    "t_objecttests",
    "t_objecttrx",
    "t_objecttypes",
    "t_ocf",
    "t_operation",
    "t_operationparams",
    "t_operationposts",
    "t_operationpres",
    "t_operationtag",
    "t_package",
    "t_palette",
    "t_paletteitem",
    "t_phase",
    "t_primitives",
    "t_problemtypes",
    "t_projectroles",
    "t_propertytypes",
    "t_requiretypes",
    "t_resources",
    "t_risktypes",
    "t_roleconstraint",
    "t_rtf",
    "t_rtfreport",
    "t_rules",
    "t_scenariotypes",
    "t_script",
    "t_secgroup",
    "t_secgrouppermission",
    "t_seclocks",
    "t_secpermission",
    "t_secpolicies",
    "t_secuser",
    "t_secusergroup",
    "t_secuserpermission",
    "t_snapshot",
    "t_statustypes",
    "t_stereotypes",
    "t_taggedvalue",
    "t_tasks",
    "t_tcf",
    "t_template",
    "t_testclass",
    "t_testplans",
    "t_testtypes",
    "t_trxtypes",
    "t_umlpattern",
    "t_version",
    "t_xref",
    "t_xrefsystem",
    "t_xrefuser",
]

EA_REPLICATION_SUFFIXES = ("", "_original", "_replica")
EA_MODEL_TOTAL = 282                                          # 94 x 3, R6-2 #1 formalized

# the R6-3 contract numbers (ea_tlb_names_r6.json / jar_tlb_compare.txt / interop_summary.txt)
EA_CONTRACT: Dict[str, Any] = {
    "truth_source": "EA.tlb (302,204B, rebuilt 2026-05-28)",
    "typeinfo_total": 360,
    "typeinfo_breakdown": {"enum": 43, "dispinterface": 210, "coclass": 106},
    "breakdown_note": "원문 수치 그대로 - 합 359 vs 총 360, 1개 미분류 kind [U] (원문 R6-2 #4)",
    "members_total": 4784,
    "members_breakdown": {"funcs": 3569, "vars": 1215},
    "java": {"classes_unique": 143, "name_match": 132, "match_pct": 92.3,
              "jar_only": 11, "tlb_only": 227, "rebuilt": "2024-10-07 (stopped)"},
    "dotnet": {"dll_bytes": 16992, "version": "16.0.0.1600", "typedef": 6, "methoddef": 5,
                "guid_match": True, "rot_helper": True},
    "rot_moniker": "!Sparx.EA.App:{pid}",
    "rot_caller_verification": False,                         # the R6 finding: pid string match only
    "build_versioning": "17XY = minor X build Y; ProductVersion 4th field = repack",
    "release_rhythm_days": 142,
    "pending_1722_automation": ["Element.PropertyTypeEx", "Element.ClassifierGuid",
                                "Repository.LoadAddinData", "SecurityUser.HasPermission",
                                "Scripting Groups"],
    "source": "EA_REA_R6_재관측_7.2.md R6-2/R6-3/R6-4",
}


def verify_model_tables(path: str) -> Dict[str, Any]:
    """Coverage of a model store's tables against the R6-measured 94 base names (suffix-aware).
    The core set (object/attribute/operation/connector/package/diagram families + replication
    pairs) is what a functioning model store needs; the rest of the 94 are EA's own operational
    tables we deliberately do not carry - reported, never hidden."""
    conn = sqlite3.connect(path)
    ours = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    core = {"t_object", "t_attribute", "t_operation", "t_connector", "t_package", "t_diagram",
            "t_diagramobjects", "t_diagramlinks", "t_stereotypes", "t_taggedvalue"}
    base_set = set(EA_MODEL_BASE_TABLES)
    covered_base = sorted(base_set & ours)
    missing_base = sorted(base_set - ours)
    extra_ours = sorted(ours - base_set)
    core_ok = {c for c in core
               if c in ours or (c + "_original") in ours or c.replace("t_", "sec_") in ours}
    return {"measured_total": EA_MODEL_TOTAL, "base_total": len(base_set),
             "covered": len(covered_base), "covered_pct": round(100.0 * len(covered_base) / len(base_set), 1),
             "missing": missing_base, "extra_ours": extra_ours,
             "core_covered": sorted(core_ok), "core_total": len(core),
             "core_complete": len(core_ok) == len(core),
             "source": "EA_REA_R6 model_db_tables_r6.txt (282 = 94 x 3)"}


def validate_umlprofile(text: str) -> Dict[str, Any]:
    """The EA UMLProfile XML grammar shape: the Documentation header (id/name/version), a
    Content block, Stereotypes with name + AppliesTo, and TaggedValues entries. Works for EA's
    own 33 shipped profiles and for our authored profiles alike."""
    checks: Dict[str, bool] = {
        "root_umlprofile": '<UMLProfile' in text and 'profiletype="uml2"' in text,
        "documentation_header": bool(re.search(r'<Documentation id="[^"]+" name="[^"]*"', text)),
        "content_block": "<Content>" in text and "</Content>" in text,
        "stereotypes": "<Stereotype name=" in text,
        "applies_to": "<AppliesTo>" in text and "<Apply type=" in text,
        # TaggedValues is OPTIONAL: 3 of EA's own 33 shipped profiles carry no tagged values
        # (measured R6 - a value-less stereotype set is a legitimate profile)
        "well_formed_close": text.rstrip().endswith("</UMLProfile>"),
    }
    names = re.findall(r'<Stereotype name="([^"]+)"', text)
    tags = re.findall(r'<Tag name="([^"]+)"', text)
    ok = all(checks.values())
    return {"ok": ok, "checks": checks, "stereotypes": names,
             "tag_count": len(tags),
             "failed": [k for k, v in checks.items() if not v]}


def catalog_profiles() -> Dict[str, Any]:
    """The EA-shipped 33-profile catalog (facts only: id/name/version - the carved content
    stays in the REA evidence and is not redistributed here)."""
    p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                     "automation", "ea_profiles_catalog.json")
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def contract_report() -> Dict[str, Any]:
    """The R6-3 contract numbers as one report - the numbers the automation contract document
    cites must match this catalog (drift between doc and data is a defect)."""
    c = dict(EA_CONTRACT)
    c["typeinfo_sum_check"] = (sum(c["typeinfo_breakdown"].values()) == c["typeinfo_total"])
    c["members_sum_check"] = (sum(c["members_breakdown"].values()) == c["members_total"])
    return c
