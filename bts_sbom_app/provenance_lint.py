"""SLSA provenance structural lint (round 35 - the structure check between attest's creation
and verify-sign's signature verification, clean-room; the spec held no SLSA coverage before
this): an in-toto Statement is checked for SLSA v1.0 provenance structural completeness -
statement level (_type, subject with a sha256/sha512 digest) and predicate level
(buildDefinition.buildType, buildDefinition.externalParameters,
buildDefinition.resolvedDependencies, runDetails.builder.id, runDetails.metadata). Each
required field reports present or missing with its SLSA section path and the coverage is
present-over-required. A document that is not an in-toto Statement is refused (a lint
refusal, distinct from a lint failure), a Statement whose predicateType is not SLSA
provenance is reported not-provenance, and the legacy SLSA v0.2 shape (top-level builder,
invocation, materials) is detected and reported as legacy rather than judged against the
v1 field set. The lint observes structure only - it does not verify signatures and does
not assert that the build actually happened.
AC: BSA-AC-1550.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_SLSA_PT = "https://slsa.dev/provenance/v1"
_V1_REQUIRED = [
    "predicate.buildDefinition.buildType",
    "predicate.buildDefinition.externalParameters",
    "predicate.buildDefinition.resolvedDependencies",
    "predicate.runDetails.builder.id",
    "predicate.runDetails.metadata",
]
_V0_SHAPE = ("builder", "invocation", "materials")


def _dig(doc: Dict[str, Any], dotted: str) -> bool:
    """Field PRESENCE by key existence - an empty array or empty string is present data."""
    cur: Any = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    return True


def _subject_ok(doc: Dict[str, Any]) -> List[str]:
    problems = []
    subj = doc.get("subject")
    if not isinstance(subj, list) or not subj:
        problems.append("subject: statement carries no subject array")
        return problems
    for i, s in enumerate(subj):
        if not isinstance(s, dict):
            problems.append("subject[%d]: not an object" % i)
            continue
        dig = s.get("digest")
        if not isinstance(dig, dict) or not (dig.get("sha256") or dig.get("sha512")):
            problems.append("subject[%d].digest: missing sha256/sha512" % i)
    return problems


def lint(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Classify and structurally lint one statement document."""
    if doc.get("_type") != "https://in-toto.io/Statement/v1":
        return {"verdict": "refused",
                "reason": "not an in-toto Statement v1 (_type mismatch) - lint refused, not failed"}
    pt = str(doc.get("predicateType") or "")
    if "slsa.dev/provenance" not in pt:
        return {"verdict": "not_provenance", "predicateType": pt,
                "reason": "predicateType %r is not SLSA provenance - nothing to lint" % pt}
    shape = "v1" if _dig(doc, "predicate.buildDefinition") else (
        "v0.2" if any(doc.get("predicate", {}).get(k) is not None or k in doc for k in _V0_SHAPE) else "v1")
    if shape == "v0.2":
        missing = [f for f in ("builder.id", "invocation", "materials") if not doc.get("predicate", {}).get(f)]
        return {"verdict": "legacy_shape", "shape": "v0.2",
                "missing_legacy": missing,
                "reason": "SLSA v0.2 shape detected (top-level builder/invocation/materials) - reported as legacy, not judged against the v1 field set",
                "note": "v0.2 문서는 유산 구조로 별도 보고한다 - v1 필드 집합으로 심판하지 않는다."}
    problems = _subject_ok(doc)
    missing = [f for f in _V1_REQUIRED if not _dig(doc, f)]
    for f in missing:
        problems.append("%s: missing" % f)
    required = len(_V1_REQUIRED)
    present = required - len(missing)
    return {"verdict": "linted", "shape": "v1", "predicateType": pt,
            "required": required, "present": present,
            "coverage": round(100.0 * present / required, 1),
            "missing": missing, "subject_problems": problems,
            "ok": not missing and not problems,
            "note": "이 린트는 구조만 본다 - 서명을 검증하지 않고 빌드가 실제로 있었는지도 단정하지 않는다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["verdict"] in ("refused", "not_provenance"):
        return "# SLSA 프리베넌스 린트\n\n- %s: %s\n" % (res["verdict"], res["reason"])
    lines = ["# SLSA 프리베넌스 린트 [O]", ""]
    lines.append("- 판정: **%s** (shape %s · predicateType %s)" % (
        res["verdict"], res.get("shape"), res.get("predicateType", "-")))
    if res["verdict"] == "legacy_shape":
        lines.append("- 유산 누락: %s" % (", ".join(res["missing_legacy"]) or "없음"))
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    lines.append("- 커버리지: %.1f%% (%d/%d 필수 필드 존재)" % (res["coverage"], res["present"], res["required"]))
    if res["missing"]:
        lines.append("- 누락: %s" % ", ".join(res["missing"]))
    if res["subject_problems"]:
        lines.append("- subject 문제: %s" % "; ".join(res["subject_problems"]))
    if res["ok"]:
        lines.append("- 구조 완전 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "provenance_lint.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "provenance_lint.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
