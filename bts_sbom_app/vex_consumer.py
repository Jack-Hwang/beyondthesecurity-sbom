"""The VEX consumer (commercial parity round 2 - the Dependency-Track-style half of the VEX
story; this tool already PRODUCES OpenVEX fail-closed): an external OpenVEX 0.2.0 document is
matched against one analysed record, and a claim changes a finding's state ONLY when it
matches on BOTH the advisory id and a product identifier this record actually lists. Every
other claim is counted and listed with its reason - never silently applied: an id absent from
the record, a product the record does not carry, and a ``not_affected`` claim stay unapplied.
Findings with no statement keep their measured state.

``not_affected`` additionally requires (AC-1467) 1 of the 5 OpenVEX justification values - never an
arbitrary non-empty string - AND a reason of at least 10 characters in ``impact_statement`` or
``status_notes``; a KEV finding gets no free pass. Either half missing leaves the statement unapplied
and counted under ``missing_justification``, which the report names and explains.
AC: BSA-AC-1442, BSA-AC-1467.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

_APPLIABLE = {"affected", "fixed", "under_investigation", "not_affected"}

#: The 5 OpenVEX justification values (https://github.com/openvex/spec) - the only values that may
#: accompany a ``not_affected`` statement; anything else (including a merely non-empty string) is refused.
_VALID_NOT_AFFECTED_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
_MIN_NOT_AFFECTED_REASON_CHARS = 10


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _statement_id(st: Dict[str, Any]) -> str:
    v = st.get("vulnerability") or {}
    return str(v.get("name") or v.get("@id") or "")


def _statement_products(st: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for p in st.get("products") or []:
        if isinstance(p, str):
            out.append(p)
        elif isinstance(p, dict):
            out.append(str(p.get("@id") or p.get("id") or ""))
    return [x for x in out if x]


def load(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize an OpenVEX 0.2.0 document into statements; a foreign document is refused, not guessed."""
    ctx = str(doc.get("@context") or "")
    if "openvex.dev" not in ctx:
        raise ValueError("not an OpenVEX document (@context %r) - this consumer reads OpenVEX 0.2.0 only" % ctx[:60])
    stmts = []
    for st in doc.get("statements") or []:
        stmts.append({"id": _statement_id(st), "products": _statement_products(st),
                      "status": str(st.get("status") or ""),
                      "justification": str(st.get("justification") or ""),
                      "action_statement": str(st.get("action_statement") or ""),
                      "impact_statement": str(st.get("impact_statement") or ""),
                      "status_notes": str(st.get("status_notes") or "")})
    return {"context": ctx, "statements": stmts, "count": len(stmts)}


def _not_affected_reason(st: Dict[str, Any]) -> str:
    """The free-text reason accompanying a ``not_affected`` claim - ``impact_statement`` preferred,
    ``status_notes`` as the OpenVEX fallback field; whichever is present, trimmed."""
    return str(st.get("impact_statement") or st.get("status_notes") or "").strip()


def not_affected_ok(st: Dict[str, Any]) -> bool:
    """AC-1467: a ``not_affected`` claim is applicable only with 1 of the 5 OpenVEX justifications AND a
    reason of at least 10 characters - an arbitrary non-empty string (e.g. ``"x"``), or a recognized
    justification with no stated reason, is refused even for a KEV finding."""
    return (st.get("justification") in _VALID_NOT_AFFECTED_JUSTIFICATIONS
           and len(_not_affected_reason(st)) >= _MIN_NOT_AFFECTED_REASON_CHARS)


def _component_purls(rec: Dict[str, Any]) -> Dict[str, str]:
    """purl -> component name, from the record's own components."""
    out: Dict[str, str] = {}
    for c in rec.get("components") or []:
        if c.get("purl"):
            out[str(c["purl"])] = str(c.get("name") or "")
    return out


def apply(rec: Dict[str, Any], doc: Dict[str, Any]) -> Dict[str, Any]:
    """Match the statements against the record's findings; fail-closed on every axis."""
    norm = load(doc) if "@context" in doc else doc          # accept a pre-normalized doc from load()
    purls = _component_purls(rec)
    generic = lambda v: "pkg:generic/%s@%s" % (v.get("package"), v.get("version") or "")  # noqa: E731
    rows: List[Dict[str, Any]] = []
    counts = {"applied": 0, "not_in_record": 0, "product_mismatch": 0, "missing_justification": 0,
              "no_vex_statement": 0}
    by_id: Dict[str, List[Dict[str, Any]]] = {}
    for st in norm["statements"]:
        by_id.setdefault(st["id"], []).append(st)
    listed_ids = {str(v.get("id") or "") for v in rec.get("vulns") or []}
    for v in rec.get("vulns") or []:
        vid = str(v.get("id") or "")
        stmts = by_id.get(vid) or []
        if not stmts:
            counts["no_vex_statement"] += 1
            rows.append({"id": vid, "package": v.get("package"), "applied": False,
                         "reason": "no_vex_statement", "vex_status": ""})
            continue
        hit: Optional[Dict[str, Any]] = None
        blocked: Optional[str] = None
        for st in stmts:
            prod_ok = any(p == str(v.get("purl") or "") or p == generic(v)
                          or (p in purls and purls[p] == str(v.get("package") or "\x00")) for p in st["products"])
            if not prod_ok:
                blocked = blocked or "product_mismatch"
                continue
            if st["status"] == "not_affected" and not not_affected_ok(st):
                blocked = blocked or "missing_justification"
                continue
            hit = st
            break
        if hit is None:
            reason = blocked or "product_mismatch"
            counts[reason] += 1
            rows.append({"id": vid, "package": v.get("package"), "applied": False,
                         "reason": reason, "vex_status": stmts[0]["status"]})
            continue
        counts["applied"] += 1
        row = {"id": vid, "package": v.get("package"), "applied": True, "reason": "",
              "vex_status": hit["status"], "justification": hit["justification"],
              "action_statement": hit["action_statement"]}
        if hit["status"] == "not_affected":
            row["not_affected_reason"] = _not_affected_reason(hit)
        rows.append(row)
    counts["not_in_record"] = sum(1 for st in norm["statements"] if st["id"] and st["id"] not in listed_ids)
    result = {"project": rec.get("name", ""), "statements": norm["count"], "findings": len(rec.get("vulns") or []),
              "counts": counts, "rows": rows}
    return result


def render_md(res: Dict[str, Any]) -> str:
    c = res["counts"]
    lines = ["# VEX 소비자 적용 — %s" % res["project"], "",
             "외부 OpenVEX %d개 진술 vs 본 레코드 발견 %d건. id와 제품 식별자가 **둘 다** 일치할 때만 적용된다." % (
                 res["statements"], res["findings"]), "",
             "| 적용 | 미적용 사유 | 건수 |", "|---|---|---|",
             "| 적용 | — | %d |" % c["applied"],
             "| 미적용 | 레코드에 없는 어드바이저리 | %d |" % c["not_in_record"],
             "| 미적용 | 제품 식별자 불일치 | %d |" % c["product_mismatch"],
             "| 미적용 | not_affected 근거 요건 미충족 (5종 사유 분류 중 하나 + 10자 이상 설명 필요) | %d |" % c["missing_justification"],
             "| 미적용 없음 | VEX 진술 없음(측정 상태 유지) | %d |" % c["no_vex_statement"], ""]
    hits = [r for r in res["rows"] if r["applied"]]
    if hits:
        lines += ["적용된 발견:", ""]
        lines += ["- %s (%s): %s%s%s" % (r["id"], r["package"], r["vex_status"],
                  " — " + r["justification"] if r.get("justification") else "",
                  " (" + r["not_affected_reason"] + ")" if r.get("not_affected_reason") else "") for r in hits[:15]]
    lines += ["", "적용되지 않은 주장은 이 레코드의 상태를 바꾸지 않는다 — 근거는 운영자의 확인 몫이다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    p1 = os.path.join(out_dir, "vex_applied.md")
    _write(p1, render_md(res))
    p2 = os.path.join(out_dir, "vex_applied.json")
    _write(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
