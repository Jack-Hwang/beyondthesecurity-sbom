"""The typed analysis answer (round 11 - zword's answer contract adopted clean-room): every
analysis lane answers in ONE envelope with a completeness label (``complete`` when every
source was read, ``partial`` with the exact reason when not), the OBSERVED facts separated
from the INFERRED entries (a fact carries its file/path evidence, an inference is labelled
and never counted as observed), and paging sized for a model context window - so an agent
consuming the answer knows exactly what it got, how sure it is, and how to ask for the rest.
The envelope wraps the EXISTING lanes (garak static audit, design-pattern recognizers,
environment scan, image layer blame); it adds no analysis of its own.
AC: BSA-AC-1518.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

LANES = ("garak", "patterns", "env", "blame")


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _run_lane(lane: str, target: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool, str]:
    """Run one lane -> (facts, inferences, sources_complete, reason_if_not).

    A fact is an observed finding with path/line evidence; an inference is anything the lane
    derived or could not read. The lane modules already keep these apart - this function
    only carries the split through without mixing it.
    """
    facts: List[Dict[str, Any]] = []
    inferred: List[Dict[str, Any]] = []
    complete = True
    reason = ""
    if lane == "garak":
        from .garak_lane import static_scan
        res = static_scan(target)
        for f in res.get("static_findings") or []:
            if f.get("status") in ("ABSENT", "WEAK"):
                inferred.append({"kind": "absence-or-weak", "rule": f["rule"],
                                 "detail": f.get("evidence", "")})
            else:
                facts.append({"kind": "surface", "rule": f["rule"],
                              "evidence": f.get("evidence", "")})
    elif lane == "patterns":
        from .sblo.patterns import Db as PDb
        from .sblo.patterns import detect as _detect
        from .sblo.db import scan as sblo_scan
        db_path = os.path.join(os.path.dirname(os.path.abspath(target)) or ".", ".answer_patterns.db")
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        sblo_scan(target, db_path)
        db = PDb(db_path)
        try:
            res = _detect(db)
        finally:
            db.close()
        for fam, cands in (res.get("patterns") or {}).items():
            for c in cands:
                facts.append({"kind": "pattern-candidate", "pattern": fam, "class": c.get("class"),
                              "evidence": "; ".join(c.get("signals") or [])})
        for n in res.get("notes") or []:
            inferred.append({"kind": "unlabelled-signal", "detail": n})
    elif lane == "env":
        from .env_scan import scan
        res = scan(target if target and os.path.isdir(target) else None)
        for c in res.get("components") or []:
            facts.append({"kind": "installed-component", "name": c.get("name"), "version": c.get("version"),
                          "ecosystem": c.get("ecosystem"), "evidence": (c.get("files") or ["interpreter"])[0]})
        if res.get("unparsed"):
            inferred.append({"kind": "unparsed-metadata", "count": res["unparsed"]})
            complete = False
            reason = "%d package metadata file(s) unread" % res["unparsed"]
        if not (target and os.path.isdir(target)):
            complete = False
            reason = "node root not given - the Python environment was measured, node_modules was not"
    elif lane == "blame":
        from .image_blame import blame
        from .imagescan import inspect
        inv = inspect(target)
        b = blame(inv)
        for r in b.get("rows") or []:
            if r.get("introduced_by") == "(not attested)":
                inferred.append({"kind": "layer-not-attested", "name": r.get("name"),
                                 "layer": r.get("layer")})
            else:
                facts.append({"kind": "layer-introduced", "name": r.get("name"), "version": r.get("version"),
                              "layer": r.get("layer"), "evidence": str(r.get("introduced_by") or "")[:120]})
        if b.get("not_attested"):
            complete = False
            reason = "%d component(s) have no attested history command" % b["not_attested"]
    else:
        raise ValueError("lane must be one of %s" % (LANES,))
    return facts, inferred, complete, reason


def answer(lane: str, target: str, *, page: int = 1, page_size: int = 20) -> Dict[str, Any]:
    """The typed envelope: complete/partial, facts vs inferred, evidence, and one page."""
    if lane not in LANES:
        raise ValueError("lane must be one of %s" % (LANES,))
    facts, inferred, complete, reason = _run_lane(lane, target)
    total = len(facts)
    start = max(0, (page - 1) * page_size)
    page_rows = facts[start:start + page_size]
    return {"schema": "bts-sbom.answer.v1", "lane": lane, "target": target,
            "complete": complete, "incomplete_reason": reason if not complete else "",
            "facts_total": total, "inferred_total": len(inferred),
            "facts": page_rows,
            "inferred_entries": inferred[:page_size],
            "paging": {"page": page, "page_size": page_size, "total_facts": total,
                       "has_next": start + page_size < total},
            "note": "fact=관측+근거, inferred=추론/미확인 - 둘은 섞이지 않는다. complete=partial은 부분 결과다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 타입 분석 답변 — %s (%s)" % (res["lane"], res["target"]), "",
             "완결: **%s**%s · 관측 사실 %d건 · 추론/미확인 %d건" % (
                 "complete" if res["complete"] else "partial",
                 (" — " + res["incomplete_reason"]) if res["incomplete_reason"] else "",
                 res["facts_total"], res["inferred_total"]),
             "페이지 %d (page_size %d, 다음 페이지 %s)" % (
                 res["paging"]["page"], res["paging"]["page_size"],
                 "있음" if res["paging"]["has_next"] else "없음"), ""]
    lines += ["관측 사실(이 페이지):"]
    if res["facts"]:
        lines += ["- %s" % json.dumps(f, ensure_ascii=False)[:160] for f in res["facts"][:res["paging"]["page_size"]]]
    else:
        lines.append("- (이 페이지에 항목 없음)")
    if res["inferred_entries"]:
        lines += ["", "추론/미확인(라벨링됨):"]
        lines += ["- %s" % json.dumps(f, ensure_ascii=False)[:140] for f in res["inferred_entries"][:5]]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    p1 = os.path.join(out_dir, "answer.json")
    _write(p1, json.dumps(res, ensure_ascii=False, indent=1))
    p2 = os.path.join(out_dir, "answer.md")
    _write(p2, render_md(res))
    return [p1, p2]
