"""EU CRA (Regulation (EU) 2024/2847) Article 14 report DRAFTS - 24h early warning, 72h notification and the
final report (14 days after a corrective measure for an actively-exploited vulnerability; 1 month after the
72h notification for a severe incident) - plus a deadline-tracking JSONL ledger.

This builds entirely on ``cra.py``'s own Article 14 clock and awareness store (``article14_clock``,
``record_awareness``, ``load_awareness``) - REUSED, never re-implemented: a second clock computation would
drift from cra.py's the moment either one changed, and cra.py already carries the honesty rule this module
must keep: "actively exploited" is a recorded human decision with its own ``aware_at``, never inferred from a
feed. What cra.py does NOT do, and this module adds:

  * ``kev_candidates`` turns a CISA-KEV-flagged finding (the ``exploit.kev`` stamp ``bts_sbom_app.exploit``
    leaves on a project's vulns) into a SURFACED candidate for human review - it is never auto-declared;
    ``declare_from_candidate`` still requires the caller to supply ``aware_at`` explicitly;
  * ``draft_early_warning`` / ``draft_notification`` / ``draft_final_report`` render the actual TEXT a
    reporting entity would send for each deadline, with every field the scan/feed cannot know left an
    explicit ``TODO`` marker rather than a guess, and ``status: "not_declared"`` instead of a fabricated draft
    when the id was never declared;
  * ``poll_deadlines`` appends one JSONL row per declared entry EVERY time it is called, to
    ``<folder>/cra14/deadlines.jsonl`` - an append-only audit trail of every observed deadline state, which
    cra.py's own JSON store (latest state only) does not keep.

This module never submits, emails, files or POSTs anything anywhere: every public function here returns
text/dict data only. Sending a draft is a human's decision and a human's action, same as cra.py's own ledger 5
("제출 이력 없음" until a reasoned request actually arrives).
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional

from . import cra
from .util import now_iso

logger = logging.getLogger("bts_sbom_app.cra14")

SCHEMA = "bts-sbom.cra14.v1"
TODO = "TODO (not known to the scan - fill in before sending)"


def _ledger_path(folder: str) -> str:
    return os.path.join(folder, "cra14", "deadlines.jsonl")


def _append_ledger(folder: str, row: Dict[str, Any]) -> None:
    path = _ledger_path(folder)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError as exc:                                      # noqa: BLE001 - a ledger write failure is logged, never fatal
        logger.warning("cra14: ledger append failed: %s", exc)


def kev_candidates(rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Findings already KEV-flagged by ``bts_sbom_app.exploit.enrich_vulns`` (``v["exploit"]["kev"]``),
    surfaced for human review. Never auto-declared: see the module docstring's honesty rule."""
    out: List[Dict[str, Any]] = []
    for v in rec.get("vulns") or []:
        ex = v.get("exploit") or {}
        if ex.get("kev"):
            out.append({"id": v.get("id"), "package": v.get("package"), "version": v.get("version"),
                        "severity": v.get("severity"), "epss": ex.get("epss"), "kev_source": ex.get("source"),
                        "evidence": "CISA KEV (source: %s)" % (ex.get("source") or "kev")})
    return out


def declare_from_candidate(folder: str, candidate: Dict[str, Any], *, aware_at: Any, kind: str = "aev",
                           mitigation_available: Optional[Any] = None, products: Optional[List[str]] = None,
                           now: Optional[Any] = None) -> Dict[str, Any]:
    """Record one Article 14 awareness entry from a :func:`kev_candidates` row (or any dict carrying an
    ``id``) via ``cra.record_awareness`` - ``aware_at`` is ALWAYS given explicitly by the CALLER: a KEV flag
    says CISA observed exploitation somewhere, not that THIS reporter became aware of it at this instant."""
    entry = {"id": candidate.get("id"), "kind": kind, "aware_at": aware_at,
             "mitigation_available": mitigation_available,
             "products": list(products) if products else ([candidate["package"]] if candidate.get("package") else []),
             "evidence": candidate.get("evidence") or ""}
    return cra.record_awareness(folder, entry, now=now)


def poll_deadlines(folder: str, *, now: Optional[Any] = None) -> List[Dict[str, Any]]:
    """Recompute every declared entry's clock (``cra.load_awareness`` already does the math) and append
    exactly one ledger row per entry - a timestamped record that the deadline WAS checked, not just its
    latest value."""
    entries = cra.load_awareness(folder, now=now)
    rows: List[Dict[str, Any]] = []
    for e in entries:
        clock = e.get("clock") or {}
        ew, nt, fr = clock.get("early_warning") or {}, clock.get("notification") or {}, clock.get("final_report") or {}
        row = {"ts": now_iso(), "event": "deadline_polled", "id": e.get("id"), "kind": e.get("kind"),
               "early_warning_status": ew.get("status", "error"), "early_warning_due": ew.get("due", ""),
               "notification_status": nt.get("status", "error"), "notification_due": nt.get("due", ""),
               "final_report_status": fr.get("status", "awaiting_input"), "final_report_due": fr.get("due", "")}
        _append_ledger(folder, row)
        rows.append(row)
    return rows


def overdue(folder: str, *, now: Optional[Any] = None) -> List[Dict[str, Any]]:
    """Declared entries with at least one OVERDUE clock slot - filtered, never recomputed: ``cra.article14_clock``
    already names "overdue" per slot, this only selects for it."""
    out: List[Dict[str, Any]] = []
    for e in cra.load_awareness(folder, now=now):
        clock = e.get("clock") or {}
        if any((clock.get(k) or {}).get("status") == "overdue" for k in ("early_warning", "notification", "final_report")):
            out.append(e)
    return out


def _find_entry(folder: str, vid: str, *, kind: Optional[str] = None, now: Optional[Any] = None) -> Optional[Dict[str, Any]]:
    matches = [e for e in cra.load_awareness(folder, now=now)
              if e.get("id") == vid and (kind is None or e.get("kind") == kind)]
    return matches[-1] if matches else None


def _vuln_lookup(rec: Optional[Dict[str, Any]], vid: str) -> Optional[Dict[str, Any]]:
    if not rec:
        return None
    for v in rec.get("vulns") or []:
        ids = {str(v.get("id") or "").upper()} | {str(a).upper() for a in (v.get("aliases") or []) + (v.get("upstream") or [])}
        if vid.upper() in ids:
            return v
    return None


def _product_lines(products: List[str]) -> str:
    return "\n".join("  - %s" % p for p in products) if products else "  - %s" % TODO


def _header(entry: Dict[str, Any], title: str, slot: Dict[str, Any]) -> List[str]:
    return ["DRAFT ONLY - not submitted, not sent (review and send is a human step; this module never POSTs, "
            "emails or files anything)",
            "%s - %s" % (title, slot.get("ref", "")),
            "Vulnerability / incident id: %s" % entry.get("id", ""),
            "Awareness (T0): %s" % entry.get("aware_at", ""),
            "Deadline: %s   Status: %s" % (slot.get("due") or TODO, slot.get("status", "")),
            ""]


def _not_declared(vid: str, kind: str) -> Dict[str, Any]:
    return {"schema": SCHEMA, "id": vid, "kind": kind, "status": "not_declared", "due": "", "body": "",
            "submitted": False, "channel": "",
            "note": "no Article 14 awareness entry recorded for %s - call declare_from_candidate/cra.record_awareness first" % vid}


def draft_early_warning(folder: str, vid: str, *, rec: Optional[Dict[str, Any]] = None, kind: Optional[str] = None,
                        now: Optional[Any] = None) -> Dict[str, Any]:
    """Article 14(2)(a) (AEV) / 14(4)(a) (incident) 24h early-warning draft text for a declared id."""
    entry = _find_entry(folder, vid, kind=kind, now=now)
    if entry is None:
        return _not_declared(vid, "early_warning")
    slot = (entry.get("clock") or {}).get("early_warning") or {"status": "error", "ref": ""}
    v = _vuln_lookup(rec, vid)
    body = "\n".join(_header(entry, "EARLY WARNING (24h)", slot) + [
        "Manufacturer: %s" % TODO,
        "Product(s) affected:",
        _product_lines(entry.get("products") or []),
        "Nature of exploitation / incident: %s" % (entry.get("evidence") or TODO),
        "Known severity (from the scan): %s" % (v.get("severity") if v else "not matched in an analysed record - %s" % TODO),
        "Reporting channel (CSIRT / ENISA single reporting platform): %s" % TODO,
        "Reporting contact: %s" % TODO,
        "",
        "This is an INITIAL warning without complete information, as Article 14(2)(a)/(4)(a) does not require one."])
    return {"schema": SCHEMA, "id": vid, "kind": "early_warning", "status": slot.get("status", "open"),
            "due": slot.get("due", ""), "body": body, "submitted": False, "channel": ""}


def draft_notification(folder: str, vid: str, *, rec: Optional[Dict[str, Any]] = None, kind: Optional[str] = None,
                       now: Optional[Any] = None) -> Dict[str, Any]:
    """Article 14(2)(b) / 14(4)(b) 72h notification draft - same not-declared honesty rule as the early warning."""
    entry = _find_entry(folder, vid, kind=kind, now=now)
    if entry is None:
        return _not_declared(vid, "notification")
    slot = (entry.get("clock") or {}).get("notification") or {"status": "error", "ref": ""}
    v = _vuln_lookup(rec, vid)
    sev = ("%s, fixed_version=%s" % (v.get("severity"), v.get("fixed_version") or "none known")) if v else TODO
    body = "\n".join(_header(entry, "NOTIFICATION (72h)", slot) + [
        "Manufacturer: %s" % TODO,
        "Product(s) affected:",
        _product_lines(entry.get("products") or []),
        "General information about the vulnerability/incident: %s" % (entry.get("evidence") or TODO),
        "Severity and impact (from the scan): %s" % sev,
        "Corrective/mitigating measures taken or planned: %s" % TODO,
        "How the manufacturer became aware: %s" % (entry.get("evidence") or TODO),
        "Reporting channel: %s" % TODO,
        "Reporting contact: %s" % TODO])
    return {"schema": SCHEMA, "id": vid, "kind": "notification", "status": slot.get("status", "open"),
            "due": slot.get("due", ""), "body": body, "submitted": False, "channel": ""}


def draft_final_report(folder: str, vid: str, *, rec: Optional[Dict[str, Any]] = None, kind: Optional[str] = None,
                       now: Optional[Any] = None) -> Dict[str, Any]:
    """Article 14(2)(c) (14 days after a corrective measure) / 14(4)(c) (1 month after notification) final
    report draft. ``status: "awaiting_input"`` with an empty body (same as ``cra.article14_clock`` itself)
    until ``mitigation_available`` is recorded for an ``aev`` entry - that clock has no start before then."""
    entry = _find_entry(folder, vid, kind=kind, now=now)
    if entry is None:
        return _not_declared(vid, "final_report")
    slot = (entry.get("clock") or {}).get("final_report") or {"status": "awaiting_input", "ref": ""}
    if slot.get("status") == "awaiting_input":
        return {"schema": SCHEMA, "id": vid, "kind": "final_report", "status": "awaiting_input", "due": "",
                "body": "", "submitted": False, "channel": "",
                "note": slot.get("note") or "mitigation_available not recorded yet - the clock has no start"}
    v = _vuln_lookup(rec, vid)
    body = "\n".join(_header(entry, "FINAL REPORT", slot) + [
        "Manufacturer: %s" % TODO,
        "Product(s) affected:",
        _product_lines(entry.get("products") or []),
        "Description of the vulnerability/incident: %s" % (entry.get("evidence") or TODO),
        "Severity and impact (from the scan): %s" % (v.get("severity") if v else TODO),
        "Corrective measure implemented, and its availability date: %s" % (entry.get("mitigation_available") or TODO),
        "Root cause analysis: %s" % TODO,
        "Software update addressing it (SBOM reference): %s" % TODO,
        "Reporting channel: %s" % TODO,
        "Reporting contact: %s" % TODO])
    return {"schema": SCHEMA, "id": vid, "kind": "final_report", "status": slot.get("status", "open"),
            "due": slot.get("due", ""), "body": body, "submitted": False, "channel": ""}


def drafts_for(folder: str, vid: str, *, rec: Optional[Dict[str, Any]] = None, kind: Optional[str] = None,
              now: Optional[Any] = None) -> Dict[str, Any]:
    """All three drafts for one declared id, bundled for a single review screen."""
    return {"schema": SCHEMA, "id": vid,
            "early_warning": draft_early_warning(folder, vid, rec=rec, kind=kind, now=now),
            "notification": draft_notification(folder, vid, rec=rec, kind=kind, now=now),
            "final_report": draft_final_report(folder, vid, rec=rec, kind=kind, now=now)}


__all__ = ["SCHEMA", "TODO", "kev_candidates", "declare_from_candidate", "poll_deadlines", "overdue",
          "draft_early_warning", "draft_notification", "draft_final_report", "drafts_for"]
