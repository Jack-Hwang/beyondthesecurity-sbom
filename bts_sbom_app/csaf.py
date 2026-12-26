"""CSAF 2.0 VEX export of a project's triage decisions - fail-closed, the same decision source as
``sbom.openvex()`` (``triage.decide()`` / ``triage.JUSTIFICATIONS`` / ``triage.MIN_REASON``). This module adds
a SECOND, OASIS-shaped rendering of the identical decisions; it never re-decides anything itself.

Why: CSAF (Common Security Advisory Framework) 2.0 is CISA's named preferred VEX serialisation for US federal
reporting, and commercial VM/SCA consoles (Dependency-Track, Tenable, Interlynk, ...) that already speak
OpenVEX increasingly accept or require a CSAF feed too - a customer asking "can you export CSAF" should not
need a second triage workflow.

Spec conformance (CSAF 2.0, OASIS CS02, the VEX profile) - the fields ``validate()`` below checks:
  * ``document.category`` / ``csaf_version`` / ``publisher`` (``category``, ``name``, ``namespace``) / ``title``;
  * ``document.tracking``: ``id``, ``status``, ``version``, ``initial_release_date``, ``current_release_date``,
    and a non-empty ``revision_history`` (each entry needs ``number``/``date``/``summary``);
  * every vulnerability entry needs a ``cve`` or an ``ids`` entry, and a non-empty ``product_status``;
  * the VEX profile's mandatory rule: a product listed under ``known_not_affected`` MUST have a matching
    ``flags[]`` entry whose ``label`` is one of the 5 VEX justification tokens (CSAF reuses the identical
    vocabulary OpenVEX/``triage.JUSTIFICATIONS`` already uses) - enforced the same way
    ``bts_sbom/vex.py::_validate_statement`` enforces OpenVEX's ``not_affected``+``justification`` rule;
  * every ``product_status`` id resolves to a ``product_tree.full_product_names[]`` entry (no dangling ref).

NOT VALIDATED here (named gap, never silently assumed clean): the full OASIS CSAF 2.0 JSON Schema (every
field's type/enum/pattern beyond what ``validate()`` checks above), the ``distribution``/TLP block, acks,
and signature/digital-signature sections - this module emits none of those and does not claim to.
"""
from __future__ import annotations

import datetime
import re
from typing import Any, Dict, Iterable, List, Optional

from . import triage as triagemod
from .exploit import _cve_of
from .util import clip, now_iso, safe_name

CSAF_VERSION = "2.0"
CATEGORY = "csaf_vex"
STATUS_FIELDS = ("known_affected", "known_not_affected", "fixed", "under_investigation")
NOT_VALIDATED = (
    "the full OASIS CSAF 2.0 JSON Schema (every field's type/enum/pattern beyond validate() below)",
    "the distribution / TLP block",
    "acknowledgments",
    "a digital signature / signature section",
)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


class CsafError(ValueError):
    """A CSAF document that would violate one of the fields/rules ``validate()`` checks - fail closed, the
    document is never returned to a caller unvalidated (mirrors ``bts_sbom/vex.py::VexError``)."""


def _product_id(v: Dict[str, Any]) -> str:
    raw = v.get("purl") or "pkg:generic/%s@%s" % (v.get("package", ""), v.get("version", ""))
    return clip(str(raw), 200) or "unknown-product"


def _products(vulns: Iterable[Dict[str, Any]]) -> List[Dict[str, str]]:
    seen: Dict[str, str] = {}
    for v in vulns:
        pid = _product_id(v)
        if pid not in seen:
            nm = ("%s %s" % (v.get("package", ""), v.get("version", ""))).strip()
            seen[pid] = nm or pid
    return [{"product_id": pid, "name": nm} for pid, nm in seen.items()]


def build_document(name: str, vulns: Iterable[Dict[str, Any]], *, triage: Optional[Dict[str, Any]] = None,
                    fixed_ids: Iterable[str] = (), publisher_name: str = "bts_sbom_app",
                    publisher_namespace: str = "https://bts-sbom.local", tracking_id: Optional[str] = None,
                    timestamp: Optional[str] = None, today: Optional[datetime.date] = None,
                    status: str = "final") -> Dict[str, Any]:
    """CSAF 2.0 VEX for ``name``'s findings. ``triage`` (the decision store, ``triage.py``) is applied the
    SAME fail-closed way ``sbom.openvex()`` applies it: ``known_not_affected`` only with a valid
    justification and a reason of at least ``triage.MIN_REASON`` characters; a risk acceptance stays
    ``known_affected`` with the decision recorded in a ``notes`` entry rather than silently downgraded."""
    ts = timestamp or now_iso()
    fixed = set(fixed_ids)
    vulns = list(vulns)
    products = _products(vulns)
    by_id: Dict[str, List[Dict[str, Any]]] = {}       # keyed by the CVE where there is one (DEBIAN-CVE-... names it): CSAF allows a CVE once
    for v in vulns:
        by_id.setdefault(_cve_of(v) or str(v["id"]), []).append(v)

    vuln_entries: List[Dict[str, Any]] = []
    for vid, grp in by_id.items():
        statuses: Dict[str, List[str]] = {k: [] for k in STATUS_FIELDS}
        flags: List[Dict[str, Any]] = []
        notes: List[Dict[str, Any]] = []
        for v in grp:
            pid = _product_id(v)
            if vid in fixed or str(v["id"]) in fixed:
                statuses["fixed"].append(pid)
                continue
            dec = triagemod.decide(v, triage, today=today) if triage else None
            if dec and dec["state"] == "not_affected":
                statuses["known_not_affected"].append(pid)
                flags.append({"label": dec["justification"], "product_ids": [pid]})
                if dec.get("note"):
                    notes.append({"category": "description", "title": "Analysis", "text": clip(dec["note"], 1000),
                                  "product_ids": [pid]})
            else:
                statuses["known_affected"].append(pid)
                if dec and dec["state"] == "accepted":
                    text = "Risk accepted%s%s: %s" % ((" by " + dec["by"]) if dec.get("by") else "",
                                                       (" until " + dec["expires"]) if dec.get("expires") else "",
                                                       dec.get("note", ""))
                    notes.append({"category": "other", "title": "Risk acceptance", "text": clip(text.strip(), 1000),
                                  "product_ids": [pid]})
                elif dec and dec.get("issue"):
                    notes.append({"category": "other", "title": "Triage note", "text": clip(dec["issue"], 1000),
                                  "product_ids": [pid]})
        statuses = {k: sorted(set(v)) for k, v in statuses.items() if v}
        if not statuses:
            continue
        entry: Dict[str, Any] = {"product_status": statuses}
        primary = sorted({str(v["id"]) for v in grp} - {vid})
        others = sorted({str(x) for v in grp for x in (v.get("aliases") or []) + (v.get("upstream") or []) if x} - {vid} - set(primary))
        ids_entries = [{"system_name": "Other", "text": a} for a in primary + others]
        if _CVE_RE.match(vid):
            entry["cve"] = vid
        else:
            ids_entries = [{"system_name": "Other", "text": vid}] + ids_entries
        if ids_entries:
            entry["ids"] = ids_entries
        if flags:
            entry["flags"] = flags
        if notes:
            entry["notes"] = notes
        vuln_entries.append(entry)

    doc: Dict[str, Any] = {
        "document": {
            "category": CATEGORY, "csaf_version": CSAF_VERSION, "title": "VEX: %s" % clip(name, 200),
            "publisher": {"category": "vendor", "name": clip(publisher_name, 200), "namespace": publisher_namespace},
            "tracking": {"id": tracking_id or ("bts-sbom-vex-%s" % safe_name(name, limit=60)), "status": status,
                        "version": "1", "initial_release_date": ts, "current_release_date": ts,
                        "revision_history": [{"number": "1", "date": ts, "summary": "Initial"}]},
        },
        "product_tree": {"full_product_names": products},
        "vulnerabilities": vuln_entries,
    }
    validate(doc)
    return doc


def validate(doc: Dict[str, Any]) -> None:
    """Fail-closed structural + VEX-profile check (see module docstring for exactly what is / is not
    covered). Raises ``CsafError`` on the first violation - never returns a document ``build_document()``
    itself would refuse to hand back."""
    d = doc.get("document") or {}
    if d.get("csaf_version") != CSAF_VERSION:
        raise CsafError("document.csaf_version must be %r" % CSAF_VERSION)
    if not d.get("category"):
        raise CsafError("document.category is required")
    if not d.get("title"):
        raise CsafError("document.title is required")
    pub = d.get("publisher") or {}
    for k in ("category", "name", "namespace"):
        if not pub.get(k):
            raise CsafError("document.publisher.%s is required" % k)
    tr = d.get("tracking") or {}
    for k in ("id", "status", "version", "initial_release_date", "current_release_date"):
        if not tr.get(k):
            raise CsafError("document.tracking.%s is required" % k)
    revs = tr.get("revision_history") or []
    if not revs:
        raise CsafError("document.tracking.revision_history needs at least one entry")
    for rev in revs:
        for k in ("number", "date", "summary"):
            if not rev.get(k):
                raise CsafError("a revision_history entry is missing %s" % k)
    known_ids = {p.get("product_id") for p in (doc.get("product_tree") or {}).get("full_product_names") or []}
    for v in doc.get("vulnerabilities") or []:
        if not v.get("cve") and not v.get("ids"):
            raise CsafError("a vulnerability entry needs cve or ids")
        ps = v.get("product_status") or {}
        if not ps:
            raise CsafError("a vulnerability entry needs a non-empty product_status")
        not_aff = set(ps.get("known_not_affected") or [])
        flagged = {pid for f in v.get("flags") or [] for pid in f.get("product_ids") or []}
        missing = not_aff - flagged
        if missing:
            raise CsafError("known_not_affected product(s) %s have no matching flags[] justification - "
                            "the CSAF VEX profile requires one" % sorted(missing))
        for f in v.get("flags") or []:
            if f.get("label") not in triagemod.JUSTIFICATIONS:
                raise CsafError("flag label %r is not one of %s" % (f.get("label"), sorted(triagemod.JUSTIFICATIONS)))
        for key in STATUS_FIELDS:
            for pid in ps.get(key) or []:
                if pid not in known_ids:
                    raise CsafError("product_status references unknown product_id %r" % pid)


def render(doc: Dict[str, Any]) -> str:
    import json
    return json.dumps(doc, indent=2, ensure_ascii=False)


__all__ = ["CsafError", "CSAF_VERSION", "CATEGORY", "NOT_VALIDATED", "build_document", "validate", "render"]
