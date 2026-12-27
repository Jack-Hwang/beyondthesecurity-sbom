"""Coverage gaps of one analysis record: what the scan did NOT cover, so that "nothing found" is never read as "nothing there".

Course source (MetaNet advanced course, week 5 lesson 4 and week 6 lesson 1, error propagation / uncertainty preservation): a
partial failure is reported as a partial result with a coverage-gap annotation - never hidden behind a generic "unavailable", never
turned into a successful empty result, and never allowed to stop the whole workflow. The core scanner already keeps the two facts
apart (``data_status`` and ``vulnerability_presence``; its rule: only ``complete`` + ``none`` is a verified clean result), but the
app layer printed "No vulnerabilities were found" for an offline scan too. This module turns the recorded facts into gap entries
that the chatbot and the fleet lookup append to their answers.

Pure and deterministic: a record in, entries out. Nothing is guessed - a record without the fields (older records) has no gaps
rather than invented ones, and every entry names the recorded fact it comes from.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from . import handoff

#: data_status values of the core scanner (bts_sbom.osvscanner.DATA_STATUSES) -> what the reader must understand
_DATA_STATUS = {
    "target_missing": "the scan target did not exist, so nothing was checked",
    "empty_project": "no recognisable dependency source was found, so there was nothing to check",
    "unsupported_manifest": "a manifest has no parser, so its packages were not checked",
    "parse_failed": "a manifest could not be parsed, so its packages were not checked",
    "query_missing": "some packages were not queried for advisories",
    "network_failure": "the advisory service could not be reached",
    "stale_db": "the advisory data is older than the freshness limit",
}
NOTE = "the absence of findings is not evidence of absence while the coverage is incomplete"


def _gap(code: str, detail: str, source: str) -> Dict[str, str]:
    return {"code": code, "detail": detail, "source": source}


def _why_missing(rec: Dict[str, Any]) -> str:
    """``query_missing`` has causes of its own when an image or a package was read: name the one that applies."""
    if any(isinstance(c, dict) and c.get("query_status") in ("not_queried", "unqueried", "offline_no_data") for c in rec.get("components") or []):
        return _DATA_STATUS["query_missing"]
    if (rec.get("lineage") or {}).get("links_not_followed"):
        return "links leading outside the analysed folder, or junctions beyond the limit, were not followed, so what they hold was not checked"
    part = rec.get("image") if isinstance(rec.get("image"), dict) else rec.get("app_package")
    if not isinstance(part, dict):
        return _DATA_STATUS["query_missing"]
    errors = [str(e) for e in part.get("errors") or [] if "image entries listed" not in str(e)]
    if any("no package database found" not in e for e in errors):
        return "parts of the input could not be read, so their packages were not checked"
    if errors:
        return "no operating-system package database was found, so operating-system packages were not inventoried"
    support = part.get("os_support") or {}
    if support.get("state") == "end_of_life":
        return "the operating system is out of security support, so an empty advisory answer would prove nothing"
    if support.get("state") == "unverified" and support.get("listed"):
        return "the operating-system release is not in the support table, so an empty advisory answer would prove nothing"
    return _DATA_STATUS["query_missing"]


def of(rec: Dict[str, Any]) -> List[Dict[str, str]]:
    """The coverage gaps recorded for one project record, in a fixed order. ``[]`` = nothing recorded as uncovered."""
    eng = rec.get("engine") if isinstance(rec.get("engine"), dict) else {}
    st = eng.get("status") if isinstance(eng.get("status"), dict) else {}
    out: List[Dict[str, str]] = []
    ds = eng.get("data_status")
    if ds in _DATA_STATUS:
        out.append(_gap("data_status:" + ds, _why_missing(rec) if ds == "query_missing" else _DATA_STATUS[ds], "engine.data_status"))
    if eng.get("vulnerability_presence") == "unknown":
        out.append(_gap("presence_unknown", "whether the project has vulnerabilities is unknown", "engine.vulnerability_presence"))
    mode = st.get("mode")
    if mode and mode != "online":
        out.append(_gap("mode:" + str(mode), "the scan ran %s: advisories were not looked up online" % mode, "engine.status.mode"))
    n_fb = int(st.get("network_fallback_offline") or 0)
    if n_fb > 0:
        out.append(_gap("network_fallback_offline", "%d package(s) fell back to offline data after a network failure" % n_fb, "engine.status.network_fallback_offline"))
    n_unq = int(st.get("unqueried") or 0)
    if n_unq > 0:
        out.append(_gap("unqueried", "%d package(s) were never queried, or no advisory database holds them" % n_unq, "engine.status.unqueried"))
    n_ver = int(st.get("version_unresolved") or 0)
    if n_ver > 0:
        named = [c for c in rec.get("components") or [] if isinstance(c, dict) and c.get("version_expr")][:3]       # Maven: what the pom said
        said = [re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", "%s %s" % (c.get("name"), c.get("version_expr")))[:120]
                for c in named]
        eg = (" (e.g. %s)" % ", ".join(said)) if said else ""
        out.append(_gap("version_unresolved", "%d package(s) have no resolved version, so no version-specific check was possible%s" % (n_ver, eg),
                        "engine.status.version_unresolved"))
    mt = st.get("maven_transitive")
    if isinstance(mt, dict) and mt.get("mode") in ("not_requested", "offline", "partial"):
        mode, declared = mt["mode"], int(mt.get("declared") or 0)
        if mode == "not_requested":
            detail = ("Maven pom.xml lists the %d declared dependenc%s only: their transitive dependencies were not resolved (re-run with --transitive)"
                      % (declared, "y" if declared == 1 else "ies"))
        elif mode == "offline":
            detail = ("Maven transitive dependencies need the deps.dev graph and the scan ran offline: the SBOM covers the %d declared dependenc%s only"
                      % (declared, "y" if declared == 1 else "ies"))
        else:
            failed = list(mt.get("failed") or [])
            detail = ("Maven transitive expansion is incomplete: %d declared dependenc%s could not be expanded (%s)" % (
                len(failed) + int(mt.get("unresolved_direct") or 0), "y" if len(failed) + int(mt.get("unresolved_direct") or 0) == 1 else "ies",
                "; ".join(str(x)[:90] for x in failed[:2]) or "unresolved versions"))
        out.append(_gap("maven_transitive:" + mode, detail, "engine.status.maven_transitive"))
    unsupported = eng.get("unsupported") or []
    if unsupported:
        out.append(_gap("unsupported_files", "%d file(s) have no supported parser (%s)" % (len(unsupported), ", ".join(str(x) for x in list(unsupported)[:3])),
                        "engine.unsupported"))
    pkg = rec.get("app_package") if isinstance(rec.get("app_package"), dict) else {}
    if int(pkg.get("unchecked") or 0) > 0:
        out.append(_gap("app_components_unchecked", "%d component(s) of the application package have no version or advisory source and were not checked"
                        % int(pkg["unchecked"]), "app_package.unchecked"))
    if pkg.get("errors"):
        out.append(_gap("app_package_errors", "%d part(s) of the application package could not be read" % len(pkg["errors"]), "app_package.errors"))
    img = rec.get("image") if isinstance(rec.get("image"), dict) else {}
    if img.get("errors"):
        out.append(_gap("image_errors", "parts of the container image were not analysed (%s)" % "; ".join(str(x)[:90] for x in img["errors"][:3]),
                        "image.errors"))
    if int(img.get("unchecked") or 0) > 0:
        out.append(_gap("image_components_unchecked", "%d component(s) of the container image have no advisory source and were not checked"
                        % int(img["unchecked"]), "image.unchecked"))
    support = img.get("os_support") if isinstance(img.get("os_support"), dict) else {}
    if support.get("state") == "end_of_life":
        out.append(_gap("image_os_end_of_life", "the image's operating system (%s %s) has been out of security support since %s: new "
                        "vulnerabilities get neither advisories nor fixes" % (support.get("distro"), support.get("cycle"), support.get("date")),
                        "image.os_support"))
    if rec.get("imported"):
        said = "; ".join(str(x)[:160] for x in list(rec.get("import_gaps") or [])[:3])
        out.append(_gap("imported_sbom", "components and findings are the supplier document's statement, no advisories were matched here%s"
                        % (" (%s)" % said if said else ""), "imported"))
    errs = rec.get("stage_errors") if isinstance(rec.get("stage_errors"), dict) else {}
    if errs:
        out.append(_gap("stage_errors", "pipeline stage(s) failed: %s" % ", ".join(sorted(errs)), "stage_errors"))
    return out


def status(rec: Dict[str, Any]) -> str:
    """``complete`` when no gap is recorded, else ``partial``."""
    return "partial" if of(rec) else "complete"


def lines(rec: Dict[str, Any]) -> List[str]:
    """Reader-facing lines for the answers: one for the status, one per gap. Empty when there is no gap."""
    g = of(rec)
    if not g:
        return []
    out = ["Coverage of %s is partial: %s." % (rec.get("name", "the project"), NOTE)]
    out += ["Coverage gap [%s]: %s." % (x["code"], x["detail"]) for x in g]
    return out


def summary(rec: Dict[str, Any]) -> Dict[str, Any]:
    g = of(rec)
    return {"status": "partial" if g else "complete", "gaps": g, "note": NOTE if g else ""}


def envelope(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The recoverable error envelope (handoff.py) for a partial record - ``None`` when nothing is uncovered (no lie of an envelope)."""
    g = of(rec)
    if not g:
        return None
    failed = set((rec.get("stage_errors") or {}))
    done = [k for k in (rec.get("timings") or {}) if k not in failed]
    return handoff.error_envelope("coverage_gap", "recoverable", completed_steps=sorted(done),
                                  partial_result={"components": len(rec.get("components") or []), "findings": len(rec.get("vulns") or [])},
                                  coverage_gap="; ".join(x["detail"] for x in g))


__all__ = ["of", "status", "lines", "summary", "envelope", "NOTE"]
