"""HTTP routes for exploit priority, CSAF, SPDX 3.0, CRA Article 14 drafts, SBOM import and a dry-run watch.
``route`` returns (status, object) for its own paths and None otherwise.  Nothing here sends anything outward."""
from __future__ import annotations

import copy
import os
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from .util import safe_name

PREFIXES = (
    "/api/exploit/", "/api/csaf/", "/api/spdx3/", "/api/cra14/",
    "/api/skt/license-policy/", "/api/skt/submission-check/",
    "/api/fixability/", "/api/vex-auto/", "/api/pqc-readiness/", "/api/dep-age/",
)


def _write_refusal(headers: Any, bind: Optional[Tuple[Any, ...]], st: Any) -> Optional[Tuple[int, Any]]:
    """A write needs a same-origin request, and on an address others can reach also a configured access control."""
    from . import cra_api, rbac, sso
    if not cra_api._host_allowed(headers.get("Host", "") or "", bind) or not cra_api._same_origin(headers, bind):
        return 403, {"error": "cross-origin request refused"}
    loopback = bool(bind) and str(bind[0]) in ("127.0.0.1", "::1", "localhost")
    if not loopback and not (st.access_token or rbac.configured() is not None or sso.configured() is not None):
        return 403, {"error": "this instance is open to others without access control: set BTS_SBOM_ACCESS_TOKEN to allow this write"}
    return None


def route(method: str, path: str, query: Dict[str, List[str]], body: Dict[str, Any], st: Any, headers: Any = None,
          bind: Optional[Tuple[Any, ...]] = None) -> Optional[Tuple[int, Any]]:
    if method == "POST" and (path in ("/api/sbom-import", "/api/watch") or path.startswith("/api/cra14/")):
        refused = _write_refusal(headers, bind, st)
        if refused:
            return refused
    if method == "POST" and path == "/api/sbom-import":
        from . import pipeline, sbom_import
        doc = body.get("document")
        if not isinstance(doc, (dict, str)):
            return 400, {"error": "document (a CycloneDX or SPDX JSON object) is required"}
        rec = sbom_import.import_sbom(doc, name=str(body.get("name") or "") or None, supplied_by=str(body.get("supplied_by") or ""))
        if rec.get("error"):
            return 400, {"error": rec["error"]}
        if st.project(rec["name"]) is not None or os.path.exists(os.path.join(st.evidence, safe_name(rec["name"]))):
            return 409, {"error": "a project named %s exists already" % rec["name"]}
        pipeline.persist(rec, st.evidence)
        return 200, {"project": rec["name"], "components": len(rec["components"]), "vulnerabilities": len(rec["vulns"]),
                     "note": "vulnerabilities are those the document carries; no new matching was run"}
    if method == "POST" and path == "/api/watch":
        from . import watch
        return 200, watch.watch_all(st.evidence, offline=bool(body.get("offline")), dry_run=True)
    prefix = next((p for p in PREFIXES if path.startswith(p)), "")
    if not prefix:
        return None
    hit = st.project(urllib.parse.unquote(path[len(prefix):]))
    if hit is None:
        return 404, {"error": "unknown project"}
    folder, rec = hit
    rec = dict(rec, vulns=copy.deepcopy(rec.get("vulns") or []))
    if prefix == "/api/csaf/":
        from . import csaf
        return (200, csaf.build_document(rec["name"], rec["vulns"], triage=st.triage())) if method == "GET" else (405, {"error": "GET only"})
    if prefix == "/api/spdx3/":
        from . import spdx3
        return (200, spdx3.document(rec)) if method == "GET" else (405, {"error": "GET only"})
    if prefix == "/api/exploit/":
        from . import exploit
        if method != "GET":
            return 405, {"error": "GET only"}
        # the record carries what the analysis measured; an older record without it is read as unmeasured, not as zero
        measured = [v for v in rec["vulns"] if v.get("exploit")]
        return 200, {"project": rec["name"], "summary": rec.get("exploit") or {"note": "not measured by this analysis - run it again"},
                     "top": exploit.top_priority(measured, 20)}
    if prefix == "/api/skt/license-policy/":
        from . import skt_policy
        if method != "GET":
            return 405, {"error": "GET only"}
        dist = (query.get("distribution") or ["binary"])[0]
        if dist not in ("binary", "saas", "internal"):
            return 400, {"error": "distribution must be binary|saas|internal"}
        res = skt_policy.license_policy(rec, distribution=dist)
        res["project"] = rec["name"]
        return 200, res
    if prefix == "/api/skt/submission-check/":
        from . import skt_policy
        if method != "GET":
            return 405, {"error": "GET only"}
        res = skt_policy.submission_check(rec)
        res["project"] = rec["name"]
        return 200, res
    if prefix == "/api/fixability/":
        from . import vex_auto
        if method != "GET":
            return 405, {"error": "GET only"}
        res = vex_auto.classify(rec)
        res["kind"] = "fixability"
        res["project"] = rec["name"]
        return 200, res
    if prefix == "/api/vex-auto/":
        from . import vex_auto
        if method != "GET":
            return 405, {"error": "GET only"}
        res = vex_auto.vex_auto(rec)
        return 200, res["vex"]
    if prefix == "/api/pqc-readiness/":
        from . import pqc_readiness
        if method != "GET":
            return 405, {"error": "GET only"}
        return 200, pqc_readiness.assess_record(rec, max_files=400, use_cache=True)
    if prefix == "/api/dep-age/":
        from . import dep_age
        if method != "GET":
            return 405, {"error": "GET only"}
        try:
            max_c = max(1, min(50, int((query.get("max_components") or ["25"])[0])))
        except ValueError:
            max_c = 25
        inc_t = ((query.get("include_transitive") or ["0"])[0]).lower() in ("1", "true", "yes")
        res = dep_age.check(rec, max_components=max_c, include_transitive=inc_t)
        res["project"] = rec["name"]
        return 200, res
    from . import cra14
    if method == "GET":
        vid = (query.get("id") or [""])[0]
        if vid:
            return 200, cra14.drafts_for(folder, vid, rec=rec)
        return 200, {"kev_candidates": cra14.kev_candidates(rec), "overdue": cra14.overdue(folder)}
    vid, aware = str(body.get("id") or ""), body.get("aware_at")
    if not vid or not aware:
        return 400, {"error": "id and aware_at are required; the moment of awareness is never assumed"}
    try:
        return 200, cra14.declare_from_candidate(folder, {"id": vid}, aware_at=aware, kind=str(body.get("kind") or "aev"))
    except (ValueError, KeyError) as exc:
        return 400, {"error": str(exc)}
