"""HTTP routes for exploit priority, CSAF, SPDX 3.0, CRA Article 14 drafts, SBOM import and a dry-run watch.
``route`` returns (status, object) for its own paths and None otherwise.  Nothing here sends anything outward."""
from __future__ import annotations

import copy
import os
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from .util import safe_name

PREFIXES = ("/api/exploit/", "/api/csaf/", "/api/spdx3/", "/api/cra14/")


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
