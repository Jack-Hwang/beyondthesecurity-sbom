"""Continuous watch: re-match every stored analysed project's OWN component list against TODAY's advisories
and report only what changed since the stored scan - the commercial-SCA "monitoring" feature, built from parts
already in this repo rather than a new scanner.

Nothing here re-reads or re-executes the analysed repository (CLAUDE.md AC-1): the only inventory re-queried is
the component list the project's own stored record already named, found with ``cli.project_records`` (the same
enumerator ``changes.py``'s ``load_previous`` and the chat/console project list already use). Reuses:

  * ``bts_sbom._internal.osv_client.OsvClient`` / ``bts_sbom._internal.osv_local_db`` for the advisory re-query
    (live OSV, falling back to the local offline DB - never re-implemented here);
  * ``bts_sbom_app.engine``'s own merge/scoring helpers (``_merge_vulns``, ``_primary_id``, ``fixed_versions``)
    so a freshly queried raw OSV result becomes the EXACT finding shape ``engine.normalize`` builds;
  * ``bts_sbom_app.changes.diff`` for the actual comparison and alert vocabulary (``new_at_or_above_threshold``,
    ``new_malicious_package``, ``threshold_crossed_up``/``down``) - the Changes tab's own alerts, unchanged;
  * ``bts_sbom_app.net.fetch_json`` for the optional webhook POST, which already enforces this app's SSRF
    allow-list (``netaddr.py``) before any socket opens.

The webhook is OFF by default in two independent ways: it needs a URL (``webhook_url=`` or
``BTS_SBOM_WATCH_WEBHOOK_URL``) AND ``dry_run=False`` - either missing, and ``watch_all`` only BUILDS the
payload and returns it, it never calls the sender. A configured URL is still re-checked against the SSRF
allow-list here (not only inside ``net.py``) before the sender is ever invoked, so an injected test "sender"
cannot accidentally bypass the guard. The payload itself carries only advisory ids/packages/severities/counts -
never a local path, a file, or a secret/token value.

Honesty contract: a component whose advisory re-query fails online AND has no local-DB entry (or when the
caller passes ``offline=True``) is reported as ``unmeasured`` with a reason - never silently "0 new findings".
"""
from __future__ import annotations

import json
import logging
import os
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import changes, engine, net, resilience, versions
from .cli import project_records
from .util import now_iso

logger = logging.getLogger("bts_sbom_app.watch")

SCHEMA = "bts-sbom.watch.v1"
WEBHOOK_ENV = "BTS_SBOM_WATCH_WEBHOOK_URL"

QueryFn = Callable[[str, str, str], Tuple[Optional[List[Dict[str, Any]]], bool]]
LocalDbFn = Callable[[str, str, str], Optional[List[Dict[str, Any]]]]
SendFn = Callable[[str, Dict[str, Any]], Any]


# ---------------------------------------------------------------- ledger (append-only JSONL, same style as actions.py's approvals.jsonl)

def _ledger_path(evidence: str) -> str:
    return os.path.join(evidence, "watch", "watch_ledger.jsonl")


def _append_ledger(evidence: str, row: Dict[str, Any]) -> None:
    path = _ledger_path(evidence)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError as exc:                                      # noqa: BLE001 - a ledger write failure is logged, never fatal
        logger.warning("watch: ledger append failed: %s", exc)


# ---------------------------------------------------------------- advisory re-query

def default_query_fn(name: str, version: str, ecosystem: str) -> Tuple[Optional[List[Dict[str, Any]]], bool]:
    """(raw_osv_vulns, ok) for one package via the repo's own OsvClient. ``ok=False`` means OSV was
    unreachable (the caller falls back to the local DB, never to a silent "no vulnerabilities")."""
    from bts_sbom._internal.osv_client import OsvClient
    return OsvClient().query_package_raw(name, version, ecosystem)


def default_local_db_fn(name: str, version: str, ecosystem: str) -> Optional[List[Dict[str, Any]]]:
    """The durable local OSV cache (``osv_local_db.lookup_exact``) - the offline fallback, never the primary
    source: a stale cached answer must never look fresher than it is."""
    from bts_sbom._internal import osv_local_db
    return osv_local_db.lookup_exact(ecosystem, name, version)


def _components_of(rec: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """Unique (ecosystem, name, version) triples the stored record's OWN component list names - watch.py's
    only inventory; it never re-derives one from source."""
    seen, out = set(), []
    for c in rec.get("components") or []:
        key = (str(c.get("ecosystem") or ""), str(c.get("name") or "").strip(), str(c.get("version") or "").strip())
        if not key[1] or key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out


def _vulns_from_osv_raw(raw: List[Dict[str, Any]], name: str, version: str, ecosystem: str, purl: str = "") -> List[Dict[str, Any]]:
    """Raw OSV ``vulns`` for ONE package -> the same finding shape ``engine.normalize()`` builds, so
    ``changes.diff``'s alert logic (written against that shape) applies unchanged. Reuses engine's own
    merge/scoring/fixed-version helpers; nothing re-derived here."""
    from . import cvss as cvssmod
    out: List[Dict[str, Any]] = []
    for grp in engine._merge_vulns(raw or []):
        ids = engine.uniq([i for v in grp for i in [v.get("id", "")] + list(v.get("aliases") or []) if i])
        pid = engine._primary_id(ids)
        best = max(grp, key=lambda v: (cvssmod.severity_of(v)[1] or -1))
        label, score, src_kind = cvssmod.severity_of(best)
        malicious = any(i.startswith("MAL-") for i in ids)
        if malicious:
            label, src_kind = "CRITICAL", "malware-advisory"
        fx: List[str] = []
        hits = False
        for v in grp:
            fv, hit = engine.fixed_versions(v, name, ecosystem, version)
            fx += fv
            hits = hits or hit
        fx = engine.uniq(fx)
        out.append({"id": pid, "aliases": [i for i in ids if i != pid], "osv_ids": engine.uniq([v.get("id", "") for v in grp]),
                    "package": name, "version": version, "ecosystem": ecosystem, "purl": purl, "severity": label,
                    "cvss": score, "score_source": src_kind, "malicious": malicious,
                    "fixed_version": versions.max_version(fx) or "", "fixed_candidates": fx, "affects_confirmed": hits})
    return out


def rematch_project(name: str, rec: Dict[str, Any], *, offline: bool = False,
                    query_fn: Optional[QueryFn] = None, local_db_fn: Optional[LocalDbFn] = None,
                    threshold: float = changes.DEFAULT_THRESHOLD) -> Dict[str, Any]:
    """Re-query advisories for ``rec``'s own components and report only what is NEW since the stored scan.

    Builds a "current" snapshot with the SAME components (never re-derived) and freshly queried vulns, then
    hands both the stored record and that snapshot to ``changes.diff`` - the Changes tab's own comparison and
    alert vocabulary, unchanged.
    """
    qf = query_fn or default_query_fn
    ldb = local_db_fn or default_local_db_fn
    comps = _components_of(rec)
    purl_of = {(str(c.get("ecosystem") or ""), str(c.get("name") or "").strip().lower(), str(c.get("version") or "").strip()): c.get("purl", "")
              for c in rec.get("components") or []}

    cur_vulns: List[Dict[str, Any]] = []
    unmeasured: List[Dict[str, Any]] = []
    queried = 0
    for eco, nm, ver in comps:
        if not ver:
            unmeasured.append({"name": nm, "version": ver, "ecosystem": eco, "reason": "no_version"})
            continue
        raw: Optional[List[Dict[str, Any]]] = None
        if offline:
            raw = ldb(nm, ver, eco)
            reason = "offline"
        else:
            ok = False
            try:
                raw, ok = qf(nm, ver, eco)
            except Exception as exc:                            # noqa: BLE001 - a query failure is a gap, not a crash
                logger.warning("watch: OSV query failed for %s@%s (%s): %s", nm, ver, eco, exc)
                raw, ok = None, False
            if raw is None and not ok:
                raw = ldb(nm, ver, eco)
            reason = "osv_unreachable_no_local_db"
        if raw is None:
            unmeasured.append({"name": nm, "version": ver, "ecosystem": eco, "reason": reason})
            continue
        queried += 1
        purl = purl_of.get((eco, nm.lower(), ver), "")
        cur_vulns.extend(_vulns_from_osv_raw(raw, nm, ver, eco, purl))

    components = rec.get("components") or []
    prev_snapshot = {"kind": "record", "name": rec.get("name", name), "components": components, "vulns": rec.get("vulns") or []}
    cur_snapshot = {"kind": "record", "name": rec.get("name", name), "components": components, "vulns": cur_vulns}
    d = changes.diff(prev_snapshot, cur_snapshot, threshold=threshold)
    return {"schema": SCHEMA, "project": name, "checked_at": now_iso(), "offline": bool(offline),
            "components_total": len(comps), "components_checked": queried, "unmeasured": unmeasured,
            "new_alerts": d["alerts"], "new_vulns": d["vulnerabilities"]["new"], "resolved_vulns": d["vulnerabilities"]["resolved"],
            "verdict": d["verdict"]}


# ---------------------------------------------------------------- webhook (OFF unless configured; SSRF-guarded; dry-run)

def _refuse_url(url: str) -> Optional[str]:
    """``None`` if ``url`` may be POSTed to, else the SSRF refusal reason - ``net.py``'s own guard (built on
    ``netaddr.py``), reused rather than re-implemented, so watch.py's webhook can never drift from the one
    allow-list every other outbound call in this app already obeys."""
    return net._egress_refusal(url)                              # noqa: SLF001 - the same private helper net.py's own _fetch_once calls


def _webhook_payload(name: str, res: Dict[str, Any]) -> Dict[str, Any]:
    """Aggregate counts and advisory ids/packages/severities only - 0 local paths, 0 secret values."""
    alerts = [{"kind": a.get("kind"), "severity": a.get("severity"), "id": a.get("id") or "",
              "package": a.get("package") or "", "version": a.get("version") or ""} for a in res["new_alerts"][:50]]
    return {"schema": SCHEMA, "project": name, "checked_at": res["checked_at"], "new_count": len(res["new_alerts"]),
            "alerts": alerts}


def _default_send(url: str, payload: Dict[str, Any]) -> Any:
    return net.fetch_json(url, body=payload)


def _ok_outcome(outcome: Any) -> bool:
    state = getattr(outcome, "state", None)
    if state is not None:
        return state in (resilience.SUCCESS, resilience.PARTIAL_RESULT)
    return bool(outcome)


def _host_only(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return ""


def notify(evidence: str, name: str, res: Dict[str, Any], *, url: str, dry_run: bool = True,
          send_fn: Optional[SendFn] = None) -> Dict[str, Any]:
    """Build the webhook payload and, only when ``url`` is non-empty, passes the SSRF check, AND
    ``dry_run=False``, actually call ``send_fn`` (default: ``net.fetch_json``, itself SSRF-guarded again).
    Every outcome (skipped / refused / dry-run / sent / failed) is appended to the watch ledger."""
    payload = _webhook_payload(name, res)
    if not url:
        return {"sent": False, "reason": "no_webhook_configured", "payload": payload}
    refusal = _refuse_url(url)
    if refusal:
        _append_ledger(evidence, {"ts": now_iso(), "event": "webhook_refused_ssrf", "project": name, "reason": refusal})
        return {"sent": False, "reason": refusal, "payload": payload}
    if dry_run:
        return {"sent": False, "reason": "dry_run", "payload": payload}
    sf = send_fn or _default_send
    try:
        outcome = sf(url, payload)
    except Exception as exc:                                     # noqa: BLE001 - a send failure is recorded, never fatal
        _append_ledger(evidence, {"ts": now_iso(), "event": "webhook_failed", "project": name, "error": str(exc)[:200]})
        return {"sent": False, "reason": "send_failed: %s" % str(exc)[:160], "payload": payload}
    ok = _ok_outcome(outcome)
    _append_ledger(evidence, {"ts": now_iso(), "event": "webhook_sent" if ok else "webhook_refused",
                              "project": name, "url_host": _host_only(url)})
    return {"sent": ok, "reason": "" if ok else "refused_or_failed", "payload": payload}


def watch_all(evidence: str, *, offline: bool = False, query_fn: Optional[QueryFn] = None,
             local_db_fn: Optional[LocalDbFn] = None, threshold: float = changes.DEFAULT_THRESHOLD,
             webhook_url: Optional[str] = None, dry_run: bool = True,
             send_fn: Optional[SendFn] = None) -> Dict[str, Any]:
    """Re-match every stored project ``cli.project_records`` finds in ``evidence`` and append one ledger row
    per project. The webhook stays off unless a URL is given here OR in ``BTS_SBOM_WATCH_WEBHOOK_URL`` AND
    ``dry_run=False`` - either missing and nothing is ever sent, only built."""
    url = (webhook_url if webhook_url is not None else os.environ.get(WEBHOOK_ENV, "")).strip()
    projs = project_records(evidence)
    results: List[Dict[str, Any]] = []
    for name, (_folder, rec) in sorted(projs.items()):
        res = rematch_project(name, rec, offline=offline, query_fn=query_fn, local_db_fn=local_db_fn, threshold=threshold)
        _append_ledger(evidence, {"ts": now_iso(), "event": "watch_checked", "project": name,
                                  "new_count": len(res["new_alerts"]),
                                  "alerts_critical": sum(1 for a in res["new_alerts"] if a.get("severity") == "critical"),
                                  "components_checked": res["components_checked"], "components_total": res["components_total"],
                                  "unmeasured_count": len(res["unmeasured"])})
        webhook_result = notify(evidence, name, res, url=url, dry_run=dry_run, send_fn=send_fn) if res["new_alerts"] else None
        results.append(dict(res, webhook=webhook_result))
    return {"schema": SCHEMA, "checked_at": now_iso(), "projects_checked": len(results),
            "webhook_configured": bool(url), "results": results}


__all__ = ["SCHEMA", "WEBHOOK_ENV", "default_query_fn", "default_local_db_fn", "rematch_project",
          "notify", "watch_all"]
