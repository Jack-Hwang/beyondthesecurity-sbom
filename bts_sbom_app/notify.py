"""The generic event notification (commercial parity round 2): the same webhook discipline
``watch.py`` already enforces - OFF unless a URL is configured, refused by ``net.py``'s SSRF
guard (one shared allow-list for every outbound call), exactly ONE attempt, every outcome
returned instead of retried - lifted from the re-scan flow to any event: the diff between a
kept previous analysis and the current one, the monthly subscription totals, or the attack
report counts. The payload carries aggregate counts and advisory ids only: no local paths,
no credentials, and the URL (with its token) never appears in the result - only the hostname.
Events whose source is missing say so instead of notifying an empty claim.
AC: BSA-AC-1441.
"""
from __future__ import annotations

import datetime
import urllib.parse
from typing import Any, Dict, Optional

from . import changes, net

SCHEMA = "bts-sbom.notify.v1"
EVENTS = ("diff", "monthly", "attack")


def _refuse_url(url: str) -> Optional[str]:
    return net._egress_refusal(url)                              # noqa: SLF001 - the shared guard, never a private copy


def _host_only(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _alert_row(a: Dict[str, Any]) -> Dict[str, Any]:
    return {"kind": a.get("kind"), "severity": a.get("severity"), "id": a.get("id") or "",
            "package": a.get("package") or "", "version": a.get("version") or ""}


def build_payload(kind: str, rec: Dict[str, Any], prev: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The aggregate payload for one event kind; counts and ids only (watch payload discipline)."""
    name = rec.get("name", "")
    base: Dict[str, Any] = {"schema": SCHEMA, "event": kind, "project": name,
                            "at": datetime.datetime.now().astimezone().isoformat(timespec="seconds")}
    if kind == "diff":
        if not isinstance(prev, dict):
            return dict(base, available=False, reason="no_previous_analysis")
        d = changes.diff(prev, rec)
        return dict(base, available=True,
                    verdict=d.get("verdict"), summary=d.get("summary") or {},
                    new=[{"id": v.get("id"), "package": v.get("package"), "severity": v.get("severity"),
                          "fixed_version": v.get("fixed_version") or ""} for v in (d.get("vulnerabilities") or {}).get("new") or []][:50],
                    resolved=[{"id": v.get("id"), "package": v.get("package")} for v in (d.get("vulnerabilities") or {}).get("resolved") or []][:50],
                    alerts=[_alert_row(a) for a in d.get("alerts") or []][:50])
    if kind == "monthly":
        comps, vulns = rec.get("components") or [], rec.get("vulns") or []
        return dict(base, available=True, components=len(comps), vulns=len(vulns),
                    critical=[v.get("id") for v in vulns if str(v.get("severity") or "").upper() == "CRITICAL"][:50],
                    unfixed_high=[v.get("id") for v in vulns if not v.get("fixed_version")
                                  and str(v.get("severity") or "").upper() == "HIGH"][:50])
    if kind == "attack":
        from . import attack_report
        res = attack_report.attack_report(rec, root=None)
        return dict(base, available=True, typosquat=res["typosquat"], confusion=res["confusion"],
                    homoglyph=res["homoglyph"], clone_groups=res["clone_groups"])
    raise ValueError("event must be one of %s" % (EVENTS,))


def render_text(payload: Dict[str, Any]) -> str:
    """The human-readable block a Slack/Teams webhook receives (measured numbers only)."""
    p = payload
    head = "[bts-sbom] %s — %s (%s)" % (p.get("event"), p.get("project"), p.get("at", ""))
    if not p.get("available", True):
        return head + "\n" + str(p.get("reason") or "unavailable")
    if p["event"] == "diff":
        s = p.get("summary") or {}
        lines = [head, "verdict=%s new=%d resolved=%d alerts=%d" % (
            p.get("verdict"), s.get("vulns_new", 0), s.get("vulns_resolved", 0), s.get("alerts", 0))]
        lines += ["NEW %s (%s %s)" % (v["id"], v["package"], v["severity"]) for v in p.get("new") or []][:10]
        return "\n".join(lines)
    if p["event"] == "monthly":
        return "\n".join([head, "components=%d vulns=%d critical=%d unfixed_high=%d" % (
            p.get("components", 0), p.get("vulns", 0), len(p.get("critical") or []), len(p.get("unfixed_high") or []))])
    return "\n".join([head, "typosquat=%d confusion=%d homoglyph=%d clone_groups=%s" % (
        p.get("typosquat", 0), p.get("confusion", 0), p.get("homoglyph", 0),
        p.get("clone_groups") if p.get("clone_groups") is not None else "not-measured")])


def send(url: str, payload: Dict[str, Any], *, send_fn=None, dry_run: bool = True) -> Dict[str, Any]:
    """One POST attempt under the shared guard; the result never carries the URL."""
    if not url:
        return {"sent": False, "reason": "no_webhook_configured", "host": ""}
    refusal = _refuse_url(url)
    if refusal:
        return {"sent": False, "reason": refusal, "host": _host_only(url)}
    if dry_run:
        return {"sent": False, "reason": "dry_run", "host": _host_only(url)}
    sf = send_fn
    if sf is None:
        def sf(u: str, body: Dict[str, Any]) -> Any:             # noqa: F811 - default sender, SSRF-guarded again
            return net.post_webhook(u, body)                        # one attempt; any 2xx is a delivery
    try:
        outcome = sf(url, payload)
    except Exception as exc:                                     # noqa: BLE001 - a send failure is recorded, never fatal
        return {"sent": False, "reason": "send_failed: %s" % net.error_name(exc), "host": _host_only(url)}
    state = getattr(outcome, "state", None)
    from . import resilience
    ok = state in (resilience.SUCCESS, resilience.PARTIAL_RESULT) if state is not None else bool(outcome)
    return {"sent": bool(ok), "reason": "" if ok else "refused_or_failed", "host": _host_only(url)}


def notify_event(kind: str, rec: Dict[str, Any], prev: Optional[Dict[str, Any]], *, url: str,
                 dry_run: bool = True, send_fn=None) -> Dict[str, Any]:
    payload = build_payload(kind, rec, prev)
    out = send(url, {"text": render_text(payload), "bts_sbom": payload}, send_fn=send_fn, dry_run=dry_run)
    return dict(out, payload=payload, text=render_text(payload))
