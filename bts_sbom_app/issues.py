"""bts_sbom_app/issues.py — file findings as Jira or GitHub Issues tickets.

Honesty / safety contract:

* **Dry-run by default.** :func:`file_one`/:func:`file_findings` never send a real request unless the caller
  passes ``dry_run=False`` explicitly. A dry run still runs every other check (dedup, config presence, the
  SSRF guard) and still records a ledger row — so a dry run tells the truth about what WOULD happen, it is
  never a silent no-op.
* **Deduplicated by a ledger.** Every attempt (dry-run or real) is appended to an append-only JSONL ledger
  keyed by a stable fingerprint of (project, ecosystem, package, version, advisory id). A fingerprint with an
  already-``created`` ledger row is reported ``status="duplicate"`` and no request is sent — the same finding
  is never filed twice. A ``dry_run`` row never counts as "already filed": it must still be attempted for
  real.
* **Credentials from env only, never logged.** Jira/GitHub credentials are read from environment variables
  (see :data:`ENV_JIRA_TOKEN` etc.) and used only inside the Authorization header of the one outbound request
  — they are never written to the ledger, never included in a :class:`TicketResult`, and this module never
  calls ``logging`` with a header dict (``net.py``'s own logging, which this module's default sender goes
  through, likewise logs only host/reason, never headers).
* **SSRF guard via netaddr.py.** Before any send, the destination URL's host is checked the same way
  ``net.py``'s own egress guard checks a literal IP (``netaddr.parse_literal`` + ``netaddr.is_public``) plus a
  localhost-alias check — independent of, and in addition to, the full hostname-resolution guard that
  ``net.fetch_json`` (the default sender) applies to the real outbound call.
* **Offline-testable.** The actual HTTP call is one function, :func:`_default_sender` — tests inject their
  own ``sender`` callable, or set ``bts_sbom_app.net.TRANSPORT`` (the existing project-wide test hook); either
  way nothing here opens a real socket in a test.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import net, netaddr, resilience

ENV_JIRA_BASE_URL = "BTS_SBOM_JIRA_BASE_URL"
ENV_JIRA_EMAIL = "BTS_SBOM_JIRA_EMAIL"
ENV_JIRA_TOKEN = "BTS_SBOM_JIRA_TOKEN"
ENV_JIRA_PROJECT_KEY = "BTS_SBOM_JIRA_PROJECT_KEY"
ENV_GITHUB_TOKEN = "BTS_SBOM_GITHUB_TOKEN"
ENV_GITHUB_REPO = "BTS_SBOM_GITHUB_REPO"              # "owner/repo"

TRACKERS = ("jira", "github")


@dataclass(frozen=True)
class Finding:
    package: str
    ecosystem: str
    version: str
    advisory_id: str
    severity: str = "UNKNOWN"
    summary: str = ""
    project: str = ""


@dataclass(frozen=True)
class TicketResult:
    fingerprint: str
    tracker: str
    status: str                 # dry_run | created | duplicate | blocked | failed
    key: Optional[str] = None
    url: Optional[str] = None
    reason: str = ""
    note: str = ""              # what a person must check before running again


Sender = Callable[[str, Dict[str, Any], Dict[str, str]], "resilience.Outcome"]


# --------------------------------------------------------------------------------------- fingerprint + ledger (dedup)

def fingerprint(f: Finding) -> str:
    raw = "|".join([f.project, f.ecosystem, f.package, f.version, f.advisory_id])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def ledger_path(evidence_dir: str) -> str:
    return os.path.join(evidence_dir, "issues_ledger.jsonl")


def _ledger_rows(evidence_dir: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        with open(ledger_path(evidence_dir), "r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue                          # a damaged line is skipped, never fatal
                if isinstance(row, dict):
                    out.append(row)
    except OSError:
        pass
    return out


def already_filed(evidence_dir: str, fp: str) -> Optional[Dict[str, Any]]:
    """The most recent ledger row for ``fp`` whose status is ``created`` (a real ticket exists), else
    ``None``. Folds the append-only log in file order so the LAST matching row wins."""
    hit = None
    for row in _ledger_rows(evidence_dir):
        if row.get("fingerprint") == fp and row.get("status") == "created":
            hit = row
    return hit


def _append_ledger(evidence_dir: str, row: Dict[str, Any]) -> None:
    os.makedirs(evidence_dir, exist_ok=True)
    full = dict(row)
    full.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    with open(ledger_path(evidence_dir), "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(full, ensure_ascii=False, sort_keys=True) + "\n")


def ledger_history(evidence_dir: str, fp: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every ledger row (optionally filtered to one fingerprint) — read-only reporting helper."""
    rows = _ledger_rows(evidence_dir)
    return [r for r in rows if fp is None or r.get("fingerprint") == fp]


# --------------------------------------------------------------------------------------- credentials (env only, never logged)

def jira_config(env: Optional[Dict[str, str]] = None) -> Optional[Dict[str, str]]:
    e = env if env is not None else os.environ
    base_url = (e.get(ENV_JIRA_BASE_URL) or "").strip()
    email = (e.get(ENV_JIRA_EMAIL) or "").strip()
    token = (e.get(ENV_JIRA_TOKEN) or "").strip()
    project = (e.get(ENV_JIRA_PROJECT_KEY) or "").strip()
    if not (base_url and email and token and project):
        return None
    return {"base_url": base_url.rstrip("/"), "email": email, "token": token, "project": project}


def github_config(env: Optional[Dict[str, str]] = None) -> Optional[Dict[str, str]]:
    e = env if env is not None else os.environ
    token = (e.get(ENV_GITHUB_TOKEN) or "").strip()
    repo = (e.get(ENV_GITHUB_REPO) or "").strip()
    if not (token and repo and "/" in repo):
        return None
    return {"token": token, "repo": repo}


# --------------------------------------------------------------------------------------- SSRF guard (netaddr.py)

def _url_refusal(url: str) -> Optional[str]:
    """A fast, literal-IP SSRF check using :mod:`netaddr` alone — never raises. The real send
    (:func:`_default_sender` -> ``net.fetch_json``) layers its own full hostname-resolution guard on top of
    this; this check exists so an obviously-bad destination (a literal loopback/link-local/metadata IP, or a
    non-https scheme) is refused before any request object is even built."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "egress_blocked_scheme"
    if parts.scheme != "https" or not parts.hostname:
        return "egress_blocked_scheme"           # tickets only ever go to https endpoints
    host = netaddr.normalize_host(parts.hostname)
    if host == "localhost" or host.endswith(".localhost"):
        return "egress_blocked_host"
    ip = netaddr.parse_literal(parts.hostname)
    if ip is not None and not netaddr.is_public(ip):
        return "egress_blocked_host"
    return None


# --------------------------------------------------------------------------------------- request building

def _jira_request(cfg: Dict[str, str], finding: Finding) -> Tuple[str, Dict[str, Any], Dict[str, str]]:
    url = cfg["base_url"] + "/rest/api/3/issue"
    summary = "[BTS-SBOM] %s %s@%s - %s" % (finding.ecosystem, finding.package, finding.version, finding.advisory_id)
    body = {"fields": {"project": {"key": cfg["project"]}, "issuetype": {"name": "Bug"}, "summary": summary,
                       "description": {"type": "doc", "version": 1, "content": [
                           {"type": "paragraph", "content": [{"type": "text", "text": finding.summary or summary}]}]}}}
    auth = base64.b64encode(("%s:%s" % (cfg["email"], cfg["token"])).encode("utf-8")).decode("ascii")
    headers = {"Authorization": "Basic " + auth, "Content-Type": "application/json"}
    return url, body, headers


def _github_request(cfg: Dict[str, str], finding: Finding) -> Tuple[str, Dict[str, Any], Dict[str, str]]:
    url = "https://api.github.com/repos/%s/issues" % cfg["repo"]
    title = "[BTS-SBOM] %s %s@%s - %s" % (finding.ecosystem, finding.package, finding.version, finding.advisory_id)
    body = {"title": title, "body": finding.summary or title, "labels": ["security", "bts-sbom"]}
    headers = {"Authorization": "Bearer " + cfg["token"], "Accept": "application/vnd.github+json"}
    return url, body, headers


def _build_request(tracker: str, cfg: Dict[str, str], finding: Finding) -> Tuple[str, Dict[str, Any], Dict[str, str]]:
    return _jira_request(cfg, finding) if tracker == "jira" else _github_request(cfg, finding)


def _default_sender(url: str, body: Dict[str, Any], headers: Dict[str, str]) -> "resilience.Outcome":
    return net.fetch_json(url, body=body, headers=headers, timeout=20,
                          retries=0, follow_redirects=False)                # a retry files a second ticket


def _parse_created(tracker: str, data: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(data, dict):
        return None, None
    if tracker == "jira":
        return data.get("key"), data.get("self")
    return (str(data.get("number")) if data.get("number") is not None else None), data.get("html_url")


# --------------------------------------------------------------------------------------- filing

def file_one(finding: Finding, tracker: str, *, evidence_dir: str, dry_run: bool = True,
             sender: Optional[Sender] = None, config: Optional[Dict[str, str]] = None) -> TicketResult:
    """File (or dry-run, or report why not) one finding against one tracker. See the module docstring for the
    dedup/credential/SSRF rules this enforces."""
    if tracker not in TRACKERS:
        raise ValueError("tracker must be one of %s" % ", ".join(TRACKERS))
    fp = fingerprint(finding)

    existing = already_filed(evidence_dir, fp)
    if existing is not None:
        return TicketResult(fp, tracker, "duplicate", key=existing.get("key"), url=existing.get("url"),
                            reason="already filed as %s" % existing.get("key"))

    cfg = config if config is not None else (jira_config() if tracker == "jira" else github_config())
    if cfg is None:
        res = TicketResult(fp, tracker, "blocked", reason="%s not configured (env credentials absent)" % tracker)
        _append_ledger(evidence_dir, {"fingerprint": fp, "tracker": tracker, "status": res.status, "reason": res.reason})
        return res

    url, body, headers = _build_request(tracker, cfg, finding)
    refusal = _url_refusal(url)
    if refusal:
        res = TicketResult(fp, tracker, "blocked", reason=refusal)
        _append_ledger(evidence_dir, {"fingerprint": fp, "tracker": tracker, "status": res.status, "reason": res.reason})
        return res

    if dry_run:
        res = TicketResult(fp, tracker, "dry_run", reason="dry-run: no request sent (pass dry_run=False to file for real)")
        _append_ledger(evidence_dir, {"fingerprint": fp, "tracker": tracker, "status": res.status, "reason": res.reason,
                                       "would_post_to": url})
        return res

    send = sender or _default_sender
    try:
        outcome = send(url, body, headers)
    except Exception as exc:                    # noqa: BLE001 - its message can quote the Authorization header: class only
        outcome = resilience.Outcome(resilience.ACCESS_FAILURE, None, None, "send_failed: %s" % net.error_name(exc), 1)
    if outcome.state == resilience.SUCCESS and isinstance(outcome.data, dict):
        key, ticket_url = _parse_created(tracker, outcome.data)
        res = TicketResult(fp, tracker, "created", key=key, url=ticket_url)
        _append_ledger(evidence_dir, {"fingerprint": fp, "tracker": tracker, "status": res.status, "key": key, "url": ticket_url})
        return res

    # the request went out and nothing says the tracker rejected it: it may hold the ticket already
    unconfirmed = outcome.attempts > 0 and (outcome.status is None or not 300 <= outcome.status < 500)
    res = TicketResult(fp, tracker, "failed", reason=outcome.reason or "tracker request failed (status %s)" % outcome.status,
                       note="no confirmation - the ticket may exist, check the tracker before filing again" if unconfirmed else "")
    row = {"fingerprint": fp, "tracker": tracker, "status": res.status, "reason": res.reason}
    if res.note:
        row["note"] = res.note
    _append_ledger(evidence_dir, row)
    return res


def file_findings(findings: Sequence[Finding], tracker: str, *, evidence_dir: str, dry_run: bool = True,
                   sender: Optional[Sender] = None, config: Optional[Dict[str, str]] = None) -> List[TicketResult]:
    return [file_one(f, tracker, evidence_dir=evidence_dir, dry_run=dry_run, sender=sender, config=config) for f in findings]
