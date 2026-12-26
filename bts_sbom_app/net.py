"""Minimal HTTP JSON helper (stdlib urllib) with retry/backoff and honest failure accounting.

Every outbound call in BTS-SBOM goes through here so one place can: set a User-Agent, back off on 429/5xx,
count requests/failures for the evidence file, be monkey-patched by tests (no test touches the network), and
(course package A) short-circuit a dead host through a per-host circuit breaker instead of retrying every one
of the thousands of components in a large SBOM against it.

``fetch_json``/``fetch_text`` return a :class:`resilience.Outcome` that tells the caller the SHAPE of what
happened (success / empty_result / partial_result / access_failure) instead of folding "no such resource"
(404) and "could not reach the host" into the same ``None``. ``http_json``/``http_text`` are kept as thin
wrappers with their ORIGINAL return value (data, or ``None`` on 404/failure) so every existing caller is
unaffected.
"""
from __future__ import annotations
from . import __version__
from . import netaddr, resilience
from bts_sbom import ossscan

import http.client
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

UA = "bts-sbom-app/" + __version__ + " (BTS-SBOM license and vulnerability analysis; contact via repository issues)"
STATS: Dict[str, Any] = {"requests": 0, "failures": 0, "last_error": "", "short_circuited": 0, "empty": 0, "partial": 0}
_LOCK = threading.Lock()
# tests set this to a callable(url, headers, body) -> (status, parsed_json_or_None)
#                                                    or (status, parsed_json_or_None, response_headers)
# the 3-tuple form lets a fake transport simulate a Retry-After header; None = real network
TRANSPORT = None
#: Injectable backoff sleep (tests replace this with a recording no-op so retry tests run instantly).
SLEEP = time.sleep
_RETRYABLE_STATUS = (429, 500, 502, 503, 504)
_RETRY_AFTER_CAP = 30.0
_LOG = logging.getLogger(__name__)

#: Egress allowlist/SSRF guard (course package C01). Every real network attempt below (never the TRANSPORT test-hook
#: path, which never opens a socket) is checked before any connection is attempted: only http(s) URLs whose host
#: resolves to a PUBLIC address are let through. The address classification itself is bts_sbom.ossscan's own
#: _non_public_address (loopback / link-local incl. 169.254.169.254 cloud metadata / private / CGNAT / multicast /
#: reserved / unspecified, IPv4 and IPv6) - reused rather than re-implemented so the two guards never drift apart.
#: BTS_OSS_ALLOW_PRIVATE_HOSTS=1 (the same opt-out bts_sbom/ossscan.py and oss_api.py already read) lets an operator
#: who really wants an internal host reach it; it never bypasses the scheme check (file://, ftp:// etc. stay refused
#: either way - that is a different, larger permission than "this one intranet host").
#:
#: DNS is a real, potentially-blocking network call, so two cases below never reach ``socket.getaddrinfo``: a literal
#: IP-address host is classified with :mod:`ipaddress` directly (same rules as ossscan's own - loopback/link-local/
#: private/CGNAT/multicast/reserved/unspecified), and a host in :data:`KNOWN_PUBLIC_HOSTS` (this app's own well-known
#: API hosts - pypi.org and friends) is treated as public outright, which also halves the DNS cost of every real
#: production fetch to one of them. ``localhost``/``*.localhost`` (RFC 6761 - always the loopback alias) is blocked,
#: also without a lookup. Everything else goes through ``_non_public_address`` below, the RFC 2606 documentation and
#: testing suffixes (``.invalid``/``.test``/``.example``) included: no public DNS carries them, but a local resolver or
#: a hosts file can point one at an internal address. Tests keep their lookups off the network by stubbing
#: ``socket.getaddrinfo`` (tests/bts_sbom_app/conftest.py).
#:
#: Redirects: a caller that passes ``check_redirects=True`` (the registry pull, whose blob downloads redirect to a
#: CDN) gets every redirect target re-checked by the same guard through :class:`_GuardedRedirect`. Other callers
#: keep plain ``urlopen``, which follows redirects without a second host check (stated, not silently dropped): the
#: existing tests replace ``urllib.request.urlopen`` directly, so a process-wide opener would bypass their stub.
#: An ``Authorization`` header is never forwarded to a redirect target, for every caller. A POST that delivers or
#: creates something (webhook, ticket, upload, completion) follows no redirect: urllib replays it as a GET without its
#: body, so nothing was delivered. A 3xx that is left over is a failure.

#: This app's own well-known public API hosts (pypi/npm/maven/osv/endoflife - every literal host this codebase's own
#: licenses.py/compat.py/arch.py/osv.py already fetch from). Classified as public without a DNS lookup; the test
#: suite imports this same constant so the allowlist can never silently drift between production code and tests.
KNOWN_PUBLIC_HOSTS = frozenset({
    "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "repo1.maven.org", "api.osv.dev", "endoflife.date",
})

#: a JSON answer larger than this is not read further (the largest real one measured, an OSV query page, is about 10 MB)
MAX_JSON_BYTES = 64 * 1024 * 1024


def _allow_private_hosts() -> bool:
    return os.environ.get("BTS_OSS_ALLOW_PRIVATE_HOSTS", "").strip() == "1"


_NOT_A_LITERAL_IP = object()  # sentinel: distinguishes "host isn't a literal IP" from "it is, and it's public"


def _literal_ip_refusal(host: str):
    """``"egress_blocked_host"``/``None`` if ``host`` is itself a literal IP address (classified with
    :mod:`netaddr` alone - no DNS round trip needed, it already IS the address; legacy spellings such as
    ``2130706433``, ``0x7f000001``, ``0177.0.0.1`` and ``127.1`` are literals too: they are what the clients connect to),
    else :data:`_NOT_A_LITERAL_IP` so the caller falls back to real resolution for an actual hostname."""
    ip = netaddr.parse_literal(host)
    if ip is None:
        return _NOT_A_LITERAL_IP
    return None if netaddr.is_public(ip) else "egress_blocked_host"


def _egress_refusal(url: str) -> Optional[str]:
    """None if ``url`` may be fetched; else a short machine-readable reason (never raises)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "egress_blocked_scheme"
    host = parts.hostname
    if parts.scheme not in ("http", "https") or not host:
        return "egress_blocked_scheme"
    if _allow_private_hosts():
        return None
    host = netaddr.normalize_host(host)
    if host == "localhost" or host.endswith(".localhost"):
        return "egress_blocked_host"
    if host in KNOWN_PUBLIC_HOSTS:
        return None
    literal = _literal_ip_refusal(host)
    if literal is not _NOT_A_LITERAL_IP:
        return literal
    # no suffix is exempt: a private resolver can answer for .test/.example too, and an unresolvable name is not blocked anyway
    bad = ossscan._non_public_address(host)
    if bad:
        return "egress_blocked_host"
    return None


def reset_stats() -> None:
    with _LOCK:
        STATS.update(requests=0, failures=0, last_error="", short_circuited=0, empty=0, partial=0)


# --- optional egress policy (AC-1284, 2026-11-29 - rules distilled from the course corpus's ROA03
# Codex Cloud network-policy contract: allowlist matching, method restriction, decisions on record) ---

def _policy_path() -> Optional[str]:
    raw = os.environ.get("BTS_SBOM_NET_POLICY", "").strip()
    return raw or None                                     # unset or "off" -> no policy, behavior unchanged


def load_net_policy(path: str) -> Dict[str, Any]:
    """Read the egress policy JSON: ``{"default": "deny"|"allow", "allowed_domains": [...],
    "allowed_methods": [...]}``. Raises ValueError for a non-object document (a typo'd policy must not
    silently become "allow everything")."""
    with open(path, "r", encoding="utf-8") as fh:
        pol = json.loads(fh.read())
    if not isinstance(pol, dict):
        raise ValueError("net policy must be a JSON object")
    return pol


def _policy_allows_host(host: str, domains: Any) -> bool:
    """Exact host or a real subdomain only (dot boundary, case-insensitive, trailing dot ignored) - the
    lookalike ``pypi.org.evil.com`` does NOT match ``pypi.org`` (the corpus's ROA03-B05 rule)."""
    h = str(host).rstrip(".").lower()
    for d in (domains or []):
        d = str(d).rstrip(".").lower()
        if h == d or h.endswith("." + d):
            return True
    return False


def policy_check(url: str, method: str) -> Optional[Dict[str, Any]]:
    """Judge one outbound request against the optional egress policy. No policy configured -> ``None``.
    Verdict order: scheme/host shape first, then the method list (non-empty list restricts), then the
    domain allowlist, then the ``default`` field. Every judged request appends one decision row (scheme,
    host, method, verdict, reason - never a query string or credential, ROA03-B23's masking rule) to
    ``<policy>.decisions.jsonl``; a read-only policy location still gates, the ledger is best-effort."""
    path = _policy_path()
    if not path:
        return None
    pol = load_net_policy(path)
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
        scheme = parts.scheme
    except ValueError:
        host, scheme = "", ""
    method_u = (method or "GET").upper()
    allowed_methods = [str(m).upper() for m in (pol.get("allowed_methods") or [])]
    default = str(pol.get("default", "deny")).lower()
    if scheme not in ("http", "https") or not host:
        allowed, reason = False, "scheme_not_allowed"
    elif allowed_methods and method_u not in allowed_methods:
        allowed, reason = False, "method_not_allowed"
    elif _policy_allows_host(host, pol.get("allowed_domains")):
        allowed, reason = True, "allowlist_match"
    else:
        allowed, reason = False, ("default_allow" if default == "allow" else "default_deny")
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "scheme": scheme, "host": host,
           "method": method_u, "allowed": allowed, "reason": reason}
    try:
        with open(path + ".decisions.jsonl", "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError:
        pass
    return {"allowed": allowed, "reason": reason, "host": host, "method": method_u, "policy": path}


def reset_breakers() -> None:
    """Drop every per-host circuit breaker (fresh closed state). See resilience.reset_breakers()."""
    resilience.reset_breakers()


def _count(ok: bool, err: str = "") -> None:
    with _LOCK:
        STATS["requests"] += 1
        if not ok:
            STATS["failures"] += 1
            STATS["last_error"] = err[:200]


def _count_tag(tag: str) -> None:
    with _LOCK:
        STATS[tag] = STATS.get(tag, 0) + 1


def _call_transport(url: str, headers: Dict[str, str], body: Any) -> Tuple[int, Any, Dict[str, str]]:
    result = TRANSPORT(url, headers, body)
    if len(result) == 3:
        status, parsed, resp_headers = result
        return status, parsed, dict(resp_headers or {})
    status, parsed = result
    return status, parsed, {}


def _retry_after_seconds(resp_headers: Dict[str, str]) -> Optional[float]:
    raw = None
    for k, v in (resp_headers or {}).items():
        if k.lower() == "retry-after":
            raw = v
            break
    if raw is None:
        return None
    try:
        secs = float(raw)
    except (TypeError, ValueError):
        return None
    if secs < 0:
        return None
    return min(secs, _RETRY_AFTER_CAP)


def _classify(status: Optional[int], parsed: Any, breaker: "resilience.CircuitBreaker", attempts: int,
              truncated: bool, gen: Optional[int] = None, headers: Optional[Dict[str, str]] = None) -> resilience.Outcome:
    """Turn one attempt's (status, parsed) into an Outcome AND tell the breaker about it (404 and a 3xx are
    neutral - the host answered, so it is neither a success nor a failure for breaker purposes)."""
    if status == 404:
        _count(True)
        _count_tag("empty")
        breaker.on_neutral(gen)
        return resilience.Outcome(resilience.EMPTY_RESULT, None, 404, "not_found", attempts)
    if status is not None and 300 <= status < 400:    # a followed redirect ends in 2xx: one that is left over was not carried out
        _count(False, "http %d" % status)
        breaker.on_neutral(gen)
        return resilience.Outcome(resilience.ACCESS_FAILURE, None, status, "http_%d" % status, attempts,
                                  headers=dict(headers or {}))
    if status is not None and status < 300:
        _count(True)
        breaker.on_success(gen)
        if truncated:
            _count_tag("partial")
            return resilience.Outcome(resilience.PARTIAL_RESULT, parsed, status, "truncated_at_limit", attempts)
        return resilience.Outcome(resilience.SUCCESS, parsed, status, "", attempts)
    _count(False, "http %s" % status if status else "transport_error")
    breaker.on_failure(gen)
    reason = "http_%s" % status if status else "transport_error"
    return resilience.Outcome(resilience.ACCESS_FAILURE, None, status, reason, attempts, headers=dict(headers or {}))


_TL = threading.local()


def thread_access_failures() -> int:
    """How many fetches in THIS thread ended as access_failure (including a short-circuited one) since the thread started.
    A caller that must tell "the server said there is nothing" from "could not check" (so it never caches the second as the
    first) reads it before and after its lookups."""
    return getattr(_TL, "failures", 0)


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Re-run the egress guard on every redirect target (a registry redirects blob downloads to a CDN host)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        refusal = _egress_refusal(newurl)
        if refusal is not None:
            raise urllib.error.URLError("redirect refused (%s)" % refusal)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(req: "urllib.request.Request", timeout: float, check_redirects: bool):
    if check_redirects:
        return urllib.request.build_opener(_GuardedRedirect).open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirected upload or completion request would arrive as a GET without its body - so it never happened - and
    would carry the API key to whatever host the redirect names. The 3xx is raised to the caller instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_without_redirects(req: "urllib.request.Request", timeout: float):
    """For a request that carries a key and a body: ``HTTPError`` for every 3xx."""
    return urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout)


def error_name(exc: BaseException) -> str:
    """What failed, as exception class names only. A message can quote the URL (a webhook URL is the secret) or a
    header value, so it never goes into a result or a ledger."""
    cause = getattr(exc, "reason", None)
    if isinstance(cause, BaseException):
        return "%s (%s)" % (type(exc).__name__, type(cause).__name__)
    return type(exc).__name__


_CREDENTIAL_HEADERS = ("authorization", "x-api-key", "api-key")


def _build_request(url: str, data: Optional[bytes], headers: Dict[str, str]) -> "urllib.request.Request":
    """A credential header is attached so that urllib never forwards it to a redirect target."""
    req = urllib.request.Request(url, data=data,
                                 headers={k: v for k, v in headers.items() if k.lower() not in _CREDENTIAL_HEADERS})
    for key, value in headers.items():
        if key.lower() in _CREDENTIAL_HEADERS:
            req.add_unredirected_header(key, value)
    return req


def _fetch(url: str, *, method_headers: Dict[str, str], body: Optional[Any], timeout: float, retries: int,
           limit: Optional[int], as_text: bool, as_bytes: bool = False, check_redirects: bool = False,
           follow_redirects: bool = True) -> resilience.Outcome:
    oc = _fetch_once(url, method_headers=method_headers, body=body, timeout=timeout, retries=retries, limit=limit,
                     as_text=as_text, as_bytes=as_bytes, check_redirects=check_redirects, follow_redirects=follow_redirects)
    if oc.state == resilience.ACCESS_FAILURE:
        _TL.failures = getattr(_TL, "failures", 0) + 1
    return oc


def _fetch_once(url: str, *, method_headers: Dict[str, str], body: Optional[Any], timeout: float, retries: int,
                limit: Optional[int], as_text: bool, as_bytes: bool = False, check_redirects: bool = False,
                follow_redirects: bool = True) -> resilience.Outcome:
    pol = policy_check(url, "POST" if body is not None else "GET")
    if pol is not None and not pol["allowed"]:
        _LOG.warning("net: policy refusing host=%r (%s)", pol["host"], pol["reason"])
        _count(False, pol["reason"])
        return resilience.Outcome(resilience.ACCESS_FAILURE, None, None, pol["reason"], 0)
    if TRANSPORT is None:
        # Only the real network path below ever opens a socket; a test that injects TRANSPORT never does, so it is
        # never asked to resolve its (often fake/unresolvable) host - the guard runs exactly where a connection
        # could otherwise happen, which is what "before any socket opens" means.
        refusal = _egress_refusal(url)
        if refusal is not None:
            # host only (never resilience.host_of(url)'s netloc, which keeps http(s)://user:pass@host userinfo) -
            # a refused request is still logged, but never with the credentials that made the caller refuse it.
            try:
                safe_host = urllib.parse.urlsplit(url).hostname
            except ValueError:
                safe_host = None
            _LOG.warning("net: refusing egress to host=%r (%s)", safe_host, refusal)
            _count(False, refusal)
            return resilience.Outcome(resilience.ACCESS_FAILURE, None, None, refusal, 0)

    host = resilience.host_of(url)
    breaker = resilience.get_breaker(host)
    permitted, gen = breaker.begin()
    if not permitted:
        _count_tag("short_circuited")
        return resilience.Outcome(resilience.ACCESS_FAILURE, None, None, "circuit_open", 0)

    if TRANSPORT is not None:
        # Test-hook path: exactly one call (same as before this module grew retries), so existing tests that
        # never monkeypatch SLEEP stay instant. The breaker still sees this call's outcome, which is all the
        # breaker's own tests need (it opens/closes on CALLS, not on retries within one call).
        status, parsed, _hdrs = _call_transport(url, method_headers, body)
        truncated = bool(limit) and ((as_text and isinstance(parsed, str)) or (as_bytes and isinstance(parsed, (bytes, bytearray))))             and len(parsed) >= limit
        return _classify(status, parsed, breaker, 1, truncated, gen, _hdrs)

    data_bytes = json.dumps(body).encode("utf-8") if body is not None else None
    wait = 1.0
    last_status: Optional[int] = None
    last_reason = ""
    for attempt in range(retries + 1):
        attempts = attempt + 1
        resp_headers: Dict[str, str] = {}
        truncated = False
        try:
            req = _build_request(url, data_bytes, method_headers)
            opened = _open(req, timeout, check_redirects) if follow_redirects else open_without_redirects(req, timeout)
            with opened as resp:
                raw = resp.read(limit) if limit else resp.read()
                status = getattr(resp, "status", None) or 200
                missing = getattr(resp, "length", None)           # bytes the server announced that have not arrived
            truncated = bool(limit) and len(raw) >= limit
            if not truncated and isinstance(missing, int) and missing > 0:
                raise http.client.IncompleteRead(raw, missing)    # read(n) returns a cut-off body without raising this
            if as_bytes:
                parsed = raw
            elif as_text:
                parsed = raw.decode("utf-8", errors="replace")
            else:                                        # a cut-off JSON document is not parsed: partial, with no data
                parsed = None if truncated else json.loads(raw.decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            status = exc.code
            parsed = None
            resp_headers = dict(exc.headers.items()) if exc.headers is not None else {}
        except (urllib.error.URLError, TimeoutError, ValueError, OSError, http.client.HTTPException) as exc:
            status = None
            parsed = None
            # http.client quotes a header value or a port it rejects, and either can be a credential
            detail = "invalid request header" if str(exc).startswith("Invalid header") else str(exc)[:120]
            if isinstance(exc, http.client.InvalidURL):
                detail = "invalid URL"
            last_reason = "%s: %s" % (type(exc).__name__, detail)

        if status == 404 or (status is not None and status < 400):
            return _classify(status, parsed, breaker, attempts, truncated, gen)

        retryable = status is None or status in _RETRYABLE_STATUS
        if not retryable:
            return _classify(status, parsed, breaker, attempts, truncated, gen, resp_headers)

        last_status = status
        if not last_reason:
            last_reason = "http %s" % status
        if attempt < retries:
            retry_after = _retry_after_seconds(resp_headers)
            SLEEP(retry_after if retry_after is not None else wait)
            wait *= 2.5
            continue

    # retries exhausted: the breaker counts exactly one failure per call, not per attempt.
    # the host only: a webhook URL is itself the secret, and these statistics are written into run summaries
    _count(False, "%s %s" % (last_reason, urllib.parse.urlsplit(url).hostname or ""))
    breaker.on_failure(gen)
    reason = "retries_exhausted" if last_status is None else "http_%s" % last_status
    return resilience.Outcome(resilience.ACCESS_FAILURE, None, last_status, reason, retries + 1)


def fetch_text(url: str, *, timeout: float = 20.0, retries: int = 1, limit: int = 400_000) -> resilience.Outcome:
    """GET -> Outcome carrying text (e.g. a Maven POM). Reads at most ``limit`` bytes; hitting the limit is
    reported as partial_result (the truncated text is still returned)."""
    hdrs = {"User-Agent": UA, "Accept": "text/xml,text/plain,*/*"}
    return _fetch(url, method_headers=hdrs, body=None, timeout=timeout, retries=retries, limit=limit, as_text=True)


def fetch_bytes(url: str, *, timeout: float = 60.0, retries: int = 1, limit: int = 40_000_000,
                headers: Optional[Dict[str, str]] = None, check_redirects: bool = False) -> resilience.Outcome:
    """GET -> Outcome carrying the raw bytes (a package archive). Reads at most ``limit`` bytes; hitting the limit is
    reported as partial_result and a truncated archive is NOT usable - callers must treat that as a failure."""
    hdrs = {"User-Agent": UA, "Accept": "application/octet-stream,*/*"}
    hdrs.update(headers or {})
    return _fetch(url, method_headers=hdrs, body=None, timeout=timeout, retries=retries, limit=limit, as_text=False,
                  as_bytes=True, check_redirects=check_redirects)


def fetch_json(url: str, *, body: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None,
               timeout: float = 20.0, retries: int = 2, limit: int = MAX_JSON_BYTES,
               check_redirects: bool = False, follow_redirects: bool = True) -> resilience.Outcome:
    """GET (or POST when ``body``) -> Outcome carrying parsed JSON. An answer of ``limit`` bytes or more is
    ``partial_result`` with no data."""
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    hdrs.update(headers or {})
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    return _fetch(url, method_headers=hdrs, body=body, timeout=timeout, retries=retries, limit=limit, as_text=False,
                  check_redirects=check_redirects, follow_redirects=follow_redirects)


def post_webhook(url: str, body: Dict[str, Any], *, timeout: float = 20.0) -> resilience.Outcome:
    """One POST of ``body`` as JSON, redirects not followed. Any 2xx is a delivery whatever its body is: Slack answers
    the text ``ok``, Discord and Teams workflows answer with an empty body."""
    hdrs = {"User-Agent": UA, "Accept": "*/*", "Content-Type": "application/json"}
    return _fetch(url, method_headers=hdrs, body=body, timeout=timeout, retries=0, limit=65536, as_text=True,
                  follow_redirects=False)


def http_json_oc(url: str, *, body: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None,
                 timeout: float = 20.0, retries: int = 2) -> resilience.Outcome:
    """fetch_json passthrough for callers that must tell 'no such data' from 'we never asked' (C07): the full
    Outcome carries ``state`` and ``reason`` (e.g. ``circuit_open``), which plain ``http_json`` collapses to
    None. No new transport path - exactly what fetch_json learned, nothing invented."""
    return fetch_json(url, body=body, headers=headers, timeout=timeout, retries=retries)


def http_text(url: str, *, timeout: float = 20.0, retries: int = 1, limit: int = 400_000) -> Optional[str]:
    """GET -> text or None on 404/failure. Unchanged contract: kept as a thin wrapper over fetch_text()."""
    oc = fetch_text(url, timeout=timeout, retries=retries, limit=limit)
    return oc.data if oc.state in (resilience.SUCCESS, resilience.PARTIAL_RESULT) else None


def http_json(url: str, *, body: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None,
              timeout: float = 20.0, retries: int = 2) -> Optional[Any]:
    """GET (or POST when ``body``) -> parsed JSON, or None on 404/failure. Unchanged contract: kept as a thin
    wrapper over fetch_json()."""
    oc = fetch_json(url, body=body, headers=headers, timeout=timeout, retries=retries)
    return oc.data if oc.state in (resilience.SUCCESS, resilience.PARTIAL_RESULT) else None
