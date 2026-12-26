"""The Dependency-Track publisher (round 7 - the ecosystem-integration gap): one command
uploads an analysed project's CycloneDX SBOM to a Dependency-Track server's BOM endpoint,
under the exact discipline every other egress in this tool obeys - OFF unless both a URL and
an API key file are configured, refused by net's SSRF allow-list, exactly ONE attempt,
dry-run by default, and the result names at most the host: the API key never appears in any
output, and a failed upload is reported, never retried into a storm. The payload is the
record's own CycloneDX document - the same bytes the consulting pack hands clients.
AC: BSA-AC-1454.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Optional, Tuple

from . import net


def _refuse_url(url: str) -> Optional[str]:
    return net._egress_refusal(url)                              # noqa: SLF001 - the shared guard


def _host_only(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _multipart(bom_bytes: bytes, project_id: str, filename: str = "bom.cdx.json") -> Tuple[bytes, str]:
    b = "----bts-sbom-bdry-7f3a"
    parts = [
        ("Content-Disposition: form-data; name=\"project\"\r\n\r\n%s" % project_id).encode("utf-8"),
        ("Content-Disposition: form-data; name=\"bom\"; filename=\"%s\"\r\n"
         "Content-Type: application/json\r\n\r\n" % filename).encode("utf-8") + bom_bytes,
    ]
    body = b"".join(b"--" + b.encode() + b"\r\n" + p + b"\r\n" for p in parts) + b"--" + b.encode() + b"--\r\n"
    return body, "multipart/form-data; boundary=" + b


def load_key(path: str) -> str:
    """The API key travels in a FILE, never on the command line or in any output.
    A missing file reads as no key - the publish stays honestly not_configured."""
    if not path or not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def publish(doc: Dict[str, Any], *, url: str, api_key: str, project_id: str,
            dry_run: bool = True, send_fn: Optional[Callable[[str, Dict[str, Any]], Any]] = None) -> Dict[str, Any]:
    """One upload attempt under the shared guard; the API key and URL never appear in the result."""
    if not url or not api_key:
        return {"sent": False, "reason": "not_configured (url + api-key-file required)", "host": ""}
    if any(not 33 <= ord(c) <= 126 for c in api_key):    # http.client quotes a header value it rejects in its error
        return {"sent": False, "reason": "api_key_invalid: the key file must hold 1 key, without spaces or line breaks",
                "host": _host_only(url)}
    refusal = _refuse_url(url)
    if refusal:
        return {"sent": False, "reason": refusal, "host": _host_only(url)}
    if dry_run:
        return {"sent": False, "reason": "dry_run", "host": _host_only(url)}
    endpoint = url.rstrip("/") + "/api/v1/bom"
    verdict = net.policy_check(endpoint, "POST")                 # the operator's egress policy, like any other request
    if verdict is not None and not verdict["allowed"]:
        return {"sent": False, "reason": "egress_policy: %s" % verdict["reason"], "host": _host_only(url)}
    body, ctype = _multipart(json.dumps(doc, ensure_ascii=False).encode("utf-8"), project_id)
    if send_fn is not None:
        try:
            outcome = send_fn(endpoint, {"body": body, "content_type": ctype})
        except Exception as exc:                                  # noqa: BLE001 - recorded, never fatal
            return {"sent": False, "reason": "send_failed: %s" % net.error_name(exc), "host": _host_only(url)}
        ok = bool(outcome)
        return {"sent": ok, "reason": "" if ok else "refused_or_failed", "host": _host_only(url)}
    req = urllib.request.Request(endpoint, data=body, method="POST",
                                 headers={"Content-Type": ctype, "X-API-Key": api_key, "Accept": "application/json"})
    try:
        with net.open_without_redirects(req, timeout=30) as resp:
            status = int(getattr(resp, "status", 0) or 0)
    except urllib.error.HTTPError as exc:                        # a 3xx too: a followed redirect drops the upload
        status = exc.code
    except Exception as exc:                                      # noqa: BLE001 - recorded, never fatal
        return {"sent": False, "reason": "send_failed: %s" % net.error_name(exc), "host": _host_only(url)}
    ok = status // 100 == 2
    return {"sent": ok, "reason": "" if ok else "http_%d" % status, "host": _host_only(url)}
