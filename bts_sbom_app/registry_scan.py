"""The registry pull: an image REFERENCE (``ubuntu:22.04``, ``ghcr.io/owner/img:v1``, ``repo@sha256:...``,
``registry.example.com:5000/a/b``) is pulled through the OCI distribution API v2 - an anonymous token for the two
known hosts, otherwise the registry's own 401 ``Bearer`` challenge, or the token the operator put in
``--token-file`` - the manifest index is resolved to the requested
platform, every manifest and blob is verified against its sha256 digest, and the layers are assembled into a real OCI
layout that the EXISTING ``imagescan`` analyzer reads, so the registry path lands in the same SBOM and findings the
docker-save path produces. Limits are explicit: a layer over the byte cap is skipped and NAMED as a gap; a pull that
could fetch no layer at all is an error, never a scan with 0 packages. Every request goes through ``net`` (egress
guard, redirect targets re-checked, the bearer token never forwarded to a redirect target).
AC: BSA-AC-1450, BSA-AC-1459, BSA-AC-1460.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from . import imagescan, net
from .resilience import PARTIAL_RESULT, SUCCESS

_MANIFEST_ACCEPT = ("application/vnd.docker.distribution.manifest.v2+json, "
                    "application/vnd.docker.distribution.manifest.list.v2+json, "
                    "application/vnd.oci.image.manifest.v1+json, "
                    "application/vnd.oci.image.index.v1+json")
_KNOWN_TOKEN = {
    "index.docker.io": ("https://auth.docker.io/token", "registry.docker.io"),
    "ghcr.io": ("https://ghcr.io/token", "ghcr.io"),
}
_DOCKER_HUB = ("docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com")
_API_HOST = {"index.docker.io": "registry-1.docker.io"}
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_REPO = re.compile(r"^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_CHALLENGE_PARAM = re.compile(r'(\w+)="([^"]*)"')
MAX_MANIFEST = 4_000_000
DEFAULT_PLATFORM = "linux/amd64"


def parse_ref(ref: str) -> Tuple[str, str, str]:
    """``ref`` -> (host, repository, tag or digest). docker.io implies library/ for single-slash names; default
    tag latest; an ``@sha256:`` digest wins over a tag."""
    ref = str(ref or "").strip()
    if not ref:
        raise ValueError("empty image reference")
    digest = ""
    if "@" in ref:
        ref, _, digest = ref.partition("@")
        if not _DIGEST.match(digest):
            raise ValueError("only a sha256 digest reference is supported: %r" % digest)
    host, rest = "", ref
    first = ref.split("/", 1)
    if len(first) == 2 and ("." in first[0] or ":" in first[0] or first[0] == "localhost"):
        host, rest = first[0], first[1]
    repo, _, tag = rest.partition(":")
    if not repo:
        raise ValueError("repository part missing in %r" % ref)
    if not host or host in _DOCKER_HUB:
        host = "index.docker.io"
        if "/" not in repo:
            repo = "library/" + repo
    if not _REPO.match(repo):
        raise ValueError("not a valid repository name (lower case, no spaces): %r" % repo)
    if not digest and tag and not _TAG.match(tag):
        raise ValueError("not a valid tag: %r" % tag)
    return host, repo, digest or tag or "latest"


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _token_from(oc: Any) -> str:
    if oc.state not in (SUCCESS, PARTIAL_RESULT) or not isinstance(oc.data, dict):
        return ""
    return str(oc.data.get("token") or oc.data.get("access_token") or "")


def _token(host: str, repo: str, explicit: str = "") -> str:
    """An explicitly supplied token (a file the operator read) wins; known hosts use their token endpoint."""
    if explicit:
        return explicit
    known = _KNOWN_TOKEN.get(host)
    if not known:
        return ""                                       # anonymous; a 401 then carries the registry's own challenge
    realm, service = known
    return _token_from(net.fetch_json("%s?service=%s&scope=repository:%s:pull" % (realm, service, repo),
                                      check_redirects=True))


def _challenge_token(headers: Dict[str, str], repo: str) -> str:
    """Answer a ``401 WWW-Authenticate: Bearer realm=...,service=...`` challenge with an anonymous pull token."""
    value = next((v for k, v in (headers or {}).items() if k.lower() == "www-authenticate"), "")
    if not value.lower().startswith("bearer "):
        return ""
    params = dict(_CHALLENGE_PARAM.findall(value[7:]))
    realm = params.get("realm", "")
    if not realm.startswith("https://"):
        return ""
    query = {k: v for k, v in (("service", params.get("service", "")), ("scope", "repository:%s:pull" % repo)) if v}
    return _token_from(net.fetch_json(realm + ("&" if "?" in realm else "?") + urllib.parse.urlencode(query),
                                      check_redirects=True))      # the realm is chosen by the registry


def read_token_file(path: str) -> str:
    """The registry token travels in a FILE, like every other credential in this tool. A file that cannot be read,
    is empty, or holds more than one token is an error - never a silent anonymous pull, and never a header value
    that an HTTP library would quote back in an error message."""
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:          # PowerShell and Notepad write a BOM
            token = fh.read().strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("--token-file %s cannot be read as UTF-8 text (%s)" % (path, type(exc).__name__))
    if not token:
        raise ValueError("--token-file %s is empty" % path)
    if any(not 33 <= ord(c) <= 126 for c in token):
        raise ValueError("--token-file must hold exactly one token: no spaces, line breaks or non-ASCII characters")
    return token


class _Session:
    """One repository on one registry: the current pull token, and a GET that answers a challenge once. A token
    supplied by the operator is never swapped for an anonymous one: a 401 is then the registry refusing it."""

    def __init__(self, host: str, repo: str, token: str = "") -> None:
        self.repo = repo
        self.base = "https://" + _API_HOST.get(host, host)
        self.explicit = bool(token)
        self.token = _token(host, repo, explicit=token)

    def get(self, path: str, *, accept: str, limit: int) -> Any:
        def once() -> Any:
            headers = {"Accept": accept}
            if self.token:
                headers["Authorization"] = "Bearer " + self.token
            return net.fetch_bytes(self.base + path, limit=limit, headers=headers, check_redirects=True)

        oc = once()
        if oc.status == 401 and not self.explicit:
            token = _challenge_token(oc.headers, self.repo)
            if token and token != self.token:
                self.token = token
                oc = once()
        return oc


def _manifest(session: _Session, reference: str) -> Tuple[Dict[str, Any], bytes]:
    """The manifest document and the exact bytes it was served as, verified when the reference is a digest."""
    oc = session.get("/v2/%s/manifests/%s" % (session.repo, reference), accept=_MANIFEST_ACCEPT, limit=MAX_MANIFEST)
    if oc.status in (401, 403) and session.explicit:          # ghcr.io answers 403 to a token it does not accept
        raise ValueError("manifest fetch failed for %s: the registry refused the token from --token-file (%s)"
                         % (reference[:24], oc.status))
    if oc.state != SUCCESS or not isinstance(oc.data, (bytes, bytearray)):
        raise ValueError("manifest fetch failed for %s (%s)" % (reference[:24], oc.reason or "no body"))
    raw = bytes(oc.data)
    if reference.startswith("sha256:") and _sha256(raw) != reference:
        raise ValueError("manifest digest mismatch for %s" % reference[:24])
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValueError("manifest %s is not JSON" % reference[:24])
    if not isinstance(doc, dict):
        raise ValueError("manifest %s is not a JSON object" % reference[:24])
    return doc, raw


def _platform_of(entry: Dict[str, Any]) -> str:
    p = entry.get("platform") or {}
    return "/".join(str(x) for x in (p.get("os"), p.get("architecture"), p.get("variant")) if x)


def _is_attestation(entry: Dict[str, Any]) -> bool:
    notes = entry.get("annotations") or {}
    return notes.get("vnd.docker.reference.type") == "attestation-manifest" or (entry.get("platform") or {}).get("os") == "unknown"


def _pick_platform(index: Dict[str, Any], platform: str, ref: str, gaps: Optional[List[str]] = None) -> Dict[str, Any]:
    """The one manifest-list entry for ``platform`` (or the single unnamed one). An entry whose ``digest`` is not
    a well-formed ``sha256:<hex>`` value is excluded rather than picked: ``_manifest`` only digest-verifies a
    reference that STARTS WITH ``sha256:``, so a malformed digest would otherwise fetch and use an unverified
    manifest - named as a gap, never picked silently."""
    candidates = [m for m in index.get("manifests") or [] if isinstance(m, dict) and m.get("digest") and not _is_attestation(m)]
    entries = []
    for m in candidates:
        if _DIGEST.match(str(m.get("digest") or "")):
            entries.append(m)
        elif gaps is not None:
            gaps.append("manifest-list entry %s has a non-sha256 digest %r - excluded, not verifiable" % (
                _platform_of(m) or "(unnamed)", str(m.get("digest"))[:40]))
    for m in entries:
        have = _platform_of(m)
        if have == platform or have.startswith(platform + "/"):
            return m
    if len(entries) == 1 and not entries[0].get("platform"):
        return entries[0]
    offered = sorted({_platform_of(m) or "(unnamed)" for m in entries})
    raise ValueError("%s has no %s image; platforms offered: %s" % (ref, platform, ", ".join(offered) or "none"))


def pull(ref: str, out_dir: str, *, max_layers: int = 127, max_layer_mb: int = 200,
         platform: str = DEFAULT_PLATFORM, token: str = "") -> Tuple[Dict[str, Any], str, List[str]]:
    """Pull one image reference into an OCI layout under ``out_dir`` and analyse it with imagescan."""
    host, repo, reference = parse_ref(ref)
    session = _Session(host, repo, token)
    gaps: List[str] = []
    doc, raw = _manifest(session, reference)
    chosen = ""
    if doc.get("manifests"):
        picked = _pick_platform(doc, platform, ref, gaps)
        chosen = _platform_of(picked)
        doc, raw = _manifest(session, str(picked["digest"]))
    all_layers = [d for d in doc.get("layers") or [] if isinstance(d, dict)]
    if not all_layers:
        raise ValueError("%s: the manifest lists no layers (schema 1 and artifact manifests are not supported)" % ref)
    if len(all_layers) > max_layers:
        gaps.append("%d layer(s) skipped over the %d-layer cap" % (len(all_layers) - max_layers, max_layers))
    layout = os.path.join(out_dir, "oci-layout")
    blobs = os.path.join(layout, "blobs", "sha256")
    os.makedirs(blobs, exist_ok=True)
    failures: List[str] = []

    def _fail(message: str) -> None:
        gaps.append(message)
        failures.append(message)

    def _blob(digest: str, limit: int) -> Optional[bytes]:
        if not _DIGEST.match(digest):
            _fail("blob %s has an unsupported digest - skipped" % digest[:24])
            return None
        oc = session.get("/v2/%s/blobs/%s" % (repo, digest), accept="application/octet-stream,*/*", limit=limit)
        if oc.state == PARTIAL_RESULT:
            _fail("blob %s is larger than the %d byte limit - skipped" % (digest[:24], limit))
            return None
        if oc.state != SUCCESS or not isinstance(oc.data, (bytes, bytearray)):
            _fail("blob %s not fetched (%s)" % (digest[:24], oc.reason or "fetch_failed"))
            return None
        body = bytes(oc.data)
        if _sha256(body) != digest:
            _fail("blob %s digest MISMATCH - skipped" % digest[:24])
            return None
        with open(os.path.join(blobs, digest.split(":", 1)[1]), "wb") as fh:
            fh.write(body)
        return body

    cfg: Optional[Dict[str, Any]] = None
    cfg_digest = str((doc.get("config") or {}).get("digest") or "")
    if cfg_digest:
        body = _blob(cfg_digest, 8_000_000)
        if body:
            try:
                cfg = json.loads(body.decode("utf-8", "replace"))
            except ValueError:
                gaps.append("config %s is not JSON" % cfg_digest[:24])
    fetched = 0
    for d in all_layers[:max_layers]:
        digest, size = str(d.get("digest") or ""), int(d.get("size") or 0)
        if size > max_layer_mb * 1_000_000:
            _fail("layer %s over the %d MB cap - skipped" % (digest[:24], max_layer_mb))
            continue
        if _blob(digest, max_layer_mb * 1_000_000 + 1) is not None:
            fetched += 1
    if not fetched:
        # AC-1460: a byte-cap skip is routed through _fail() (not a bare gaps.append) so it counts here too -
        # every layer capped out is still "no layer could be fetched", never a silent 0-package scan.
        raise ValueError("no layer of %s could be fetched: %s" % (ref, "; ".join(failures[:3]) or "no layers were attempted"))
    with open(os.path.join(layout, "oci-layout"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"imageLayoutVersion": "1.0.0"}))
    manifest_digest = _sha256(raw)
    with open(os.path.join(blobs, manifest_digest.split(":", 1)[1]), "wb") as fh:
        fh.write(raw)
    with open(os.path.join(layout, "index.json"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"schemaVersion": 2, "manifests": [
            {"mediaType": str(doc.get("mediaType") or "application/vnd.oci.image.manifest.v1+json"),
             "digest": manifest_digest, "size": len(raw)}]}))

    inv = imagescan.inspect(layout)
    inv["errors"] = list(inv.get("errors") or []) + ["registry: " + g for g in gaps]
    inv["registry"] = {"ref": ref, "host": host, "repository": repo, "tag": reference, "platform": chosen or platform,
                       "manifest_digest": manifest_digest, "layers_fetched": fetched, "layers_total": len(all_layers),
                       "complete": fetched == len(all_layers), "config_history": len((cfg or {}).get("history") or []), "gaps": gaps}
    return inv, layout, gaps


def run(ref: str, out_dir: str, *, max_layers: int = 127, max_layer_mb: int = 200,
        platform: str = DEFAULT_PLATFORM, token: str = "") -> Dict[str, Any]:
    """Pull + analyse + write the artifacts (app_package.json, app_report.md, sbom.cdx.json) like image-inspect."""
    os.makedirs(out_dir, exist_ok=True)
    inv, _layout, _gaps = pull(ref, out_dir, max_layers=max_layers, max_layer_mb=max_layer_mb, platform=platform,
                               token=token)
    from .util import write_json
    write_json(os.path.join(out_dir, "app_package.json"), inv)
    with open(os.path.join(out_dir, "app_report.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(imagescan.render_md(imagescan.summary(inv)))
    _host, repo, reference = parse_ref(ref)
    write_json(os.path.join(out_dir, "sbom.cdx.json"), imagescan.full_sbom(inv, "%s:%s" % (repo, reference)))
    return inv
