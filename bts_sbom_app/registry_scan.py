"""The registry pull (round 6 - the container gap closed honestly): an image REFERENCE
(``ubuntu:22.04``, ``ghcr.io/owner/img:v1``, ``registry.example.com:5000/a/b``) is pulled
through the OCI distribution API v2 - token for the known hosts (auth.docker.io, ghcr.io),
the manifest (index -> linux/amd64 selection), the config blob and every layer blob, each
digest-verified on arrival, assembled into a real OCI layout and handed to the EXISTING
``imagescan`` analyzer, so the registry path lands in exactly the same SBOM/findings the
docker-save path produces. Limits are explicit and measured: a layer over the byte cap is
skipped and NAMED as a gap (the analysis continues on the rest and the record never claims
completeness it does not have); the pull is opt-in network like every other egress in this
tool, behind the same SSRF guard, one attempt per blob, no retries beyond the transport's.
AC: BSA-AC-1450.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from . import imagescan, net
from .resilience import PARTIAL_RESULT, SUCCESS

_MANIFEST_ACCEPT = ("application/vnd.docker.distribution.manifest.v2+json, "
                    "application/vnd.docker.distribution.manifest.list.v2+json, "
                    "application/vnd.oci.image.manifest.v1+json, "
                    "application/vnd.oci.image.index.v1+json")
_KNOWN_TOKEN = {
    "index.docker.io": ("https://auth.docker.io/token", "registry.docker.io"),
    "registry-1.docker.io": ("https://auth.docker.io/token", "registry.docker.io"),
    "ghcr.io": ("https://ghcr.io/token", "ghcr.io"),
}


def parse_ref(ref: str) -> Tuple[str, str, str]:
    """``ref`` -> (host, repository, tag). docker.io implies library/ for single-slash names; default tag latest."""
    ref = str(ref or "").strip()
    if not ref:
        raise ValueError("empty image reference")
    host = ""
    rest = ref
    first = ref.split("/", 1)
    if len(first) == 2 and ("." in first[0] or ":" in first[0] or first[0] == "localhost"):
        host, rest = first[0], first[1]
    if not host:
        host, rest = "index.docker.io", ref
    repo, _, tag = rest.partition(":")
    if not repo:
        raise ValueError("repository part missing in %r" % ref)
    if host in ("docker.io", "index.docker.io") and "/" not in repo:
        repo = "library/" + repo
    return host, repo, tag or "latest"


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _get_json(url: str, token: str, *, accept: str = "application/json") -> Tuple[Optional[Any], str]:
    headers = {"Accept": accept}
    if token:
        headers["Authorization"] = "Bearer " + token
    oc = net.fetch_json(url, headers=headers)
    if oc.state not in (SUCCESS, PARTIAL_RESULT):
        return None, oc.reason or "fetch_failed"
    return oc.data, ("truncated_at_limit" if oc.state == PARTIAL_RESULT else "")


def _token(host: str, repo: str, explicit: str = "") -> str:
    """An explicitly supplied token (a file the operator read) wins; known hosts use their token endpoint."""
    if explicit:
        return explicit
    known = _KNOWN_TOKEN.get(host)
    if not known:
        return ""                                                   # anonymous pull; a 401 host becomes a named gap
    realm, service = known
    oc = net.fetch_json("%s?service=%s&scope=repository:%s:pull" % (realm, service, repo))
    if oc.state not in (SUCCESS, PARTIAL_RESULT) or not isinstance(oc.data, dict):
        return ""
    return str((oc.data or {}).get("token") or (oc.data or {}).get("access_token") or "")


def read_token_file(path: str) -> str:
    """The registry token travels in a FILE, like every other credential in this tool."""
    if not path or not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def pull(ref: str, out_dir: str, *, max_layers: int = 20, max_layer_mb: int = 200,
         token: str = "") -> Tuple[Dict[str, Any], str, List[str]]:
    """Pull one image reference into an OCI layout under ``out_dir`` and analyse it with imagescan."""
    host, repo, tag = parse_ref(ref)
    base = "https://" + host
    token = _token(host, repo, explicit=token)
    gaps: List[str] = []
    doc, warn = _get_json("%s/v2/%s/manifests/%s" % (base, repo, tag), token, accept=_MANIFEST_ACCEPT)
    if doc is None:
        raise ValueError("manifest fetch failed for %s (%s)" % (ref, warn))
    if isinstance(doc, dict) and doc.get("manifests"):
        picked = None
        for m in doc["manifests"]:
            p = m.get("platform") or {}
            if p.get("architecture") == "amd64" and p.get("os") == "linux":
                picked = m
                break
        picked = picked or (doc["manifests"] or [None])[0]
        if not picked or not picked.get("digest"):
            raise ValueError("index has no pullable manifest for %s" % ref)
        doc, warn = _get_json("%s/v2/%s/manifests/%s" % (base, repo, picked["digest"]), token,
                              accept=_MANIFEST_ACCEPT)
        if doc is None:
            raise ValueError("manifest fetch failed for %s (%s)" % (ref, warn))
        if warn:
            gaps.append("manifest truncated: %s" % warn)
    cfg_d = (doc.get("config") or {}).get("digest") or ""
    layers = doc.get("layers") or []
    skipped_over_cap = layers[max_layers:]
    if skipped_over_cap:
        gaps.append("%d layer(s) skipped over the %d-layer cap" % (len(skipped_over_cap), max_layers))
    layers = layers[:max_layers]

    layout = os.path.join(out_dir, "oci-layout")
    blobs = os.path.join(layout, "blobs", "sha256")
    os.makedirs(blobs, exist_ok=True)

    def _blob(digest: str, limit_mb: int) -> Optional[bytes]:
        url = "%s/v2/%s/blobs/%s" % (base, repo, digest)
        oc = net.fetch_bytes(url, limit=limit_mb * 1000 * 1000)
        if oc.state not in (SUCCESS, PARTIAL_RESULT) or oc.data is None:
            gaps.append("blob %s not fetched (%s)" % (digest[:24], oc.reason or "fetch_failed"))
            return None
        raw = oc.data
        if _sha256(raw) != digest:
            gaps.append("blob %s digest MISMATCH - skipped" % digest[:24])
            return None
        if oc.state == PARTIAL_RESULT:
            gaps.append("blob %s truncated at the byte limit - partial" % digest[:24])
        with open(os.path.join(blobs, digest.split(":", 1)[1]), "wb") as fh:
            fh.write(raw)
        return raw

    cfg = None
    if cfg_d:
        raw = _blob(cfg_d, 8)
        if raw:
            try:
                cfg = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                gaps.append("config %s not JSON" % cfg_d[:24])
    n_ok = 0
    for d in layers:
        digest = str(d.get("digest") or "")
        size = int(d.get("size") or 0)
        if size > max_layer_mb * 1000 * 1000:
            gaps.append("layer %s over the %d MB cap - skipped" % (digest[:24], max_layer_mb))
            continue
        if _blob(digest, max_layer_mb + 1):
            n_ok += 1
    with open(os.path.join(layout, "oci-layout"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"imageLayoutVersion": "1.0.0"}))
    m_digest = _sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    with open(os.path.join(blobs, m_digest.split(":", 1)[1]), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(doc))
    with open(os.path.join(layout, "index.json"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"schemaVersion": 2, "manifests": [
            {"mediaType": str(doc.get("mediaType") or "application/vnd.oci.image.manifest.v1+json"),
             "digest": m_digest, "size": len(json.dumps(doc))}]}))

    inv = imagescan.inspect(layout)
    hist = (cfg or {}).get("history") or []
    inv["registry"] = {"ref": ref, "host": host, "repository": repo, "tag": tag,
                       "layers_fetched": n_ok, "layers_total": len(doc.get("layers") or []),
                       "config_history": len(hist), "gaps": gaps}
    return inv, layout, gaps


def run(ref: str, out_dir: str, *, max_layers: int = 20, max_layer_mb: int = 200, token: str = "") -> Dict[str, Any]:
    """Pull + analyse + write the artifacts (app_package.json, app_report.md, sbom.cdx.json) like image-inspect."""
    os.makedirs(out_dir, exist_ok=True)
    inv, layout, gaps = pull(ref, out_dir, max_layers=max_layers, max_layer_mb=max_layer_mb, token=token)
    from .util import write_json
    dump = {k: (list(v) if k == "components" else v) for k, v in inv.items()}
    write_json(os.path.join(out_dir, "app_package.json"), dump)
    with open(os.path.join(out_dir, "app_report.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(imagescan.render_md(imagescan.summary(inv)))
    write_json(os.path.join(out_dir, "sbom.cdx.json"), imagescan.engine_sbom(inv))
    return dump
