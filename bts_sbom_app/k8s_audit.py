"""Kubernetes manifest security audit (round 70 - Trivy/Checkov's KSV misconfiguration
convergence, clean-room, the axes compose-audit (AC-1569) and dockerfile-audit (AC-1586)
do not cover): a Kubernetes YAML manifest is parsed by a stdlib indentation subset parser
(maps, dash lists including the dash-at-key-indent style, inline map list items, quoted
scalars; documents split on ---) and the workload pod specs (Pod spec, controller
spec.template.spec, CronJob spec.jobTemplate.spec.template.spec) are audited for -
privileged containers, hostNetwork/hostPID/hostIPC, hostPath volumes, runAsNonRoot not
true, allowPrivilegeEscalation not false, added capabilities (SYS_ADMIN named),
readOnlyRootFilesystem not true, unpinned or :latest images, missing resource limits,
missing liveness AND readiness probes, and automountServiceAccountToken left at its
default-true. Per the pod-level securityContext inheritance false positive Trivy itself
shipped (#9329) the posture checks accept the setting at POD level OR container level -
neither present is the finding, present at either is honoured. Every finding carries the
document index, the workload kind/name and the container; lines the parser cannot read
are counted unparsed as data and documents without any container are counted
non-workload. The audit observes manifest posture only - applying manifests to a cluster
is the operator's action.
AC: BSA-AC-1588.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_KV = re.compile(r"^([A-Za-z0-9_.\-]+):\s*(.*)$")

_RULES = [
    ("KS-PRIVILEGED", "container runs privileged"),
    ("KS-HOST-NS", "hostNetwork/hostPID/hostIPC in use"),
    ("KS-HOSTPATH", "hostPath volume mounted"),
    ("KS-RUNASROOT", "runAsNonRoot not true at pod or container level"),
    ("KS-ESCALATION", "allowPrivilegeEscalation not disabled"),
    ("KS-CAP-ADD", "capabilities added"),
    ("KS-RO-FS", "readOnlyRootFilesystem not true"),
    ("KS-IMAGE-TAG", "image unpinned or :latest"),
    ("KS-RESOURCES", "no resource limits"),
    ("KS-PROBES", "no liveness or readiness probe"),
    ("KS-AUTOMOUNT", "service account token auto-mounted (default true)"),
]

_WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
                   "Job", "CronJob"}


def _scalar(text: str) -> Any:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):     # flow list: add: ["SYS_ADMIN", ...]
        inner = text[1:-1].strip()
        return [] if not inner else [_scalar(part) for part in inner.split(",")]
    return text


def _run_len(pairs: List[Tuple[int, str]], start: int, indent: int) -> int:
    j = start
    while j < len(pairs) and pairs[j][0] > indent:
        j += 1
    return j


def _block(pairs: List[Tuple[int, str]], i: int, indent: int) -> Tuple[Any, int]:
    """Parse pairs[i:] at `indent` into a map or list; returns (value, next_i)."""
    if i >= len(pairs):
        return None, i
    if pairs[i][1].startswith("- "):
        items: List[Any] = []
        while i < len(pairs) and pairs[i][0] == indent and pairs[i][1].startswith("- "):
            rest = pairs[i][1][2:]
            if not rest:
                child = pairs[i + 1][0] if i + 1 < len(pairs) else indent + 1
                val, i = _block(pairs, i + 1, child if child > indent else indent + 1)
            elif _KV.match(rest):
                j = _run_len(pairs, i + 1, indent)
                subpairs = [(indent + 2, rest)] + list(pairs[i + 1:j])
                val, _ = _block(subpairs, 0, indent + 2)
                i = j
            else:
                val = _scalar(rest)
                i += 1
            items.append(val)
        return items, i
    out: Dict[str, Any] = {}
    while i < len(pairs) and pairs[i][0] == indent and not pairs[i][1].startswith("- "):
        m = _KV.match(pairs[i][1])
        if not m:
            out.setdefault("__unparsed__", []).append(pairs[i][1])
            i += 1
            continue
        key, inline = m.group(1), m.group(2).strip()
        i += 1
        if inline:
            out[key] = _scalar(inline)
        elif i < len(pairs) and (pairs[i][0] > indent
                                 or (pairs[i][0] == indent and pairs[i][1].startswith("- "))):
            child = pairs[i][0] if pairs[i][0] > indent else indent
            out[key], i = _block(pairs, i, child)
        else:
            out[key] = None
    return out, i


def _documents(path: str) -> Optional[List[List[Tuple[int, str]]]]:
    """(indent, text) pairs per --- separated document; None when the file is absent."""
    if not os.path.isfile(path):
        return None
    docs: List[List[Tuple[int, str]]] = []
    cur: List[Tuple[int, str]] = []
    for raw in open(path, encoding="utf-8", errors="replace"):
        stripped = raw.strip()
        if stripped == "---":
            docs.append(cur)
            cur = []
            continue
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw.rstrip("\n")) - len(raw.rstrip("\n").lstrip(" "))
        cur.append((indent, stripped))
    if cur:
        docs.append(cur)
    return docs


def parse_manifest(path: str) -> List[Dict[str, Any]]:
    """Parsed documents; unparseable top-level lines kept under __unparsed__."""
    docs = _documents(path) or []
    out: List[Dict[str, Any]] = []
    for pairs in docs:
        if not pairs:
            continue
        val, _ = _block(pairs, 0, pairs[0][0])
        if isinstance(val, dict):
            out.append(val)
    return out


def _pod_spec(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    for shape in (spec,                                   # bare Pod
                  spec.get("template", {}).get("spec") if isinstance(spec.get("template"), dict) else None,
                  (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
                  if isinstance(spec.get("jobTemplate"), dict) else None):
        if isinstance(shape, dict) and isinstance(shape.get("containers"), list):
            return shape
    return None


def _image_unpinned(image: str) -> Optional[str]:
    if "@sha256:" in image:
        return None
    last = image.rsplit(":", 1)[-1] if ":" in image else ""
    if not last or last == "latest":
        return image
    if "/" in last:          # registry:port/app - a port, not a tag
        return image
    return None


def audit(path: str) -> Dict[str, Any]:
    """Audit a Kubernetes manifest's workload posture (report-only)."""
    if not os.path.isfile(path):
        return {"status": "not_present", "reason": "manifest %r does not exist" % path}
    docs = parse_manifest(path)
    if not docs:
        return {"status": "unmeasured", "reason": "no parseable YAML document in this manifest"}
    findings: List[Dict[str, Any]] = []
    workloads = 0
    non_workload = 0
    unparsed = 0
    for di, doc in enumerate(docs, 1):
        unparsed += len(doc.get("__unparsed__") or [])
        kind = str(doc.get("kind") or "unknown")
        name = str(doc.get("metadata", {}).get("name") or "") if isinstance(doc.get("metadata"), dict) else ""
        pod = _pod_spec(doc)
        if pod is None:
            non_workload += 1
            continue
        workloads += 1
        ctx = pod.get("securityContext") or {}
        runas_ok = str(ctx.get("runAsNonRoot") or "").lower() == "true"
        escal_ok = str(ctx.get("allowPrivilegeEscalation") or "").lower() == "false"
        rofs_ok = str(ctx.get("readOnlyRootFilesystem") or "").lower() == "true"

        def _add(rule: str, container: str, detail: str) -> None:
            findings.append({"rule": rule, "doc": di, "work": "%s/%s" % (kind, name),
                             "container": container, "detail": detail})

        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            if str(pod.get(flag) or "").lower() == "true":
                _add("KS-HOST-NS", "", "%s: true" % flag)
        if str(pod.get("automountServiceAccountToken") or "").lower() != "false":
            _add("KS-AUTOMOUNT", "", "automountServiceAccountToken %s (absent = default true)"
                 % pod.get("automountServiceAccountToken", "absent"))
        for v in pod.get("volumes") or []:
            if isinstance(v, dict) and isinstance(v.get("hostPath"), dict):
                _add("KS-HOSTPATH", "", "volume %s hostPath %s"
                     % (v.get("name"), (v.get("hostPath") or {}).get("path")))
        containers = [c for c in (pod.get("containers") or []) if isinstance(c, dict)]
        containers += [c for c in (pod.get("initContainers") or []) if isinstance(c, dict)]
        for c in containers:
            cname = str(c.get("name") or "")
            cctx = c.get("securityContext") or {}
            if str(cctx.get("privileged") or "").lower() == "true":
                _add("KS-PRIVILEGED", cname, "privileged: true")
            if not runas_ok and str(cctx.get("runAsNonRoot") or "").lower() != "true":
                _add("KS-RUNASROOT", cname, "runAsNonRoot not true (pod %s, container %s)"
                     % (ctx.get("runAsNonRoot", "absent"), cctx.get("runAsNonRoot", "absent")))
            if not escal_ok and str(cctx.get("allowPrivilegeEscalation") or "").lower() != "false":
                _add("KS-ESCALATION", cname, "allowPrivilegeEscalation not false")
            caps = cctx.get("capabilities") or {}
            adds = [str(a) for a in (caps.get("add") or [])]
            if adds:
                hot = [a for a in adds if a in ("SYS_ADMIN", "NET_ADMIN", "DAC_OVERRIDE")]
                _add("KS-CAP-ADD", cname, "add %s%s" % (adds, " (특권 cap: %s)" % hot if hot else ""))
            if not rofs_ok and str(cctx.get("readOnlyRootFilesystem") or "").lower() != "true":
                _add("KS-RO-FS", cname, "readOnlyRootFilesystem not true")
            img = str(c.get("image") or "")
            bad = _image_unpinned(img)
            if bad is not None:
                _add("KS-IMAGE-TAG", cname, "image %s" % bad)
            limits = ((c.get("resources") or {}).get("limits") or {})
            if not limits:
                _add("KS-RESOURCES", cname, "resources.limits absent")
            if not c.get("livenessProbe") and not c.get("readinessProbe"):
                _add("KS-PROBES", cname, "no liveness/readiness probe")
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["rule"]] = counts.get(f["rule"], 0) + 1
    counts["unparsed"] = unparsed
    counts["non_workload"] = non_workload
    return {"status": "measured", "file": os.path.basename(path),
            "documents": len(docs), "workloads": workloads,
            "finding_count": len(findings), "findings": findings, "counts": counts,
            "note": "이 감사는 매니페스트 자세의 관측이지 클러스터 적용의 명령이 아니다 - kubectl apply는 "
                    "운영자가 한다. pod-level OR container-level 모두 인정한다(Trivy #9329 상속 오판 실측). "
                    "AC-1569(compose-audit)·AC-1586(dockerfile-audit)이 컨테이너 이미지·Dockerfile 축을 "
                    "담당하고 이 감사는 k8s 워크로드 매니페스트 축을 다룬다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# 쿠버네티스 매니페스트 감사\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# 쿠버네티스 매니페스트 감사\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 쿠버네티스 매니페스트 감사 [O]", ""]
    lines += ["- %s: 문서 %d개(워크로드 %d) → 발견 %d건" % (
        res["file"], res["documents"], res["workloads"], res["finding_count"])]
    if res["findings"]:
        lines += ["", "| 룰 | 문서 | 워크로드 | 컨테이너 | 상세 |", "|---|---|---|---|---|"]
        lines += ["| %s | %d | %s | %s | %s |" % (
            f["rule"], f["doc"], f["work"], f["container"] or "-", f["detail"][:60])
            for f in res["findings"][:25]]
        if len(res["findings"]) > 25:
            lines.append("- 외 %d건" % (len(res["findings"]) - 25))
    else:
        lines.append("- 발견 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "k8s_audit.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "k8s_audit.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
