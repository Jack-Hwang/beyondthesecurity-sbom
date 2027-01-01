"""Round 70: the Kubernetes manifest security audit (Trivy/Checkov KSV convergence,
clean-room, the axes compose-audit AC-1569 and dockerfile-audit AC-1586 do not cover) -
privileged, host namespaces, hostPath, runAsNonRoot/allowPrivilegeEscalation/readOnlyRoot
posture honoured at POD level or container level (Trivy #9329 pod-level inheritance false
positive), capabilities, unpinned/:latest images, resource limits, probes, token automount.
AC: BSA-AC-1588.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.k8s_audit import _image_unpinned, audit, parse_manifest, write_report

BAD = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 2
  template:
    spec:
      hostNetwork: true
      automountServiceAccountToken: true
      securityContext:
        runAsNonRoot: false
      volumes:
      - name: data
        hostPath:
          path: /var/run/docker.sock
      containers:
      - name: app
        image: nginx:latest
        securityContext:
          privileged: true
          capabilities:
            add: ["SYS_ADMIN", "NET_BIND_SERVICE"]
        ports:
        - containerPort: 80
      - name: sidecar
        image: myreg:5000/busybox
"""

GOOD = """apiVersion: v1
kind: Pod
metadata:
  name: hard
spec:
  securityContext:
    runAsNonRoot: true
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
  automountServiceAccountToken: false
  containers:
  - name: app
    image: python@sha256:0000000000000000000000000000000000000000000000000000000000000000
    resources:
      limits:
        cpu: 500m
    livenessProbe:
      httpGet:
        path: /healthz
        port: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: svc
spec:
  ports:
  - port: 80
"""


def _write(tmp_path, text):
    p = tmp_path / "manifest.yaml"
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_parser_shapes():
    docs = parse_manifest.__module__  # keep module ref honest
    import tempfile
    p = os.path.join(tempfile.mkdtemp(), "m.yaml")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(BAD + "\n---\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  key: 'quoted value'\n")
    parsed = parse_manifest(p)
    assert len(parsed) == 2
    dep = parsed[0]
    c0 = dep["spec"]["template"]["spec"]["containers"][0]
    assert c0["name"] == "app" and c0["securityContext"]["privileged"] == "true"
    assert c0["securityContext"]["capabilities"]["add"] == ["SYS_ADMIN", "NET_BIND_SERVICE"]
    assert parsed[1]["data"]["key"] == "quoted value"
    assert parse_manifest.__doc__ is not None


def test_audit_finds_all_rules(tmp_path):
    res = audit(_write(tmp_path, BAD))
    rules = {f["rule"] for f in res["findings"]}
    assert "KS-PRIVILEGED" in rules
    assert "KS-HOST-NS" in rules
    assert "KS-HOSTPATH" in rules
    assert "KS-RUNASROOT" in rules
    assert "KS-ESCALATION" in rules
    assert "KS-CAP-ADD" in rules
    assert "KS-RO-FS" in rules
    assert "KS-IMAGE-TAG" in rules
    assert "KS-RESOURCES" in rules
    assert "KS-PROBES" in rules
    assert "KS-AUTOMOUNT" in rules
    assert res["workloads"] == 1 and res["documents"] == 1


def test_pod_level_context_honoured(tmp_path):
    # Trivy #9329 lesson: pod-level securityContext alone must satisfy the posture rules
    res = audit(_write(tmp_path, GOOD))
    app_rules = [f["rule"] for f in res["findings"] if f["container"] == "app"]
    assert "KS-RUNASROOT" not in app_rules
    assert "KS-ESCALATION" not in app_rules
    assert "KS-RO-FS" not in app_rules
    assert "KS-IMAGE-TAG" not in app_rules
    assert "KS-AUTOMOUNT" not in res["counts"] or res["counts"].get("KS-AUTOMOUNT", 0) == 0


def test_non_workload_counted(tmp_path):
    res = audit(_write(tmp_path, GOOD))
    assert res["counts"]["non_workload"] == 1          # the Service document


def test_image_rules():
    assert _image_unpinned("nginx") == "nginx"
    assert _image_unpinned("nginx:latest") == "nginx:latest"
    assert _image_unpinned("myreg:5000/app") == "myreg:5000/app"   # port, not a tag
    assert _image_unpinned("nginx:1.25") is None
    assert _image_unpinned("nginx@sha256:" + "0" * 64) is None


def test_absent_unmeasured(tmp_path):
    res = audit(str(tmp_path / "nope.yaml"))
    assert res["status"] == "not_present"
    p = tmp_path / "empty.yaml"
    p.write_text("# only a comment\n", encoding="utf-8")
    assert audit(str(p))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = audit(_write(tmp_path, BAD))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "kubectl apply" in md and "AC-1569" in md
    assert json.load(open(arts[1], encoding="utf-8"))["finding_count"] >= 10


def test_cli_k8s_audit(tmp_path):
    from bts_sbom_app.cli import main
    p = _write(tmp_path, BAD)
    rc = main(["k8s-audit", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "k8s_audit.json")
