"""Round 53: Helm chart manifest vs lockfile drift (the Kubernetes supply-chain extension,
clean-room) - Chart.yaml dependencies vs Chart.lock pins with digests, digest_absent counted
separately, digest verification out of scope.
AC: BSA-AC-1568.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.helm_lock_drift import (analyse, parse_chart_lock, parse_chart_yaml,
                                          write_report)

CHART_YAML = """apiVersion: v2
name: myapp
version: 1.0.0
dependencies:
  - name: redis
    repository: https://charts.bitnami.com/bitnami
    version: 17.9.0
  - name: postgresql
    repository: https://charts.bitnami.com/bitnami
    version: "12.5.0"
  - name: orphan-dep
    repository: https://example.com/charts
    version: 0.1.0
"""

CHART_LOCK = {
    "dependencies": [
        {"name": "redis", "repository": "https://charts.bitnami.com/bitnami",
         "version": "17.9.0", "digest": "sha256:" + "a" * 64},
        {"name": "postgresql", "repository": "https://charts.bitnami.com/bitnami",
         "version": "12.8.0", "digest": "sha256:" + "b" * 64},
        {"name": "nodigest", "repository": "https://example.com", "version": "1.0.0"},
    ]
}


def _project(tmp_path, yaml=CHART_YAML, lock=CHART_LOCK):
    (tmp_path / "Chart.yaml").write_text(yaml, encoding="utf-8")
    (tmp_path / "Chart.lock").write_text(json.dumps(lock), encoding="utf-8")
    return str(tmp_path)


def test_parse_yaml_dependency_entries(tmp_path):
    p = tmp_path / "Chart.yaml"
    p.write_text(CHART_YAML, encoding="utf-8")
    deps = parse_chart_yaml(str(p))
    assert deps["redis"]["version"] == "17.9.0"
    assert deps["postgresql"]["repository"].endswith("bitnami")
    assert len(deps) == 3


def test_parse_lock_with_digests(tmp_path):
    p = tmp_path / "Chart.lock"
    p.write_text(json.dumps(CHART_LOCK), encoding="utf-8")
    lock = parse_chart_lock(str(p))
    assert lock["redis"]["digest"].startswith("sha256:")
    assert lock["nodigest"]["digest"] == ""


def test_class_matrix_with_digest_absent(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"] == {"matched": 1, "drifted": 1, "manifest_only": 1,
                             "lock_only": 1, "digest_absent": 1}
    # redis matched; postgresql drifted 12.5.0 vs 12.8.0; orphan-dep manifest_only;
    # nodigest lock_only + digest_absent; postgresql HAS a digest so digest_absent stays 1
    drifted = next(r for r in res["rows"] if r["name"] == "postgresql")
    assert drifted["locked"] == "12.8.0" and drifted["digest"].startswith("sha256:b")


def test_absent_unmeasured_broken(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "yonly").mkdir()
    (tmp_path / "yonly" / "Chart.yaml").write_text(CHART_YAML, encoding="utf-8")
    assert analyse(str(tmp_path / "yonly"))["status"] == "unmeasured"
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "Chart.yaml").write_text("dependencies:\n\tbad", encoding="utf-8")
    (tmp_path / "broken" / "Chart.lock").write_text("{bad", encoding="utf-8")
    assert analyse(str(tmp_path / "broken"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "digest_absent" in md and "범위 밖" in md and "수동 명령" in md
    assert json.load(open(arts[1], encoding="utf-8"))["counts"]["digest_absent"] == 1


def test_cli_helm_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["helm-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "helm_lock_drift.json")
