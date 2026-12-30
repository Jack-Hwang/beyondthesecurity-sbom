"""Round 54: the Docker Compose image pinning audit (the deployment-artifact side of the
Dockerfile checks, clean-room) - five pinning classes per service, unparsed lines counted
as data, build-only services noted as not registry images.
AC: BSA-AC-1569.
"""
from __future__ import annotations

import os

from bts_sbom_app.compose_audit import _classify, audit, parse_compose, write_report

import json  # noqa: F401  (unused directly; kept for parity with other fixture modules)

COMPOSE = """services:
  db:
    image: postgres@sha256:abcd1234
  cache:
    image: redis:7.2
  queue:
    image: rabbitmq:latest
  web:
    image: nginx
  worker:
    build: ./worker
"""

COMPOSE_YML_NAME = None


def test_classify_shapes():
    assert _classify("postgres@sha256:abcd") == "digest_pinned"
    assert _classify("redis:7.2") == "tag_pinned"
    assert _classify("rabbitmq:latest") == "latest_tag"
    assert _classify("nginx") == "unversioned"
    assert _classify("registry.local:5000/app:1.0") == "tag_pinned"   # registry port not a tag
    assert _classify("") is None


def test_parse_services(tmp_path):
    p = tmp_path / "compose.yaml"
    p.write_text(COMPOSE, encoding="utf-8")
    doc = parse_compose(str(p))
    assert set(doc) == {"db", "cache", "queue", "web", "worker"}
    assert doc["db"]["image"].startswith("postgres@")
    assert doc["worker"]["build"] == "./worker"


def test_audit_matrix(tmp_path):
    res = audit(_project(tmp_path))
    assert res["counts"] == {"digest_pinned": 1, "tag_pinned": 1, "latest_tag": 1,
                             "unversioned": 1, "build_only": 1}
    rows = {r["service"]: r for r in res["rows"]}
    assert rows["queue"]["cls"] == "latest_tag"
    assert rows["web"]["cls"] == "unversioned"
    assert rows["worker"]["cls"] == "build_only"


def _project(tmp_path, content=COMPOSE):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "compose.yaml").write_text(content, encoding="utf-8")
    return str(tmp_path)


def test_absent_and_unparsed(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert audit(str(void))["status"] == "absent"
    # an unknown top-level key is ignored the way a real compose parser would, but the
    # lines it orphaned are counted as data so nothing disappears silently
    messy = "someLegacyLine:\n  weird\n" + COMPOSE
    res = audit(_project(tmp_path / "messy", messy))
    assert res["status"] == "measured" and res["unparsed_lines"] >= 1
    assert res["service_count"] == 5                            # services parsed normally
    # an unreadable indented line INSIDE services is also counted as data
    inside = COMPOSE.replace("  cache:\n", "  cache:\n    - weird list item\n")
    res2 = audit(_project(tmp_path / "inside", inside))
    assert res2["status"] == "measured" and res2["unparsed_lines"] >= 1


def test_report_written(tmp_path):
    res = audit(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "관측이지 재배포 명령이 아니다" in md
    assert res["service_count"] == 5


def test_cli_compose_audit(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["compose-audit", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "compose_audit.json")
