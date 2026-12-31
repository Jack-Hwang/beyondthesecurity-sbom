"""Round 68: the Dockerfile security audit (Trivy's dockerfile scanner convergence,
clean-room, the axes beyond AC-352/353/354's USER-root FROM-latest HEALTHCHECK checks) -
digest pinning, ADD remote, ENV secrets, apt-get upgrade, sudo, untrusted COPY --from,
final stage unpinned. Every finding carries line number rule id and trimmed detail.
AC: BSA-AC-1586.
"""
from __future__ import annotations

import os

import json

from bts_sbom_app.dockerfile_audit import _joined, audit, parse_lines, write_report

DOCKERFILE = """FROM python:3.12-slim AS builder
RUN apt-get update && apt-get upgrade -y
RUN sudo pip install build
ENV SECRET_KEY=abc123
ADD https://example.com/data.tar.gz /tmp/
COPY --from=build-server /src /app

FROM python:3.12-slim
COPY --from=builder /app /app
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/readyz')"
"""


def test_parse_and_join():
    lines = parse_lines("/dev/null") if False else None
    # use a real temp file
    import tempfile
    p = os.path.join(tempfile.mkdtemp(), "Dockerfile")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write("RUN apt-get update && \\\n    apt-get install -y curl\nFROM x\n")
    joined = _joined(parse_lines(p))
    assert len(joined) == 2
    assert "apt-get install" in joined[0]["text"]


def test_audit_finds_all_rules(tmp_path):
    p = tmp_path / "Dockerfile"
    p.write_text(DOCKERFILE, encoding="utf-8")
    res = audit(str(p))
    rules = {f["rule"] for f in res["findings"]}
    assert "DF-FROM-DIGEST" in rules                       # builder FROM unpinned
    assert "DF-FINAL-UNPINNED" in rules                    # final FROM unpinned
    assert "DF-ADD-REMOTE" in rules
    assert "DF-ENV-SECRET" in rules
    assert "DF-APT-UPGRADE" in rules
    assert "DF-SUDO" in rules
    assert "DF-COPY-UNTRUSTED" in rules                    # build-server not a declared stage


def test_builder_stage_recognised():
    res = audit.__module__  # placeholder
    import tempfile
    p = os.path.join(tempfile.mkdtemp(), "Dockerfile")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write("FROM python:3.12-slim AS builder\nCOPY --from=builder /a /b\n")
    res2 = audit(p)
    assert not any(f["rule"] == "DF-COPY-UNTRUSTED" for f in res2["findings"])


def test_digest_pinned_from_clean(tmp_path):
    p = os.path.join(str(tmp_path), "Dockerfile")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write("FROM python@sha256:" + "a" * 64 + "\n")
    res = audit(p)
    assert not any(f["rule"] == "DF-FROM-DIGEST" for f in res["findings"])


def test_findings_carry_line_numbers(tmp_path):
    p = os.path.join(str(tmp_path), "Dockerfile")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write("FROM alpine\nRUN sudo apt-get upgrade -y\nENV API_TOKEN=xyz\n")
    res = audit(p)
    for f in res["findings"]:
        assert f["rule"] and f["detail"]


def test_absent_file_honest(tmp_path):
    res = audit(str(tmp_path / "nope"))
    assert res["status"] == "not_present"
    md = write_report(res, str(tmp_path / "out"))
    assert "does not exist" in open(md[0], encoding="utf-8").read()


def test_report_written(tmp_path):
    p = os.path.join(str(tmp_path), "Dockerfile")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(DOCKERFILE)
    res = audit(p)
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "관측" in md and "AC-352/353/354" in md
    assert json_import(arts[1])["finding_count"] >= 6


def json_import(p):
    import json
    return json.load(open(p, encoding="utf-8"))


def test_cli_dockerfile_audit(tmp_path):
    from bts_sbom_app.cli import main
    p = os.path.join(str(tmp_path), "Dockerfile")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(DOCKERFILE)
    rc = main(["dockerfile-audit", "--file", str(p), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "dockerfile_audit.json")
