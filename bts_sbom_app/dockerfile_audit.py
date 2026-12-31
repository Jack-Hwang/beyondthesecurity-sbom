"""Dockerfile security audit (round 68 - Trivy's dockerfile scanner convergence, clean-room,
the axes beyond AC-352/353/354's USER-root, FROM-latest and HEALTHCHECK checks): a Dockerfile
is parsed into RUN/COPY/ADD/ENV/FROM instructions and audited for - base image digest pinning
(FROM without @sha256), ADD with a remote URL (ADD's implicit extraction is an attack surface;
COPY is preferred), secrets in ENV key=value pairs (a pattern lens over KEY=VALUE), apt-get
upgrade in RUN lines (destroys reproducibility), sudo in RUN lines, untrusted COPY --from
(stage names outside the document's own FROM aliases), and multi-stage builds whose final
FROM is unpinned. Every finding carries the line number, the rule id and the matched line
text with the value trimmed for display; lines the parser cannot read are counted unparsed
as data. The audit observes pinning and hygiene posture only - deployment and image builds
are the operator's actions.
AC: BSA-AC-1584.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

_SHA256 = re.compile(r"@sha256:[0-9a-f]{64}")
_ADD_REMOTE = re.compile(r"^ADD\s+https?://", re.I)
_ENV_SECRET = re.compile(r"^ENV\s+\w*[A-Z_]*(?:SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL)\w*=", re.I)
_APT_UPGRADE = re.compile(r"apt-get\s+upgrade", re.I)
_SUDO = re.compile(r"\bsudo\s", re.I)
_FROM_LINE = re.compile(r"^FROM\s+(\S+)(?:\s+AS\s+(\S+))?", re.I)
_COPY_FROM = re.compile(r"^COPY\s+--from=(\S+)", re.I)

_RULES = [
    ("DF-FROM-DIGEST", "base image not pinned by sha256 digest"),
    ("DF-ADD-REMOTE", "ADD with a remote URL (implicit extraction)"),
    ("DF-ENV-SECRET", "potential secret in ENV assignment"),
    ("DF-APT-UPGRADE", "apt-get upgrade in RUN (destroys reproducibility)"),
    ("DF-SUDO", "sudo in RUN"),
    ("DF-COPY-UNTRUSTED", "COPY --from references an unknown stage"),
    ("DF-FINAL-UNPINNED", "final stage base image not pinned by digest"),
]


def parse_lines(path: str) -> Optional[List[Dict[str, str]]]:
    """Instruction lines from a Dockerfile; None when the file is absent."""
    if not os.path.isfile(path):
        return None
    out: List[Dict[str, str]] = []
    for i, raw in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # join continuation lines
        out.append({"line_no": str(i), "text": stripped})
    return out


def _joined(lines: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Merge backslash-continued lines into single instructions."""
    out: List[Dict[str, str]] = []
    buf = ""
    for l in lines:
        if l["text"].endswith("\\"):
            buf += l["text"].rstrip("\\") + " "
            continue
        if buf:
            out.append({"line_no": l["line_no"], "text": buf + l["text"]})
            buf = ""
        else:
            out.append(l)
    if buf:
        out.append({"line_no": "?", "text": buf})
    return out


def audit(path: str) -> Dict[str, Any]:
    """Audit a Dockerfile for pinning and hygiene posture."""
    if not os.path.isfile(path):
        return {"status": "not_present", "reason": "Dockerfile %r does not exist" % path}
    raw_lines = parse_lines(path)
    if raw_lines is None:
        return {"status": "not_present", "reason": "Dockerfile %r does not exist" % path}
    lines = _joined(raw_lines)
    findings: List[Dict[str, Any]] = []
    from_stages: set = set()
    final_from: Optional[str] = None
    unparsed = 0
    for l in lines:
        text = l["text"]
        m = _FROM_LINE.match(text)
        if m:
            from_stages.add(m.group(2) or "")
            base = m.group(1)
            final_from = base
            if not _SHA256.search(base):
                findings.append({"rule": "DF-FROM-DIGEST", "line": l["line_no"],
                                 "detail": "FROM %s" % base})
            continue
        if _ADD_REMOTE.match(text):
            findings.append({"rule": "DF-ADD-REMOTE", "line": l["line_no"],
                             "detail": text[:80]})
            continue
        if _ENV_SECRET.match(text):
            findings.append({"rule": "DF-ENV-SECRET", "line": l["line_no"],
                             "detail": text[:80]})
            continue
        if text.upper().startswith("RUN") and _APT_UPGRADE.search(text):
            findings.append({"rule": "DF-APT-UPGRADE", "line": l["line_no"],
                             "detail": text[:80]})
            continue
        if text.upper().startswith("RUN") and _SUDO.search(text):
            findings.append({"rule": "DF-SUDO", "line": l["line_no"],
                             "detail": text[:80]})
            continue
        cm = _COPY_FROM.match(text)
        if cm:
            src_stage = cm.group(1)
            if src_stage not in from_stages and not src_stage.isdigit():
                findings.append({"rule": "DF-COPY-UNTRUSTED", "line": l["line_no"],
                                 "detail": "COPY --from=%s" % src_stage})
            continue
        if re.match(r"^[A-Z]", text) and not re.match(r"^(RUN|COPY|ADD|ENV|FROM|WORKDIR|EXPOSE|ENTRYPOINT|CMD|LABEL|ARG|USER|VOLUME|HEALTHCHECK|SHELL|STOPSIGNAL|ONBUILD|MAINTAINER)", text, re.I):
            unparsed += 1
    if final_from and not _SHA256.search(final_from):
        findings.append({"rule": "DF-FINAL-UNPINNED", "line": "?",
                         "detail": "final FROM %s not digest-pinned" % final_from})
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["rule"]] = counts.get(f["rule"], 0) + 1
    counts["unparsed"] = unparsed
    return {"status": "measured", "file": os.path.basename(path),
            "instruction_count": len(lines), "finding_count": len(findings),
            "findings": findings, "counts": counts,
            "from_stages": sorted(from_stages), "final_from": final_from,
            "note": "이 감사는 고정 자세와 위생의 관측이지 이미지 빌드나 배포의 명령이 아니다 - 실행은 "
                    "운영자가 한다. AC-352/353/354가 USER root·FROM latest·HEALTHCHECK를 담당하고 "
                    "이 감사는 그 외의 축을 다룬다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# Dockerfile 보안 감사\n\n- %s\n" % res["reason"]
    lines = ["# Dockerfile 보안 감사 [O]", ""]
    lines += ["- %s: 명령 %d개 → 발견 %d건" % (res["file"], res["instruction_count"], res["finding_count"])]
    if res["findings"]:
        lines += ["", "| 룰 | 라인 | 상세 |", "|---|---|---|"]
        lines += ["| %s | %s | %s |" % (f["rule"], f["line"], f["detail"][:80])
                  for f in res["findings"][:20]]
        if len(res["findings"]) > 20:
            lines.append("- 외 %d건" % (len(res["findings"]) - 20))
    else:
        lines.append("- 발견 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "dockerfile_audit.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "dockerfile_audit.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
