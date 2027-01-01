"""Terraform configuration audit (round 73 - Trivy/Checkov's Terraform misconfiguration
convergence, clean-room, the fourth axis of the IaC posture family after compose-audit
AC-1569, dockerfile-audit AC-1586 and k8s-audit AC-1588): a tree's .tf files are parsed
by a stdlib HCL subset parser (block headers with labels, nested blocks, key = value
attributes with quoted strings booleans numbers and flow lists; unparseable lines counted
as data) and the resource blocks are audited for - S3 buckets without server-side
encryption, S3 public access blocks with any false flag, security group rules with
0.0.0.0/0 CIDRs or an all-ports range, hardcoded credentials (a pattern lens over attribute
values - AKIA keys and literal password/secret/token/credential assignments), RDS instances
publicly accessible, EC2 instances without IMDSv2 (metadata_options http_tokens required),
unencrypted EBS volumes/root devices, and trees whose required_providers pins are absent
(the version-pinning axis). Every finding carries its file, the block type and labels, the
rule id and trimmed detail. The audit observes configuration posture only - plan, apply
and policy enforcement stay the operator's actions.
AC: BSA-AC-1592.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_BLOCK_HEADER = re.compile(r'^(resource|data|provider|variable|module|output|locals|terraform)\s+(.+?)\s*\{$')
_BLOCK_BARE = re.compile(r'^(terraform|locals)\s*\{$')
_MAP_OPEN = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\{\s*$')
_OPEN_BRACE = re.compile(r'\{\s*$')
_ATTR = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?),?$')
_AKIA = re.compile(r"AKIA[0-9A-Z]{16}")
_SECRET_KEY_NAME = re.compile(r"(?i)password|secret|token|credential")

_RULES = [
    ("TF-S3-NO-ENCRYPT", "S3 bucket without server-side encryption"),
    ("TF-S3-PUBLIC", "S3 public access block with a false flag"),
    ("TF-SG-OPEN-CIDR", "security group rule open to 0.0.0.0/0"),
    ("TF-SG-ALL-PORTS", "security group rule opens all ports"),
    ("TF-HARDCRED", "hardcoded credential-looking attribute"),
    ("TF-RDS-PUBLIC", "RDS instance publicly accessible"),
    ("TF-IMDSV2", "EC2 instance without IMDSv2 required"),
    ("TF-EBS-NO-ENCRYPT", "EBS volume/root device not encrypted"),
    ("TF-PROVIDER-UNPINNED", "terraform.required_providers absent"),
]


def _scalar(text: str) -> Any:
    text = text.strip().rstrip(",")
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [] if not inner else [_scalar(part) for part in inner.split(",")]
    if text in ("true", "false"):
        return text == "true"
    if re.match(r"^-?\d+$", text):
        return int(text)
    return text


def parse_hcl(text: str) -> Tuple[List[Dict[str, Any]], int]:
    """HCL subset: list of top-level blocks {type, labels, attrs, children} + unparseable count."""
    blocks: List[Dict[str, Any]] = []
    stack: List[Dict[str, Any]] = []
    unparsed = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        m = _BLOCK_HEADER.match(line)
        bare = None if m else _BLOCK_BARE.match(line)
        if m or bare:
            if m:
                btype = m.group(1)
                labels = [s.strip('"') for s in re.findall(r'"([^"]+)"', m.group(2))]
            else:
                btype = bare.group(1)
                labels = []
            blk: Dict[str, Any] = {"type": btype, "labels": labels,
                                   "attrs": {}, "children": []}
            (stack[-1]["children"] if stack else blocks).append(blk)
            stack.append(blk)
            continue
        mo = _MAP_OPEN.match(line)
        if mo and stack:
            blk = {"type": mo.group(1), "labels": [], "attrs": {}, "children": []}
            stack[-1]["children"].append(blk)
            stack.append(blk)
            continue
        if line == "}":
            if stack:
                stack.pop()
            else:
                unparsed += 1
            continue
        am = _ATTR.match(line)
        if am and stack:
            stack[-1]["attrs"][am.group(1)] = _scalar(am.group(2))
        elif stack and _OPEN_BRACE.search(line) and "=" not in line.split("{")[0]:
            # a bare nested block like "ingress {" without a label match
            blk = {"type": line.split("{")[0].strip(), "labels": [], "attrs": {}, "children": []}
            stack[-1]["children"].append(blk)
            stack.append(blk)
        elif not stack and "=" in line:
            unparsed += 1
        elif stack:
            unparsed += 1
    unparsed += len(stack)          # unclosed braces counted as data
    return blocks, unparsed


def _find(blocks: List[Dict[str, Any]], btype: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def walk(bs: List[Dict[str, Any]]) -> None:
        for b in bs:
            if b["type"] == btype:
                out.append(b)
            walk(b["children"])

    walk(blocks)
    return out


def _child(block: Dict[str, Any], btype: str) -> Optional[Dict[str, Any]]:
    for c in block["children"]:
        if c["type"] == btype:
            return c
    return None


def _walk_files(root: str) -> List[str]:
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".terraform")]
        for fn in sorted(filenames):
            if fn.endswith(".tf"):
                out.append(os.path.join(dirpath, fn))
    return out


def audit(root: str) -> Dict[str, Any]:
    """Audit a tree's Terraform configuration posture (report-only)."""
    if not os.path.isdir(root):
        return {"status": "not_present", "reason": "tree %r does not exist" % root}
    files = _walk_files(root)
    if not files:
        return {"status": "unmeasured", "reason": "no .tf files in this tree"}
    findings: List[Dict[str, Any]] = []
    unparsed = 0
    provider_pinned = False
    resources = 0

    def _add(rule: str, rel: str, blk: Dict[str, Any], detail: str) -> None:
        findings.append({"rule": rule, "file": rel,
                         "block": " ".join([blk["type"]] + blk["labels"])[:60],
                         "detail": detail[:90]})

    for path in files:
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            unparsed += 1
            continue
        rel = os.path.relpath(path, root).replace("\\", "/")
        blocks, bad = parse_hcl(text)
        unparsed += bad
        for tf in _find(blocks, "terraform"):
            rp = _child(tf, "required_providers")
            # pinned when provider entries exist as attributes or as map blocks (aws = {...})
            if rp and (rp["attrs"] or rp["children"]):
                provider_pinned = True
        for b in _find(blocks, "resource"):
            resources += 1
            labels = b["labels"]
            kind = labels[0] if labels else ""
            name = labels[1] if len(labels) > 1 else ""
            if kind == "aws_s3_bucket":
                if not _child(b, "server_side_encryption_configuration") \
                        and "server_side_encryption_configuration" not in b["attrs"]:
                    _add("TF-S3-NO-ENCRYPT", rel, b, "aws_s3_bucket.%s" % name)
            if kind == "aws_s3_bucket_public_access_block":
                for flag in ("block_public_acls", "block_public_policy",
                             "ignore_public_acls", "restrict_public_buckets"):
                    if b["attrs"].get(flag) is False:
                        _add("TF-S3-PUBLIC", rel, b, "%s = false" % flag)
            if kind == "aws_security_group":
                for direction in ("ingress", "egress"):
                    for d in b["children"]:
                        if d["type"] != direction:
                            continue
                        cidrs = d["attrs"].get("cidr_blocks")
                        cidr_list = cidrs if isinstance(cidrs, list) else [cidrs]
                        if "0.0.0.0/0" in [str(c) for c in cidr_list]:
                            _add("TF-SG-OPEN-CIDR", rel, d, "%s 0.0.0.0/0" % direction)
                        fp = d["attrs"].get("from_port")
                        tp = d["attrs"].get("to_port")
                        if fp == 0 and tp == 65535:
                            _add("TF-SG-ALL-PORTS", rel, d, "%s all ports" % direction)
            if kind == "aws_db_instance" and b["attrs"].get("publicly_accessible") is True:
                _add("TF-RDS-PUBLIC", rel, b, "aws_db_instance.%s" % name)
            if kind == "aws_instance":
                mo = _child(b, "metadata_options")
                if not mo or mo["attrs"].get("http_tokens") != "required":
                    _add("TF-IMDSV2", rel, b, "aws_instance.%s metadata_options" % name)
                for rd in b["children"]:
                    if rd["type"] == "root_block_device" and rd["attrs"].get("encrypted") is not True:
                        _add("TF-EBS-NO-ENCRYPT", rel, rd, "root_block_device")
            if kind == "aws_ebs_volume" and b["attrs"].get("encrypted") is not True:
                _add("TF-EBS-NO-ENCRYPT", rel, b, "aws_ebs_volume.%s" % name)
            for key, val in b["attrs"].items():
                if not isinstance(val, str):
                    continue
                # the key lens searches anywhere (db_password), the value lens carries
                # the AWS access-key shape; commented assignments are never parsed
                if _AKIA.search(val) or (_SECRET_KEY_NAME.search(key) and len(val) >= 6):
                    _add("TF-HARDCRED", rel, b, "%s = %s" % (key, val[:30]))
    if not provider_pinned:
        findings.append({"rule": "TF-PROVIDER-UNPINNED", "file": "-",
                         "block": "terraform", "detail": "required_providers absent in every .tf"})
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["rule"]] = counts.get(f["rule"], 0) + 1
    counts["unparsed"] = unparsed
    return {"status": "measured", "tree": os.path.basename(os.path.abspath(root)),
            "files": len(files), "resources": resources,
            "finding_count": len(findings), "findings": findings, "counts": counts,
            "note": "이 감사는 Terraform 설정 자세의 관측이지 plan·apply·정책 집행의 명령이 아니다 - "
                    "적용은 운영자가 한다. compose-audit(AC-1569)·dockerfile-audit(AC-1586)·"
                    "k8s-audit(AC-1588)이 컨테이너·쿠버네티스 축을 담당하고 이 감사는 Terraform 축을 다룬다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "not_present":
        return "# Terraform 설정 감사\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Terraform 설정 감사\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# Terraform 설정 감사 [O]", ""]
    lines += ["- 트리 %s: .tf %d개(리소스 %d) → 발견 %d건" % (
        res["tree"], res["files"], res["resources"], res["finding_count"])]
    if res["findings"]:
        lines += ["", "| 룰 | 파일 | 블록 | 상세 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (
            f["rule"], f["file"], f["block"], f["detail"]) for f in res["findings"][:25]]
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

    p1 = os.path.join(out_dir, "terraform_audit.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "terraform_audit.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
