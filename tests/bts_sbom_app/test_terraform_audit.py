"""Round 73: the Terraform configuration audit (Trivy/Checkov Terraform convergence,
clean-room, the fourth IaC posture axis after compose AC-1569, dockerfile AC-1586 and
k8s AC-1588) - S3 encryption, public access flags, open CIDRs, all-port rules, hardcoded
credentials (AKIA lens), RDS public, IMDSv2, EBS encryption, provider pinning.
AC: BSA-AC-1592.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.terraform_audit import _scalar, audit, parse_hcl, write_report

BAD = '''resource "aws_s3_bucket" "data" {
  bucket = "app-data"
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket              = aws_s3_bucket.data.id
  block_public_acls   = false
  ignore_public_acls  = true
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  identifier          = "main"
  publicly_accessible = true
  # password = "hunter2secret"  # commented out - not a finding
  db_password = "hunter2secret"
}

resource "aws_instance" "app" {
  ami = "ami-123"
  # no metadata_options - IMDSv2 not required
  root_block_device {
    volume_size = 20
  }
}
'''

GOOD = '''terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

resource "aws_s3_bucket" "data" {
  bucket = "app-data"
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_instance" "app" {
  ami = "ami-123"
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }
}
'''


def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return str(tmp_path)


def test_parser_shapes():
    blocks, unparsed = parse_hcl(BAD)
    assert unparsed == 0
    sg = [b for b in blocks if b["labels"] == ["aws_security_group", "web"]][0]
    ingress = sg["children"][0]
    assert ingress["type"] == "ingress"
    assert ingress["attrs"]["cidr_blocks"] == ["0.0.0.0/0"]
    assert ingress["attrs"]["from_port"] == 0 and ingress["attrs"]["to_port"] == 65535
    assert blocks[0]["type"] == "resource" and blocks[0]["labels"][0] == "aws_s3_bucket"
    # comment lines are not parsed into attrs
    db = [b for b in blocks if b["labels"] == ["aws_db_instance", "main"]][0]
    assert "password" not in db["attrs"] and db["attrs"]["db_password"] == "hunter2secret"


def test_scalar_shapes():
    assert _scalar('"quoted"') == "quoted"
    assert _scalar("true") is True
    assert _scalar("false") is False
    assert _scalar('["a", "b"]') == ["a", "b"]
    assert _scalar("42") == 42


def test_audit_finds_all_rules(tmp_path):
    res = audit(_tree(tmp_path, {"main.tf": BAD}))
    rules = {f["rule"] for f in res["findings"]}
    assert "TF-S3-NO-ENCRYPT" in rules
    assert "TF-S3-PUBLIC" in rules
    assert "TF-SG-OPEN-CIDR" in rules
    assert "TF-SG-ALL-PORTS" in rules
    assert "TF-RDS-PUBLIC" in rules
    assert "TF-HARDCRED" in rules
    assert "TF-IMDSV2" in rules
    assert "TF-EBS-NO-ENCRYPT" in rules
    assert "TF-PROVIDER-UNPINNED" in rules
    assert res["resources"] == 5


def test_good_tree_clean(tmp_path):
    res = audit(_tree(tmp_path, {"main.tf": GOOD}))
    assert res["finding_count"] == 0, res["findings"]


def test_absent_unmeasured(tmp_path):
    assert audit(str(tmp_path / "nope"))["status"] == "not_present"
    (tmp_path / "void").mkdir()
    (tmp_path / "void" / "a.txt").write_text("not terraform\n", encoding="utf-8")
    assert audit(str(tmp_path / "void"))["status"] == "unmeasured"


def test_dot_terraform_skipped(tmp_path):
    tree = _tree(tmp_path, {"main.tf": GOOD})
    hidden = os.path.join(tree, ".terraform")
    os.makedirs(hidden)
    with open(os.path.join(hidden, "bad.tf"), "w", encoding="utf-8") as fh:
        fh.write('resource "aws_db_instance" "x" {\n  publicly_accessible = true\n}\n')
    res = audit(tree)
    assert res["finding_count"] == 0                       # hidden dir not walked


def test_report_written(tmp_path):
    res = audit(_tree(tmp_path, {"main.tf": BAD}))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "AC-1569" in md and "운영자" in md
    assert json.load(open(arts[1], encoding="utf-8"))["finding_count"] >= 8


def test_cli_terraform_audit(tmp_path):
    from bts_sbom_app.cli import main
    root = _tree(tmp_path, {"main.tf": BAD})
    rc = main(["terraform-audit", "--root-dir", root, "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "terraform_audit.json")
