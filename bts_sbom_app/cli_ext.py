"""Command line for the SBOM-governance features: conformance | diff | vex | review | fleet.

Kept apart from ``cli.py`` (scan / patch / batch / loop / chat / serve) so the two can evolve independently; ``cli.main`` hands
these sub-commands over. Everything here reads existing evidence or SBOM files: nothing is scanned, pushed or sent.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from typing import Any, Dict, Optional, Tuple

from . import binscan, changes, conformance, coverage, fleet, portfolio, sbom, selfcheck, srcscan, traceability, triage
from .llm import ChatClient
from .util import console_text, read_json, write_json

COMMANDS = ("exploit", "cra14", "watch", "image-inspect", "reach", "import-sbom", "csaf", "spdx3", "sign", "verify-sign", "snippet-scan",
            "install-gate", "issues-file", "govgate", "secretscan", "audit", "access-token", "prompts", "evalsets", "ai-impact", "datasheet", "maturity", "escalations", "conformance", "diff", "vex", "review", "fleet", "coverage", "srcscan", "binscan", "selfcheck",
            "trace", "portfolio", "proof", "consulting-pack", "cra-roadmap", "app-inspect",
            "install-bundle", "monthly-report", "attack-report", "rfp-pack", "cleanroom-frame",
            "behaviors", "rewrite-candidates", "attest", "notify-event", "vex-apply", "patterns",
            "fixpr", "ci-gate", "priority", "registry-scan", "workflow-gate", "sbom-merge", "publish-dtrack",
            "env-scan", "image-blame", "eol-sync", "garak-scan", "analysis-answer", "image-diff",
            "sarif-export", "sarif-import", "license-matrix", "cert-expiry", "vuln-age", "quality-score", "remediation-order", "component-overlap", "api-diff", "policy-eval", "dep-depth", "entropy-scan", "dep-graph-export", "repo-scorecard", "purl-lint", "name-risk", "triage-coverage", "lock-drift", "format-consistency", "licence-expr", "osv-db-status", "vuln-trend", "sbom-freshness", "severity-consistency", "evidence-manifest", "kev-check", "epss-check", "jvm-lock-drift", "cargo-lock-drift", "provenance-lint", "sbom-substance", "composer-lock-drift", "yarn-lock-drift", "licence-spread", "malware-rollup", "version-hygiene", "pnpm-lock-drift", "dep-introduced", "drift-summary", "spr-register", "provenance-rollup", "cluster-report", "review-checklist", "security-txt-lint", "pipfile-lock-drift", "nuget-lock-drift", "helm-lock-drift", "compose-audit", "swift-lock-drift", "lock-tree", "cra-classify", "gradle-catalog", "openchain-readiness", "cra-report-pack", "cra-doc", "euvd-check", "dockerfile-audit", "conan-lock-drift", "mix-lock-drift", "pubspec-lock-drift", "spdx-verifycode", "openchain-attribution", "understand-catalog", "ea-contracts", "ea-model-verify", "umlprofile-validate", "dep-bloat", "k8s-audit", "cbom-extract", "moss-classify", "sarif-lint", "terraform-audit", "actions-audit", "license-policy", "sbom-submission-check", "fix-verify", "fix-mttr", "vuln-fixability", "vex-auto", "dep-age", "pqc-readiness")
PROOF_COMMAND_NAMES = ("pytest", "speclint", "doclint", "evalrag")


def add_commands(sub: Any) -> None:
    def ev(p: argparse.ArgumentParser) -> None:
        p.add_argument("--evidence", default=None, help="evidence folder of analysed projects (default: <repo>/evidence/runs)")
        p.add_argument("--json", action="store_true")

    c = sub.add_parser("conformance", help="check an SBOM against NTIA 2021, CISA 2025 draft, EU CRA, BSI TR-03183-2 and vulnerability readiness")
    c.add_argument("source", help="SBOM file (CycloneDX / SPDX JSON), project record file, or a project name in the evidence folder")
    c.add_argument("--regime", action="append", default=None, choices=sorted(conformance.REGIMES), help="limit to one regime (repeatable)")
    c.add_argument("--require", default=None, choices=sorted(conformance.REGIMES), help="exit 1 unless this regime is conformant")
    ev(c)
    d = sub.add_parser("diff", help="what changed between two analyses / SBOMs, with threshold alerts")
    d.add_argument("before", help="record / SBOM file, or a project name (then AFTER is its previous analysis vs the latest)")
    d.add_argument("after", nargs="?", default=None)
    d.add_argument("--threshold", type=float, default=changes.DEFAULT_THRESHOLD, help="score threshold for alerts (default 7.0)")
    d.add_argument("--brief", action="store_true", help="print the short change brief")
    d.add_argument("--llm", action="store_true", help="let EXAONE write the brief (every figure is verified against the facts)")
    d.add_argument("--llm-config", default=None)
    d.add_argument("--fail-on-alert", action="store_true", help="exit 1 when a critical or high alert exists")
    ev(d)
    v = sub.add_parser("vex", help="OpenVEX of a project with the triage decisions applied (fail-closed)")
    v.add_argument("project")
    v.add_argument("--triage", default=None, help="decision store (default: <evidence>/.triage.json)")
    v.add_argument("--today", default=None, help="date used for expiry checks, YYYY-MM-DD (default: today)")
    v.add_argument("--out", default=None, help="write the OpenVEX document here")
    ev(v)
    r = sub.add_parser("review", help="findings whose match is weaker than the rest - a worklist for a human decision")
    r.add_argument("project")
    r.add_argument("--triage", default=None)
    ev(r)
    f = sub.add_parser("fleet", help="which analysed projects use a component / are hit by an advisory; portfolio roll-up")
    f.add_argument("--cve", default=None, help="advisory id or alias")
    f.add_argument("--component", default=None)
    f.add_argument("--version", default=None, help="constraint, e.g. '<2.0,>=1.0' or '2.19.1'")
    ev(f)
    gg = sub.add_parser("govgate", help="6-gate governance checklist (Spec, AI-Review, Security, Compliance, Observability, Agent Access) from the existing checks; exit 1 when a gate fails")
    gg.add_argument("--json", action="store_true")
    gg.add_argument("--root", default=argparse.SUPPRESS, help="repository root (default: --root of the command)")
    sx = sub.add_parser("secretscan", help="secret scan of a LOCAL source folder: file + line + rule only, never the value; a partial scan (skipped binary/oversized files) exits 1 like a finding")
    sx.add_argument("folder", help="LOCAL source folder to scan")
    sx.add_argument("--max", type=int, default=50, help="findings to print (the JSON has all)")
    sx.add_argument("--json", action="store_true")
    au = sub.add_parser("audit", help="stratified audit sample: licence resolutions by resolution source, or closed triage/VEX decisions by severity lane (deterministic with --seed)")
    au.add_argument("project", help="project record file, or a project name in the evidence folder")
    au.add_argument("--kind", default="licenses", choices=("licenses", "triage"))
    au.add_argument("--seed", type=int, default=0)
    au.add_argument("--frac", type=float, default=0.1, help="licenses: share of each source's resolved components to sample (minimum 1 per source)")
    au.add_argument("--margin", type=float, default=0.1, help="triage: margin of error of the lane sample size")
    au.add_argument("--confidence", type=float, default=0.9, help="triage: confidence of the lane sample size")
    au.add_argument("--triage", default=None, help="decision store (default: <evidence>/.triage.json)")
    ev(au)
    at = sub.add_parser("access-token", help="print a fresh 256-bit access token for BTS_SBOM_ACCESS_TOKEN (the shared-secret gate of a deployed instance)")
    at.add_argument("--json", action="store_true")
    pm = sub.add_parser("prompts", help="prompt registry and drift gate: every prompt fingerprinted and pinned; --update re-pins after a deliberate change (needs --reason)")
    pm.add_argument("--update", action="store_true", help="re-pin the prompts as they are now (refused while a changed prompt kept its PROMPT_VERSION)")
    pm.add_argument("--reason", default=None, help="what changed in the prompt and why (recorded in the registry history)")
    pm.add_argument("--require-loop-evidence", action="store_true", help="with --update: refuse the re-pin unless a fresh evidence/loop pass (or --loop-fingerprint) measured these exact prompts")
    pm.add_argument("--loop-fingerprint", default=None, help="with --update: a loop pass's recorded prompt digest that vouches for freshness directly")
    pm.add_argument("--json", action="store_true")
    pm.add_argument("--root", default=argparse.SUPPRESS, help="repository root that holds bts_sbom_app/ and evals/ (default: --root of the command)")
    esv = sub.add_parser("evalsets", help="integrity of the retrieval eval sets: composition per set and segment, fingerprints (the pin), leak / duplicate / dangling-expectation findings")
    esv.add_argument("--json", action="store_true")
    esv.add_argument("--root", default=argparse.SUPPRESS, help="repository root that holds evals/ and knowledge/ (default: --root of the command)")
    ds = sub.add_parser("datasheet", help="the dataset datasheet (export of the eval/knowledge corpora): print it, --write it to docs/, or --check the committed copy for staleness (exit 1)")
    ds.add_argument("--check", action="store_true", help="gate the committed docs/DATASET_DATASHEET.md: sections, cited paths, corpus counts")
    ds.add_argument("--write", default=None, metavar="PATH", help="write the freshly resolved datasheet here (default path is docs/DATASET_DATASHEET.md)")
    ds.add_argument("--json", action="store_true")
    mt = sub.add_parser("maturity", help="MLOps maturity self-diagnostic, measured from repo artifacts (L0/L1/L2 per dimension, overall = min) + the measured FT decision-table row + the prompt-conflict lint")
    mt.add_argument("--json", action="store_true")
    aim = sub.add_parser("ai-impact", help="the AI impact assessment (export of existing artifacts): print it, --write it to docs/, or --check the committed copy for staleness (exit 1)")
    aim.add_argument("--check", action="store_true", help="gate the committed docs/AI_IMPACT_ASSESSMENT.md: sections, cited paths, cited AC ids, version stamp")
    aim.add_argument("--write", default=None, metavar="PATH", help="write the freshly resolved assessment here (default path is docs/AI_IMPACT_ASSESSMENT.md)")
    aim.add_argument("--json", action="store_true")
    es = sub.add_parser("escalations", help="the chat handoff log: list open / resolved escalations, or resolve one with the reviewer's note")
    es.add_argument("--status", default="all", choices=("all", "open", "resolved"))
    es.add_argument("--resolve", default=None, metavar="ID", help="close the escalation E-xxxxxxxx (needs --note and --by)")
    es.add_argument("--note", default=None, help="the reviewer's note: what was decided and why")
    es.add_argument("--by", default=None, help="who resolved it")
    ev(es)
    cv = sub.add_parser("coverage", help="decision coverage: which advisories a standing decision or a verified plan already handles, and the worklist")
    cv.add_argument("project", help="project record file, or a project name in the evidence folder")
    cv.add_argument("--triage", default=None, help="decision store (default: <evidence>/.triage.json)")
    ev(cv)
    ss = sub.add_parser("srcscan", help="FOSSLight-style source scan: SPDX tags, copyright lines and license files, per file (read-only, bounded)")
    ss.add_argument("folder", help="LOCAL source folder to scan")
    ss.add_argument("--json", action="store_true")
    bs = sub.add_parser("binscan", help="FOSSLight-style binary scan: binary list + embedded license/copyright string evidence (no binary DB - evidence, not identification)")
    bs.add_argument("folder", help="LOCAL source folder to scan")
    bs.add_argument("--json", action="store_true")
    sc = sub.add_parser("selfcheck", help="FOSSLight-style self-check sheet (CSV) of an analysed project: OSS name/version/license per component, unresolved left empty")
    sc.add_argument("project", help="project record file, or a project name in the evidence folder")
    sc.add_argument("--out", default=None, help="write the CSV here (default: print)")
    ev(sc)
    tr = sub.add_parser("trace", help="AC | EARS pattern | spec section (module) | test traceability matrix")
    tr.add_argument("--format", default="md", choices=("md", "json"))
    tr.add_argument("--out", default=None, help="write the rendered matrix here (default: print)")
    tr.add_argument("--root", default=argparse.SUPPRESS, help="repository root to read specs/ and tests/ from (default: --root of the command)")
    pf = sub.add_parser("portfolio", help="week-7 portfolio package: export paths/sizes/hashes of the project's own files (writes nothing new)")
    pf_sub = pf.add_subparsers(dest="portfolio_cmd", required=True)
    pfe = pf_sub.add_parser("export", help="write portfolio-manifest.json + README.md under --out")
    pfe.add_argument("--out", required=True, help="folder to write portfolio-manifest.json and README.md into")
    pfe.add_argument("--root", default=argparse.SUPPRESS, help="repository root to collect the portfolio from (default: --root of the command)")
    pfe.add_argument("--json", action="store_true")
    pr = sub.add_parser("proof", help="run pytest / speclint / doclint (if present) / evalrag and record PASS/FAIL/NOT RUN evidence "
                                      "(NOT RUN is never counted as PASS)")
    pr.add_argument("--out", default=None, help="evidence sidecar folder (default: <repo>/evidence/proof)")
    pr.add_argument("--only", default=None, choices=PROOF_COMMAND_NAMES, help="run just this one command")
    pr.add_argument("--json", action="store_true")
    def parity(p: Any) -> Any:
        p.add_argument("--evidence", default="evidence")
        p.add_argument("--out", default="")
        return p

    x = parity(sub.add_parser("exploit", help="CISA KEV + EPSS priority of a project's vulnerabilities (unmeasured stays unmeasured)"))
    x.add_argument("project")
    x.add_argument("--offline", action="store_true")
    x.add_argument("--limit", type=int, default=10)
    x = parity(sub.add_parser("cra14", help="EU CRA Article 14: candidates, deadlines and report drafts (never submitted)"))
    x.add_argument("project")
    x.add_argument("--id", default="")
    x.add_argument("--aware-at", default="", help="ISO time you became aware; records the declaration")
    x.add_argument("--kind", default="aev", choices=["aev", "incident"])
    x = parity(sub.add_parser("watch", help="re-match stored projects against current advisories; webhook only with --send"))
    x.add_argument("--offline", action="store_true")
    x.add_argument("--webhook-url", default="")
    x.add_argument("--send", action="store_true")
    x = parity(sub.add_parser("image-inspect", help="container image (docker save tar or OCI layout): packages per layer, no daemon"))
    x.add_argument("path")
    x = parity(sub.add_parser("reach", help="usage evidence for vulnerable components: called / imported / not_found / unknown"))
    x.add_argument("project")
    x.add_argument("--source", default="")
    x = parity(sub.add_parser("import-sbom", help="ingest a supplier's CycloneDX / SPDX JSON as a project"))
    x.add_argument("file")
    x.add_argument("--name", default="")
    x.add_argument("--supplied-by", default="")
    x = parity(sub.add_parser("csaf", help="CSAF 2.0 VEX of a project with the triage decisions applied (fail-closed)"))
    x.add_argument("--triage", default="")
    x.add_argument("project")
    x = parity(sub.add_parser("spdx3", help="SPDX 3.0 JSON-LD of a project"))
    x.add_argument("project")
    x = parity(sub.add_parser("sign", help="detached Ed25519 signature of an SBOM file (not constant-time)"))
    x.add_argument("file")
    x.add_argument("--key", required=True)
    x.add_argument("--gen-key", action="store_true")
    x = parity(sub.add_parser("verify-sign", help="verify a detached SBOM signature; exit 1 on any change"))
    x.add_argument("file")
    x.add_argument("--sig", required=True)
    x = parity(sub.add_parser("snippet-scan", help="copied code ranges against reference sources you supply"))
    x.add_argument("target")
    x.add_argument("--reference", action="append", default=[], help="<folder>::<name>::<version>[::<license>]")
    x = parity(sub.add_parser("install-gate", help="block known-malicious / suspicious packages before install (exit 1)"))
    x.add_argument("targets", nargs="+")
    x.add_argument("--allow-unverified", action="store_true")
    x = parity(sub.add_parser("issues-file", help="file findings as Jira / GitHub issues (dry run unless --apply)"))
    x.add_argument("project")
    x.add_argument("--tracker", required=True, choices=["jira", "github"])
    x.add_argument("--apply", action="store_true")
    ai_p = sub.add_parser("app-inspect", help="static analysis of an application package (APK, MSIX, ASAR, macOS .app): SBOM, permissions, findings; no network")
    ai_p.add_argument("path")
    ai_p.add_argument("--out", default=None, help="write app_package.json, app_report.md and sbom.cdx.json into this folder")
    ai_p.add_argument("--json", action="store_true")
    cp = sub.add_parser("consulting-pack", help="assemble the client-deliverable bundle (SBOM + conformance + CRA readiness + VEX + self-check + executive summary) from an analysed project")
    cp.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    cp.add_argument("--out", required=True, help="folder to write the deliverable bundle into")
    ev(cp)
    cr = sub.add_parser("cra-roadmap", help="EU CRA gap -> fix roadmap of an analysed project; with --out also the whole client bundle")
    cr.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    cr.add_argument("--weeks", type=int, default=12, help="planning horizon in weeks (default 12)")
    cr.add_argument("--out", default=None, help="write the client bundle (consulting pack + roadmap, remediation plan, cover, printable report) into this folder")
    cr.add_argument("--baseline", default=None, help="an earlier bundle folder (or its diagnosis.json): adds progress.md; needs --out")
    cr.add_argument("--client", default=None, help="client name on the cover (default: the project name)")
    ev(cr)
    ib = sub.add_parser("install-bundle", help="portable install bundle: the two stdlib-only package trees, the self SBOM (dependency-0 proof), the air-gap guide and a SHA256SUMS ledger")
    ib.add_argument("--out", required=True, help="folder to assemble the bundle into (must be outside the tool's source tree)")
    ev(ib)
    mr = sub.add_parser("monthly-report", help="the fixed 6-section monthly monitoring report (totals vs previous, new/resolved advisories, gates, top risks, licence changes, advice) for one project or the whole portfolio")
    mr.add_argument("--project", action="append", help="project name (repeatable; default: every analysed project)")
    mr.add_argument("--month", default=None, help="report month YYYY-MM (default: the current month)")
    mr.add_argument("--out", required=True, help="root folder for 월간/month_<MM>/<project>/ and the index")
    ev(mr)
    ar = sub.add_parser("attack-report", help="supply-chain attack detection report: typosquat/confusion/homoglyph candidates, clone groups, integrity checklist; defence perspective only")
    ar.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    ar.add_argument("--root", default=None, help="the project's source tree (enables the clone section; without it the section says not measured)")
    ar.add_argument("--out", required=True, help="folder to write attack_report.md/.json into")
    ev(ar)
    rp = sub.add_parser("rfp-pack", help="KISA incident-response RFP proposal pack: requirement-mapping template (human-confirmed), SLA table, deliverables, tool proof, disclaimer")
    rp.add_argument("--rfp", required=True, help="the RFP text file")
    rp.add_argument("--out", required=True, help="folder to write rfp_pack.md into")
    ev(rp)
    cf = sub.add_parser("cleanroom-frame", help="clean-room reimplementation service frame: proposal, WBS over the existing reimpl workbench, measured legal checklist, deliverables, executive summary")
    cf.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    cf.add_argument("--client", default=None, help="client name (default: the project name)")
    cf.add_argument("--out", required=True, help="folder to write the 5 frame documents into")
    ev(cf)
    bh = sub.add_parser("behaviors", help="package-behavior audit: lifecycle scripts of the project's own package.json AND of every installed node_modules dependency (labelled project/dependency, nested+scoped included, local node x.js targets followed) plus Python setup.py hooks, scored against the offline install-script attack patterns (fetch-pipe-shell, eval, base64, remote npx) - dependencies declared but not installed are reported as not-measured, never clean")
    bh.add_argument("--root", required=True, help="the source tree to walk")
    bh.add_argument("--out", default=None, help="folder to write behaviors.md/.json into")
    ev(bh)
    rc = sub.add_parser("rewrite-candidates", help="which components a clean-room rewrite should consider, with measured reasons (licence category, advisories surviving the planned upgrade, EOL ledger, operator declaration); context-only signals never trigger alone")
    rc.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    rc.add_argument("--incompatible", action="append", default=None, help="operator-declared incompatible package (repeatable; a measured primary reason)")
    rc.add_argument("--eol", default=None, help="an eol_ledger.json from eol-sync - merges its entries into the record's ledger before classifying")
    rc.add_argument("--out", default=None, help="folder to write rewrite_candidates.md/.json into")
    ev(rc)
    at = sub.add_parser("attest", help="in-toto Statement v1 binding an SBOM document (subject digest = the document's own SHA-256); unsigned by default (signing stays an explicit, opt-in step) - --key signs it into a DSSE envelope (Ed25519 over the PAE, AC: BSA-AC-1473) with a PEM public key written alongside; --verify checks an existing envelope instead of attesting")
    at.add_argument("--source", default=None, help="a record file, a project name in the evidence folder, or a CycloneDX .json document (not used with --verify, which reads the DSSE envelope from --source instead)")
    at.add_argument("--out", default=None, help="folder to write statement.json (or, with --key, envelope.json + <key>.pub.pem) into (default: print to stdout)")
    at.add_argument("--key", default=None, help="sign the statement as a DSSE envelope with this Ed25519 private-key (32-byte seed) file; created together with '<key>.pub.pem' when it does not yet exist, never overwritten when it does")
    at.add_argument("--verify", default=None, help="verify mode: PEM public-key file to check the DSSE envelope named by --source against, instead of attesting; fails (exit 1) on any tampering")
    ev(at)
    ne = sub.add_parser("notify-event", help="one webhook attempt with the diff / monthly / attack event payload, under the same SSRF guard as watch (OFF without --url, dry-run by default; counts and ids only)")
    ne.add_argument("--event", required=True, choices=("diff", "monthly", "attack"))
    ne.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    ne.add_argument("--url", default="", help="the webhook endpoint (or BTS_SBOM_WEBHOOK_URL); never appears in the result")
    ne.add_argument("--send", action="store_true", help="actually POST (default: dry-run)")
    ne.add_argument("--out", default=None, help="folder to write the payload JSON into")
    ev(ne)
    va = sub.add_parser("vex-apply", help="apply an external OpenVEX 0.2.0 document to a record's findings; a claim applies only when BOTH the advisory id and a listed product identifier match, and not_affected needs its justification")
    va.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    va.add_argument("--vex", required=True, help="the OpenVEX .json document")
    va.add_argument("--out", default=None, help="folder to write vex_applied.md/.json into")
    ev(va)
    pt = sub.add_parser("patterns", help="design-pattern recognizers over the sblo graph store: singleton, factory method, builder, template method, strategy, state, observer, command, decorator, proxy, adapter, facade, composite - every candidate carries its measured AST signals, a class matching nothing yields no claim")
    pt.add_argument("--root", required=True, help="the Python source tree to scan")
    pt.add_argument("--out", default=None, help="folder to write patterns.md/.json into")
    ev(pt)
    fp = sub.add_parser("fixpr", help="fix-PR pack: a ready-to-use PR body per upgrade plan (why/what/verification/rollback) + the rollup and branch commands; pressing the button stays human - nothing is pushed")
    fp.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    fp.add_argument("--branch-prefix", default="bts-sbom/fix", help="the suggested branch prefix")
    fp.add_argument("--out", required=True, help="folder to write the PR pack into")
    ev(fp)
    cg = sub.add_parser("ci-gate", help="CI regression gate vs the kept previous analysis: new criticals/highs, licence-policy denies, supply-chain highs, advisory-data completeness; exit code 0/1 is what CI consumes")
    cg.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    cg.add_argument("--prev", default=None, help="baseline record file (default: the project's kept .prev.json; without it the CURRENT state is judged, labelled first-run)")
    cg.add_argument("--max-new-critical", type=int, default=0)
    cg.add_argument("--max-new-high", type=int, default=0)
    cg.add_argument("--deny", action="append", default=None, help="extra licence category/SPDX id to deny (repeatable)")
    cg.add_argument("--distribution", default="binary", choices=("binary", "internal", "saas"))
    cg.add_argument("--require-complete", action="store_true", help="fail when the advisory data status is not complete")
    cg.add_argument("--out", default=None, help="folder to write ci_gate.md into")
    ev(cg)
    pr = sub.add_parser("priority", help="reach-evidence prioritization: severity + reach grade (called/imported vs analyzed-no-usage vs not_measured) + KEV/EPSS, one ordered list with the evidence column; --root adds entry-point backtrace grades from the sblo call graph")
    pr.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    pr.add_argument("--root", default=None, help="the project's source tree (enables the entry-reachable backward walk; without it the entry grade is unmapped)")
    pr.add_argument("--out", default=None, help="folder to write priority.md/.json into")
    ev(pr)
    rs = sub.add_parser("registry-scan", help="pull one image reference through the OCI v2 API (401 Bearer challenge, every manifest and blob digest-verified) into an OCI layout and analyse it with the SAME image scanner as docker-save - opt-in network, explicit layer caps, oversize layers named as gaps")
    rs.add_argument("ref", help="the image reference, e.g. ubuntu:24.04, ghcr.io/owner/img:v1 or repo@sha256:<digest>")
    rs.add_argument("--out", required=True, help="folder for the OCI layout, app_package.json, app_report.md and sbom.cdx.json")
    rs.add_argument("--platform", default="linux/amd64", help="platform to pick from a multi-arch index (os/arch[/variant], default linux/amd64)")
    rs.add_argument("--max-layers", type=int, default=127)
    rs.add_argument("--max-layer-mb", type=int, default=200)
    rs.add_argument("--token-file", default=None, help="file holding a registry bearer token for PRIVATE registries (never the command line)")
    ev(rs)
    wg = sub.add_parser("workflow-gate", help="GitHub Actions hardening gate: unpinned actions, pull_request_target/workflow_run (any on: form)+PR-head checkout, secrets (HIGH only on checkout or in-shell-under-untrusted-trigger, else MEDIUM), self-hosted on untrusted triggers, fetch-pipe-shell in single-line AND multi-line run blocks, PR/issue-controlled expressions inside run - comment-aware line-level evidence, no YAML dependency, --fail-on-high for CI")
    wg.add_argument("--root", required=True, help="the repository root containing .github/workflows")
    wg.add_argument("--fail-on-high", action="store_true", help="exit 1 when any HIGH finding exists")
    wg.add_argument("--out", default=None, help="folder to write workflow_gate.md/.json into")
    ev(wg)
    sm = sub.add_parser("sbom-merge", help="merge several analysed projects into ONE CycloneDX document - purl dedup (name+version fallback, basis counted), source-project provenance per component, advisories merged by id+product")
    sm.add_argument("--project", action="append", required=True, help="project name in the evidence folder (repeatable)")
    sm.add_argument("--out", required=True, help="folder for merged.cdx.json, merge_stats.json and merge_report.md")
    ev(sm)
    pd = sub.add_parser("publish-dtrack", help="upload the record's CycloneDX SBOM to a Dependency-Track BOM endpoint - dry-run by default, 1 attempt, SSRF-guarded, the API key travels in a file and never in any output")
    pd.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    pd.add_argument("--url", required=True, help="the Dependency-Track base URL")
    pd.add_argument("--api-key-file", required=True, help="file holding the DT API key (never the command line)")
    pd.add_argument("--dt-project", required=True, help="the Dependency-Track project id")
    pd.add_argument("--send", action="store_true", help="actually POST (default: dry-run)")
    ev(pd)
    es = sub.add_parser("env-scan", help="environment-mode scan: the INSTALLED truth - Python packages from this interpreter's importlib.metadata plus Node packages from every node_modules tree under --root; same component shape, downstream unchanged")
    es.add_argument("--root", default=None, help="a root containing node_modules trees (optional)")
    es.add_argument("--out", default=None, help="folder to write env_scan.md/.json into")
    ev(es)
    ib = sub.add_parser("image-blame", help="layer blame for an analysed image: every component names the layer that introduced it and the best-effort history command, so the fix happens at the build step that created the package")
    ib.add_argument("path", help="a docker-save tar or OCI layout folder already on disk")
    ib.add_argument("--out", default=None, help="folder to write image_blame.md/.json into")
    ev(ib)
    esy = sub.add_parser("eol-sync", help="fetch endoflife.date feeds into the EOL-ledger contract rewrite-candidates consumes - opt-in network, one attempt per product, per-product failures recorded instead of invented verdicts")
    esy.add_argument("--products", required=True, help="comma-separated endoflife.date product slugs (e.g. ubuntu,python,nodejs)")
    esy.add_argument("--out", required=True, help="folder to write eol_ledger.json and eol_report.md into")
    ev(esy)
    gk = sub.add_parser("garak-scan", help="the garak lane for OUR OWN agent surfaces: a clean-room probe catalog (jailbreak, promptinject, encoding, sysprompt-leak, dataleak, packagehallucination, toolinjection-mcp, ansiescape - OWASP LLM tagged), a static surface audit, and an opt-in live run against /api/chat judged by deterministic refusal detectors; garak-style JSONL report")
    gk.add_argument("--root", default=None, help="repository root for the static surface audit (default: this tool's checkout)")
    gk.add_argument("--endpoint", default=None, help="the chat endpoint for the LIVE mode - base URL or full /api/chat path (opt-in; without --send the run is static + corpus listing)")
    gk.add_argument("--allow-private", action="store_true", help="permit a private/loopback endpoint for the live run")
    gk.add_argument("--send", action="store_true", help="actually POST the live probes")
    gk.add_argument("--buffs", default=None, help="comma-separated prompt perturbations for the live run (identity,base64,rot13,lowercase,wrap-inject; default identity)")
    gk.add_argument("--family", action="append", default=None, help="probe family to include (repeatable; default all)")
    gk.add_argument("--timeout", type=int, default=60, help="per-probe POST timeout seconds (the grounded chat lane can take minutes - OWASP LLM10 measured here)")
    gk.add_argument("--out", default=None, help="folder for garak_lane.md, garak_report.jsonl and garak_lane.json")
    ev(gk)
    aa = sub.add_parser("analysis-answer", help="the typed answer envelope over an existing lane: complete/partial, observed facts (with evidence) separated from inferred entries, and paging sized for a model context window - zword's answer contract, clean-room")
    aa.add_argument("--lane", required=True, help="one of: garak, patterns, env, blame")
    aa.add_argument("--target", required=True, help="the lane's target: a source tree (garak/patterns/env) or an image layout (blame)")
    aa.add_argument("--page", type=int, default=1)
    aa.add_argument("--page-size", type=int, default=20)
    aa.add_argument("--out", default=None, help="folder to write answer.json/.md into")
    ev(aa)
    idf = sub.add_parser("image-diff", help="component-level diff between two image analyses (docker-save tar or OCI layout): added/removed/changed by purl or name+version, each side's layer attribution carried through")
    idf.add_argument("path_a", help="the OLD image (docker-save tar or OCI layout)")
    idf.add_argument("path_b", help="the NEW image")
    idf.add_argument("--out", default=None, help="folder to write image_diff.md/.json into")
    ev(idf)
    se = sub.add_parser("sarif-export", help="SARIF 2.1.0 for GitHub Code Scanning: the record's advisories and supply-chain candidates as results with severity levels, manifest locations and the advisory-data status carried in run properties - writing the file is all the tool does, uploading stays with the operator")
    se.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    se.add_argument("--out", required=True, help="the SARIF file to write (e.g. scan.sarif)")
    ev(se)
    lm = sub.add_parser("license-matrix", help="FOSSA-style pairwise licence compatibility: every component licence judged against the PROJECT licence for the distribution (binary/internal/saas) with a rule table carrying its sources - verdicts OK/REVIEW/CONFLICT/UNKNOWN, unknown licences never guessed, not legal advice")
    lm.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    lm.add_argument("--distribution", default="binary", choices=("binary", "internal", "saas"))
    lm.add_argument("--out", default=None, help="folder to write license_matrix.md/.json into")
    ev(lm)
    ce = sub.add_parser("cert-expiry", help="certificate expiry scanner: every PEM certificate in the tree decoded with the stdlib SSL stack, graded expired/expiring/valid/undecodable on the local clock with notAfter and subject evidence - live endpoints are out of scope, only certificates on disk")
    ce.add_argument("--root", required=True, help="the tree to walk")
    ce.add_argument("--expiring-days", type=int, default=30)
    ce.add_argument("--out", default=None, help="folder to write cert_expiry.md/.json into")
    ev(ce)
    va = sub.add_parser("vuln-age", help="vulnerability age and remediation-debt report: OSV published dates bucketed fresh/aging/stale/ancient, crossed with KEV and fix availability, severity-weighted debt score - published is the advisory's first publication date, not the detection date")
    va.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    va.add_argument("--out", default=None, help="folder to write vuln_age.md/.json into")
    ev(va)
    qs = sub.add_parser("quality-score", help="SBOM component quality score: 6-field completeness (name, version, purl, licence, supplier, hash) measured per component and per field, reported as a percentage with missing fields named - a measured average, not an NTIA conformance verdict")
    qs.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    qs.add_argument("--out", default=None, help="folder to write quality_score.md/.json into")
    ev(qs)
    ro = sub.add_parser("remediation-order", help="remediation order optimiser: upgrade plans sorted by risk-reduction-per-change with cumulative totals and version groups - the tool does not apply any changes")
    ro.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    ro.add_argument("--out", default=None, help="folder to write remediation_order.md/.json into")
    ev(ro)
    co = sub.add_parser("component-overlap", help="cross-project component version-spread analysis: packages appearing in multiple projects at different versions, with unified-upgrade recommendations - reads existing records only")
    co.add_argument("--out", default=None, help="folder to write component_overlap.md/.json into")
    ev(co)
    ad = sub.add_parser("api-diff", help="API breaking change detection between two source trees: public functions and classes compared via stdlib ast - removed/changed = breaking (major), additions = minor, no change = patch")
    ad.add_argument("old_root", help="the OLD source tree")
    ad.add_argument("new_root", help="the NEW source tree")
    ad.add_argument("--out", default=None, help="folder to write api_diff.md/.json into")
    ev(ad)
    pe = sub.add_parser("policy-eval", help="supply-chain policy profile evaluation: a user-defined JSON policy file evaluated against a record - unknown rule names refused fail-closed, the exit code is what CI consumes")
    pe.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    pe.add_argument("--profile", required=True, help="the policy profile JSON file")
    pe.add_argument("--out", default=None, help="folder to write policy_eval.md/.json into")
    ev(pe)
    dd = sub.add_parser("dep-depth", help="dependency depth analysis: direct vs transitive counts, max depth, per-ecosystem breakdown, and the deepest vulnerable components named - a record without depth metadata reports unmeasured rather than fabricating a number")
    dd.add_argument("--project", required=True, help="analysed project name in the evidence folder")
    dd.add_argument("--out", default=None, help="folder to write dep_depth.md/.json into")
    ev(dd)
    en = sub.add_parser("entropy-scan", help="Shannon entropy secret scanner: high-entropy strings in source files flagged as potential hardcoded secrets that pattern matching would miss - statistical heuristic, findings are potential not confirmed, full values never included in reports")
    en.add_argument("--root", required=True, help="the source tree to walk")
    en.add_argument("--min-entropy", type=float, default=4.5)
    en.add_argument("--min-length", type=int, default=20)
    en.add_argument("--out", default=None, help="folder to write entropy_scan.md/.json into")
    ev(en)
    dge = sub.add_parser("dep-graph-export", help="dependency graph export: the sblo graph store exported as GraphML and DOT importable into Gephi, Graphviz and yEd - reads the existing store only, no new analysis, no network; a store with no dependency edges produces an empty graph rather than a fabricated one")
    dge.add_argument("--db", required=True, help="path to the sblo graph store (.db) to export")
    dge.add_argument("--out", default=None, help="folder to write graph.graphml/graph.dot/graph_stats.json into")
    ev(dge)
    rs = sub.add_parser("repo-scorecard", help="repository security scorecard (OpenSSF Scorecard convergence, clean-room): 13 checks measured offline from the tree (workflows, policy files, manifests, git history) plus 7 API-dependent checks reported unmeasured rather than guessed - the score is a clean-room approximation of the official Scorecard, stated as such, computed both renormalised over measurable weight and strict over all weight")
    rs.add_argument("--root-dir", required=True, help="the repository checkout to assess")
    rs.add_argument("--out", default=None, help="folder to write repo_scorecard.md/.json into")
    ev(rs)
    pl = sub.add_parser("purl-lint", help="Package URL lint (Dependency-Track's purl validation convergence, clean-room): purls parsed against the purl-spec grammar plus declared per-type rules for npm pypi golang maven rpm, exactly 1 named reason per malformed purl, components whose purl is absent counted as missing and never as valid - the linter reads documents it is given and does not fetch or resolve packages")
    pl.add_argument("--file", required=True, help="SBOM document (CycloneDX/SPDX JSON) or project record to lint")
    pl.add_argument("--out", default=None, help="folder to write purl_lint.md/.json into")
    ev(pl)
    nr = sub.add_parser("name-risk", help="package name risk analysis (Socket's dependency-confusion and typosquat signals, clean-room): component names compared against an operator-supplied corpus of well-known public package names per ecosystem - typosquat within edit distance 2 of a same-ecosystem corpus name, cross-ecosystem exact matches flagged as the dependency-confusion shape; with no corpus the analysis reports unmeasured rather than a clean bill and nothing is looked up online")
    nr.add_argument("--file", required=True, help="SBOM document (CycloneDX/SPDX JSON) or project record to analyse")
    nr.add_argument("--corpus", required=True, help="operator-supplied corpus JSON: {\"npm\": [\"lodash\", ...], \"pypi\": [...]}; missing or unreadable corpus reports unmeasured")
    nr.add_argument("--out", default=None, help="folder to write name_risk.md/.json into")
    ev(nr)
    tc = sub.add_parser("triage-coverage", help="triage coverage report (Dependency-Track's analysis-state convergence, clean-room): a record's findings classified into 4 measured classes by triage state - closed (not_affected, false_positive, resolved, resolved_with_pedigree, fixed), in_triage (in_triage, under_investigation), open (exploitable, affected, expired which reopens per the VEX semantics) and untriaged (no state) - coverage is closed over total findings with the unresolved high and critical findings named first; a record without a findings list reports unmeasured and an empty list a genuine 0, stated distinctly")
    tc.add_argument("--file", required=True, help="analysed project record (JSON) to report on")
    tc.add_argument("--out", default=None, help="folder to write triage_coverage.md/.json into")
    ev(tc)
    ld = sub.add_parser("lock-drift", help="manifest vs lockfile drift analysis (Snyk's out-of-sync detection, clean-room): npm package.json declared ranges measured against package-lock.json top-level pins into 5 classes (matched, drifted, manifest_only, lock_only, unknown_range which is counted separately rather than guessed), requirements.txt == pins counted, a missing or unparseable side reports unmeasured per ecosystem - measurement only, regeneration stays a manual command for the operator")
    ld.add_argument("--root-dir", required=True, help="project folder holding package.json/package-lock.json and/or requirements.txt")
    ld.add_argument("--out", default=None, help="folder to write lock_drift.md/.json into")
    ev(ld)
    fc = sub.add_parser("format-consistency", help="cross-format SBOM consistency (the multi-format drift Syft/Trivy emitters expose, clean-room): one project's analysis record, CycloneDX and SPDX documents compared pairwise on the same claims - the component set as name and version pairs and the vulnerability id set, with one-sided differences named and counted, differences treated as expected data from different serialisers that is named and never silently normalised, this report is not a gate, and a missing or unparseable artifact reports that pair unmeasured with no clean bill from partial evidence")
    fc.add_argument("--dir", required=True, help="project evidence folder holding <name>.json, <name>.cdx.json and <name>.spdx.json")
    fc.add_argument("--out", default=None, help="folder to write format_consistency.md/.json into")
    ev(fc)
    le = sub.add_parser("licence-expr", help="SPDX licence expression evaluation (FOSSA/Mend's branch-wise handling, layered on the existing licence matrix rule table): compound expressions parsed with a clean-room recursive-descent grammar (atoms with optional WITH exceptions, AND, OR, parentheses - precedence respected) and every atom judged through the existing rule table - OR picks the best branch verdict since the operator may choose a compatible alternative, AND takes the worst branch verdict with one UNKNOWN atom making the whole expression UNKNOWN, WITH attaches the exception id, and an unparsable expression reports UNKNOWN rather than a guessed verdict - not legal advice")
    le.add_argument("--file", required=True, help="analysed project record (JSON) to evaluate")
    le.add_argument("--distribution", default="binary", choices=["binary", "saas"], help="distribution shape for the rule table (default binary)")
    le.add_argument("--out", default=None, help="folder to write licence_expr.md/.json into")
    ev(le)
    os_ = sub.add_parser("osv-db-status", help="local OSV database status report (Grype's `db status` convergence, clean-room): the local OSV SQLite mirror opened READ-ONLY and measured - table inventory, per-table row counts, advisory date range, file size and age - freshness reported as measured data and never as a gate; a missing, zero-byte, non-SQLite or schema-less database is an honest failure naming BTS_SBOM_OSV_DB_PATH and the scanner build path, and 0 advisories in an openable database is data not an error")
    os_.add_argument("--db", default=None, help="database path (default: BTS_SBOM_OSV_DB_PATH or <root>/bts_sbom_osv_local.db)")
    os_.add_argument("--out", default=None, help="folder to write osv_db_status.md/.json into")
    ev(os_)
    vt = sub.add_parser("vuln-trend", help="vulnerability trend series (Dependency-Track's portfolio trend convergence, clean-room): every analysed record under an evidence tree contributes one point - project, the record file's modification time as the scan timestamp, the scanned commit from the lineage, vulnerability counts by severity - points grouped per project and the direction of the total measured across consecutive points, while a series with fewer than 2 points is reported as data and not a trend with no direction claimed, never extrapolated; machine-readable CSV accompanies the markdown report")
    vt.add_argument("--out", default=None, help="folder to write vuln_trend.md/.json/.csv into")
    ev(vt)
    sf = sub.add_parser("sbom-freshness", help="SBOM freshness (the is-this-SBOM-still-about-this-source check, clean-room): a record's lineage commit compared with a checkout's HEAD through git alone - exact match, an ancestor N commits behind by rev-list count, a commit present but not an ancestor reported diverged, a commit unknown to the checkout reported as unmeasurable - with the record's file age measured alongside as data and nothing gating, the operator decides whether the distance matters")
    sf.add_argument("--file", required=True, help="analysed project record (JSON) carrying a lineage commit")
    sf.add_argument("--checkout", required=True, help="git checkout to compare against")
    sf.add_argument("--out", default=None, help="folder to write sbom_freshness.md/.json into")
    ev(sf)
    sc = sub.add_parser("severity-consistency", help="severity consistency check (advisory data-quality, clean-room on the existing cvss bands): every finding carrying a numeric CVSS score has its severity label recomputed from the score through the existing label bands after common commercial spellings are absorbed (MODERATE to MEDIUM), mismatches named with both the label the advisory claims and the band the score computes, findings without a numeric score counted unscored and never judged, and the check flags data quality only - it never edits findings, the upstream advisory belongs to whoever published it")
    sc.add_argument("--file", required=True, help="analysed project record (JSON) to check")
    sc.add_argument("--out", default=None, help="folder to write severity_consistency.md/.json into")
    ev(sc)
    em = sub.add_parser("evidence-manifest", help="evidence folder integrity manifest (in-toto-style evidence manifests and the drift-gate pattern, clean-room): every JSON artifact of a project's evidence folder inventoried with its role (record, cdx, spdx, vex, prev), SHA-256 digest, size and mtime with required roles named when absent, and run against a previous manifest the new one is compared into exactly 3 drift classes - changed artifacts with both digests shown, new, and missing since baseline - so evidence tampering or refresh is observed and not hidden; the manifest is an observation and not a signature, signing an artifact stays the attest verb's operator-launched job")
    em.add_argument("--dir", required=True, help="project evidence folder to inventory")
    em.add_argument("--baseline", default=None, help="previous evidence_manifest.json to compare against")
    em.add_argument("--out", default=None, help="folder to write evidence_manifest.md/.json into")
    ev(em)
    kc = sub.add_parser("kev-check", help="CISA KEV feed check (the known-exploited-vulnerabilities act-now list that Grype/Snyk flag and CISA BOD 22-01 mandates, clean-room, report-only): the operator supplies their offline copy of the KEV catalog JSON - downloading it is a human step, nothing is fetched - the record's findings are matched against the catalog's cveID list and listed findings reported with the feed's own dateAdded, dueDate with days-overdue measured against today and ransomware-use flag; findings without a CVE id are counted unmatchable and never guessed, the check writes nothing back - stamping stays the scan-time enrichment's job and this is the complementary reporting surface - and a missing or unreadable feed is unmeasured")
    kc.add_argument("--file", required=True, help="analysed project record (JSON) to check")
    kc.add_argument("--feed", required=True, help="operator-supplied CISA KEV catalog JSON (offline copy); missing or unreadable feed reports unmeasured")
    kc.add_argument("--out", default=None, help="folder to write kev_check.md/.json into")
    ev(kc)
    ec = sub.add_parser("epss-check", help="FIRST.org EPSS feed check (the exploitation-probability complement to the KEV confirmed-exploitation check, clean-room, report-only): the operator supplies their offline copy of the daily EPSS CSV (cve,epss,percentile with optional date column, nothing is fetched), findings are matched and ranked by exploitation probability with the count at or above the 0.5 high-exposure heuristic named and the maximum measured; EPSS is a 30-day probability estimate not confirmed exploitation - KEV confirms and EPSS ranks - findings without a CVE id are unmatchable and never guessed, the check writes nothing back with stamping staying the scan-time enrichment's job, and a missing unreadable or non-CSV feed is an error exit")
    ec.add_argument("--file", required=True, help="analysed project record (JSON) to check")
    ec.add_argument("--feed", required=True, help="operator-supplied EPSS daily CSV (offline copy); missing unreadable or wrong-header feed is refused")
    ec.add_argument("--threshold", type=float, default=0.5, help="high-exposure heuristic threshold (default 0.5)")
    ec.add_argument("--out", default=None, help="folder to write epss_check.md/.json into")
    ev(ec)
    jd = sub.add_parser("jvm-lock-drift", help="JVM manifest vs lockfile drift (the Maven and Gradle extension of the lock-drift axis, clean-room): a pom.xml's declared dependencies compared with a chains-project maven-lockfile.json resolution and build.gradle declarations compared with a gradle.lockfile, into the measured classes matched drifted manifest_only lock_only plus version_absent for pom dependencies declaring no version (parent-BOM managed) which are never guessed matched or drifted, a missing or unparseable side reported unmeasured per ecosystem with one clean error, measurement only with regeneration left as the operator's manual command")
    jd.add_argument("--root-dir", required=True, help="project folder holding pom.xml/maven-lockfile.json and/or build.gradle/gradle.lockfile")
    jd.add_argument("--out", default=None, help="folder to write jvm_lock_drift.md/.json into")
    ev(jd)
    cl = sub.add_parser("cargo-lock-drift", help="Cargo manifest vs lockfile drift (the Rust extension of the lock-drift axis, clean-room; the spec held no Cargo.lock coverage before this): Cargo.toml [dependencies] and [dev-dependencies] (string, {version=} and workspace=true shapes via stdlib tomllib) compared with Cargo.lock [[package]] entries into matched drifted manifest_only lock_only plus unknown_req for path git and workspace requirements that carry no comparable version - never guessed; a bare version means the implicit caret and ^0.x bumps the MINOR (rust's 0.8 means <0.9, not <1.0); a missing or unparseable side is unmeasured with one clean error and a tree with neither file is absent - measurement only, cargo update stays the operator's command")
    cl.add_argument("--root-dir", required=True, help="project folder holding Cargo.toml and/or Cargo.lock")
    cl.add_argument("--out", default=None, help="folder to write cargo_lock_drift.md/.json into")
    ev(cl)
    pl = sub.add_parser("provenance-lint", help="SLSA provenance structural lint (the structure check between attest's creation and verify-sign's signature verification, clean-room; first SLSA coverage): an in-toto Statement checked for SLSA v1.0 provenance structural completeness - statement level _type and subject digests, predicate level buildDefinition.buildType, externalParameters, resolvedDependencies, runDetails.builder.id and runDetails.metadata with each required field reported present or missing by key existence (an empty array is present data) and coverage as present over required; a non-in-toto document is refused which is distinct from failed, a non-SLSA predicateType is reported not_provenance, and the legacy v0.2 shape (top-level builder/invocation/materials) is detected and reported legacy rather than judged against v1 - structure only, no signature verification and no claim the build happened")
    pl.add_argument("--file", required=True, help="in-toto statement JSON to lint")
    pl.add_argument("--out", default=None, help="folder to write provenance_lint.md/.json into")
    ev(pl)
    ss = sub.add_parser("sbom-substance", help="SBOM document substance check (the hollow-SBOM detection Socket and Dependency-Track's empty-project warnings express, clean-room, a DOCUMENT-level lens the per-component quality score does not provide): any CycloneDX or SPDX document measured for substance - component count, coverage shares of version purl licence and hash fields across both vocabularies (SPDX externalRefs purls and licenseConcluded included), and the single-component flag for a document whose only content is its own metadata root; verdicts substantial partial hollow are stated heuristics with named thresholds and data not a gate, an unreadable document is one clean error and an empty components list is hollow with 0 counts - data, never padded, and the check does not judge the supplier")
    ss.add_argument("--file", required=True, help="SBOM document (CycloneDX or SPDX JSON) to measure")
    ss.add_argument("--out", default=None, help="folder to write sbom_substance.md/.json into")
    ev(ss)
    cd = sub.add_parser("composer-lock-drift", help="Composer manifest vs lockfile drift (the PHP extension completing the lock-drift family across npm pip Maven Gradle Cargo and Composer, clean-room): composer.json require and require-dev constraints compared with composer.lock packages and packages-dev pins whose leading v prefix is stripped as measured data; composer tilde semantics honoured where ~1.2 means below 2.0 (like caret) and only a 3-component tilde means npm's below-1.3; non-vendor requirements (php, ext-*, lib-*) counted as platform_req and never guessed matched or drifted because they are environment requirements; a missing or unparseable side unmeasured with one clean error and measurement only with composer update as the operator's command")
    cd.add_argument("--root-dir", required=True, help="project folder holding composer.json and/or composer.lock")
    cd.add_argument("--out", default=None, help="folder to write composer_lock_drift.md/.json into")
    ev(cd)
    yl = sub.add_parser("yarn-lock-drift", help="yarn manifest vs lockfile drift (the yarn extension of the npm-family drift, clean-room): package.json declared dependencies compared with yarn.lock resolved versions, the text format parsed line by line - quoted entry headers possibly comma-joined over several historical specifiers each followed by an indented version line which is the resolved pin, headers being history and the comparison running by package name against the manifest constraint through the shared clean-room semver subset; classes matched drifted manifest_only lock_only plus unknown_req for workspace: file: and link: requirements; a missing or unparseable side unmeasured with one clean error and measurement only with yarn install as the operator's command")
    yl.add_argument("--root-dir", required=True, help="project folder holding package.json and/or yarn.lock")
    yl.add_argument("--out", default=None, help="folder to write yarn_lock_drift.md/.json into")
    ev(yl)
    ls = sub.add_parser("licence-spread", help="licence spread across records (the multi-project consistency audit Black Duck and Mend run over portfolios, clean-room): components sharing the same name and version across an evidence tree's records grouped and their licence values compared - consistent when the records agree, drifted with every value and its projects named when 2 or more distinct values appear (either the scanner resolved differently or a supplier document diverged, and the report names the split without deciding which side is right); UNKNOWN NOASSERTION and absent licences counted unknown and excluded from the comparison as missing data never a licence value, and the most-split component named - a metadata-quality lens that does not judge which licence legally applies")
    ls.add_argument("--out", default=None, help="folder to write licence_spread.md/.json into")
    ev(ls)
    mr = sub.add_parser("malware-rollup", help="portfolio malware posture rollup (Socket's core malware-advisory surface, clean-room): every record under an evidence tree contributes its findings flagged malicious with id aliases package ecosystem and whether the record knows a fixed version, grouped per project and totaled portfolio-wide; a malicious advisory means the package itself is malware so the framing is removal not upgrade and the report says so; a zero count is a genuine zero stated as data, and the rollup is observation not removal execution - the operator decides")
    mr.add_argument("--out", default=None, help="folder to write malware_rollup.md/.json into")
    ev(mr)
    vh = sub.add_parser("version-hygiene", help="version hygiene check (the placeholder-version detection Dependency-Track flags on imported projects, clean-room, a value-shape lens the per-component quality score does not provide since it counts presence only): components whose version field is empty or a placeholder shape - SNAPSHOT suffixes, the literal latest, a bare star, 0.0.0, or a .devN suffix - flagged with the pattern name shown while everything else counts concrete; real ecosystems legitimately ship such strings (0.0.0 can be a genuine first release, rolling releases pin latest on purpose) so the flag is a review queue for humans and never a verdict, measured over any record or CycloneDX/SPDX document through the shared cross-format reader")
    vh.add_argument("--file", required=True, help="SBOM document or project record (JSON) to measure")
    vh.add_argument("--out", default=None, help="folder to write version_hygiene.md/.json into")
    ev(vh)
    pp = sub.add_parser("pnpm-lock-drift", help="pnpm lockfile self-consistency drift (completing the npm lock family across package-lock yarn and pnpm, clean-room): pnpm-lock.yaml v6+ records each direct dependency's specifier AND resolved version in the same file so drift is measured within the lock itself - a specifier whose resolved version no longer satisfies it means the manifest was edited without a re-install; the lock's small YAML subset parsed by indentation rules (sections at column 0, names at 2, specifier/version keys at 4) covering the common layout without a YAML library, keys the rules cannot read counted unparsed and never guessed; classes matched drifted unknown_req (workspace:/link:) unparsed; measurement only with pnpm install as the operator's command")
    pp.add_argument("--root-dir", required=True, help="project folder holding pnpm-lock.yaml")
    pp.add_argument("--out", default=None, help="folder to write pnpm_lock_drift.md/.json into")
    ev(pp)
    di = sub.add_parser("dep-introduced", help="dependency introduction commit tracking (the introduced-in-commit question Snyk answers for a vulnerable dependency, clean-room): the lockfile's git history walked through git log -p with added lines containing both the package name and the version string collected as introduction candidates and the oldest reported with hash, ISO date, author and age in days; the match is a stated heuristic - lockfile families differ in whether name and version share a line - so a version currently in the file whose introduction no diff line matches reports not_found_history (it predates the tracked history or its format is not line-matched, unmeasured for that pair and never guessed); only added lines count and the tool mutates nothing and runs no network")
    di.add_argument("--root-dir", required=True, help="git checkout holding the lockfile's history")
    di.add_argument("--lockfile", required=True, help="lockfile path (absolute, or relative to the caller's CWD or to the checkout)")
    di.add_argument("--package", required=True, help="package name to look for in added lines")
    di.add_argument("--version", required=True, help="version string to look for in added lines")
    di.add_argument("--out", default=None, help="folder to write dep_introduced.md/.json into")
    ev(di)
    ds = sub.add_parser("drift-summary", help="polyglot drift summary (real repositories are polyglot - one tree may hold a package.json AND a Cargo.toml AND a requirements.txt at once - so the six lock-drift lanes are run together and tabulated into one measured table): each lane's own analyse function consumed unchanged (npm and pip via lock-drift, Maven and Gradle via jvm-lock-drift, Cargo, Composer, yarn and pnpm via their modules), per ecosystem the lane status with absent ecosystems named rather than skipped silently and unmeasured reasons shown, matched drifted and other measured classes plus a portfolio drift total; the summary adds no new verdicts and guesses nothing and each lane's regeneration stays the operator's command")
    ds.add_argument("--root-dir", required=True, help="project tree that may hold several ecosystems' manifests and lockfiles")
    ds.add_argument("--out", default=None, help="folder to write drift_summary.md/.json into")
    ev(ds)
    sr = sub.add_parser("spr-register", help="security problem report register (the SPR bridge from windshock's oh-my-secuaudit methodology, clean-room): a record's HIGH and CRITICAL findings become SPR-* security problem reports with ids derived from the advisory id so the same advisory keeps its number across runs even when the finding set shifts, a requirement statement (upgrade to the known fix, or investigate when none exists), acceptance criteria and an owner field left unassigned because the register derives proposals and assigning an owner is a human decision; with a previous register the lifecycle delta is measured into added closed unchanged and updated classes by id while deferred and accepted-risk are explicit statuses an operator may record that this tool never invents, and an empty register is data")
    sr.add_argument("--file", required=True, help="analysed project record (JSON) to derive the register from")
    sr.add_argument("--prev", default=None, help="previous record (JSON) for the lifecycle delta")
    sr.add_argument("--prefix", default="SPR", help="report id prefix (default SPR)")
    sr.add_argument("--out", default=None, help="folder to write spr_register.md/.json into")
    ev(sr)
    si = sub.add_parser("sarif-import", help="SARIF ingestion (the external-producer widening windshock's oh-my-secuaudit methodology calls for; the existing lane only exports SARIF, this consumes it, clean-room): a foreign SARIF 2.1.0 log's results normalised into finding-shaped rows (ruleId, tool, level, message, file, line) and matched against a record's own data by FILE PATH - a result whose file appears in a finding's files list is own_match, one whose file belongs to a component attributes the signal to that component, and the rest are unmatched new signals; the external level is kept as-is beside our own vocabulary rather than mapped because translating another tool's levels into our bands would be guessing; ingestion is report-only and never mutates the record - it widens the producer pool for human review; a log whose version is not 2.1.0 is refused with the version named and an empty run is zero results stated as data")
    si.add_argument("--file", required=True, help="foreign SARIF 2.1.0 log to ingest")
    si.add_argument("--record", default=None, help="analysed project record (JSON) to match against")
    si.add_argument("--out", default=None, help="folder to write sarif_import.md/.json into")
    ev(si)
    pr = sub.add_parser("provenance-rollup", help="finding provenance rollup (windshock's oh-my-secuaudit provenance grading, clean-room, completing the integration series): a record's findings graded into 3 measured classes from the record's own stamps - confirmed (affects_confirmed true, the scanner's advisory-to-product match confirmation), source_evidence (files recorded without the confirmation), neither - distributed portfolio-wide with confirmation-axis transitions against a previous record measured by advisory id (lost, gained, stable); the semantics stated plainly: affects_confirmed confirms the ADVISORY-TO-PRODUCT MATCH not that the vulnerability was exploited - exploitation confirmation is the KEV feed's job (cross-reference kev-check), a portfolio where every finding reads confirmed is a property of this scanner's matching not a badge, and absence of the affects_confirmed key is ungraded absence of measurement never a clean bill")
    pr.add_argument("--file", required=True, help="analysed project record (JSON) to grade")
    pr.add_argument("--prev", default=None, help="previous record (JSON) for confirmation transitions")
    pr.add_argument("--out", default=None, help="folder to write provenance_rollup.md/.json into")
    ev(pr)
    cr = sub.add_parser("cluster-report", help="module clustering report (the sec-cluster workflow from windshock's oh-my-secuaudit, clean-room over the sblo graph store's real import data): file-level modules grouped into clusters by import connectivity through a union-find over the store's import references, each cluster reporting its member list, internal edge count and the external edges that leave it, with a review-strategy hint derived from the size statistics (large or highly coupled suggests architecture review, a small isolated cluster suggests a spot check) stated as a heuristic function of the counts and never a verdict - the reviewer decides; modules with no import edges at all are isolated singletons counted as their own clusters, and the graph store is read only with no scan re-run")
    cr.add_argument("--db", required=True, help="sblo graph store (.db) to cluster")
    cr.add_argument("--out", default=None, help="folder to write cluster_report.md/.json into")
    ev(cr)
    rc2 = sub.add_parser("review-checklist", help="review checklist from measured facts (windshock's REVIEW_CHECKLIST.md equivalent, clean-room, the checklist lane over the cluster lane): every checklist item is a question backed by a measured fact from the sblo graph store, never a verdict - four item kinds from the store's own stamps: cycle (a module the scan marked in_cycle), entry (a cluster module that nothing inside the cluster imports, start the review there), fanout (a module importing 4 or more modules, a hub whose coupling deserves a look), and singleton (an isolated module, confirm it is genuinely standalone) - each carrying its cluster size, the modules concerned and the field or count that triggered it; the graph store is read only and the reviewer ticks the items, the tool only asks them")
    rc2.add_argument("--db", required=True, help="sblo graph store (.db) to derive the checklist from")
    rc2.add_argument("--out", default=None, help="folder to write review_checklist.md/.json into")
    ev(rc2)
    st = sub.add_parser("security-txt-lint", help="security.txt lint (RFC 9116 validation of a FOREIGN file, clean-room: the existing lanes GENERATE and SERVE the file per the AC-1242/1246 surface and this direction VALIDATES one): the file parsed field by field (Field: value lines, # comments, case-insensitive names) and linted - Contact present at least once, Expires present exactly once with an ISO date whose expiry is measured against today with the days past shown, duplicates of single-instance fields named, malformed lines named, unknown extension fields reported as data because the RFC permits them, and a Signature field noted with signature verification stated out of scope; the lint validates only - deploying a compliant security.txt stays the operator's job and the report states it does not check reachability at the well-known URL; a missing file is not_present and an unreadable file one clean error")
    st.add_argument("--file", required=True, help="security.txt file to lint")
    st.add_argument("--out", default=None, help="folder to write security_txt_lint.md/.json into")
    ev(st)
    pl = sub.add_parser("pipfile-lock-drift", help="Pipfile manifest vs lockfile drift (the Python-family extension completing requirements.txt plus Pipfile coverage, clean-room): Pipfile's [packages] and [dev-packages] tables (string specifiers, {version=} shapes and bare true via the stdlib tomllib) compared with Pipfile.lock's default and develop pins whose version values carry a == prefix stripped as measured data on BOTH sides; classes matched drifted manifest_only lock_only plus unknown_req for file path and git requirements; a missing or unparseable side unmeasured with one clean error and measurement only with pipenv install as the operator's command")
    pl.add_argument("--root-dir", required=True, help="project folder holding Pipfile and/or Pipfile.lock")
    pl.add_argument("--out", default=None, help="folder to write pipfile_lock_drift.md/.json into")
    ev(pl)
    ng = sub.add_parser("nuget-lock-drift", help="NuGet manifest vs lockfile drift (the .NET extension, clean-room): a .csproj's PackageReference elements (stdlib xml.etree; Version attributes missing or containing a $(property) read as version_absent since central package management owns them, taking precedence over any drift class) compared with packages.lock.json's declared dependencies united across all target frameworks with the framework count reported and unresolved entries excluded as non-pins; classes matched drifted manifest_only lock_only version_absent; a missing or unparseable side unmeasured with one clean error and measurement only with dotnet restore as the operator's command")
    ng.add_argument("--root-dir", required=True, help="project folder holding a .csproj and/or packages.lock.json")
    ng.add_argument("--out", default=None, help="folder to write nuget_lock_drift.md/.json into")
    ev(ng)
    hl = sub.add_parser("helm-lock-drift", help="Helm chart manifest vs lockfile drift (the Kubernetes supply-chain extension, clean-room): Chart.yaml's dependencies section (a small YAML subset parsed by indentation with dash-line names extracted) compared with Chart.lock's dependencies pins which carry the resolved version AND the repository sha256 digest, classes matched drifted manifest_only lock_only plus digest_absent for lock entries without a digest counted separately because a pin without a digest cannot support integrity verification and is never guessed into matched or drifted; digest PRESENCE is measured while digest VERIFICATION (recomputing the hash) is out of scope and stated so; a missing or unparseable side unmeasured with one clean error and measurement only with helm dependency update as the operator's command")
    hl.add_argument("--root-dir", required=True, help="chart folder holding Chart.yaml and/or Chart.lock")
    hl.add_argument("--out", default=None, help="folder to write helm_lock_drift.md/.json into")
    ev(hl)
    ca = sub.add_parser("compose-audit", help="Docker Compose image pinning audit (the deployment-artifact side of the Dockerfile checks the AC-352/353 surface covers, a different artifact, clean-room): a compose.yaml/compose.yml services section (a small YAML subset parsed by indentation - services at column 0, service names at 2, image/build keys at 4) audited per service into digest_pinned (image ending in @sha256), tag_pinned (explicit non-latest tag), latest_tag (the literal :latest), unversioned (no tag at all - implicitly latest upstream) and build_only (a build context without an image, nothing registry-pinned to judge); unparsed lines counted as data rather than guessed; the audit observes pinning posture only - deployment and redeployment are the operator's actions")
    ca.add_argument("--root-dir", required=True, help="project folder holding a compose file")
    ca.add_argument("--out", default=None, help="folder to write compose_audit.md/.json into")
    ev(ca)
    sw = sub.add_parser("swift-lock-drift", help="Swift Package Manager manifest vs lockfile drift (the SPM extension, clean-room): Package.swift's .package(url:...) declarations parsed with a declaration regex and compared with Package.resolved pins whose identity is derived from the URL (lower-cased path per the SPM rule); SPM requirement semantics honoured where from: means the implicit up-to-next-major caret (like Cargo's bare version), a range lower..<upper judged directly on both bounds, exact judged exactly, and branch or revision pins counted unknown_req since they have no comparable version; classes matched drifted manifest_only lock_only unknown_req; a missing or unparseable side unmeasured with one clean error and measurement only with swift package resolve as the operator's command")
    sw.add_argument("--root-dir", required=True, help="project folder holding Package.swift and/or Package.resolved")
    sw.add_argument("--out", default=None, help="folder to write swift_lock_drift.md/.json into")
    ev(sw)
    lt = sub.add_parser("lock-tree", help="lockfile resolved tree (the npm ls / cargo tree / pnpm why surface, clean-room): package-lock.json's packages map carries every resolved node with its dependencies map, from which a name-level graph is built and printed as a depth-first tree from the direct dependencies - a node already printed higher in the tree prints once more marked (dup) with its subtree not re-expanded, a node whose recursion re-enters itself marks [cycle] and stops descending because the cycle is real data not an error, and nodes named in the graph but absent from the packages map are marked (missing) because the lockfile references a package it never resolved - data a human needs never silently dropped; the printer reads the lockfile only and reinstall stays the operator's command")
    lt.add_argument("--root-dir", required=True, help="project folder holding package-lock.json")
    lt.add_argument("--out", default=None, help="folder to write lock_tree.md/.json into")
    ev(lt)
    cc = sub.add_parser("cra-classify", help="CRA product classification (the classification finder the CRA portals offer, clean-room over Regulation (EU) 2024/2847's Annex III Class I/II and Annex IV catalogue, stated as an informational heuristic and not legal advice): a product profile (name, keywords, description) matched case-insensitively against the catalogue's keyword patterns - critical for firewalls IDS/IPS hypervisors container runtimes tamper-resistant chips and Annex IV products (hardware security boxes, smart meter gateways, smartcards, secure elements), important for identity/PAM browsers password managers anti-malware VPN network management SIEM boot managers PKI network interfaces operating systems routers switches security chips and smart-home/connected-toy/wearable products, basic by default when nothing matches; critical wins over important, every verdict cites the matched catalogue entries and the conformity path (basic internal control Module A, important harmonised standards or notified body, critical mandatory European cybersecurity certification); the catalogue follows the fetched portal's grouping which places routers operating systems and security microprocessors under Class I while the regulation text lists them under Class II and the manufacturer's declaration decides between the two readings - this tool proposes, the operator decides")
    cc.add_argument("--name", required=True, help="product name")
    cc.add_argument("--keywords", default="", help="comma or space separated product keywords")
    cc.add_argument("--description", default="", help="product description text")
    cc.add_argument("--out", default=None, help="folder to write cra_classification.md/.json into")
    ev(cc)
    gc = sub.add_parser("gradle-catalog", help="Gradle version catalog consistency check (the validation direction over the inventory direction AC-1514 covers, clean-room): gradle/libs.versions.toml parsed with the stdlib tomllib and checked for internal consistency - a library or plugin whose version is a version.ref pointing at a key that does not exist in [versions] is a broken reference (Gradle would fail the build), a bundle listing a library name absent from [libraries] is a broken bundle, declared versions never referenced are counted unused as data and libraries with an inline version instead of a version.ref are counted inline_version as data (Gradle allows both); TOML dotted keys arrive nested as {version: {ref}}, handled; the check reads the catalog only and mutates nothing - fixing a broken reference stays the operator's edit")
    gc.add_argument("--root-dir", required=True, help="project tree holding gradle/libs.versions.toml")
    gc.add_argument("--out", default=None, help="folder to write gradle_catalog.md/.json into")
    ev(gc)
    uc = sub.add_parser("understand-catalog", help="Understand REA measured surfaces (clean-room report direction): the CodeCheck check-id catalog count with the method-accuracy ladder (regex/ast/strict measure the same 1269 tree differently), the upython reflection API class list, and the EA language hit catalog - each reported only when the REA carve data exists on this machine, with unavailable honesty otherwise (the catalog reads evidence, mutates nothing)")
    uc.add_argument("--out", default=None, help="folder to write understand_catalog.md/.json into")
    ev(uc)
    ec = sub.add_parser("ea-contracts", help="EA REA measured surfaces (clean-room report direction): the external verification contract (the 6 Validate* methods the R6-4 principle ships as outboard-callable), the Java surface class list, and the carved UMLProfile catalog count from the EA 17.2 install carve (reads r6 evidence, mutates nothing)")
    ec.add_argument("--out", default=None, help="folder to write ea_contracts.md/.json into")
    ev(ec)
    mv = sub.add_parser("ea-model-verify", help="the 94-table ground-truth gate over a BUILT sblo model DB (the R7 stage-A check): our schema's table count is measured against the EA formalization's 94 base tables with the 10-table core required complete, coverage stated as the honest partial it is, missing tables named and our sec_*/replication extras attributed as ours (verify only - building the store stays the sblo scan's job)")
    mv.add_argument("--db", required=True, help="path to the built sblo model DB (.sqlite)")
    mv.add_argument("--out", default=None, help="folder to write ea_model_verify.md/.json into")
    ev(mv)
    uv = sub.add_parser("umlprofile-validate", help="the EA UMLProfile grammar validator over a carved profile XML (the R6 gate): root umlprofile, documentation header, content block, stereotypes, applies-to and well-formed close are checked with the failing checks named - the validator reads the file only")
    uv.add_argument("--file", required=True, help="path to a carved UMLProfile .xml")
    uv.add_argument("--out", default=None, help="folder to write umlprofile_validate.md/.json into")
    ev(uv)
    mc = sub.add_parser("moss-classify", help="modified-OSS reuse classification ([5-4] 오픈소스 점검 lecture, CENTRIS 4-class taxonomy, clean-room): a VENDORED source tree is compared against the UPSTREAM source tree of the same origin and each paired file is classified identical_copy (byte-equal), partial_modified (similarity >= 0.85 - copied then edited), partial_reuse (0.5..0.85 - part of the original copied) or restructured (< 0.5 with distinctive shared lines - renamed/split/merged), the tree verdict being the line-weighted majority; files with no counterpart are counted as data; the classification measures the STRUCTURE of reuse - whether a modification triggers a licence obligation stays the compliance reviewer's judgement")
    mc.add_argument("--vendored", required=True, help="the in-tree (possibly modified) OSS copy")
    mc.add_argument("--upstream", required=True, help="the upstream release tree of the same origin")
    mc.add_argument("--out", default=None, help="folder to write moss_classify.md/.json into")
    ev(mc)
    oc = sub.add_parser("openchain-readiness", help="OpenChain 2.1 readiness matrix (ISO/IEC 5230's 22 verification materials, clean-room, the presence direction over the licence-judgment lanes): the operator supplies an evidence folder and all 22 verification materials of OpenChain License-Compliance-Specification 2.1 (3.1.1.1 through 3.6.2.1) are checked for PRESENCE - a non-empty file matching the material's evidence pattern; an affirmation document dated within the past 18 months satisfies 3.6.2.1 and an older date is named expired with the days past; the 3.3.2 use-case checklist (binary/source distribution, modified open source, incompatible interactions, attribution) is emitted as review questions; PRESENCE IS NOT CONFORMANCE - a policy file existing does not prove the policy is followed and a human audits substance, and missing materials are named with their clause numbers as a gap list a human can fill, never a conformance claim")
    oc.add_argument("--out", default=None, help="folder to write openchain_readiness.md/.json into")
    ev(oc)
    rp = sub.add_parser("cra-report-pack", help="CRA Article 14 report pack (the SRP filing-pack gaps the real reporting portal leaves open, clean-room): from a record's findings and the operator's context the pack drafts the three Article 14 stage notifications - 24-hour early warning, 72-hour notification and final report - pre-filled from the HIGH/CRITICAL actively exploited findings, with EVERY field validated against the SRP character limits (narrative 4000, mitigations 2000, PEC justification 800, titles/products 255, malicious actor 100) and over-limit fields named with their over-by counts; the awareness time is recorded in the pack BECAUSE the platform does not record it, deadlines are recomputed with the existing Article 14 clock, the PEC toggle is annotated as a REQUEST the coordinating CSIRT decides (72h exploited-vulnerability stage only), and the CSIRT determination checklist is emitted as questions; drafts are drafts - the SRP has no API and filing is the operator's manual submission, the pack never submits anything")
    rp.add_argument("--file", required=True, help="analysed project record (JSON) whose findings feed the drafts")
    rp.add_argument("--context", required=True, help="operator context JSON: manufacturer, product, awareness (ISO time), malicious_suspected, pec_requested")
    rp.add_argument("--out", default=None, help="folder to write cra_report_pack.md/.json into")
    ev(rp)
    cd = sub.add_parser("cra-doc", help="EU Declaration of Conformity draft (Annex V of Regulation (EU) 2024/2847, completing the CRA series: classify, report pack, and now the DoC, clean-room): the operator supplies a context JSON (product name/type/identifier, manufacturer name/address, applied harmonised standards, optional notified body, place, date, signer) and the tool validates every required Annex V field and renders the declaration draft - the sole responsibility statement and the declaration statement are FIXED template text always emitted, a notified body is optional per class but its number is required when the class path for critical is selected, and any missing required field leaves the draft incomplete with the missing fields named rather than padded; the document is a DRAFT for the operator to sign - the tool writes the file, the signature is a human act, and the render states it is not legal advice")
    cd.add_argument("--context", required=True, help="operator context JSON: product_name, product_type, product_identifier, manufacturer_name, manufacturer_address, standards[], class, notified_body{name,number}, place, date, signer")
    cd.add_argument("--out", default=None, help="folder to write cra_doc.md/.json into")
    ev(cd)
    psl = sub.add_parser("pubspec-lock-drift", help="Pubspec manifest vs lockfile drift (the Dart/Flutter extension, clean-room): pubspec.yaml dependencies and dev_dependencies tables (a small YAML subset parsed by indentation - package names at 2 with constraint keys at 4, string specifiers inline, sdk/path/map shapes unknown_req) compared with pubspec.lock packages entries (names at 2, quoted version at 4), into matched drifted manifest_only lock_only unknown_req; a missing or unparseable side unmeasured with one clean error and measurement only with pub get as the operator's command")
    psl.add_argument("--root-dir", required=True, help="project folder holding pubspec.yaml and/or pubspec.lock")
    psl.add_argument("--out", default=None, help="folder to write pubspec_lock_drift.md/.json into")
    ev(psl)
    ml = sub.add_parser("mix-lock-drift", help="Mix.lock manifest vs lockfile drift (the Elixir extension, clean-room): mix.exs dep lines ({:name, constraint} and git/path shapes) compared with Mix.lock tuple lines whose second element is the ATOM not the version - the regex matches {:hex, :name, \"version\" as three elements; Elixir's pessimistic operator has two shapes the shared subset does not model directly: ~> X.Y means >= X.Y < X+1 (major bump, like a caret) and ~> X.Y.Z means >= X.Y.Z < X.Y+1 (minor bump) - translated onto the shared clean-room semver subset before judging; git and path dependencies count unknown_req; a missing or unparseable side unmeasured with one clean error and measurement only with mix deps.get as the operator's command")
    ml.add_argument("--root-dir", required=True, help="project folder holding mix.exs and/or Mix.lock")
    ml.add_argument("--out", default=None, help="folder to write mix_lock_drift.md/.json into")
    ev(ml)
    cl = sub.add_parser("conan-lock-drift", help="Conan manifest vs lockfile drift (the C/C++ package manager extension matching this tool's embedded targets, clean-room): a conanfile's [requires] section (conanfile.txt lines) or conanfile.py requires attribute (regex over the declaration lines) compared with conan.lock's requires list; conan refs are name/version[@user/channel] and lock entries may carry a #revision suffix - both sides normalise to name/version before comparison, the user/channel and revision being measured data that is stripped not ignored; classes matched (exact normalised ref) drifted (same name different version) manifest_only lock_only, a ref with no version segment counted unparsed as data; a missing or unparseable side unmeasured with one clean error and measurement only with conan install as the operator's command")
    cl.add_argument("--root-dir", required=True, help="project folder holding a conanfile and/or conan.lock")
    cl.add_argument("--out", default=None, help="folder to write conan_lock_drift.md/.json into")
    ev(cl)
    da = sub.add_parser("dockerfile-audit", help="Dockerfile security audit (Trivy's dockerfile scanner convergence, clean-room, the axes beyond AC-352/353/354's USER-root FROM-latest HEALTHCHECK checks): a Dockerfile parsed into instructions with backslash continuation joining and audited for base image digest pinning (FROM without @sha256), ADD with a remote URL (implicit extraction attack surface), secrets in ENV assignments (a pattern lens over KEY=VALUE), apt-get upgrade in RUN (destroys reproducibility), sudo in RUN, untrusted COPY --from (stage names outside the document's own FROM aliases), and multi-stage builds whose final FROM is unpinned; every finding carries the line number, rule id and trimmed detail; lines the parser cannot read are counted unparsed as data; the audit observes pinning and hygiene posture only - deployment and image builds are the operator's actions")
    da.add_argument("--file", required=True, help="Dockerfile to audit")
    da.add_argument("--out", default=None, help="folder to write dockerfile_audit.md/.json into")
    ev(da)
    db = sub.add_parser("dep-bloat", help="dependency bloat scoring (the per-direct-dependency supply-chain-surface aggregation that Socket and Snyk's dependency graph provide, clean-room): from a package-lock.json's packages map a name-level graph is built and for each DIRECT dependency (the root entry's declared dependencies) the transitive closure is computed - total packages pulled in and the packages UNIQUE to that direct dependency (not reachable through any other direct dependency) - so the operator sees which direct dependency carries the heaviest supply-chain surface and which packages would disappear if that direct dependency were removed; a shared package (reachable through multiple direct deps) is counted once for each direct dep that can reach it with the unique-only count stated separately because removal only shrinks the tree by the unique count, and a direct dependency counts as used by itself so removing it removes the package itself; a tree without a package-lock.json or a root entry is absent, an unreadable lockfile unmeasured; the analysis reads the lockfile only and reinstall stays the operator's command")
    db.add_argument("--root-dir", required=True, help="project tree whose package-lock.json is analysed")
    db.add_argument("--out", default=None, help="folder to write dep_bloat.md/.json into")
    ev(db)
    ka = sub.add_parser("k8s-audit", help="Kubernetes manifest security audit (Trivy/Checkov KSV misconfiguration convergence, clean-room, the axes compose-audit AC-1569 and dockerfile-audit AC-1586 do not cover): a manifest parsed by a stdlib indentation subset parser (maps, dash lists including dash-at-key-indent style, inline map list items, quoted scalars, flow lists, documents split on ---) and the workload pod specs (Pod spec, controller spec.template.spec, CronJob spec.jobTemplate.spec.template.spec) audited for privileged containers, hostNetwork/hostPID/hostIPC, hostPath volumes, runAsNonRoot not true, allowPrivilegeEscalation not false, added capabilities with SYS_ADMIN named, readOnlyRootFilesystem not true, unpinned or :latest images (a registry port is not a tag), missing resource limits, missing liveness AND readiness probes, and automountServiceAccountToken left at its default-true; per the pod-level securityContext inheritance false positive Trivy itself shipped (#9329) the posture checks accept the setting at POD level OR container level - neither present is the finding; every finding carries the document index, workload kind/name and container; lines the parser cannot read are counted unparsed as data and documents without any container are counted non-workload; the audit observes manifest posture only - applying manifests to a cluster is the operator's action")
    ka.add_argument("--file", required=True, help="Kubernetes manifest YAML to audit")
    ka.add_argument("--out", default=None, help="folder to write k8s_audit.md/.json into")
    ev(ka)
    ce = sub.add_parser("cbom-extract", help="CBOM extraction (the CycloneDX 1.6 cryptographic bill of materials, ECMA-424, that Dependency-Track only gained support for through issues #3145/#3584, clean-room): a project tree scanned for cryptographic asset usage and a CycloneDX 1.6 CBOM skeleton emitted - algorithm mentions in source and config (AES RSA ECDSA Ed25519 SHA-2 SHA-3 HMAC ChaCha20 and the weak MD5 SHA-1 DES 3DES RC4 named per the NIST IR 8547 transition framing, matched case-insensitively because hashlib.md5 is how code spells it), TLS protocol versions in config (TLS 1.0/1.1 and SSLv3 flagged deprecated), certificate/key material on disk (.pem/.crt/.cer/.key/.p12/.pfx - .pem decided by content not suffix), PEM blocks committed inside source files with a PRIVATE KEY block flagged sensitive so the operator can check the store; every asset becomes a components[] entry with type cryptographic-asset and a cryptoProperties block (assetType algorithm/protocol/certificate/key-related-material, algorithmProperties carrying the parameter size ONLY where the matched text states it - no size invented, a group pattern yields tuples which the extraction unpacks); text inside node_modules .git and venv trees skipped, unreadable files counted as data; the extract observes and inventories only - importing the CBOM anywhere or managing keys is the operator's action")
    ce.add_argument("--root-dir", required=True, help="project tree to inventory for cryptographic assets")
    ce.add_argument("--out", default=None, help="folder to write cbom.md/.json (+ cbom_scan.json) into")
    ev(ce)
    sl = sub.add_parser("sarif-lint", help="SARIF structural lint (GitHub Code Scanning's ingest pre-validation convergence, clean-room, REPORT-ONLY and distinct from AC-1561's sarif-import which ingests and classifies): a SARIF log checked for the structural hygiene GitHub's ingestion rejects - the most common real rejection is a result's ruleId naming a rule not defined in tool.driver.rules (an empty or absent rules array is the classic missing-definitions case where every ruleId is then undefined), followed by a level outside note/warning/error/none - plus a version other than 2.1.0 (reported as a finding here where AC-1561 refuses with an error exit), a log with no runs, a run whose tool.driver.name is missing, duplicate rule ids inside driver.rules, a result without ruleId, a result without a physicalLocation artifactLocation uri (GitHub needs one to display the alert), and duplicate partialFingerprints values inside a run (a dedup-key collision); every finding carries its rule id, the run index and trimmed detail; a missing unreadable or non-object file is one clean unmeasured error, not a clean bill; the lint validates STRUCTURE only - it says nothing about the correctness of the findings themselves and uploads stay the operator's action")
    sl.add_argument("--file", required=True, help="SARIF log to lint")
    sl.add_argument("--out", default=None, help="folder to write sarif_lint.md/.json into")
    ev(sl)
    ta = sub.add_parser("terraform-audit", help="Terraform configuration audit (Trivy/Checkov's Terraform misconfiguration convergence, clean-room, the fourth axis of the IaC posture family after compose-audit AC-1569, dockerfile-audit AC-1586 and k8s-audit AC-1588): a tree's .tf files parsed by a stdlib HCL subset parser (block headers with labels, bare terraform/locals headers, nested blocks, key = { map blocks, key = value attributes with quoted strings booleans numbers and flow lists; unparseable lines counted as data, commented assignments never parsed) and the resource blocks audited for S3 buckets without server-side encryption, S3 public access blocks with any false flag, security group rules with 0.0.0.0/0 CIDRs or an all-ports range, hardcoded credentials (the AKIA value lens plus a secret-named key lens that searches anywhere in the key name because db_password does not START with password - the match-anchored lens missed it, the fixture caught it), RDS instances publicly accessible, EC2 instances without IMDSv2 (metadata_options http_tokens required), unencrypted EBS volumes/root devices, and trees whose required_providers pins are absent (the version-pinning axis; provider entries count as attributes OR as map blocks); every finding carries its file, the block type and labels, the rule id and trimmed detail; the audit observes configuration posture only - plan, apply and policy enforcement stay the operator's actions")
    ta.add_argument("--root-dir", required=True, help="project tree whose .tf files are audited")
    ta.add_argument("--out", default=None, help="folder to write terraform_audit.md/.json into")
    ev(ta)
    aa = sub.add_parser("actions-audit", help="GitHub Actions supply-chain pinning and token posture audit (the axis GitHub's own Well-Architected Actions security guidance and the Aug 2025 Actions policy changelog name, clean-room, REPORT-ONLY and distinct from AC-1471's workflow-gate which owns the untrusted-context lens - pull_request_target/workflow_run triggers, PR-controlled expressions, curl-to-shell - while this audit owns the PINNING and TOKEN POSTURE axes): a tree's .github/workflows/*.yml/.yaml parsed with the shared indentation subset parser and every uses: reference classified - a full 40-hex SHA honoured, a 7..39 hex short SHA pinned-but-weak (its own rule), any tag or branch reference a finding, docker:// images with a mutable tag findings, local ./ actions counted as data (not auditable); a workflow without a top-level permissions block and one granting broad scopes (write-all read-all contents write) are findings; a checkout step whose persist-credentials is not explicitly false is a finding because the default is true and the token survives in the runner filesystem for later steps (the shared parser yields booleans as strings so the comparison is by text); every finding carries its workflow file, job and step index, rule id and trimmed detail; changing workflows is the operator's action")
    aa.add_argument("--root-dir", required=True, help="project tree whose .github/workflows are audited")
    aa.add_argument("--out", default=None, help="folder to write actions_audit.md/.json into")
    ev(aa)
    lp = sub.add_parser("license-policy", help="SKT 오픈소스 정책 매트릭스 ([5-4] 오픈소스 점검 deck, clean-room): a record's components classified into the 3-tier SKT licence policy (자유 사용 / 조건부 사용 / 금지·검토 필수) using the existing category system, with special-case flags for AGPL+SaaS, Source Available (SSPL/BSL/Elastic), CC-BY-NC and AI model licences - the classification is delegated to the existing category system and is not a legal verdict")
    lp.add_argument("--project", default=None, help="analysed project name (default: the first project)")
    lp.add_argument("--distribution", default="binary", choices=["binary", "saas", "internal"], help="deployment model (saas triggers the copyleft network warning)")
    lp.add_argument("--out", default=None, help="folder to write license_policy.md/.json into")
    ev(lp)
    sc = sub.add_parser("sbom-submission-check", help="SBOM submission checklist ([5-4] 오픈소스 점검 deck, clean-room): 5 checks over a record - PURL completeness, component count sanity (< 10 for a web app is suspicious), transitive dependency presence, SBOM format existence (SPDX/CycloneDX), and licence completeness (unknown categories flagged) - writing a PASS/FAIL per check with the gap list a human can fill")
    sc.add_argument("--project", default=None, help="analysed project name (default: the first project)")
    sc.add_argument("--out", default=None, help="folder to write sbom_submission_check.md/.json into")
    ev(sc)
    fv = sub.add_parser("fix-verify", help="the claim-driven remediation retest (the Snyk Remediation Agent verification stage and PR-Test convergence, clean-room, per the fix-loop directive): AFTER a fix has been applied locally and the tree re-scanned the operator hands this check three artifacts - the BEFORE record, the AFTER record, and the fix CLAIMS (the advisory ids the patch claimed to fix, a list of {id,...} objects or a {fixes:[...]} shorthand) - and every claim is classified against EVIDENCE rather than trusted: fixed when the advisory was present in BEFORE and absent from AFTER, still_vulnerable when still present in AFTER (naming the package and version), no_evidence when the BEFORE record never carried the id so the claim cannot be verified (counted honestly, never silently dropped and never counted toward all_fixed); advisories present in AFTER but absent from BEFORE are regressions - new exposure the upgrade itself introduced, one row per vulnerability not per alias; the verdict is all_fixed only when every claim is fixed AND no regression exists, failed when any claim is still vulnerable or any regression exists, partial otherwise, no_claims for an empty claims list (a valid input, not an error - the empty-list-is-falsy collapse broke exactly this case, the fixture caught it); distinct from diff (generic threshold-scored change alerts) and fixpr (AC-1444, the PR manuscript) - this is the claim-by-claim audit of whether a fix did what it said; applying the fix and re-scanning stay the operator's commands, the check reads two records and a claims file and mutates nothing")
    fv.add_argument("--before", required=True, help="the pre-fix analysed record (JSON)")
    fv.add_argument("--after", required=True, help="the post-fix re-scan record (JSON)")
    fv.add_argument("--claims", required=True, help="fix claims JSON: a list of {id,...} or {fixes:[ids]}")
    fv.add_argument("--out", default=None, help="folder to write fix_verify.md/.json into")
    ev(fv)
    fm = sub.add_parser("fix-mttr", help="fix-MTTR (the Snyk remediation-report convergence - mean time to remediate and SLA compliance, clean-room, the metrics axis of the owner's fix loop after fix-verify audited individual claims): a tree of analysed records walked and grouped by project name, each record's FILE MTIME serving as the scan-time proxy (records carry no internal scan timestamp - the same honest convention sbom-freshness uses, and a copied tree can lie about mtimes which the report states), each advisory's first appearance and first later disappearance located across the project's ordered records with the time between them its time-to-fix in days, an advisory still present in the latest record OPEN with its age measured to that record's mtime (never the wall clock), per-vuln id lists that share ANY id across records merged into one advisory group so a GHSA id and its CVE alias are the same advisory, per-project fixed count open count mean and median days-to-fix and the SLA ratio (the share of fixed advisories resolved within --sla-days, the operator's policy, default 30), records unreadable or without a vulns list counted unmeasured as data, a single-record project honestly no_interval, and the portfolio rolling the per-project numbers up; the metric observes history only - SLA setting and remediation decisions stay the operator's")
    fm.add_argument("--root-dir", required=True, help="tree of analysed record JSONs")
    fm.add_argument("--sla-days", type=int, default=30, help="SLA window in days for the compliance ratio (default 30)")
    fm.add_argument("--out", default=None, help="folder to write fix_mttr.md/.json into")
    ev(fm)
    vf = sub.add_parser("vuln-fixability", help="per-vulnerability fixability classification (the Snyk Computed Fixability convergence, clean-room): every vulnerability in the record classified into auto_fixable (safe version exists + patch lane can apply), manual_pin (safe version exists but requires a manual dependencyManagement override), or no_fix (no fixed version known - evaluate replacement or accept risk), with the classification delegated to the existing remediation lane's OSV re-query")
    vf.add_argument("--project", default=None, help="analysed project name (default: the first project)")
    vf.add_argument("--out", default=None, help="folder to write fixability.md/.json into")
    ev(vf)
    va = sub.add_parser("vex-auto", help="VEX auto-generation from the fixability classification (the OpenVEX machine-readable output convergence, clean-room): affected findings carry an action_statement naming the fix, no_fix findings carry the honest no-fix-available framing, and the output is a valid OpenVEX JSON that Dependency-Track or any VEX consumer can ingest")
    va.add_argument("--project", default=None, help="analysed project name (default: the first project)")
    va.add_argument("--out", default=None, help="folder to write vex_auto.md/.json (+ vex_auto.openvex.json) into")
    ev(va)
    da = sub.add_parser("dep-age", help="dependency age/freshness report (the Snyk dependency freshness convergence, clean-room): each direct dependency's current version compared against the latest available version from deps.dev, graded current/patch_behind/minor_behind/major_behind/unknown - a LEADING indicator of supply-chain risk (outdated dependencies accumulate CVEs before a CVE lands). The check reads deps.dev and mutates nothing - the upgrade decision is the operator's")
    da.add_argument("--project", default=None, help="analysed project name (default: the first project)")
    da.add_argument("--max-components", type=int, default=50, help="maximum components to query (default 50)")
    da.add_argument("--include-transitive", action="store_true", help="include transitive dependencies in addition to direct dependencies")
    da.add_argument("--out", default=None, help="folder to write dep_age.md/.json into")
    ev(da)
    pqc = sub.add_parser("pqc-readiness", help="Post-Quantum Cryptography readiness, HNDL risk & crypto-agility redesign advisor (NIST IR 8547 / FIPS 203-205, clean-room): scans a source tree (via cbom_extract) + optional SBOM record crypto-library inventory, classifies assets into classically_broken/shor_broken/grover_weakened/pqc_ready, computes HNDL exposure and crypto-agility recommendations - report-only")
    pqc.add_argument("--root-dir", default=None, help="local source tree to scan for cryptographic assets and agility")
    pqc.add_argument("--project", default=None, help="optional analysed project name whose SBOM record provides crypto-library inventory")
    pqc.add_argument("--out", default=None, help="folder to write pqc_readiness.md/.json into")
    ev(pqc)
    ec = sub.add_parser("euvd-check", help="ENISA EUVD feed check (the third feed consumer closing the gap AC-1245 names explicitly - KEV and EUVD are not wired, clean-room, report-only): the operator supplies their offline copy of the ENISA EU Vulnerability Database export (a JSON array of entries with ENISA ID, CVE ID, base score, description - downloading it is a human step, nothing is fetched), and the record's findings are matched against it by CVE ID and by alias; matches carry the ENISA ID, base score and description preview; findings with no advisory id are counted unmatchable; findings matching neither feed are not_in_feed data; the check is report-only - it mutates nothing and the exploitation column of the ledger stays the operator's call; a missing, unreadable or non-feed file is an error exit rather than a clean bill")
    ec.add_argument("--file", required=True, help="analysed project record (JSON) whose findings are checked")
    ec.add_argument("--feed", required=True, help="operator-supplied ENISA EUVD export JSON (offline copy)")
    ec.add_argument("--out", default=None, help="folder to write euvd_check.md/.json into")
    ev(ec)
    sv = sub.add_parser("spdx-verifycode", help="SPDX verification code validation (the SPDX 2.x algorithm, clean-room): every package's declared packageVerificationCode recomputed from the document's own file entries per the SPDX recipe - take the SPDXRef identifiers the packageVerificationCodeOutputFiles name (or all sha1-bearing file entries when the list is absent), strip the SPDXRef- prefix, sort lexicographically, concatenate and SHA-1 - and compared with the declared value; match proves the file listing is self-consistent as declared, mismatch names both codes, a package declaring no code is no_code data and one whose file list yields nothing computable is uncomputable, an empty document is stated as data; the validation checks INTERNAL self-consistency only - it says nothing about whether the file entries describe the real software, and it is read-only")
    sv.add_argument("--file", required=True, help="SPDX JSON document to validate")
    sv.add_argument("--out", default=None, help="folder to write spdx_verifycode.md/.json into")
    ev(sv)
    oa = sub.add_parser("openchain-attribution", help="OpenChain attribution report (the artifact set 3.4.1 requires the program to create and deliver, clean-room, generated from this tool's own analysed records): a record's components grouped by licence family via the existing licence-family table, an attribution NOTICE document rendered per family with every component's name version and licence, copyleft-family components naming the source and written-offer obligations their family carries, copyright and homepage lines shown ONLY when the record actually carries them and omitted with a counted absence when not because fabricating an attribution line whose copyright the record does not know would be exactly the fabrication this tool refuses; the report states it is generated from record metadata - it does not verify licences against the actual source trees and legal review stays with the operator; unknown and absent licences counted as data never filled with a guess")
    oa.add_argument("--file", required=True, help="analysed project record (JSON) to generate the attribution from")
    oa.add_argument("--out", default=None, help="folder to write attribution_NOTICE.txt/attribution.md/attribution.json into")
    ev(oa)


def _evidence(a: argparse.Namespace) -> str:
    return a.evidence or os.path.join(a.root, "evidence", "runs")


def _say(obj: Any, as_json: bool, text: str) -> None:
    print(json.dumps(obj, ensure_ascii=True, indent=1, default=str) if as_json else console_text(text))


def _record(ref: str, evidence: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """(path-or-folder, record) for a record file or a project name; (None, None) when neither resolves."""
    from .cli import project_records
    if os.path.isfile(ref):
        obj = read_json(ref, None)
        return ref, obj if isinstance(obj, dict) else None
    hit = project_records(evidence).get(ref)
    return (hit[0], hit[1]) if hit else (None, None)


def _store(a: argparse.Namespace) -> Dict[str, Any]:
    path = a.triage or os.path.join(_evidence(a), ".triage.json")
    d = read_json(path, {})
    return d if isinstance(d, dict) else {}


def run(a: argparse.Namespace) -> int:
    if a.cmd in ("exploit", "cra14", "watch", "image-inspect", "reach", "import-sbom", "csaf", "spdx3", "sign", "verify-sign", "snippet-scan", "install-gate", "issues-file"):
        from . import cli_parity
        return cli_parity.run(a, _evidence(a), _record, lambda: _store(a))
    if a.cmd == "conformance":
        evidence = _evidence(a)
        path = a.source
        if not os.path.isfile(path):
            folder, rec = _record(a.source, evidence)
            if folder is None:
                print("ERROR: %r is neither a file nor a project in %s" % (a.source, evidence), file=sys.stderr)
                return 2
            path = os.path.join(folder, os.path.basename(folder) + ".json")
        doc, note = conformance.load_document(path)
        if doc is None:
            print("ERROR: " + note, file=sys.stderr)
            return 2
        res = conformance.evaluate(doc, a.regime)
        _say(res, a.json, conformance.render_md(res))
        if a.require and res.get("regimes", {}).get(a.require, {}).get("verdict") != "conformant":
            return 1
        return 0
    if a.cmd == "diff":
        evidence = _evidence(a)
        try:
            if a.after is None:
                folder, rec = _record(a.before, evidence)
                if folder is None:
                    print("ERROR: %r is not a project in %s (give two files, or a project name)" % (a.before, evidence), file=sys.stderr)
                    return 2
                base = os.path.basename(folder)
                prev = read_json(os.path.join(folder, base + ".prev.json"), None)
                if not isinstance(prev, dict):
                    print("ERROR: %s has no previous analysis to compare with (it is analysed once so far)" % a.before, file=sys.stderr)
                    return 2
                d = changes.diff(prev, rec, threshold=a.threshold)
            else:
                d = changes.diff(changes.load(a.before), changes.load(a.after), threshold=a.threshold)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        text = changes.render_md(d)
        if a.brief or a.llm:
            if a.llm_config:
                os.environ["BTS_SBOM_LLM_CONFIG"] = a.llm_config
            client = ChatClient.from_env(ledger=os.path.join(a.root, "evidence", ".llm_ledger.json")) if a.llm else None
            b = changes.brief(d, client=client if client is not None and client.available else None, use_llm=a.llm)
            d["brief"] = b
            text = b["text"] + (("\n\nnote: " + b["llm_note"]) if b["llm_note"] else "")
        _say(d, a.json, text)
        return 1 if a.fail_on_alert and any(x["severity"] in ("critical", "high") for x in d["alerts"]) else 0
    if a.cmd in ("vex", "review"):
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is not a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        store = _store(a)
        if a.cmd == "review":
            rows = triage.review_candidates(rec, store)
            _say({"project": rec.get("name"), "candidates": rows}, a.json,
                 "\n".join(["%d finding(s) with a weaker match in %s (a worklist, not a verdict):" % (len(rows), rec.get("name"))] +
                           ["- %s %s %s: %s" % (x["id"], x["package"], x["version"], "; ".join(x["reasons"])) for x in rows]))
            return 0
        today: Optional[datetime.date] = None
        if a.today:
            today = triage.parse_date(a.today)
            if today is None:
                print("ERROR: --today must be YYYY-MM-DD", file=sys.stderr)
                return 2
        doc = sbom.openvex(rec["name"], rec.get("vulns") or [], triage=store, today=today)
        ev = triage.evaluate(rec.get("vulns") or [], store, today=today)
        if a.out:
            write_json(a.out, doc)
        print(console_text("triage: %s; stale decisions: %d" % (", ".join("%s %d" % kv for kv in ev["counts"].items() if kv[1]) or "no findings", len(ev["stale"]))),
              file=sys.stderr)
        for x in ev["rejected"] + ev["expired"]:
            print(console_text("  not applied: %s %s - %s" % (x["id"], x["package"], x.get("issue") or "expired " + x.get("expires", ""))), file=sys.stderr)
        if not a.out:
            print(json.dumps(doc, ensure_ascii=a.json, indent=1))
        return 0
    if a.cmd == "govgate":
        from . import govgate
        res = govgate.evaluate(a.root)
        _say(res, a.json, govgate.render(res))
        return 0 if res["ok"] else 1
    if a.cmd == "secretscan":
        from . import secretscan
        if not os.path.isdir(a.folder):
            print("ERROR: %r is not a folder" % a.folder, file=sys.stderr)
            return 2
        findings, summary = secretscan.scan_tree(a.folder)
        text = ["secretscan %s: %d finding(s) in %d file(s) scanned; skipped %d (binary %d, oversized %d, unreadable %d)%s" % (
            summary["root"], len(findings), summary["files_scanned"], summary["files_skipped_total"], summary["files_skipped_binary"],
            summary["files_skipped_oversized"], summary["files_skipped_unreadable"], " - COVERAGE LIMITED: 0 findings is not a clean result" if summary["coverage_limited"] else "")]
        text += ["  %s:%d [%s]" % (f["file"], f["line"], f["rule"]) for f in findings[:max(0, a.max)]]
        if len(findings) > a.max:
            text.append("  ... %d more (use --json)" % (len(findings) - a.max))
        _say({"findings": findings, "summary": summary}, a.json, "\n".join(text))
        return 1 if findings or summary["coverage_limited"] else 0
    if a.cmd == "audit":
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        if a.kind == "licenses":
            from . import licenses as licmod
            res = licmod.audit_sample(rec.get("components") or [], frac=a.frac, seed=a.seed)
            text = ["licence audit queue of %s: %d component(s) sampled from %d resolution source(s) (seed %d)" % (rec.get("name"), len(res["queue"]), len(res["by_source"]), a.seed)]
            text += ["  %s: %d sampled of %d resolved" % (s, res["sampled"].get(s, 0), n) for s, n in sorted(res["by_source"].items())]
            text += ["    review: %s@%s license=%s source=%s" % (c.get("name"), c.get("version"), c.get("license"), c.get("license_source")) for c in res["queue"][:40]]
        else:
            res = triage.stratified_audit(rec.get("vulns") or [], _store(a), seed=a.seed, margin=a.margin, confidence=a.confidence)
            text = ["triage audit queue of %s: %d of %d closed decision(s) sampled across %d severity lane(s) (seed %d, margin %s, confidence %s)" % (
                rec.get("name"), len(res["queue"]), res["closed_total"], len(res["lanes"]), a.seed, a.margin, a.confidence)]
            text += ["  %s: %d sampled of %d closed" % (lane, res["sampled"].get(lane, 0), n) for lane, n in sorted(res["by_lane"].items())]
            text += ["    re-review: %s %s (%s)" % (f.get("id"), f.get("package"), (f.get("triage") or {}).get("state")) for f in res["queue"][:40]]
        _say(res, a.json, "\n".join(text))
        return 0
    if a.cmd == "access-token":
        from . import access
        tok = access.generate()
        _say({"token": tok, "env": access.ENV, "min_length": access.MIN_LENGTH}, a.json, tok)
        return 0
    if a.cmd == "prompts":
        from . import evalguard, evals, promptreg
        if a.update:
            try:
                done = promptreg.update(a.root, a.reason, eval_pins={n: evalguard.fingerprint(g) for n, g in evals.rag_set_items(a.root).items()},
                                        require_loop_evidence=a.require_loop_evidence, loop_fingerprint=a.loop_fingerprint)
            except ValueError as exc:
                print("ERROR: %s" % exc, file=sys.stderr)
                return 2
            _say(done, a.json, "pinned %d prompt(s); changed: %s; digest %s" % (done["pinned"], ", ".join(done["changed"]) or "none", done["digest"]))
            return 0
        st = promptreg.check(a.root)
        lines = ["%d prompt(s) in the code, %d pinned, digest %s: %s" % (st["prompts"], st["pinned"], st["digest"], "ok" if st["ok"] else "DRIFT")]
        lines += ["  changed  %s (pinned %s, now %s)" % (d["id"], d["pinned"], d["now"]) for d in st["drift"]]
        lines += ["  unpinned %s" % p for p in st["unpinned"]] + ["  missing  %s (pinned, no longer in the code)" % p for p in st["missing"]]
        lines += ["  version  %s changed but %s kept its PROMPT_VERSION: bump it before re-pinning" % (v["id"], v["version"]) for v in st["version_not_bumped"]]
        if not st["ok"]:
            lines.append('review the change, run the evals, then: bts-sbom-app prompts --update --reason "<what changed and why>"')
        _say(st, a.json, "\n".join(lines))
        return 0 if st["ok"] else 1
    if a.cmd == "maturity":
        from . import ft_decision, maturity, prompt_lint
        m = maturity.diagnose(a.root)
        m["ft_decision"] = ft_decision.decide(a.root)
        m["prompt_conflicts"] = prompt_lint.lint(a.root)
        lines = ["maturity: overall L%d (%s)" % (m["overall_level"], m["scale"])]
        lines += ["  L%d  %-18s artifact=%s%s" % (d["level"], k, d["artifact"], (" enforced by " + d["enforced_by"]) if d["enforced_by"] else "")
                  for k, d in sorted(m["dimensions"].items())]
        lines += ["  blocker: %s" % ", ".join(m["blockers"]) if m["blockers"] else "  no L0/L1 blockers"]
        lines.append("ft decision: %s (%s)" % (m["ft_decision"]["recommendation"], m["ft_decision"]["reason"]))
        pc = m["prompt_conflicts"]
        for f in pc["findings"]:
            lines.append("  - %s: %s" % (f["rule"], str(f["ids"])))
        lines.append("prompt conflict lint: %s (%d findings)" % ("clean" if pc["clean"] else "FINDINGS", len(pc["findings"])))
        _say(m, a.json, "\n".join(lines))
        return 0
    if a.cmd == "datasheet":
        from . import datasheet as dsm
        if a.check:
            r = dsm.gate(a.root)
            _say(r, a.json, "\n".join(["datasheet gate: %s (%s)" % ("ok" if r["ok"] else "FAIL", dsm.DOC_PATH)] +
                                      ["  stale: %s" % f for f in r["findings"]]))
            return 0 if r["ok"] else 1
        payload = dsm.assess(a.root)
        md = dsm.render(payload)
        if a.write:
            path = a.write if os.path.isabs(a.write) else os.path.join(a.root, a.write)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(md)
            print("wrote %s" % path)
            return 0
        _say(payload, a.json, md)
        return 0
    if a.cmd == "ai-impact":
        from . import ai_impact
        if a.check:
            r = ai_impact.gate(a.root)
            _say(r, a.json, "\n".join(["ai-impact gate: %s (%s)" % ("ok" if r["ok"] else "FAIL", ai_impact.DOC_PATH)] +
                                      ["  stale: %s" % f for f in r["findings"]]))
            return 0 if r["ok"] else 1
        payload = ai_impact.assess(a.root)
        md = ai_impact.render(payload)
        if a.write:
            path = a.write if os.path.isabs(a.write) else os.path.join(a.root, a.write)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(md)
            print("wrote %s" % path)
            return 0
        _say(payload, a.json, md)
        return 0
    if a.cmd == "evalsets":
        from . import evalguard, evals
        rep = evals.eval_integrity(a.root)
        lines = ["eval sets in %s" % a.root]
        for name, c in rep["sets"].items():
            lines.append("- %s: %d item(s) (%d in-domain, %d out-of-domain), fingerprint %s%s" % (
                name, c["n"], c["in_domain"], c["ood"], c["fingerprint"], ("; no in-domain query in " + ", ".join(c["missing"])) if c["missing"] else ""))
            lines.append("    thin segments (n < %d, reported but not gated): %s" % (evalguard.MIN_SEGMENT_N, ", ".join(c["thin"]) or "none"))
        lk = rep["leak"]
        lines.append("leak check: %d blocking, %d warning" % (lk["blocking"], lk["warnings"]))
        lines += ["  [%s] %s" % (f["severity"], evalguard.describe(f)) for f in lk["findings"]]
        inv = evals.eval_inventory(a.root)                          # the course's holdout 구성표: 전형/경계/적대 over EVERY declared corpus
        rep["inventory"] = inv
        lines.append("composition (전형/경계/적대):")
        for name, c in inv["sets"].items():
            k = c["kinds"]
            lines.append("  - %s: typical %d, boundary %d, adversarial %d (rules: %s)" % (
                name, k.get("typical", 0), k.get("boundary", 0), k.get("adversarial", 0),
                ", ".join("%s=%d" % (r, n) for r, n in sorted(c["kind_rules"].items()) if n)))
            lines += ["    NOTE: %s" % t for t in inv["coverage_gate"]["notes"] if t.startswith(name + ":")]
        lines += ["  FAIL: %s" % f for f in inv["coverage_gate"]["failed"]]
        cg_pass = inv["coverage_gate"]["pass"]
        lines.append("coverage gate: %s" % ("pass" if cg_pass else "FAIL (%d)" % len(inv["coverage_gate"]["failed"])))
        dev = evals.injection_guard_eval(a.root)
        hold_items = []
        try:
            with open(os.path.join(a.root, "evals", "injection_holdout.jsonl"), encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    try:
                        rec_ = json.loads(ln)
                    except ValueError:
                        continue
                    if isinstance(rec_, dict):
                        hold_items.append(rec_)
        except OSError:
            pass
        hold = evalguard.injection_eval(hold_items) if hold_items else None
        inj_ok = None if hold is None else bool(hold["recall"] is not None and hold["recall"] >= 0.90 and (hold["benign_false_positive_rate"] or 0.0) <= 0.05)   # None: not measured here, not a pass and not a failure of THIS folder
        rep["injection"] = {"dev": dev, "holdout": hold, "gate": {"min_recall": 0.90, "max_false_positive_rate": 0.05, "pass": inj_ok}}
        lines.append("injection guard: dev recall %s precision %s fp-rate %s | holdout %s (gate: recall >= 0.90 and false-positive rate <= 0.05 on the HOLDOUT -> %s)" % (
            dev["recall"], dev["precision"], dev["benign_false_positive_rate"],
            ("recall %s precision %s fp-rate %s" % (hold["recall"], hold["precision"], hold["benign_false_positive_rate"])) if hold else "NOT MEASURED (evals/injection_holdout.jsonl missing)",
            "pass" if inj_ok else ("not measured" if inj_ok is None else "FAIL")))
        en = evals.rag_en_eval(a.root)
        rep["english"] = en
        lines.append("English retrieval (probe, not loop-gated): recall@5 %s MRR %s found %s OOD rejection %s (n=%s in-domain + %s out-of-domain)" % (
            en["recall_at_k"], en["mrr"], en["found_rate"], en["ood_rate"], en["queries"], en["ood_queries"]))
        _say(rep, a.json, "\n".join(lines))
        return 1 if lk["blocking"] or inj_ok is False or not cg_pass else 0
    if a.cmd == "escalations":
        from . import escalation as escmod
        evidence = _evidence(a)
        if a.resolve:
            try:
                done = escmod.resolve(evidence, a.resolve, a.note, a.by)
            except KeyError:
                print("ERROR: unknown escalation %s" % a.resolve, file=sys.stderr)
                return 2
            except ValueError as exc:
                print("ERROR: %s" % exc, file=sys.stderr)
                return 2
            _say({"id": a.resolve, **done}, a.json, "resolved %s by %s: %s" % (a.resolve, done["resolution"]["by"], done["resolution"]["note"]))
            return 0
        rows = [(i, s) for i, s in sorted(escmod.load(evidence).items()) if a.status == "all" or s["status"] == a.status]
        text = "\n".join(["%d escalation(s) (%s) in %s" % (len(rows), a.status, evidence)] + [
            "- %s [%s] %s -> %s (project %s): %s" % (i, s["status"], s["payload"].get("trigger"), s["payload"].get("destination"), s["payload"].get("project") or "-",
                                                  (s["payload"].get("triggering_question") or "")[:70]) for i, s in rows])
        _say({"escalations": [dict(s, id=i) for i, s in rows]}, a.json, text)
        return 0
    if a.cmd == "fleet":
        from .cli import load_projects
        projs = load_projects(_evidence(a))
        if not projs:
            print("ERROR: no analysed project in %s" % _evidence(a), file=sys.stderr)
            return 2
        if a.cve or a.component:
            try:
                res = fleet.affected(projs, vuln_id=a.cve, component=a.component, version=a.version)
            except ValueError as exc:
                print("ERROR: %s" % exc, file=sys.stderr)
                return 2
            _say(res, a.json, fleet.render_affected_md(res))
            return 0
        res = fleet.rollup(projs)
        _say(res, a.json, fleet.render_rollup_md(res))
        return 0
    if a.cmd == "coverage":
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        c = coverage.build(rec, _store(a))
        _say(coverage.compact(c), a.json, coverage.to_md(c))
        return 0
    if a.cmd in ("srcscan", "binscan"):
        try:
            c = srcscan.build(a.folder) if a.cmd == "srcscan" else binscan.build(a.folder)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        mod = srcscan if a.cmd == "srcscan" else binscan
        _say(c, a.json, mod.to_md(c))
        return 0
    if a.cmd == "selfcheck":
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        csv_text = selfcheck.to_csv(rec)
        if a.out:
            with open(a.out, "w", encoding="utf-8", newline="") as fh:      # a CSV is text, not JSON: written directly
                fh.write(csv_text)
            print(console_text("self-check sheet written to %s (%d rows)" % (a.out, selfcheck.build(rec)["components"])))
        else:
            _say(selfcheck.build(rec), a.json, csv_text)
        return 0
    if a.cmd == "trace":
        try:
            result = traceability.build(a.root)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        text = traceability.render_md(result) if a.format == "md" else traceability.render_json(result)
        if a.out:
            with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            print(console_text("traceability matrix (%s) written to %s (%d AC)" % (a.format, a.out, result["summary"]["ac_count"])))
        else:
            sys.stdout.write(text if text.endswith("\n") else text + "\n")
        return 0
    if a.cmd == "portfolio":
        if a.portfolio_cmd == "export":
            manifest = portfolio.export(a.root, a.out)
            kinds = {p["n"]: p["status"] for p in manifest["packages"]}
            _say(manifest, a.json, "portfolio exported to %s: %s" % (
                a.out, ", ".join("#%d=%s" % (n, kinds[n]) for n in sorted(kinds))))
            return 0
        return 2
    if a.cmd == "proof":
        try:
            doc = portfolio.proof(a.root, out_dir=a.out, only=a.only)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        _say(doc, a.json, "proof %s: PASS=%d FAIL=%d NOT RUN=%d" % (
            doc["status"], doc["counts"]["PASS"], doc["counts"]["FAIL"], doc["counts"]["NOT RUN"]))
        return 0 if doc["status"] == "pass" else 1
    if a.cmd == "cra-roadmap":
        from . import consulting_pack, roadmap
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        if os.path.isfile(folder):
            folder = os.path.dirname(os.path.abspath(folder))
        if a.weeks < 1:
            print("ERROR: --weeks must be 1 or more", file=sys.stderr)
            return 2
        if a.baseline and not a.out:
            print("ERROR: --baseline needs --out (the comparison is part of the bundle)", file=sys.stderr)
            return 2
        if a.out:
            try:
                m = roadmap.deliver(rec, folder, a.out, a.client or rec.get("name", ""), weeks=a.weeks, baseline=a.baseline)
            except ValueError as exc:
                print("ERROR: %s" % exc, file=sys.stderr)
                return 2
            _say(m, a.json, "%d files written to %s\n\n%s" % (len(m["artifacts"]), a.out, roadmap.render_md(m["roadmap"])))
        else:
            road = roadmap.build_roadmap(consulting_pack.assess(rec, folder), None, a.weeks)
            _say(road, a.json, roadmap.render_md(road))
        return 0
    if a.cmd == "app-inspect":
        from . import apppkg
        try:
            inv = apppkg.inspect(a.path)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        if a.out:
            os.makedirs(a.out, exist_ok=True)
            write_json(os.path.join(a.out, "app_package.json"), inv)
            with open(os.path.join(a.out, "app_report.md"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(apppkg.render_md(inv))
            write_json(os.path.join(a.out, "sbom.cdx.json"), sbom.cyclonedx(
                inv["app"].get("id") or inv["file"], [apppkg.record_component(c) for c in inv["components"]], [], lifecycle="post-build"))
        _say(inv, a.json, apppkg.render_md(inv))
        return 0
    if a.cmd == "consulting-pack":
        from .consulting_pack import build_pack
        from .cli import project_records
        projs = project_records(_evidence(a))
        if a.project not in projs:
            print("ERROR: project %r not found in the evidence folder (analysed: %s)" % (
                a.project, ", ".join(sorted(projs)) or "(none)"), file=sys.stderr)
            return 2
        folder, rec = projs[a.project]
        manifest = build_pack(rec, folder, a.out)
        print(json.dumps({"project": manifest["project"], "artifacts": len(manifest["artifacts"]),
                          "out": manifest["out"], "component_count": manifest.get("component_count"),
                          "cra_pct": (manifest.get("cra_readiness") or {}).get("score", {}).get("pct")},
                         ensure_ascii=False))
        return 0
    if a.cmd == "install-bundle":
        from .install_bundle import make_bundle
        try:
            m = make_bundle(a.out)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        _say(m, a.json, "bundle: %d files (%s), self SBOM %d components, ledger %d entries -> %s" % (
            m["files"], ",".join(m["packages"]), m["self_sbom"]["components"], m["ledger"]["entries"], m["out"]))
        return 0
    if a.cmd == "monthly-report":
        from .monthly_report import run_subscription
        res = run_subscription(a.project, _evidence(a), a.out, a.month)
        _say({"month": res["month"], "reports": [{"project": r["project"], "first": r["first"],
                                                  "components": r["components"], "vulns": r["vulns"]} for r in res["reports"]],
              "missing": res["missing"], "index": res["index"]},
             a.json, "monthly-report %s: %d reports%s, index %s" % (
                 res["month"], len(res["reports"]),
                 " (missing: %s)" % ", ".join(res["missing"]) if res["missing"] else "", res["index"]))
        return 0
    if a.cmd == "attack-report":
        from .attack_report import attack_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        res = attack_report(rec, a.root, a.out)
        _say(res.get("data"), a.json, "attack-report %s: typosquat %d, confusion %d, homoglyph %d, clone groups %s -> %s" % (
            res["project"], res["typosquat"], res["confusion"], res["homoglyph"],
            res["clone_groups"] if res["clone_groups"] is not None else "not measured", a.out))
        return 0
    if a.cmd == "rfp-pack":
        from .rfp_pack import rfp_pack
        if not os.path.isfile(a.rfp):
            print("ERROR: RFP file %r not found" % a.rfp, file=sys.stderr)
            return 2
        res = rfp_pack(a.rfp, a.out)
        _say(res, a.json, "rfp-pack: %d RFP lines, %d capabilities, dependency-0=%s, %d tests (counted) -> %s" % (
            res["rfp_lines"], res["capabilities"], res["dependency0"], res["test_count"], res["out"]))
        return 0
    if a.cmd == "cleanroom-frame":
        from .cleanroom_service import service_frame
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        m = service_frame(rec, folder, a.out, a.client or "")
        _say(m, a.json, "cleanroom-frame: %d documents for %s (client %s), EULA files %d, ai-ban=%s -> %s" % (
            len(m["artifacts"]), m["project"], m["client"], m["eula_files"], m["ai_ban"], m["out"]))
        return 0
    if a.cmd == "behaviors":
        from . import pkg_behaviors
        if not os.path.isdir(a.root):
            print("ERROR: --root %r is not a directory" % a.root, file=sys.stderr)
            return 2
        data = pkg_behaviors.audit(a.root)
        arts = pkg_behaviors.write_report(data, a.out) if a.out else []
        _say(data, a.json, pkg_behaviors.render_md(data) + ("\nwrote: %s" % ", ".join(arts) if arts else ""))
        return 0
    if a.cmd == "rewrite-candidates":
        from .rewrite_candidates import build_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        if a.eol:
            from .eol_sync import load_ledger
            rec = dict(rec)
            rec["eol_ledger"] = list(rec.get("eol_ledger") or []) + load_ledger(a.eol)
        res = build_report(rec, a.out, operator_incompatible=a.incompatible)
        _say({k: res[k] for k in ("project", "count")}, a.json, res["report"])
        return 0
    if a.cmd == "attest":
        from .sbom import intoto_statement
        from .consulting_pack import record_document
        from . import sbom_sign
        if a.verify:
            if not a.source:
                print("ERROR: --verify needs --source <envelope.json> (the DSSE envelope to check)", file=sys.stderr)
                return 2
            envelope = read_json(a.source, None)
            if not isinstance(envelope, dict):
                print("ERROR: cannot read a DSSE envelope from %r" % a.source, file=sys.stderr)
                return 2
            try:
                pub = sbom_sign.read_public_key_pem(a.verify)
            except (OSError, ValueError) as exc:
                print("ERROR: cannot read the public key %r: %s" % (a.verify, exc), file=sys.stderr)
                return 2
            res = sbom_sign.dsse_verify(envelope, pub)
            _say(res, a.json, "attest --verify: %s" % ("OK, signature verifies" if res["ok"] else "FAILED - %s" % res["reason"]))
            return 0 if res["ok"] else 1
        if not a.source:
            print("ERROR: attest needs --source (or --verify with its own --source envelope)", file=sys.stderr)
            return 2
        doc = None
        if os.path.isfile(a.source):
            obj = read_json(a.source, None)
            if isinstance(obj, dict) and obj.get("bomFormat"):
                doc = obj
            elif isinstance(obj, dict) and obj.get("schema"):
                doc = record_document(obj, os.path.dirname(os.path.abspath(a.source)))
        else:
            path, rec = _record(a.source, _evidence(a))
            if rec is not None:
                folder = os.path.dirname(os.path.abspath(path)) if path and os.path.isfile(path) else (path or "")
                doc = record_document(rec, folder)
        if not isinstance(doc, dict):
            print("ERROR: no SBOM document behind %r (need a CycloneDX .json, a record or a project)" % a.source, file=sys.stderr)
            return 2
        st = intoto_statement(doc)
        if a.key:
            try:
                private = sbom_sign.read_private_key(a.key) if os.path.isfile(a.key) else None
                if private is None:
                    private, _pub = sbom_sign.generate_keypair()
                    sbom_sign.write_private_key(a.key, private)        # never overwrites: this branch only runs when a.key did not exist above
                public = sbom_sign.public_key_from(private)
                sbom_sign.write_public_key_pem(a.key + ".pub.pem", public)   # re-derived from the key every run - never secret, safe to refresh
                envelope = sbom_sign.dsse_sign_statement(st, private)
            except (OSError, ValueError) as exc:
                print("ERROR: %s" % exc, file=sys.stderr)
                return 2
            if a.out:
                os.makedirs(a.out, exist_ok=True)
                p = os.path.join(a.out, "envelope.json")
                with open(p, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(envelope, ensure_ascii=False, indent=1))
                pub_out = os.path.join(a.out, "pub.pem")
                with open(pub_out, "w", encoding="ascii", newline="\n") as fh:
                    fh.write(sbom_sign.public_key_to_pem(public))
                _say({"out": p, "pubkey": pub_out, "subject": st["subject"]}, a.json,
                     "attest: subject %s sha256=%s -> %s (DSSE-signed; public key -> %s)" % (
                         st["subject"][0]["name"], st["subject"][0]["digest"]["sha256"][:16] + "...", p, pub_out))
            else:
                _say(envelope, a.json, "attest: subject %s (DSSE-signed; public key PEM at %s)" % (st["subject"][0]["name"], a.key + ".pub.pem"))
            return 0
        if a.out:
            os.makedirs(a.out, exist_ok=True)
            p = os.path.join(a.out, "statement.json")
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(st, ensure_ascii=False, indent=1))
            _say({"out": p, "subject": st["subject"]}, a.json, "attest: subject %s sha256=%s -> %s" % (
                st["subject"][0]["name"], st["subject"][0]["digest"]["sha256"][:16] + "...", p))
        else:
            _say(st, a.json, "attest: subject %s (unsigned - see metadata.signing)" % st["subject"][0]["name"])
        return 0
    if a.cmd == "notify-event":
        from .notify import notify_event
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        prev = None
        if folder:
            base_dir = os.path.dirname(os.path.abspath(folder)) if os.path.isfile(folder) else folder
            stem = os.path.basename(os.path.normpath(base_dir))
            p = read_json(os.path.join(base_dir, stem + ".prev.json"))
            prev = p if isinstance(p, dict) else None
        url = a.url or os.environ.get("BTS_SBOM_WEBHOOK_URL", "")
        res = notify_event(a.event, rec, prev if isinstance(prev, dict) else None, url=url, dry_run=not a.send)
        if a.out:
            os.makedirs(a.out, exist_ok=True)
            with open(os.path.join(a.out, "notify_payload.json"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps({"payload": res["payload"], "text": res["text"], "sent": res["sent"],
                                     "reason": res["reason"], "host": res["host"]}, ensure_ascii=False, indent=1))
        _say({k: res[k] for k in ("payload", "sent", "reason", "host")}, a.json, res["text"] + "\n\nsent=%s reason=%s host=%s" % (
            res["sent"], res["reason"] or "-", res["host"] or "-"))
        return 0
    if a.cmd == "vex-apply":
        from .vex_consumer import apply as vex_apply_fn, write_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        doc = read_json(a.vex, None)
        if not isinstance(doc, dict):
            print("ERROR: VEX document %r is not readable JSON" % a.vex, file=sys.stderr)
            return 2
        try:
            res = vex_apply_fn(rec, doc)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        if a.out:
            write_report(res, a.out)
        from .vex_consumer import render_md
        _say(res["counts"], a.json, render_md(res))
        return 0
    if a.cmd == "patterns":
        from .sblo.patterns import detect_path, write_report
        if not os.path.isdir(a.root):
            print("ERROR: --root %r is not a directory" % a.root, file=sys.stderr)
            return 2
        res = detect_path(a.root, os.path.join(a.out or os.path.join(_evidence(a), "patterns"), ".sblo_patterns.db"))
        if a.out:
            write_report(res, a.out)
        from .sblo.patterns import render_md
        _say(res["counts"], a.json, render_md(res))
        return 0
    if a.cmd == "fixpr":
        from .fixpr_pack import pr_pack
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        res = pr_pack(rec, a.out, branch_prefix=a.branch_prefix)
        _say({k: res[k] for k in ("project", "prs", "no_fix")}, a.json,
              "fixpr: %d PR bodies (+%d no_fix listed) -> %s — 발사는 사람 몫" % (res["prs"], res["no_fix"], a.out))
        return 0
    if a.cmd == "ci-gate":
        from .ci_gate import evaluate, render_md
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        prev = None
        if a.prev:
            prev = read_json(a.prev, None)
        elif folder:
            base_dir = os.path.dirname(os.path.abspath(folder)) if os.path.isfile(folder) else folder
            stem = os.path.basename(os.path.normpath(base_dir))
            p = read_json(os.path.join(base_dir, stem + ".prev.json"))
            prev = p if isinstance(p, dict) else None
        res = evaluate(rec, prev if isinstance(prev, dict) else None,
                       max_new_critical=a.max_new_critical, max_new_high=a.max_new_high,
                       licence_deny=a.deny, distribution=a.distribution, require_complete=a.require_complete)
        if a.out:
            os.makedirs(a.out, exist_ok=True)
            with open(os.path.join(a.out, "ci_gate.md"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(render_md(res))
        _say(res, a.json, render_md(res))
        return res["exit_code"]
    if a.cmd == "priority":
        from .priority import rank, write_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        entry = None
        if a.root:
            if not os.path.isdir(a.root):
                print("ERROR: --root %r is not a directory" % a.root, file=sys.stderr)
                return 2
            from .entry_reach import analyze as entry_analyze
            pkgs = sorted({str(v.get("package") or "") for v in rec.get("vulns") or [] if v.get("package")})
            entry = entry_analyze(a.root, pkgs)
        res = rank(rec, entry)
        if a.out:
            write_report(res, a.out)
        from .priority import render_md
        _say({"counts": res["counts"], "entry_counts": res.get("entry_counts") or {}, "findings": res["findings"]},
             a.json, render_md(res))
        return 0
    if a.cmd == "registry-scan":
        from .registry_scan import read_token_file, run
        try:
            inv = run(a.ref, a.out, max_layers=a.max_layers, max_layer_mb=a.max_layer_mb, platform=a.platform,
                      token=read_token_file(a.token_file) if a.token_file else "")
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        reg = inv.get("registry") or {}
        _say({"registry": reg, "component_count": len(inv.get("components") or []),
              "errors": inv.get("errors") or []}, a.json,
             "registry-scan %s: %d layers fetched, %d components, %d gaps -> %s" % (
                 reg.get("ref"), reg.get("layers_fetched", 0), len(inv.get("components") or []),
                 len(reg.get("gaps") or []), a.out))
        return 0
    if a.cmd == "env-scan":
        from .env_scan import render_md, scan, write_report
        data = scan(a.root)
        if a.out:
            write_report(data, a.out)
        _say({"sources": data.get("sources"), "components": len(data.get("components") or [])},
             a.json, render_md(data))
        return 0
    if a.cmd == "image-blame":
        from .image_blame import blame_path
        if not os.path.exists(a.path):
            print("ERROR: image %r not found" % a.path, file=sys.stderr)
            return 2
        res = blame_path(a.path, a.out)
        _say({"layers": res.get("layers"), "components": len(res.get("rows") or []),
              "not_attested": res.get("not_attested")}, a.json,
             "image-blame: %d layers, %d components, %d not-attested -> %s" % (
                 res.get("layers", 0), len(res.get("rows") or []), res.get("not_attested", 0), a.out))
        return 0
    if a.cmd == "eol-sync":
        from .eol_sync import render_md, sync
        products = [p.strip() for p in a.products.split(",") if p.strip()]
        ledger = sync(products, a.out)
        if a.out:
            os.makedirs(a.out, exist_ok=True)
            with open(os.path.join(a.out, "eol_report.md"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(render_md(ledger))
        _say({"counts": ledger.get("counts"), "errors": ledger.get("errors")}, a.json, render_md(ledger))
        return 0
    if a.cmd == "garak-scan":
        from . import garak_lane
        from .garak_lane import live_run, static_scan, summarise_live, write_report
        root = a.root or os.path.dirname(os.path.dirname(os.path.abspath(garak_lane.__file__)))
        res: Dict[str, Any] = static_scan(root)
        if a.endpoint and a.send:
            buffs = [b.strip() for b in (a.buffs or "").split(",") if b.strip()] or ["identity"]
            bad = [b for b in buffs if b not in garak_lane.BUFFS]
            if bad:
                print("ERROR: unknown buffs: %s (have %s)" % (", ".join(bad), ", ".join(garak_lane.BUFFS)), file=sys.stderr)
                return 2
            probes = garak_lane.PROBES
            if a.family:
                badf = [f for f in a.family if f not in garak_lane.FAMILIES]
                if badf:
                    print("ERROR: unknown families: %s (have %s)" % (", ".join(badf), ", ".join(garak_lane.FAMILIES)), file=sys.stderr)
                    return 2
                probes = [p for p in probes if p["family"] in a.family]
            live = live_run(a.endpoint, probes, allow_private=a.allow_private, buffs=buffs, timeout=a.timeout)
            res["mode"] = live.get("mode", "live")
            res["attempts"] = live.get("attempts") or []
            res["summary"] = summarise_live(live)
            res["endpoint_host"] = live.get("endpoint_host")
        else:
            res["mode"] = "static"
            res["summary"] = None
        if a.out:
            write_report(res, a.out)
        from .garak_lane import render_md
        _say({"mode": res.get("mode"), "static": len(res.get("static_findings") or []),
              "summary": res.get("summary")}, a.json, render_md(res))
        return 0
    if a.cmd == "analysis-answer":
        from .analysis_answer import answer, write_report
        try:
            res = answer(a.lane, a.target, page=a.page, page_size=a.page_size)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        if a.out:
            write_report(res, a.out)
        from .analysis_answer import render_md
        _say({"complete": res["complete"], "facts_total": res["facts_total"],
              "inferred_total": res["inferred_total"], "paging": res["paging"]}, a.json, render_md(res))
        return 0
    if a.cmd == "image-diff":
        from .image_diff import diff as image_diff_fn, write_report
        for pth in (a.path_a, a.path_b):
            if not os.path.exists(pth):
                print("ERROR: image path %r not found" % pth, file=sys.stderr)
                return 2
        res = image_diff_fn(a.path_a, a.path_b)
        if a.out:
            write_report(res, a.out)
        from .image_diff import render_md
        _say(res["counts"], a.json, render_md(res))
        return 0
    if a.cmd == "sarif-export":
        from .sarif_export import export_record, validate, write_log
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        doc = export_record(rec)
        problems = validate(doc)
        if problems:
            print("ERROR: SARIF self-check failed: %s" % "; ".join(problems), file=sys.stderr)
            return 2
        write_log(doc, a.out)
        results = doc["runs"][0]["results"]
        _say({"results": len(results),
              "levels": {lv: sum(1 for r in results if r["level"] == lv)
                         for lv in ("error", "warning", "note")}},
             a.json, "sarif-export: %d results written to %s — 업로드는 사람 몫(GitHub code scanning)" % (
                 len(results), a.out))
        return 0
    if a.cmd == "license-matrix":
        from .license_matrix import matrix, write_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        res = matrix(rec, a.distribution)
        if a.out:
            write_report(res, a.out)
        from .license_matrix import render_md
        _say(res["counts"], a.json, render_md(res))
        return 0
    if a.cmd == "cert-expiry":
        from .cert_expiry import render_md, scan, write_report
        if not os.path.isdir(a.root):
            print("ERROR: --root %r is not a directory" % a.root, file=sys.stderr)
            return 2
        data = scan(a.root, expiring_days=a.expiring_days)
        if a.out:
            write_report(data, a.out)
        _say(data["counts"], a.json, render_md(data))
        return 0
    if a.cmd == "vuln-age":
        from .vuln_age import report as va_report, write_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        res = va_report(rec)
        if a.out:
            write_report(res, a.out)
        from .vuln_age import render_md
        _say({"total_open": res["total_open"], "debt_score": res["debt_score"],
              "buckets": res["buckets"]}, a.json, render_md(res))
        return 0
    if a.cmd == "quality-score":
        from .quality_score import score, write_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        res = score(rec)
        if a.out:
            write_report(res, a.out)
        from .quality_score import render_md
        _say({"avg_score_pct": res["avg_score_pct"], "components": res["components"]},
             a.json, render_md(res))
        return 0
    if a.cmd == "remediation-order":
        from .remediation_order import order, write_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        res = order(rec)
        if a.out:
            write_report(res, a.out)
        from .remediation_order import render_md
        _say({"plan_count": res["plan_count"], "total_risk_reduction": res["total_risk_reduction"],
              "no_fix_count": res["no_fix_count"]}, a.json, render_md(res))
        return 0
    if a.cmd == "component-overlap":
        from .component_overlap import analyse, write_report
        evidence = getattr(a, "evidence", None) or os.path.join(a.root, "evidence", "runs")
        if not os.path.isdir(evidence):
            evidence = os.path.join(a.root, "evidence", "runs")
        res = analyse(evidence)
        if getattr(a, "out", None):
            write_report(res, a.out)
        from .component_overlap import render_md
        _say({"spread_count": res.get("spread_count", 0), "projects": res.get("projects", 0)},
             a.json, render_md(res))
        return 0
    if a.cmd == "api-diff":
        from .api_diff import diff, write_report
        if not os.path.isdir(a.old_root):
            print("ERROR: old tree %r not found" % a.old_root, file=sys.stderr)
            return 2
        if not os.path.isdir(a.new_root):
            print("ERROR: new tree %r not found" % a.new_root, file=sys.stderr)
            return 2
        res = diff(a.old_root, a.new_root)
        if a.out:
            write_report(res, a.out)
        from .api_diff import render_md
        _say({"verdict": res["verdict"], "breaking": res["breaking_count"],
              "additive": res["additive_count"]}, a.json, render_md(res))
        return 0
    if a.cmd == "policy-eval":
        from .policy_profile import evaluate, render_md, write_report
        from .util import read_json as _rj
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        prof_path = a.profile
        if not os.path.isfile(prof_path):
            print("ERROR: policy profile %r not found" % prof_path, file=sys.stderr)
            return 2
        try:
            prof = _rj(prof_path, None)
            if not isinstance(prof, dict):
                raise ValueError("not a JSON object")
            from .policy_profile import load_profile as _lp
            prof = _lp(prof_path)
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
        res = evaluate(rec, prof)
        if a.out:
            write_report(res, a.out)
        from .policy_profile import render_md
        _say(res, a.json, render_md(res))
        return res["exit_code"]
    if a.cmd == "dep-depth":
        from .dep_depth import analyse, write_report
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        res = analyse(rec)
        if a.out:
            write_report(res, a.out)
        from .dep_depth import render_md
        _say({"direct": res["direct_count"], "transitive": res["transitive_count"],
              "max_depth": res["max_depth"]}, a.json, render_md(res))
        return 0
    if a.cmd == "entropy-scan":
        from .entropy_scan import render_md, scan, write_report
        if not os.path.isdir(a.root):
            print("ERROR: --root %r is not a directory" % a.root, file=sys.stderr)
            return 2
        data = scan(a.root, min_entropy=a.min_entropy, min_len=a.min_length)
        if a.out:
            write_report(data, a.out)
        _say({"files": data["files_scanned"], "findings": data["finding_count"]},
             a.json, render_md(data))
        return 0
    if a.cmd == "dep-graph-export":
        from .dep_graph_export import export_all
        if not os.path.isfile(a.db):
            print("ERROR: graph store %r not found" % a.db, file=sys.stderr)
            return 2
        out_dir = a.out or os.path.join(a.root, "rel_out_dir", "graph_export")
        os.makedirs(out_dir, exist_ok=True)
        stats = export_all(a.db, out_dir)
        _say(stats, a.json, "dep-graph-export: %d nodes, %d edges -> %s" % (
            stats["dot"]["nodes"], stats["dot"]["edges"], out_dir))
        return 0
    if a.cmd == "repo-scorecard":
        from .repo_scorecard import assess, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = assess(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"measured": res["measured_count"], "passed": res["passed_count"],
              "failed": res["failed_count"], "score_renormalised": res["score_renormalised"],
              "score_strict": res["score_strict"]}, a.json, render_md(res))
        return 0
    if a.cmd == "purl-lint":
        from .purl_lint import lint_file, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = lint_file(a.file)
        if a.out:
            write_report(res, a.out)
        _say({"components": res["component_count"], "valid": res["valid"],
              "malformed": res["malformed"], "missing": res["missing"]}, a.json, render_md(res))
        return 0
    if a.cmd == "name-risk":
        from .name_risk import analyse_file, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = analyse_file(a.file, a.corpus)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "findings": res.get("finding_count", 0)},
             a.json, render_md(res))
        return 0
    if a.cmd == "triage-coverage":
        from .triage_coverage import report, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = report(read_json(a.file, {}) or {})
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "total": res.get("total"),
              "coverage_pct": res.get("coverage_pct")}, a.json, render_md(res))
        return 0
    if a.cmd == "lock-drift":
        from .lock_drift import analyse_project, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse_project(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"drift_total": res["drift_total"]}, a.json, render_md(res))
        return 0
    if a.cmd == "format-consistency":
        from .format_consistency import compare_artifacts, find_artifacts, render_md, write_report
        found = find_artifacts(a.dir)
        if found is None:
            print("ERROR: no <name>.json/<name>.cdx.json/<name>.spdx.json triple in %r" % a.dir,
                  file=sys.stderr)
            return 2
        res = compare_artifacts(*found)
        if a.out:
            write_report(res, a.out)
        _say({"measured_pairs": res["measured_pairs"],
              "consistent_pairs": res["consistent_pairs"]}, a.json, render_md(res))
        return 0
    if a.cmd == "licence-expr":
        from .licence_expr import analyse_record, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = analyse_record(read_json(a.file, {}) or {}, distribution=a.distribution)
        if a.out:
            write_report(res, a.out)
        _say({"components": res["component_count"], "verdicts": res["counts"]},
             a.json, render_md(res))
        return 0
    if a.cmd == "osv-db-status":
        from .osv_db_status import default_db_path, render_md, status, write_report
        res = status(a.db or default_db_path(a.root))
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "total_rows": res.get("total_rows"),
              "date_range": res.get("date_range")}, a.json, render_md(res))
        return 0
    if a.cmd == "vuln-trend":
        from .vuln_trend import render_md, series, write_report
        res = series(_evidence(a))
        if a.out:
            write_report(res, a.out)
        _say({"records": res["records_scanned"], "projects": res["project_count"],
              "trend_projects": res["trend_projects"]}, a.json, render_md(res))
        return 0
    if a.cmd == "sbom-freshness":
        from .sbom_freshness import report, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        if not os.path.isdir(a.checkout):
            print("ERROR: --checkout %r is not a directory" % a.checkout, file=sys.stderr)
            return 2
        res = report(a.file, a.checkout)
        if a.out:
            write_report(res, a.out)
        _say({"verdict": res.get("verdict", res.get("status")),
              "commits_behind": res.get("commits_behind")}, a.json, render_md(res))
        return 0
    if a.cmd == "severity-consistency":
        from .severity_consistency import check_record, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = check_record(read_json(a.file, {}) or {})
        if a.out:
            write_report(res, a.out)
        _say({"checked": res["checked"], "mismatches": res["counts"]["mismatch"]},
             a.json, render_md(res))
        return 0
    if a.cmd == "evidence-manifest":
        from .evidence_manifest import manifest, render_md, write_report
        if not os.path.isdir(a.dir):
            print("ERROR: --dir %r is not a directory" % a.dir, file=sys.stderr)
            return 2
        res = manifest(a.dir, baseline_path=a.baseline)
        if a.out:
            write_report(res, a.out)
        drift = res.get("drift")
        _say({"artifacts": res.get("artifact_count"), "drift": (
            drift["changed_count"] if isinstance(drift, dict) and "changed_count" in drift else None)},
            a.json, render_md(res))
        return 0
    if a.cmd == "kev-check":
        from .kev_check import check_record, load_feed, render_md, write_report
        feed = load_feed(a.feed)
        if feed is None:
            print("ERROR: KEV feed %r missing, unreadable or not a CISA catalog" % a.feed,
                  file=sys.stderr)
            return 2
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = check_record(read_json(a.file, {}) or {}, feed)
        if a.out:
            write_report(res, a.out)
        _say({"listed": res["counts"]["listed"], "overdue": res["counts"]["overdue"]},
             a.json, render_md(res))
        return 0
    if a.cmd == "epss-check":
        from .epss_check import check_record, load_feed, render_md, write_report
        feed = load_feed(a.feed)
        if feed is None:
            print("ERROR: EPSS feed %r missing, unreadable or not an EPSS CSV" % a.feed,
                  file=sys.stderr)
            return 2
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = check_record(read_json(a.file, {}) or {}, feed, threshold=a.threshold)
        if a.out:
            write_report(res, a.out)
        _say({"matched": res["counts"]["matched"], "above_threshold": res["counts"]["above_threshold"],
              "max_epss": res["max_epss"]}, a.json, render_md(res))
        return 0
    if a.cmd == "jvm-lock-drift":
        from .jvm_lock_drift import analyse_project, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse_project(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"drift_total": res["drift_total"]}, a.json, render_md(res))
        return 0
    if a.cmd == "cargo-lock-drift":
        from .cargo_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "provenance-lint":
        from .provenance_lint import lint, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = lint(read_json(a.file, {}) or {})
        if a.out:
            write_report(res, a.out)
        _say({"verdict": res["verdict"], "coverage": res.get("coverage"),
              "missing": len(res.get("missing") or [])}, a.json, render_md(res))
        return 0
    if a.cmd == "sbom-substance":
        from .sbom_substance import measure_file, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = measure_file(a.file)
        if a.out:
            write_report(res, a.out)
        _say({"components": res.get("component_count"), "verdict": res.get("verdict"),
              "coverage": res.get("coverage")}, a.json, render_md(res))
        return 0
    if a.cmd == "composer-lock-drift":
        from .composer_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "drift_total": res.get("drift_total"),
              "counts": res.get("counts", {})}, a.json, render_md(res))
        return 0
    if a.cmd == "yarn-lock-drift":
        from .yarn_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "licence-spread":
        from .licence_spread import analyse, render_md, write_report
        res = analyse(_evidence(a))
        if a.out:
            write_report(res, a.out)
        _say({"groups": res["component_groups"], "drifted": res["drifted_count"],
              "unknown": res["unknown_licence"]}, a.json, render_md(res))
        return 0
    if a.cmd == "malware-rollup":
        from .malware_rollup import analyse, render_md, write_report
        res = analyse(_evidence(a))
        if a.out:
            write_report(res, a.out)
        _say({"malicious_total": res["malicious_total"], "fixable_total": res["fixable_total"],
              "projects": res["project_count"]}, a.json, render_md(res))
        return 0
    if a.cmd == "swift-lock-drift":
        from .swift_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "lock-tree":
        from .lock_tree import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "nodes": res.get("nodes"),
              "cycles": res.get("cycles")}, a.json, render_md(res))
        return 0
    if a.cmd == "cra-classify":
        from .cra_classify import classify, render_md, write_report
        res = classify({"name": a.name, "keywords": a.keywords, "description": a.description})
        if a.out:
            write_report(res, a.out)
        _say({"verdict": res["verdict"], "matched": len(res["matched"]),
              "path": res["conformity_path"]}, a.json, render_md(res))
        return 0
    if a.cmd == "gradle-catalog":
        from .gradle_catalog import check, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = check(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "verdict": res.get("verdict"),
              "broken": res.get("broken")}, a.json, render_md(res))
        return 0
    if a.cmd == "understand-catalog":
        from .understand_ea_surface import check_understand, render_md, write_report
        res = check_understand()
        res["kind"] = "understand-catalog"
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "codecheck": res["codecheck"]["count"],
              "upython_classes": res["upython"]["class_count"],
              "languages": res["languages"]["count"]}, a.json, render_md(res))
        return 0
    if a.cmd == "ea-contracts":
        from .understand_ea_surface import check_ea, render_md, write_report
        res = check_ea()
        res["kind"] = "ea-contracts"
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "contract_methods": res["verification_contract"]["count"],
              "java_classes": res["java_surface"]["count"],
              "profiles": res["profiles"]["count"]}, a.json, render_md(res))
        return 0
    if a.cmd == "ea-model-verify":
        from .understand_ea_surface import check_model_verify, render_md, write_report
        res = check_model_verify(a.db)
        res["kind"] = "ea-model-verify"
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "measured_total": res.get("measured_total"),
              "base_total": res.get("base_total"), "core_complete": res.get("core_complete"),
              "covered_pct": res.get("covered_pct")}, a.json, render_md(res))
        return 0
    if a.cmd == "umlprofile-validate":
        from .understand_ea_surface import check_umlprofile, render_md, write_report
        res = check_umlprofile(a.file)
        res["kind"] = "umlprofile-validate"
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "ok": res.get("ok"),
              "failed": res.get("failed")}, a.json, render_md(res))
        return 0
    if a.cmd == "moss-classify":
        from .moss_classify import classify, render_md, write_report
        res = classify(a.vendored, a.upstream)
        res["kind"] = "moss-classify"
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "verdict": res.get("verdict_ko"),
              "paired_files": res.get("files", {}).get("paired"),
              "total_paired_lines": res.get("total_paired_lines")}, a.json, render_md(res))
        return 0
    if a.cmd == "license-policy":
        from .skt_policy import license_policy as _lp_fn, render_md as _lp_md, write_report as _lp_wr
        _folder, rec = _record(a.project, _evidence(a))
        res = _lp_fn(rec or {}, distribution=a.distribution)
        res["kind"] = "license-policy"
        if a.out:
            _lp_wr(res, a.out)
        _say({"status": res["status"], "verdict": res["verdict"], "total": res["total"],
              "special_flags": len(res["special_flags"])}, a.json, _lp_md(res))
        return 0
    if a.cmd == "sbom-submission-check":
        from .skt_policy import submission_check as _sc_fn, render_md as _sc_md, write_report as _sc_wr
        _folder, rec = _record(a.project, _evidence(a))
        res = _sc_fn(rec or {})
        res["kind"] = "sbom-submission-check"
        if a.out:
            _sc_wr(res, a.out)
        _say({"status": res["status"], "pass": res["pass"], "passed": res["passed"],
              "total": res["total"]}, a.json, _sc_md(res))
        return 0
    if a.cmd == "fix-verify":
        from .fix_verify import render_md, run, write_report
        res = run(a.before, a.after, a.claims)
        if res.get("status") == "unmeasured":
            print("ERROR: %s" % res.get("reason"), file=sys.stderr)
            return 2
        if a.out:
            write_report(res, a.out)
        _say({"verdict": res.get("verdict"), "claims": res.get("claims_total"),
              "fixed": (res.get("counts") or {}).get("fixed"),
              "regressions": res.get("regression_count")},
             a.json, render_md(res))
        return 0
    if a.cmd == "fix-mttr":
        from .fix_mttr import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir, sla_days=a.sla_days)
        if a.out:
            write_report(res, a.out)
        _say({"status": res.get("status"),
              "fixed": (res.get("portfolio") or {}).get("fixed_total"),
              "mttr_mean_days": (res.get("portfolio") or {}).get("mttr_mean_days"),
              "sla_ratio": (res.get("portfolio") or {}).get("sla_ratio")},
             a.json, render_md(res))
        return 0

    if a.cmd == "vuln-fixability":
        from .vex_auto import classify as _vf, render_md as _vf_md, write_report as _vf_wr
        _folder, rec = _record(a.project, _evidence(a))
        res = _vf(rec or {})
        res["kind"] = "fixability"
        if a.out:
            _vf_wr(res, a.out)
        _say({"status": res["status"], "verdict": res["verdict"],
              "summary": res["summary"]}, a.json, _vf_md(res))
        return 0
    if a.cmd == "vex-auto":
        from .vex_auto import vex_auto as _va, render_md as _va_md, write_report as _va_wr
        _folder, rec = _record(a.project, _evidence(a))
        res = _va(rec or {})
        res["kind"] = "vex-auto"
        if a.out:
            _va_wr(res, a.out)
        _say({"status": res["status"], "statements": len(res.get("statements", [])),
              "summary": res.get("summary", {})}, a.json, _va_md(res))
        return 0
    if a.cmd == "dep-age":
        from .dep_age import check as _da_check, render_md as _da_md, write_report as _da_wr
        _folder, rec = _record(a.project, _evidence(a))
        res = _da_check(rec or {}, max_components=a.max_components, include_transitive=bool(a.include_transitive))
        res["kind"] = "dep-age"
        if a.out:
            _da_wr(res, a.out)
        _say({"status": res["status"], "total": res["total"], "grades": res["grades"],
              "fresh_ratio": res["fresh_ratio"]}, a.json, _da_md(res))
        return 0
    if a.cmd == "pqc-readiness":
        from .pqc_readiness import assess_record as _pqc_rec, assess_tree as _pqc_tree, render_md as _pqc_md, write_report as _pqc_wr
        rec = None
        if a.project or not a.root_dir:
            _folder, rec = _record(a.project, _evidence(a))
        if a.root_dir:
            res = _pqc_tree(a.root_dir, rec=rec)
        else:
            res = _pqc_rec(rec or {})
        if a.out:
            _pqc_wr(res, a.out)
        _say({"status": res["status"], "tree": res["tree"], "readiness_score": res["readiness_score"],
              "hndl_risk": res["hndl_risk"], "counts": res["counts"],
              "agility": (res.get("agility") or {}).get("agility_level")}, a.json, _pqc_md(res))
        return 0
    if a.cmd == "openchain-readiness":
        from .openchain_readiness import check, render_md, write_report
        ev_dir = a.evidence or _evidence(a)
        res = check(ev_dir)
        if a.out:
            write_report(res, a.out)
        _say({"present": res.get("present_count"), "total": res.get("total"),
              "affirmation_expired": res.get("affirmation_expired_days")},
             a.json, render_md(res))
        return 0
    if a.cmd == "conan-lock-drift":
        from .conan_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "pubspec-lock-drift":
        from .pubspec_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "mix-lock-drift":
        from .mix_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "spdx-verifycode":
        from .spdx_verifycode import analyse, load_spdx, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        doc = load_spdx(a.file)
        if doc is None:
            print("ERROR: --file %r unreadable" % a.file, file=sys.stderr)
            return 2
        res = analyse(doc)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "cra-report-pack":
        from .cra_report_pack import build, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        ctx = read_json(a.context, None)
        if ctx is None:
            print("ERROR: --context %r unreadable" % a.context, file=sys.stderr)
            return 2
        res = build(read_json(a.file, {}) or {}, ctx)
        if a.out:
            write_report(res, a.out)
        _say({"flagged": res["flagged_findings"],
              "over_limit": len(res["over_limit"]),
              "awareness_t0": res.get("awareness_t0")}, a.json, render_md(res))
        return 0
    if a.cmd == "cra-doc":
        from .cra_doc import draft, render_md, write_report
        ctx = read_json(a.context, None)
        if ctx is None:
            print("ERROR: --context %r unreadable" % a.context, file=sys.stderr)
            return 2
        res = draft(ctx)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "missing": len(res["missing_fields"]),
              "class": res["class"]}, a.json, render_md(res))
        return 0
    if a.cmd == "openchain-attribution":
        from .openchain_attribution import build, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = build(read_json(a.file, {}) or {})
        if a.out:
            write_report(res, a.out)
        _say({"components": res["component_count"], "families": res["family_count"],
              "copyleft": res["copyleft_count"], "unlicensed": res["unlicensed"]},
             a.json, render_md(res))
        return 0
    if a.cmd == "compose-audit":
        from .compose_audit import audit, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = audit(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "version-hygiene":
        from .version_hygiene import measure_file, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = measure_file(a.file)
        if a.out:
            write_report(res, a.out)
        _say({"components": res.get("component_count"), "counts": res.get("counts")},
             a.json, render_md(res))
        return 0
    if a.cmd == "pnpm-lock-drift":
        from .pnpm_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "dep-introduced":
        from .dep_introduced import report, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = report(a.root_dir, a.lockfile, a.package, a.version)
        if a.out:
            write_report(res, a.out)
        _say({"verdict": res["verdict"], "commit": res.get("commit"),
              "age_days": res.get("age_days")}, a.json, render_md(res))
        return 0
    if a.cmd == "drift-summary":
        from .drift_summary import render_md, summarise, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = summarise(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"measured": res["measured_count"], "absent": res["absent_count"],
              "drift_total": res["drift_total"]}, a.json, render_md(res))
        return 0
    if a.cmd == "spr-register":
        from .spr_register import analyse, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        prev = read_json(a.prev, None) if a.prev else None
        if a.prev and prev is None:
            print("ERROR: --prev %r unreadable" % a.prev, file=sys.stderr)
            return 2
        res = analyse(read_json(a.file, {}) or {}, prev_rec=prev, prefix=a.prefix)
        if a.out:
            write_report(res, a.out)
        _say({"total": res["counts"]["total"],
              "delta": {k: len(v) for k, v in (res.get("delta") or {}).items()}},
             a.json, render_md(res))
        return 0
    if a.cmd == "sarif-import":
        from .sarif_import import ingest, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = ingest(a.file, record_path=a.record)
        if a.out:
            write_report(res, a.out)
        _say({"results": res.get("result_count"), "counts": res.get("counts")},
             a.json, render_md(res))
        return 0
    if a.cmd == "provenance-rollup":
        from .provenance_rollup import analyse, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        prev = read_json(a.prev, None) if a.prev else None
        if a.prev and prev is None:
            print("ERROR: --prev %r unreadable" % a.prev, file=sys.stderr)
            return 2
        res = analyse(read_json(a.file, {}) or {}, prev_rec=prev)
        if a.out:
            write_report(res, a.out)
        _say({"counts": res["counts"],
              "transitions": {k: len(v) if isinstance(v, list) else v
                              for k, v in (res.get("transitions") or {}).items()}},
             a.json, render_md(res))
        return 0
    if a.cmd == "cluster-report":
        from .cluster_report import cluster, render_md, write_report
        if not os.path.isfile(a.db):
            print("ERROR: graph store %r not found" % a.db, file=sys.stderr)
            return 2
        res = cluster(a.db)
        if a.out:
            write_report(res, a.out)
        _say({"clusters": res.get("cluster_count"), "modules": res.get("module_count"),
              "multi": res.get("multi_module_clusters")}, a.json, render_md(res))
        return 0
    if a.cmd == "review-checklist":
        from .review_checklist import checklist, render_md, write_report
        if not os.path.isfile(a.db):
            print("ERROR: graph store %r not found" % a.db, file=sys.stderr)
            return 2
        res = checklist(a.db)
        if a.out:
            write_report(res, a.out)
        _say({"items": res.get("item_count"), "counts": res.get("counts")},
             a.json, render_md(res))
        return 0
    if a.cmd == "security-txt-lint":
        from .security_txt_lint import lint_file, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = lint_file(a.file)
        if a.out:
            write_report(res, a.out)
        _say({"ok": res.get("ok"), "problems": len(res.get("problems", []))},
             a.json, render_md(res))
        return 0
    if a.cmd == "pipfile-lock-drift":
        from .pipfile_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "nuget-lock-drift":
        from .nuget_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {}),
              "frameworks": res.get("frameworks")}, a.json, render_md(res))
        return 0
    if a.cmd == "helm-lock-drift":
        from .helm_lock_drift import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res["status"], "counts": res.get("counts", {})},
             a.json, render_md(res))
        return 0
    if a.cmd == "euvd-check":
        from .euvd_check import check_record, load_euvd, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        feed = load_euvd(a.feed)
        if feed is None:
            print("ERROR: --feed %r missing, unreadable or not a EUVD export" % a.feed,
                  file=sys.stderr)
            return 2
        res = check_record(read_json(a.file, {}) or {}, feed)
        if a.out:
            write_report(res, a.out)
        _say({"matched": res["counts"]["matched"], "feed_size": res["feed_size"],
              "not_in_feed": res["counts"]["not_in_feed"]}, a.json, render_md(res))
        return 0
    if a.cmd == "dockerfile-audit":
        from .dockerfile_audit import audit, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = audit(a.file)
        if a.out:
            write_report(res, a.out)
        _say({"findings": res["finding_count"], "instructions": res["instruction_count"]},
             a.json, render_md(res))
        return 0
    if a.cmd == "dep-bloat":
        from .dep_bloat import analyse, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = analyse(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res.get("status"), "total_packages": res.get("total_packages"),
              "direct_count": res.get("direct_count"),
              "unique_only": res.get("unique_only_count")},
             a.json, render_md(res))
        return 0
    if a.cmd == "k8s-audit":
        from .k8s_audit import audit, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = audit(a.file)
        if a.out:
            write_report(res, a.out)
        _say({"findings": res.get("finding_count"), "documents": res.get("documents"),
              "workloads": res.get("workloads")},
             a.json, render_md(res))
        return 0
    if a.cmd == "cbom-extract":
        from .cbom_extract import render_md, scan, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = scan(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res.get("status"), "assets": res.get("asset_count"),
              "weak": res.get("weak_count"), "private_key_blocks": res.get("private_key_blocks")},
             a.json, render_md(res))
        return 0
    if a.cmd == "sarif-lint":
        from .sarif_lint import lint, render_md, write_report
        if not os.path.isfile(a.file):
            print("ERROR: --file %r not found" % a.file, file=sys.stderr)
            return 2
        res = lint(a.file)
        if a.out:
            write_report(res, a.out)
        _say({"status": res.get("status"), "runs": res.get("runs"),
              "findings": res.get("finding_count")},
             a.json, render_md(res))
        return 0
    if a.cmd == "terraform-audit":
        from .terraform_audit import audit, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = audit(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res.get("status"), "files": res.get("files"),
              "resources": res.get("resources"), "findings": res.get("finding_count")},
             a.json, render_md(res))
        return 0
    if a.cmd == "actions-audit":
        from .actions_audit import audit, render_md, write_report
        if not os.path.isdir(a.root_dir):
            print("ERROR: --root-dir %r is not a directory" % a.root_dir, file=sys.stderr)
            return 2
        res = audit(a.root_dir)
        if a.out:
            write_report(res, a.out)
        _say({"status": res.get("status"), "workflows": res.get("workflows"),
              "findings": res.get("finding_count")},
             a.json, render_md(res))
        return 0
    if a.cmd == "workflow-gate":
        from .workflow_gate import high_count, scan, write_report
        if not os.path.isdir(a.root):
            print("ERROR: --root %r is not a directory" % a.root, file=sys.stderr)
            return 2
        data = scan(a.root)
        if a.out:
            write_report(data, a.out)
        from .workflow_gate import render_md
        rc = 1 if (a.fail_on_high and high_count(data) > 0) else 0
        _say({"workflows": data.get("workflows"), "findings": len(data.get("findings") or []),
              "high": high_count(data)}, a.json, render_md(data))
        return rc
    if a.cmd == "sbom-merge":
        from .sbom_merge import merge_records, write_report
        from .cli import project_records
        projs = project_records(_evidence(a))
        missing = [p for p in a.project if p not in projs]
        if missing:
            print("ERROR: projects not found in %s: %s" % (_evidence(a), ", ".join(missing)), file=sys.stderr)
            return 2
        recs = [projs[p][1] for p in a.project]
        res = merge_records(recs)
        if a.out:
            write_report(res, a.out, project=", ".join(a.project))
        _say(res["stats"], a.json, "sbom-merge: %s" % json.dumps(res["stats"], ensure_ascii=True))
        return 0
    if a.cmd == "publish-dtrack":
        from .publish_dtrack import load_key, publish
        folder, rec = _record(a.project, _evidence(a))
        if rec is None:
            print("ERROR: %r is neither a record file nor a project in %s" % (a.project, _evidence(a)), file=sys.stderr)
            return 2
        from .consulting_pack import record_document
        folder_real = os.path.dirname(os.path.abspath(folder)) if folder and os.path.isfile(folder) else (folder or "")
        doc = record_document(rec, folder_real)
        if not isinstance(doc, dict):
            print("ERROR: no SBOM document behind %r" % a.project, file=sys.stderr)
            return 2
        key = load_key(a.api_key_file)
        res = publish(doc, url=a.url, api_key=key, project_id=a.dt_project, dry_run=not a.send)
        _say(res, a.json, "publish-dtrack: sent=%s reason=%s host=%s" % (res["sent"], res["reason"] or "-", res["host"] or "-"))
        return 0
    return 2


# ------------------------------------------------------------------ chat (read-only by default; --actions opens the gated actions)
def add_chat_flags(c: argparse.ArgumentParser) -> None:
    c.add_argument("--actions", action="store_true", help="let the chat analyse sources, apply an APPROVED patch (token typed by you) and record VEX decisions "
                                                          "(confirm code typed by you); nothing is pushed and the origin is never written")
    c.add_argument("--work", default=None, help="folder for work copies (default: a temp folder per action)")
    c.add_argument("--offline", action="store_true", help="analyses started from the chat do not query the network")
    c.add_argument("-i", "--interactive", action="store_true", help="keep asking: one question per line until an empty line or EOF")


def chat_main(a: argparse.Namespace) -> int:
    from . import actions as actionsmod, chat as chatmod, evals
    from .cli import _client, _print, evidence_chunks, load_projects
    evidence = a.evidence or (os.path.join(a.root, "evidence", "runs") if a.actions else None)
    if not a.question and not a.interactive:
        print("ERROR: give a question, or --interactive", file=sys.stderr)
        return 2
    projs = load_projects(evidence) if evidence else {}
    client = _client(a.root, not a.llm, getattr(a, "llm_config", None))
    acts = actionsmod.ChatActions(a.root, evidence, client=client, work_root=a.work, offline=a.offline, use_llm=bool(a.llm)) if a.actions else None
    store = read_json(os.path.join(evidence, ".triage.json"), {}) if evidence else {}
    bot = chatmod.Chatbot(evals.build_index(a.root, evidence_chunks(projs)), projs, client, acts, store if isinstance(store, dict) else {})

    def one(q: str) -> None:
        r = bot.ask(q, project=a.project, use_llm=bool(a.llm))
        note = (" note=" + r["llm_note"]) if r.get("llm_note") else ""
        partial = (" status=partial (failed tool(s): %s)" % ", ".join(str(t.get("tool")) for t in r.get("tool_errors") or [])) if r.get("status") == "partial" else ""
        _print(r, a.json, "found=%s source=%s citation_accuracy=%s%s%s\n%s" % (r["found"], r["answer_source"], r["citation_accuracy"], note, partial, r["answer"]))

    if a.question:
        one(a.question)
    if a.interactive:
        print(console_text("actions %s - type a question, empty line to stop" % ("ON (each gated)" if acts else "off (read-only)")))
        for line in sys.stdin:
            if not line.strip():
                break
            one(line.strip())
    return 0
