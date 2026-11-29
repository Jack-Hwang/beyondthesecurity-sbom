# BTS-SBOM Manual Guide (English)

> 한국어: [MANUAL_KO.md](MANUAL_KO.md) · Installation: [INSTALLATION_EN.md](INSTALLATION_EN.md) · Baseline **0.6.1** (2026-11-29)
> 5-minute demo with screenshots: [readme.txt](../readme.txt) · Operations: [RUNBOOK.md](RUNBOOK.md)

BTS-SBOM has two layers:

- **Core CLI** `bts-sbom` (module `bts_sbom`) — the regulatory SBOM/SCA engine, zero third-party dependencies
- **Service CLI** `bts-sbom-app` (module `bts_sbom_app`) — chat, approval chain, web console and
  workflows built on top of that engine

## 1. Core CLI (8 subcommands)

```console
$ python -m bts_sbom sbom --help      # build an SPDX 2.3 SBOM from a manifest/lockfile
$ python -m bts_sbom sector --help    # 6-sector regulatory report (cra | fda | r155 | dod | finance | robot)
$ python -m bts_sbom scan --help      # OSV-style vulnerability scan (online / offline cache)
$ python -m bts_sbom policy --help    # policy gate over findings — exit 1 on violation (CI gate mode)
$ python -m bts_sbom vex --help       # emit or validate OpenVEX
$ python -m bts_sbom selfsbom         # CycloneDX SBOM of bts-sbom itself (proof of zero deps)
$ python -m bts_sbom oss --help       # OSS compliance scanners (source, dependency, binary, yocto, android, precheck)
$ python -m bts_sbom notice --help    # OSS notice generation (html/text, 4 formats)
```

A typical workflow (scan → gate → VEX):

```console
$ python -m bts_sbom scan ./my-project -o scan.json
$ python -m bts_sbom policy scan.json --max-critical 0     # exit 1 if any CRITICAL
$ python -m bts_sbom vex scan.json -o vex.json
```

## 2. Service CLI (39 subcommands)

Run `python -m bts_sbom_app --help` for the full list. The most used:

| Subcommand | Purpose |
|---|---|
| `scan` | analyse one source (git URL, owner/repo, or folder) — SBOM, scan, licenses, architecture in one pass |
| `serve` | JSON API + web console (default `127.0.0.1:8800`, §3) |
| `chat` | grounded Q&A (with `--actions`: analyse, patch with an approval token, record VEX decisions) |
| `patch` | plan or apply dependency fixes (applying requires an approval token) |
| `arch` | legacy architecture analysis |
| `reimpl` | clean-room reimplementation workbench (interface spec → new code → tests → gates) |
| `conformance` | check an SBOM against NTIA 2021, CISA 2025 draft, EU CRA, BSI TR-03183-2 |
| `govgate` | 6-gate governance checklist (Spec, AI-Review, Security, Compliance, Observability, Agent Access) |
| `secretscan` | secret scan — file + line + rule only, never the value |
| `council` | license-council suggestions over unresolved license evidence (suggestions, never decisions) |
| `books` | build the book knowledge base from a local folder of PDF/EPUB |
| `mcp` | serve Model Context Protocol over stdio (JSON-RPC 2.0) |
| `ai-impact` | generate the AI impact assessment (has a version-stamp gate) |
| `audit` / `review` / `fleet` | stratified audit sample / weak-match human worklist / portfolio roll-up |
| `selfcheck` / `proof` | self checks / evidence bundle |

The rest: `batch loop evalrag evalchat contextpack evallicense looplog ragloop diff vex access-token
prompts evalsets datasheet maturity escalations coverage srcscan binscan trace` — see `--help` for each.

## 3. Web console (`serve`)

```console
$ python -m bts_sbom_app serve --port 8800 --evidence <evidence folder> [--llm-config evidence/.llm_config.json]
```

Open `http://127.0.0.1:8800` in a browser. Main screens:

- **Scan landing**: one form starts a scan (git URL or local folder) → Input → Configure → Analyze →
  Results streaming in four stages
- **Results & report**: vulnerabilities · licenses · governance cards · downloads (SBOM/VEX/report)
- **Chat dock / CCD layout**: a bottom dock, or chat-centered view with the right drawer (⇄ toggle) —
  27 chat tools, streaming caret, approval card (✓ / ✕)
- **Code Intel pane**: call graph · cyclomatic complexity · dead code · clones (own stdlib-ast
  reimplementation) · Butterfly API
- **Workbench pane**: clean-room reimplementation (wall-1 spec → wall-2 generation → copy gate → oracle
  loop) — includes the UML design view and the metrics envelope
- **Diagrams tab**: architecture and UML diagram rendering
- **db pane**: natural-language DB queries over scan evidence (nl2sql)
- **Incident pane**: incidents · SLA · 4 report kinds · IoC cross-lookup
- **Arch Intel**: license verdicts · architecture overview · ideas

## 4. Chat and the approval chain (HITL)

1. Ask a question → tool routing (regex baseline vs LLM planner) → grounded answer streams back
2. Effectful actions such as patches apply **only with the approval token** (the digest of the plan you
   saw on screen); even token-less attempts are recorded in `evidence/approvals.jsonl`
3. The LLM daily budget is 80 calls (warnings at 50/80/100%) — point the ledger at a volume with
   `BTS_SBOM_LLM_LEDGER` so it survives restarts
4. **Honesty contract**: no pass without evidence — unverified things are reported as `gap` /
   `not_evidence`

## 5. Quality gates (when working in this repository)

```console
$ python -m pytest tests -q               # the full suite
$ python -m bts_sbom_app.speclint          # bidirectional AC traceability
$ python -m bts_sbom_app doclint           # documentation gate
$ python -m bts_sbom_app govgate           # 6-gate governance
```

Rules live in [CLAUDE.md](../CLAUDE.md) — measured/inferred/gap tagging, originals never modified
(AC-1), and a skip is never a pass.
