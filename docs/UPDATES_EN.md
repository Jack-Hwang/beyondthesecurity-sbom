# BTS-SBOM Update History (English)

> 한국어 버전: [UPDATES_KO.md](UPDATES_KO.md) · Release-level English changelog: [CHANGELOG.md](../CHANGELOG.md)
>
> This file is the **date-based work log**. Every number is a measurement with its date.
> Unmeasured things are written as "not measured", decisions as "decision" — per this
> repository's honesty contract ([CLAUDE.md](../CLAUDE.md)).

## Version summary

| Version | Date | One-line summary | Details |
|---|---|---|---|
| 0.1.x | early Nov 2026 | Core engine: SPDX 2.3 · CycloneDX SBOM · OSV scan · OpenVEX | CHANGELOG.md |
| 0.2.0 | 2026-11-17 | Regulatory-sector reports · policy gate | CHANGELOG.md |
| 0.3.0 | 2026-11-21 | License verdict + AI architecture tab | CHANGELOG.md |
| 0.5.0 | 2026-11-22 | Clean-room reimplementation lane · book KB (15 books) · MCP server · architecture tools | CHANGELOG.md |
| 0.6.0 | 2026-11-28 | Course re-analysis · CRA compliance · evaluator readme.txt | CHANGELOG.md |
| 0.6.1 | 2026-11-28 | GitOps deploy lane · secretless CI · ubuntu CI green · public access | CHANGELOG.md |

## Work log 2026-11-28 ~ 29 (post-0.6.1, unreleased)

### 1. GitOps deploy lane hardening (AC-1272/1273)

- Blue/green promote · rollback ledger (`evidence/deploy_ledger.jsonl`) · drift gate — `scripts/gitops_deploy.py`
- **5 measured auto-rollbacks in one day (2026-11-28, ledger)**: 1× missing BTS_AZ_FQDN, 2× smoke FQDN
  form (must be the full https URL), 2× ImagePull from a nonexistent image tag (`sha-4eaf314c` — ACR only
  has `sha-4eaf314`). **Lesson: verifying the tag exists in ACR is a precondition of every deploy.**
- Current live: **bg20261129002537 = sha-a5d23ef** (measured 2026-11-29, healthz ok · drift no-drift ·
  previous revision alive for instant rollback)

### 2. Operations safety net (live, measured 2026-11-28)

- 3 metric alerts (restarts / memory / cpu) + 1 action group (bts-sbom-alerts, email)
- 1 Recovery Services vault (bts-sbom-bkv) + daily Azure Files backup policy
- Diagnostic settings: environment 4 channels (ConsoleLogs · SystemLogs · AllMetrics · **HTTPLogs**) +
  app AllMetrics — per-request history now collected

### 3. LLM daily-budget ledger repaired (b2bdff2)

- **Defect**: the ledger lived on the container-local disk (`/app/evidence`) and died with every
  scale-to-zero, so the "80 calls/day" cap was really a "per-boot" cap
- **Fix**: `BTS_SBOM_LLM_LEDGER` env now points it at the Azure Files volume (`/tmp/evidence`)
- **Live measurement (2026-11-28)**: one gpt-5-mini chat turn, then exec confirmed `cost_usd 0.017442`
  written into the volume file — the ledger survives restarts

### 4. Client UI (CCD layout, extends AC-581)

- Chat-centered main view + right drawer for feature panes (⇄ toggle) · dark rail · ＋new chat ·
  streaming caret · approval card (✓approve / ✕deny)
- Includes the parallel lane's P0 fix (pane-switch selector now queries both `#ccDrawer` and
  `#view-scan`) — verified serving live (2026-11-28)

### 5. Clean-room compatibility plateau, judged (AC-1278~1280)

- Understand's official 140-metric catalog adopted (AC-1278; self-measurement 1,463 functions)
- Metrics-envelope spec-channel injection (AC-1279) · targeted behavioural-example injection (AC-1280)
  — mimeparse stays at **4/29**
- **Model-upgrade ladder (all levers held constant, deployment swapped, 2026-11-28)**: gpt-5-mini 4/29 →
  gpt-5.1 3/29 → gpt-6-luna 1/29 → conclusion: **the plateau is the model, not the prompt**. The live
  app keeps gpt-5-mini (switching is an owner decision)

### 6. Feature lanes (parallel sessions, 2026-11-28)

- Incident response: KISA RFP mapping · incidents SLA · 4 report kinds · IoC cross-lookup (AC-1261~1263)
- EA17 UML design: EA.exe UMLProfile's 34 blocks recovered → 4 measured diagrams (AC-1276/1277)
- Lecture re-analysis round 2: AI-impact · eval-sets · LLM ledger · feedback · eval diagnostics ·
  governance · diagnostics lanes (AC-1264~1271, 1001 passed)
- UI/UX round (AC-1281): focus rings · reduced motion · 150ms transitions · 12px font floor · semantic
  tokens · aria fixes

### 7. Documents and decks

- Architect edition v2 deck: `docs/AZURE_OPERATIONS_OVERVIEW.pptx` 34 slides + HTML (single content
  model → PPTX/HTML, COM gate off-slide 0 · overflow 0)
- Course assignment deck: `docs/BTS-SBOM_1-6주차_종합_과제_황병주_20261128.pptx` 54 slides
- `CLAUDE.md` created (honesty contract · gates · multi-lane collaboration rules)
- 25 deck claims moved from "defect open" to "fixed, with measurement" (41ad43f)
- Installation & manual guides ×4 + this update history (2026-11-29)

## Remaining (honest list — no unfinished implementation; 4 decision/operations items)

| # | Item | Nature |
|---|---|---|
| 1 | Switch the live LLM model (gpt-5.1 / gpt-6-luna deployments already exist) | owner decision |
| 2 | Re-verify the post-approval rescan (diagnosed: work copy died with scale-to-zero + delivery step not invoked) | patch-lane owner |
| 3 | One backup-restore drill (backup is applied; restore not rehearsed) | operations drill |
| 4 | Add a 5xx-rate alert when traffic grows | traffic-dependent |

Conditional triggers: 2+ concurrent users → Easy Auth · 10+ first-of-day cold starts → minimum replica 1
(removes the 35.4s cold start).
