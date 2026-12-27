# bts-sbom

**Regulatory-sector SBOM/SCA toolkit — CRA · FDA 524B · UNECE R155/R156 · EO 14028 · 금융 OSS 가이드 · 로봇/ISO 10218**

`bts-sbom` builds SBOMs (SPDX 2.3 + CycloneDX), scans dependencies against OSV,
emits and consumes OpenVEX, runs function-level reachability analysis for C/C++,
detects typosquatting / dependency-confusion / homoglyph supply-chain attacks,
and checks your documents against the requirements of six regulatory sectors —
in one dependency-free Python package.

![BTS-SBOM workbench — project sidebar, 4-stage scan strip (Input → Configure → Analyze → Results), and the always-present assistant dock with suggestion chips](docs/assets/demo_scan.png)

*The workbench (`bts-sbom-app serve`): scan a repo or folder, watch the stages stream live, then ask the
dock assistant — 27 chat tools from vulnerability triage to Code Intel, effectful patches gated behind a
human approval chain. Full evaluator guide: [`readme.txt`](readme.txt).*

**Zero third-party runtime dependencies.** Everything runs on the Python
standard library (Python >= 3.10). The package can prove it:

```console
$ python -m bts_sbom selfsbom
{ "bomFormat": "CycloneDX", ... "dependencies": [{ "ref": "pkg:pypi/bts-sbom@0.8.0", "dependsOn": [] }],
  "compositions": [{ "aggregate": "complete", ... }] }
```

## Features · 기능 | Install · 설치 | Manual · 매뉴얼 — English & 한국어

### Features (English)

| Area | What it does |
|---|---|
| SBOM | SPDX 2.3 + CycloneDX generation from manifests/lockfiles — NTIA minimum elements scored |
| Vulnerabilities | OSV.dev scan (online or honest offline cache), OpenVEX emit/validate (fail-closed) |
| Reachability | Function-level reachability for C/C++ — an incomplete call graph is never read as safe |
| Supply chain | Typosquatting / dependency-confusion / homoglyph detection |
| Compliance | 6-sector reports (EU CRA · FDA 524B · UNECE R155/R156 · EO 14028 · 금융 OSS · robot/ISO 10218) + NTIA/CISA/CRA/BSI conformance |
| Governance | Policy gate (CI exit codes) · govgate 6 gates · secret scan (never prints values) · audit samples |
| Architecture | Legacy arch analysis · Code Intel (call graph, complexity, dead code, clones) · UML/Diagrams |
| Clean room | Reimplementation workbench: interface spec → new code → copy gate (≤0.05) → oracle tests |
| Assistant | Grounded chat, 30 tools, effectful patches gated behind a human approval chain (HITL) |
| Ops | Incident response (SLA, 4 report kinds, IoC lookup) · nl2sql over scan evidence · book KB (15 books) · MCP server |

Scale (measured 2026-12-27): 60 service subcommands + the classic scan/SBOM core · 278 modules · 235 test files · version 0.8.0.

### 기능 (한국어)

| 영역 | 하는 일 |
|---|---|
| SBOM | manifest/lockfile에서 SPDX 2.3 + CycloneDX 생성 — NTIA 최소 요소 채점 |
| 취약점 | OSV.dev 스캔(온라인 또는 정직한 오프라인 캐시), OpenVEX 생성·검증(fail-closed) |
| 도달가능성 | C/C++ 함수 수준 도달가능성 — 불완전한 콜그래프는 안전으로 읽지 않음 |
| 공급망 | 오타스쿼팅 / 의존성 혼동 / 호모글리프 공격 탐지 |
| 규제 준수 | 6개 섹터 리포트(EU CRA · FDA 524B · UNECE R155/R156 · EO 14028 · 금융 OSS · 로봇/ISO 10218) + NTIA/CISA/CRA/BSI 적합성 검사 |
| 거버넌스 | 정책 게이트(CI 종료 코드) · govgate 6게이트 · 시크릿 스캔(값은 절대 출력 안 함) · 감사 표본 |
| 아키텍처 | 레거시 아키텍처 분석 · Code Intel(콜그래프·순환복잡도·데드코드·클론) · UML/다이어그램 |
| 클린룸 | 재구현 워크벤치: 인터페이스 명세 → 신규 코드 → 카피 게이트(≤0.05) → 오라클 테스트 |
| 어시스턴트 | 근거 기반 챗, 30개 도구, 효과 있는 패치는 사람 승인 체인(HITL) 뒤에 |
| 운영 | 침해사고 대응(SLA·보고서 4종·IoC 조회) · 스캔 증거 위 nl2sql · 책 KB(15권) · MCP 서버 |

규모(2026-12-27 실측): 서비스 서브커맨드 60 + 클래식 스캔/SBOM 코어 · 모듈 278 · 테스트 파일 235 · 버전 0.8.0.

### Install (English)

```console
$ git clone https://github.com/Jack-Hwang/beyondthesecurity-sbom.git
$ cd beyondthesecurity-sbom && pip install -e .
$ python -m bts_sbom selfsbom                      # proof: zero dependencies
$ python -m bts_sbom_app serve --port 8800         # web console at http://127.0.0.1:8800
```

Full guide with Docker and Azure: **[docs/INSTALLATION_EN.md](docs/INSTALLATION_EN.md)**.

### 설치 (한국어)

```console
$ git clone https://github.com/Jack-Hwang/beyondthesecurity-sbom.git
$ cd beyondthesecurity-sbom && pip install -e .
$ python -m bts_sbom selfsbom                      # 증명: 의존성 0
$ python -m bts_sbom_app serve --port 8800         # 웹 콘솔 http://127.0.0.1:8800
```

Docker·Azure 포함 전체 가이드: **[docs/INSTALLATION_KO.md](docs/INSTALLATION_KO.md)**.

### Manual & guides (English)

| Document | Purpose |
|---|---|
| [docs/MANUAL_EN.md](docs/MANUAL_EN.md) | User manual — every CLI subcommand, web console tour, approval chain, gates |
| [docs/UPDATES_EN.md](docs/UPDATES_EN.md) | Date-based update history with measured numbers |
| [CHANGELOG.md](CHANGELOG.md) | Release-level changelog |
| [docs/WORKFLOW.md](docs/WORKFLOW.md) · [docs/RUNBOOK.md](docs/RUNBOOK.md) | End-to-end workflow · operations runbook |

### 매뉴얼·가이드 (한국어)

| 문서 | 용도 |
|---|---|
| [docs/MANUAL_KO.md](docs/MANUAL_KO.md) | 사용자 매뉴얼 — CLI 서브커맨드 전체, 웹 콘솔 안내, 승인 체인, 게이트 |
| [docs/UPDATES_KO.md](docs/UPDATES_KO.md) | 측정 수치가 함께 있는 날짜 단위 업데이트 내역 |
| [CHANGELOG.md](CHANGELOG.md) | 릴리스 단위 변경 내역 |
| [docs/WORKFLOW.md](docs/WORKFLOW.md) · [docs/RUNBOOK.md](docs/RUNBOOK.md) | 엔드투엔드 워크플로 · 운영 런북 |
| [`readme.txt`](readme.txt) | 평가자용 5분 데모 가이드(한국어) |

## What's new in 0.8.x — the consulting catalog executed + 10 gap-closing rounds + the garak lane (2026-12-26~27)

- **Services S1~S6 shipped** (the consulting catalog made executable): CRA diagnosis with
  client bundles, install bundles for air-gapped networks, the monthly monitoring subscription
  report, the supply-chain attack report, the KISA incident-response RFP pack and response kit,
  and the clean-room service frame with a measured EULA checklist.
- **Ten rounds against the commercial-tool gap**, each measured: npm lifecycle-script audit,
  rewrite-candidate classification, in-toto statement export, event webhooks, the VEX consumer,
  21 design-pattern recognizers (a clean-room adoption of an OOP/design-patterns course),
  the fix-PR pack, the CI regression gate, reach-evidence + entry-point prioritization,
  OCI registry pull (digest-verified, private tokens via file), the GitHub Actions hardening
  gate, SBOM merge, Dependency-Track publishing, environment-mode scanning, image layer blame,
  and the endoflife.date EOL feed wired into rewrite candidates.
- **The garak lane** (NVIDIA garak's architecture, clean-room): 41 probes over 17 OWASP-LLM-tagged
  families against OUR OWN chat endpoint and MCP surfaces, 5 prompt perturbation buffs,
  6 extended detectors (PII, secrets, exfil links, ANSI, base64), a static agent-surface audit,
  and a garak-style JSONL report. First live run measured on our own server: the deterministic
  fallback answers injection probes with zero refusal behaviour - recorded as manual-review hits.
- Scale (measured 2026-12-27): 60 service subcommands · 278 modules · 235 test files ·
  suite 2328+ passed / 0 failed.

## What's new in 0.7.2 — the duet agent + the REA evidence catalogs (2026-12-24)

- **The duet agent (AC-1343)**: the Claude Code two-role pattern adopted - the PLANNER
  decomposes your SBOM task into a JSON plan, the WORKER executes every step through the real
  tool surface (capability slot gate + fail-closed HITL refusal on mutating steps + the
  monotonic evidence ledger), failures feed one replan. `duet_run` MCP tool (22nd);
  `BTS_SBOM_LLM_MOCK=1` runs it offline.
- **The REA evidence catalogs (AC-1342)**: the Understand R7 upython API surface (38 classes)
  with a MEASURED parity report of our sblo Db (33.3% direct+aliased - the port's fidelity as
  a number), the 2,266-id CodeCheck catalog, EA's six-method verification contract and the
  143-class Java surface - all read from the REA evidence, never invented.

## What's new in 0.7.1 — the Understand R7 + EA R6 re-observation adoption (2026-12-20)

- **`sblo clones` / `sblo_clones` (AC-1340)**: line-run clone detection (the und_lib
  duplicates.py algorithm reimplemented clean-room) over any target tree - C, Python or any
  text source, comments and whitespace normalized away, groups with length/weight/locations.
- **Lambda entities (1270 parity)**: every Python lambda is a `lambda@<line>` entity in the
  sblo store, with the metric-shift caveat declared release-note style.
- **Kit SBOM**: the release artifact now carries its own CycloneDX SBOM
  (release/bts-sbom-0.7.1.cdx.json, generated by selfsbom).
- **The EA truth-source contract**: the 3-language automation contract derives from EA.tlb
  alone (the mirrors are rebuild-stopped); the Interop assembly is a ROT helper with no caller
  verification - recorded as a design obligation. DDL 468 literals, UMLProfile 33 documents,
  5 DB engines, +2 languages (perl/scala) - docs/EA_REA_FINDINGS.md §6.
- **The Understand corrections**: public C API 93 (not 96; the DLL holds 1,003 exports),
  und_lib ground truth 15 files/3,247 lines, CPython 3.14.2 embedded, clang counts fixed -
  docs/UNDERSTAND_REA_FINDINGS.md §6. The v13 attack-defense catalogs map onto our gates in
  docs/V13_ATTACK_DEFENSE_MAPPING.md (12 covered / 5 partial / 6 non-adoption, 2 gap candidates).

## What's new in 0.7.0 — the PICKLE audit subsystem + the playbook loop (2026-12-20)

- **The PICKLE-derived audit subsystem (AC-1329..1339)**: `sblo patterns|audit` and three new MCP tools
  (`sblo_patterns`, `sblo_harness`, `extension_points`) audit any target tree against ten vocabularies
  absorbed from the F:/REA projects/PICKLE REA corpus - the 30-pattern architecture catalog (each pattern
  carrying its reuse prescription), the 9-layer security harness (구현/부분/미관찰) with the HV/GAP probes,
  the AD1~AD5 agent-defense rubric, the extension-point registry with LIVE fail-closed probes, the G1~G8
  tool-bundle taxonomy, the IF-A~E boundaries, the L0~L6 layer map, the 7-stage lifecycle audit, and the
  SD-01~06 checklist. agent_guard.py turns the corpus' lessons into enforcement on OUR agent surface
  (capability grades + the ja.g slot gate, a monotonic event ledger, the A5 input_context contract), and
  the deterministic render gate enforces capability-stripping rendering on the web console. Measured: the
  corpus cross-validates absent-0; the self-detection artifact was found and honestly fixed. Full record:
  [docs/PICKLE_REA_INTEGRATION.md](docs/PICKLE_REA_INTEGRATION.md).
- **The playbook loop (AC-1319..1327)**: measured lifecycle rounds over real open-source targets
  (java-sec-code 164→8, u-boot 70→1 = 98.6%, mbedtls 17→0 = 100%) driven by sbom_playbook_loop.py with
  the P-01~P-13 prescription catalog and the playbook_status chat tool.
- **The AI_UIUX gate (AC-1328)**: the semantic token layer, the a11y fixes and the dock AI-agent UI,
  enforced by a deterministic 10-check gate.
- The repository is now PUBLIC (owner decision, 2026-12-20) after a history-wide secret audit.

## What's new since 0.6.1 — routed retrieval + the A2UI surface protocol (2026-12-09)

- **Routed retrieval for chat questions (AC-1315/1316)**: the `route_search` tool classifies each
  question by three judgeable criteria (exact identifier / relationship / composite / no-signal
  hybrid default), enforces the three caps (iterations · tokens · time) at the path level with every
  stop traced, merges iterations by rank-based RRF, and abstains ("모른다") when the evidence is
  below the declared thresholds - the prose answer always rides along.
- **The A2UI surface protocol (AC-1317)**: chat tool cards are composed into ONE validated component
  tree (6 structural kinds - heading/text/divider/row/column/card - nesting the 8 leaf kinds) that
  travels as the createSurface / updateComponents / updateDataModel envelope trio with deterministic
  per-turn ids (s1..s6) and streams MID-TURN as a `surface_update` SSE event (8 event kinds now);
  the dock renders the trees progressively, the final event carries the same wires, and a renderer
  without tree support still gets the flat card list. GET /api/ui/catalog serves the 14-kind catalog.
  The execution boundary is unchanged: the model never writes UI, and approval stays on the typed-token
  HITL path.
- **The composition rule (AC-1318)**: compact cards (stat_row, findings_badges) group side-by-side
  into a row while the rest stack in a column, and the overview builder now emits the measured
  severity distribution as the previously producer-less findings_badges kind.

## What's new in 0.6.1 — GitOps deploy lane + secretless CI + public evaluator access

- **Blue/green + rollback + drift gate, measured live (AC-1272/1273)**: scripts/gitops_deploy.py drives
  ACA revision traffic with a smoke that asserts the served revision, rolls back from a ledger (flip
  while the previous revision lives, rebuild from the recorded image otherwise), and diffs the committed
  applied YAML against the live app without ever printing env values.
- **CI image lane with no stored secrets**: GitHub OIDC federation -> build -> Trivy CRITICAL=0 gate ->
  ACR push with rollback tag rotation (latest -> previous, v<version> + sha-<commit>).
- **ubuntu CI green** after five measured runner-environment repairs (Linux gcc's Unicode quotes
  normalized in both parsers among them).
- **Open to evaluators**: the access-token wall was removed by owner decision (the re-enable is one
  az call); patches still need the HITL approval chain and the LLM spend stays under the daily ledger.

## What's new in 0.6.0 — course re-analysis shipped + CRA compliance + incident response + governance/chat ops

- **Metanet course re-analysis, shipped (AC-1100..1263)**: all 37 course documents re-read in 27 agent
  groups, 116 gaps merged into 87 scored candidates, 40 upgrades built and adversarially reviewed; the
  CRA compliance lane (security.txt, Article 14 clocks, Annex J registers — u-boot readiness 37.5% -> 75%),
  the KISA incident-response lane (SLA stage machine, 4 report builders, IoC cross-check), governance
  evidence (approval ledger, overridable policy), and chat-turn operations (cancel / SSE heartbeat /
  trace_id).
- **A2UI-style cards on 19 of 27 chat tools**, the approval chain measured live on Azure (the access-token gate was later removed by owner decision for direct evaluator access),
  and the oracle-honesty round in the clean-room lane (FunctionTestCase suites run; mimeparse measured
  14 -> 4 of 29 legacy failures, reproduced twice).
- **Azure operations**: ACR pulls via system-assigned managed identity (admin user OFF), a nightly drift
  workflow, the self-dogfood gate proving the stdlib-only claim, and a public repository.

## What's new since 0.5.0 — u-boot clean-room E2E + workbench UI + honest banners

- **u-boot v2026.10 real-world E2E** (`evidence/uboot_e2e/E2E.md`): scanned 68 components / 43 advisories
  (CRITICAL certifi, urllib3, jinja2) out of a 388 MB C tree, project license GPL-2.0-or-later from SPDX-header
  majority; clean-room lane really generated `tools/dtoc/src_scan.py` from the spec (copy gate 0.0, contract
  tests 5/0) and graded the upstream oracle honestly (compatibility_failed: the suite's helper needs POSIX pty).
- **Clean-Room workbench pane** (🧬 Clean-Room): POST /api/reimpl + job SSE rendered as a per-stage strip
  (interface → spec → code → copy gate → contract tests → adopted oracle) with the verdict record.
- **Live scan progress**: the step bar consumes the job's SSE stream (stage names + done counts) instead of only
  ticking seconds; the honest "Unknown — not a pass" banner replaces a green pass on 0-component/unknown runs.
- **The project's own copyleft duty**: a GPL project screened for binary distribution now yields the
  source-offer finding (u-boot's duty was invisible before); the License Risk pane gains a distribution selector
  (GET /api/policy/<project>?distribution=); setup.py manifests are disclosed, never silent.
- **Adopted-oracle hardening**: package-context imports rebind to the NEW module, helper packages resolve from
  the source tree, mainless TestCase suites get a runner tail injected, zero-test files are recorded skips, and
  the generation budget covers reasoning deployments (16384).

## What's new since 0.5.0 — chat quality gates + the approval loop + supply-chain pane

- **Chat 품질 TOP-10 스코어카드** (`python -m bts_sbom_app.evals_top10`, `evals/top10_report.md`): grounding F
  (claim support × source coverage), completeness of procedure answers, tool-call accuracy from the live suite
  log, forged-write blocking, and the over-refusal rate - each with its gate and a per-metric loop.gate delta
  (>= -0.02). No LLM judge: grounding is quote-in-document computation.
- **HITL approval chain as replayable evidence** (`scripts/chat_actions_run.py`,
  `evidence/chat_actions/report.json`): analyse -> plan + 16-hex token -> approve -> applied in an isolated work
  copy -> record -> VEX decision preview -> 12-hex confirm code -> .triage.json, plus the flag-off server
  refusing read-only. 7 of 7 steps over real HTTP.
- **Supply-chain substitution risks wired in**: the core analyzer (typosquatting, npm namespace confusion,
  dependency confusion) now runs in the pipeline, answers the `supply_chain` chat tool, and renders in the
  ⛓ Supply Chain pane.
- **NL2SQL chat lane + DB query pane** (AC-602..604): natural-language questions over the local OSV database
  (`POST /api/db/query`, `GET /api/db/schema`, 🗄 DB 질의 pane, dock chip), seeded from scan evidence
  (`scripts/seed_osv_local_db.py`).
- **Console UI states**: fresh-conversation hint and thinking skeletons in the chat dock, a retry button after a
  failed stream, skeleton loaders on the governance cards, and an honest empty state for the report tab.

## What's new in 0.5.0 — clean-room reimplementation + architecture tools

The headline of this release: the toolkit no longer only *scans* — it can now **re-implement** a
compliance-risky legacy component from its measured architecture, prove the result, and publish it:

- **Clean-room reimplementation workbench** (`bts-sbom-app reimpl <source> --component <module>` /
  `POST /api/reimpl`): interface spec -> NEW code generated behind a two-wall process (the generator
  never sees the original source) -> measured copy gate (line-shingle overlap with docstrings excluded
  as spec-derived) -> generated contract tests **plus the upstream legacy test suite** adopted as the
  behaviour oracle (run under a legacy-runtime shim for 2008-era runners) -> best-of-N candidates by
  measured compatibility -> publish. Every stage streams live (`adopted_tests_passed`, `copy_gate`,
  `published`, ...). Batch-verified on 64 real legacy PyPI packages (dataset: 146 rows, 32 packages
  through the lane, 31/32 behaviour-compatible in the latest run; full analysis in
  `evidence/reimpl_batch/ANALYSIS.md`).
- **Architecture tools**: DGML export of the measured import graph
  (`arch --dgml`, opens in VS Code Maps) with directory groups, hotspot/cycle categories and a
  layer-validation map (`arch --dgml-layers`); layer validation with declarative deny-list semantics —
  ForbiddenNamespace deny-lists, obsolete layers, unique names, moniker ambiguity, participation
  opt-out — and VS's own error message wording.
- **Book knowledge base**: two-tier extraction of local PDF/EPUB libraries (stdlib EPUB spine parsing,
  pdftotext subprocess with honest skips, SHA-256 dedupe; serve-time-only raw index + distilled notes;
  eval-corpus isolation measured, ADR-0021). `book_search` chat tool, `/api/books/*`, Book KB tab.
- **MCP server** (`python -m bts_sbom_app mcp`): Model Context Protocol over stdio JSON-RPC 2.0 —
  tools/list, tools/call, resources/list, resources/read; the tools delegate to the real modules.
- **A2A-style agent card** (`GET /api/agent-card`): 7 skills with their real gates, honest
  securitySchemes, and the MCP surface.
- **Chatbot upgrades**: multi-turn conversation memory with deterministic follow-up resolution
  ("그중 HIGH만 보여줘" now routes with the previous turn), compound-question decomposition,
  lost-in-the-middle passage reordering, 7-event chat-level SSE with a HITL approval gate, and the
  VS error-message wording for layer findings.
- **Ops**: supply-chain gate measured end to end (docker build -> Trivy CRITICAL gate -> CycloneDX SBOM
  -> own-repo SBOM -> /healthz bench), RUNBOOK/capacity docs updated with the measured delivery state.

## Quickstart

```console
$ pip install bts-sbom            # or: pip install ./bts_sbom

# 1. Build an SPDX 2.3 SBOM from a lockfile/manifest
$ bts-sbom sbom requirements.txt --name my-product

# 2. Scan a project for known vulnerabilities (OSV.dev; or --offline)
$ bts-sbom scan ./my-project --fmt table
$ bts-sbom scan ./my-project --offline --gate   # CI gate: 0/1/2 exit codes

# 3. Emit OpenVEX from a scan result
$ bts-sbom scan ./my-project --fmt json > scan.json
$ bts-sbom vex --from-scan scan.json

# 4. Regulatory-sector report (SPDX/CycloneDX JSON in, verdicts out)
$ bts-sbom sector --sector cra --sbom sbom.json --vex vex.json
$ bts-sbom sector --sector fda --sbom sbom.json --eol eol.json --out fda-report.json
```

The `sector` command also works as a library:

```python
import json, bts_sbom
report = bts_sbom.sector_report("cra", json.load(open("sbom.json")))
print(report["verdict"], report["summary"])
```

## The 6-sector requirement matrix

`bts-sbom sector --sector <name>` checks each sector's SBOM-relevant
requirements against your actual documents. Every row carries a measured
verdict — `pass`, `gap`, or `not_evidence` — with the evidence numbers inline.

| Sector | Regulation / guide | What is checked |
|---|---|---|
| `cra` | EU Cyber Resilience Act — Regulation (EU) 2024/2847 (in force 2024-12-10; vulnerability reporting from 2026-09-11; **full application 2027-12-11**, Annex I) | machine-readable SBOM format declared · NTIA minimum elements · supplier coverage ≥ 80% · vulnerability-handling evidence (VEX, Art. 13-14) · end-of-support dates per component |
| `fda` | FD&C Act §524B (2023-03) + FDA final guidance "Cybersecurity in Medical Devices" (2025-06) | machine-readable SBOM · NTIA minimum elements · supplier per component · **support status + end-of-support date per component (2025-06 NEW)** · known vulnerabilities documented (VEX) |
| `r155` | UNECE **R155 (CSMS) / R156 (SUMS)** — full new-type coverage 2027 | RXSWIN identification in SBOM metadata · component inventory · supply-chain vulnerability monitoring (VEX) · update impact analysis (dependency graph) |
| `dod` | EO 14028 (2021-05-12) · OMB M-22-18 · CISA SBOM self-attestation common form · DoD Software Pathway | SBOM automation evidenced (creator/tool declared) · VEX triage evidence · supplier fields · NTIA minimum elements |
| `finance` | 금융보안원 「금융분야 OSS 활용·관리 안내서」 · KISA SW 공급망 보안 가이드라인 | license inventory completeness (0 NOASSERTION) · CVE matching coverage (VEX) · SBOM maintenance evidence (timestamp) · supplier + version fields |
| `robot` | KISA 로봇 보안모델·체크리스트 · **ISO 10218-1:2025** · EU CRA overlap | component vulnerability check (VEX) · component inventory · CRA-overlap readiness (format + end-of-support) · machine-readable format |

SBOM quality is scored with the **NTIA minimum elements** (2021): supplier name,
component name, version, unique identifier, dependency relationships, SBOM
author, and timestamp.

## Tutorials (교육 자료)

3-step education track (Korean, workshop-ready) in [`tutorials/`](tutorials/):

1. [SBOM 기초와 실습](tutorials/01_sbom_basics.md) — what/why, SPDX vs CycloneDX, NTIA minimum elements, hands-on build
2. [OSV 취약점 스캔과 수정 제안](tutorials/02_vulnerability_scan.md) — Google OSV scan, guided remediation, CI policy gate
3. [섹터 규제 컴플라이언스](tutorials/03_sector_compliance.md) — one SBOM against CRA · FDA 524B · UNECE R155/R156 · EO 14028 · finance · robot

Example inputs live in [`examples/`](examples/).

## Honesty discipline

This toolkit exists because SBOM tooling routinely launders missing evidence
into green checkmarks. The rules here are enforced, not aspirational:

* **Absent evidence is never a pass.** A requirement whose input is missing
  (no VEX document, no end-of-support data, empty inventory) is reported as
  `not_evidence` — never `pass`, never an invented fail.
* **"No data" is never reported as "no vulnerability".** A scan whose advisory
  answers are incomplete carries `data_status`/`vulnerability_presence` fields;
  an empty vulnerability list is a verified pass only when every component was
  authoritatively queried (`scan --gate` maps this to CI exit codes).
* **Every row carries its evidence** — measured percentages, counts, and the
  basis each verdict rests on — so a reviewer can apply a stricter bar.
* **VEX is fail-closed.** A `not_affected` statement without a spec-valid
  justification raises an error instead of silently suppressing a finding;
  an unreachable-vulnerability verdict is never relaxed by an incomplete call
  graph (reachability UNKNOWN is never treated as safe).
* **NOASSERTION by default.** Offline, download locations, suppliers, and
  licenses stay NOASSERTION unless the documents actually say otherwise.

## What is inside

* `sbom` — SPDX 2.3 generator (content-digested namespaces, DEPENDS_ON from
  real graphs only) and CycloneDX 1.6/1.5 builder with NTIA element coverage.
* `scan` — OSV-Scanner-style pipeline: manifest/lockfile/SBOM discovery
  (npm, PyPI, Go, Cargo, Maven, NuGet, Gradle, mix, Conan, dpkg, rpm, ...),
  alias grouping, CVSS v3.1/v4.0 scoring, guided remediation, SARIF output,
  parallel OSV queries, offline sqlite cache.
* `vex` — OpenVEX v0.2.0 generation (incl. reachability-driven
  `not_affected` with correct justifications) and ingestion with auditable
  suppression.
* `reachability` — C/C++ function-level call-graph reachability for CVE
  triage, with graph-completeness evidence attached to every verdict.
* `supply_chain` — typosquat / homoglyph / dependency-confusion detection.
* `sector` — the 6-sector regulatory report engine (`sector_report()`).

## Implementation status (구현 내역)

Implemented as of 2026-11-20 (module → capability → tests). The core (`bts_sbom`):

| Module | Implements | Key API / CLI | Tests |
|---|---|---|---|
| `sbom.py` | SPDX 2.3 generator (content-digested namespaces, real-graph DEPENDS_ON only, honest `NOASSERTION` licensing) | `build_spdx_document()`, CLI `sbom` | pkg suite |
| `_internal/sbom.py` | CycloneDX 1.6/1.5 builder with NTIA element coverage | `bom` output / CLI `sbom --fmt` | pkg suite |
| `osvscanner.py` + `_internal/osv_client.py` | **Google OSV integration** — api.osv.dev `query`/`querybatch`, alias grouping, CVSS v3.1/v4.0 scoring, parallel queries | CLI `scan` | pkg suite |
| `_internal/osv_local_db.py` | OSV bulk-dump offline mode (GCS public data, sqlite cache) — air-gapped scanning | `BTS_SBOM_OSV_DB_PATH` env | pkg suite |
| `_internal/version_match.py` | PEP 440 (pip) + semver (npm/cargo/go) range matching against OSV ranges — precise match verdicts with explanations | `match_range()`, `explain_match()` | unit table |
| `_internal/remediation.py` | guided remediation — minimal fixed-version suggestion from OSV `fixed` events; `no-fixed-event` stated honestly | scan `remediation` block, `--no-remediation` | unit |
| `_internal/policy.py` | policy engine (Black Duck-style) — severity/license deny rules → CI gate exit codes | CLI `policy` (exit 1 = fail) | unit |
| `vex.py` | OpenVEX v0.2.0 generation + ingestion (reachability-driven `not_affected`, auditable suppression) | `statement()`, `build_document()`, CLI `vex` | pkg suite |
| `reachability.py` | C/C++ function-level call-graph reachability for CVE triage with graph-completeness evidence | `reachability` API | pkg suite |
| `sectors.py` | **6-sector regulatory reports** — cra (5 reqs) · fda (5) · r155 (4) · dod (4) · finance (4) · robot (4); verdicts pass/gap/not_evidence with measured evidence | `sector_report()`, `write_evidence()`, CLI `sector` | 42 tests |
| `supply_chain.py` | typosquat / homoglyph / dependency-confusion detection | `supply_chain` API | pkg suite |
| `_internal/ntia_check.py` | NTIA minimum-elements scoring (SPDX + CycloneDX), reused by sector profiles | `evaluate()` | ntia tests |
| `_internal/manifests/*` | lockfile/manifest parsers: npm, pip, gomod, cargo, maven, nuget, gradle, mix, conan, dpkg, rpm (+extras) | `manifests` API | pkg suite |
| `_internal/{epss_kev,epss_offline}.py` | EPSS scores + CISA KEV curation (online + offline tables) | vuln enrichment | pkg suite |
| `_internal/{license_spdx,license_norm,license_scan,license_categories}.py` | SPDX expression parsing/normalization/scanning, license risk categories | license inventory | pkg suite |
| `_internal/{fix_planner,callgraph,points_to,depsdev}.py` | fix planning, call-graph, points-to facts, deps.dev enrichment | internal APIs | pkg suite |

Cross-platform: Windows / Linux / macOS (CI matrix `ubuntu-latest, windows-latest,
macos-latest` × Python 3.10/3.12; UTF-8 enforced on Windows jobs). Zero
third-party runtime dependencies — asserted by the self-SBOM.

The 0.2 workflow layer (`bts_sbom_app/`, same distribution, standard library only, built on top of the core without modifying its files):

| Module | Implements | Key API / CLI | Tests |
|---|---|---|---|
| `workspace.py`, `pipeline.py`, `engine.py` | clone/read a source → one analysis record (SBOM, licenses with provenance, OSV findings, remediation, architecture) | `run_project()`, CLI `scan` / `batch` | app suite |
| `remediate.py`, `patch.py`, `deliver.py` | OSV-re-verified upgrade plan; **approval-gated** manifest patch with re-scan and revert on a regression; delivery (branch / folder / inplace / GitHub PR) | `patch --approve --token`, `--deliver` | `test_patch_delivery.py` |
| `licenses.py`, `council.py` | license resolution with recorded provenance; multi-model license **council** with a chairman decision (suggestions only, nothing written) | `council`, `evallicense` | `test_council.py`, `test_engine_licenses.py` |
| `conformance.py`, `changes.py`, `triage.py`, `fleet.py` | SBOM conformance matrix (NTIA 2021, CISA 2026, EU CRA, BSI TR-03183-2) with a review date; diff alerts; **fail-closed** triage → OpenVEX; portfolio lookup | `conformance`, `diff`, `vex`, `fleet` | `test_sbom_conformance.py`, `test_changes_triage.py`, `test_fleet_chat.py` |
| `coverage.py` | **decision coverage graph**: per advisory, whether a standing decision or a verified plan already handles it (decided / planned / rejected / expired / unhandled), the unhandled worklist, decision lineage and `finding → plan/decision → outcome` chains (concept after ARTEX's dual-graph architecture, reimplemented) | `coverage`, `GET /api/coverage/<project>`, chat `coverage` | `test_coverage.py` |
| `srcscan.py`, `binscan.py`, `selfcheck.py` | FOSSLight Scanner features rebuilt on this package's rules: per-file source scan (SPDX tags, copyright lines, license files) with the FOSSLight Scanner-Info header, binary list + embedded license/copyright **string evidence** (no binary DB - a lead, not an identification), and the self-check sheet as CSV from the record | `srcscan`, `binscan`, `selfcheck`, `GET /api/selfcheck/<project>` | `test_fosslight_scan.py` |
| `chat.py`, `rag.py`, `actions.py`, `evals_chat.py` | grounded chatbot (20-tool catalog, the LLM plans the calls, the validator drops forged authority); **chat actions**: analyse / approved patch / VEX decisions, each behind user-typed approvals | `chat [--actions]`, `evalchat` | `test_chat_tools_gate.py`, `test_chat_actions.py` |
| `contextpack.py` | bounded read-only view of a local tree: license files + the import sites of one package; binaries, oversized files and symlinks excluded and listed; all text untrusted | `contextpack [--package P] [--cxml]` | `test_contextpack.py` |
| `console.py`, `server.py`, `web/` | Open-Source Security web screen + JSON API; EXAONE key connection from the page (`POST /api/llm`, masked status, saved key file) | `serve [--chat-actions]` | `test_server_cli.py`, `test_console_ui.py` |
| `llm.py`, `ai.py` | EXAONE / OpenAI-compatible client with a daily-budget ledger; LLM upgrade proposals behind a four-layer validator | `BTS_SBOM_LLM_CONFIG`, `EXAONE_API_KEY` | `test_ai_rag_loop.py` |
| `loop.py`, `evals.py` | loop-engineering harness: golden/dev/test sets, regression gate where absent evidence is `undecidable` and blocks acceptance | `loop`, `ragloop`, `evalrag` | `test_ai_rag_loop.py` |

## End-to-end workflow: analyse, patch, architecture, chatbot (`bts_sbom_app/`, command `bts-sbom-app`)

Part of BTS-SBOM: a second, standard-library-only package in this repository (`bts_sbom_app/`, command `bts-sbom-app`),
built **on top of** the `bts_sbom` core (one adapter, `bts_sbom_app/engine.py`; the core's files are not
modified). It turns the core's scan into an end-to-end workflow: clone or read a
source, SBOM (CycloneDX 1.5 / SPDX 2.3 / OpenVEX), license resolution with provenance, OSV findings with alias merge,
a remediation plan re-verified against OSV, **approval-gated** manifest patching with re-scan verification and revert, legacy
architecture analysis (hotspots, change coupling, import cycles, runtime EOL), industry reports (defense, automotive, medical,
finance, maritime draft, CRA, robot), LG EXAONE proposals behind a four-layer validator with a deterministic fallback, a grounded
RAG chatbot, and a measured loop-engineering harness.

What 0.2 and the work after it added (every feature spec'd in `specs/bts_sbom_app_features.md` with measured acceptance criteria):

* **Governance** (BSA-AC-150..175, 219..222): SBOM conformance matrix (NTIA 2021, CISA 2026, EU CRA, BSI TR-03183-2) with a "fix once, satisfy many"
  ranking and a regime-table review date; Hub-style diff alerts; triage decisions that reach OpenVEX fail-closed; fleet lookup across all analysed
  projects; and the decision coverage graph — which advisories are handled (decided / planned) vs still open, with the lineage of every recorded
  decision (concept after ARTEX's dual-graph architecture, reimplemented from scratch); FOSSLight Scanner features (source scan, binary string
  evidence, self-check sheet) rebuilt with honest bounds and the License Risk pane styled after the FOSSLight report.
* **License council** (BSA-AC-88..112): several models read unresolved license evidence independently, review each other anonymously, a chairman
  picks; deterministic baseline measured on 44 hand-written cases.
* **Chat** (BSA-AC-88..98, 200..210): the LLM plans tool calls against a 21-tool catalog (regex fallback, its misses measured by `evalchat`); with
  `--actions` the chatbot can also analyse a source (isolated work copy), apply an approved patch and record VEX decisions — only a token or confirm
  code typed by the user authorises anything, a model-invented one is dropped.
* **Web console** (BSA-AC-216..218): the Open-Source Security screen + JSON API; the EXAONE key can be entered in the page (`POST /api/llm`) —
  proposals and chat planning use the AI immediately, the key survives a restart in `evidence/.llm_config.json` when saved, and Disconnect removes
  it; responses show at most the last 4 characters of the key.
* **Evidence plumbing**: the repository context pack (BSA-AC-176..181, 211..215) and a hardened loop gate where absent evidence is `undecidable`
  and blocks acceptance instead of passing.

```console
$ python -I -X utf8 run_bts_sbom_app.py scan https://github.com/OWASP/NodeGoat.git
$ python -I -X utf8 run_bts_sbom_app.py patch <source> --approve     # without --approve: plan only, 0 files changed
$ python -I -X utf8 run_bts_sbom_app.py contextpack <folder> --package <name> --cxml   # bounded read-only repo view for an LLM
$ python -I -X utf8 run_bts_sbom_app.py chat --actions -i            # chat that can also patch (with YOUR typed token) and record VEX decisions
$ python -I -X utf8 run_bts_sbom_app.py serve --port 8800 --evidence <runs folder>   # the Open-Source Security web screen
$ python -m pytest -q tests/bts_sbom_app                              # 183 tests, all network faked
```

Measured on 10 real GitHub repositories (chosen by the author, several deliberately vulnerable): 2,478 components,
1,292 findings, license resolution 0.990. Limits first - patching edits manifests only (lockfiles get regeneration commands),
patched code was not built or tested, push/PR was verified against a local bare repository only, and retrieval is lexical.
Full detail, commands and the honest gap list: [docs/WORKFLOW.md](docs/WORKFLOW.md); open core defects found on the way:
[docs/CORE_ISSUES.md](docs/CORE_ISSUES.md).

SBOM governance commands (read-only, from the 6th FOSSLight Community Day analysis in
[docs/FOSSLIGHT_COMMUNITY_DAY_ANALYSIS.md](docs/FOSSLIGHT_COMMUNITY_DAY_ANALYSIS.md)): `bts-sbom-app conformance <sbom|project>` checks one
SBOM against NTIA 2021, CISA 2026, EU CRA, BSI TR-03183-2 and VEX readiness; `diff` compares two analyses with Hub-style threshold
alerts; `vex` exports OpenVEX with triage decisions applied fail-closed; `fleet` finds the projects hit by an advisory or using a component.
The web screen shows the same data: **Findings → What changed**, **Compliance → SBOM conformance** and **VEX · Decisions** (with the decision form), **CI/CD · History → Fleet · Affected**.

Chat actions and the repository context pack (`bts_sbom_app/actions.py`, `contextpack.py`, `evals_chat.py`; spec BSA-AC-176..181,
200..215): `chat --actions` (or `serve --chat-actions`) lets the chatbot analyse a source (isolated work copy), apply an approved patch
and record VEX decisions — but nothing is authorised by the model: a patch needs the 16-hex approval token of exactly the plan it was
shown and a decision the 12-hex confirm code of its preview, both typed by the user, and every token, source and reason the model
invents is dropped by the validator. The patch is applied for ONE round in the work copy, re-scanned, reverted on a regression, and
nothing is pushed; a default session is read-only. `contextpack <folder> [--package P] [--cxml]` builds a bounded read-only view of a
local tree — license files plus the import sites of one package with context — excluding binaries, oversized files, node_modules and
symlinks with reasons; all repository text is untrusted (escaped CXML, instruction-like files flagged) and import sites are candidates:
reachability stays unknown, `verify_site` re-confirms a claimed path:line. `evalchat` measures tool routing on 8 paraphrased
governance/action questions (regex router 2/8 measured, LLM planner 8/8; a reason the user did not type is never credited).

## Status & scope honesty

Vendored from the BTS platform's SCA stack (Apache-2.0). Deliberately NOT
included in the `bts_sbom` package: the platform's bulk-intel sqlite layer, its
config/dotenv service settings, FastAPI server, and UI — `bts_sbom` itself is
pure CLI + library. Network features (OSV.dev queries, deps.dev license
resolution, EPSS/KEV enrichment) degrade honestly to offline/cached/curated
data when the network is unavailable, and say so in the output.

The separate `bts_sbom_app` package is broader: it can call LG EXAONE (opt-in, needs a key, daily-budget ledger) and ships a
stdlib HTTP service (`bts-sbom-app serve`) with **no authentication** that must stay on localhost.

> **Security posture — why "no auth, localhost only" is deliberate.** The local server is a developer
> workbench; the risky paths are gated separately, not by an unshipped login form:
> - **Effectful patches** run only through the HITL approval chain — analyse → plan + 16-hex approval
>   token → apply in an **isolated work copy** → 12-hex confirm code → recorded ledger row. The chain
>   was measured live (stale token refused, source-boundary refusal, 80.7 s isolated apply).
> - **Deployed instances** set `BTS_SBOM_ACCESS_TOKEN`: every request but `/healthz`·`/readyz` must then
>   present the 256-bit token (`bts-sbom-app access-token` prints one; Basic / Bearer / X-BTS-Token).
> - **The Azure deployment** (`deploy/azure/`) served behind the app's own access-token gate until
>   **2026-11-28, when the gate was removed by owner decision** so evaluators open the app directly
>   (re-enable with one `az containerapp update --set-env-vars BTS_SBOM_ACCESS_TOKEN=...` call);
>   effectful patches still require the approval chain's token, and images are pulled via a
>   system-assigned **managed identity** with the ACR admin account disabled.
> - **Planned**: OIDC authentication for the local server, so the localhost rule stays a dev default,
>   never the production story. Details: `docs/AZURE_DEPLOYMENT.md`, `docs/AZURE_IDENTITY.md`.

## 한국어 요약 (KO)

**bts-sbom**은 규제 섹터별 SBOM/SCA 도구 모음입니다 — EU CRA · FDA 524B ·
UNECE R155/R156 · EO 14028 · 금융 OSS 가이드 · 로봇/ISO 10218.

* SBOM 생성 (SPDX 2.3 / CycloneDX), OSV 취약점 스캔, OpenVEX 생성·소비,
  C/C++ 함수 수준 도달가능성(reachability) 분석, 오타스쿼팅/의존성 혼동 공급망
  공격 탐지를 단일 패키지로 제공합니다.
* `bts-sbom sector --sector <섹터>` 명령으로 6개 섹터의 규제 요구를 실제
  문서(SBOM/VEX/EOL)와 대조합니다. 증거가 없는 요구는 절대 통으로 처리되지
  않고 `not_evidence`로 정직 표기됩니다.
* **서드파티 런타임 의존성 0개** (표준 라이브러리만 사용, Python >= 3.10).
  `python -m bts_sbom selfsbom`로 자기 자신의 SBOM을 생성해 증명합니다.
* **엔드투엔드 워크플로** (`bts_sbom_app/`, 명령 `bts-sbom-app`, 서브커맨드 39종): BTS-SBOM 코어 위에 얹은 상위 기능 — 라이선스 자동 식별(다중 모델 카운슬 포함),
  취약점 리포트, 승인형 패치(재스캔 검증, 회귀 시 되돌림), 레거시 아키텍처 분석, 근거 기반 RAG 챗봇(도구 30종, `--actions` 로 승인형
  분석·패치·VEX 기록), SBOM 규제 적합도·차이 알림·fail-closed OpenVEX·포트폴리오 조회, 레포 컨텍스트 팩, 웹 콘솔(CCD 클라이언트형 레이아웃·
  Code Intel·클린룸 워크벤치·다이어그램·사고 대응 판). 자세한 내용과 한계는 [docs/WORKFLOW.md](docs/WORKFLOW.md),
  한국어 매뉴얼은 [docs/MANUAL_KO.md](docs/MANUAL_KO.md).

```console
$ pip install bts-sbom
$ bts-sbom sector --sector cra --sbom sbom.json
```

## License

Apache-2.0 — see [LICENSE](LICENSE). Copyright 2025 BTS authors.
