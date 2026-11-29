# BTS-SBOM Installation Guide (English)

> 한국어: [INSTALLATION_KO.md](INSTALLATION_KO.md) · Version baseline: **0.6.1** (measured 2026-11-29)
> For operating the app see [MANUAL_EN.md](MANUAL_EN.md); for a guided walkthrough see
> [WORKFLOW.md](WORKFLOW.md) and the evaluator guide [`readme.txt`](../readme.txt).

## 1. Requirements

| Item | Requirement | Notes |
|---|---|---|
| Python | **≥ 3.10** | Standard library only — **zero third-party runtime dependencies** |
| OS | Windows / Linux / macOS | Development and CI measured on both Windows and ubuntu runners |
| Network | offline-capable | Scans query OSV.dev online; `--offline` uses only the local cache DB and honestly reports packages with no cached answer as NOT verified clean |
| LLM (optional) | an Azure OpenAI deployment | Without it the deterministic path still works and answers degrade honestly |

## 2. Install from source (recommended)

```console
$ git clone https://github.com/Jack-Hwang/beyondthesecurity-sbom.git
$ cd beyondthesecurity-sbom
$ pip install -e .

$ python -m bts_sbom --version        # 0.6.1
$ python -m bts_sbom selfsbom         # CycloneDX SBOM of the package itself — dependsOn: [] (proof of zero deps)
```

Verify the installation (from the repository root):

```console
$ python -m pytest tests -q            # the full suite (never bare `pytest` at the root — it collects .claude/worktrees too)
$ python -m bts_sbom_app.speclint      # 0 ACs without tests · 0 unregistered AC references
```

## 3. Start the web console (service layer)

```console
$ python -m bts_sbom_app serve --port 8800 --evidence <evidence folder>
```

- Defaults: `--port 8800` · `--host 127.0.0.1` (localhost-only, no authentication — do not expose it)
- For LLM chat: `--llm-config evidence/.llm_config.json` (Azure OpenAI endpoint/key/model format)
- **Note**: `serve` is a **subcommand**. The spaced form `bts-sbom-app cli serve` is an invalid
  choice error (measured 2026-11-28)

## 4. Docker

```console
$ docker build -f Dockerfile.bts-sbom-app -t bts-sbom-app .
$ docker run --rm -p 127.0.0.1:8811:8800 bts-sbom-app
$ curl http://127.0.0.1:8811/readyz    # expect 200
```

- Image: `python:3.12-slim` · non-root UID 10001 · the `HEALTHCHECK` calls `/readyz`
- Measured build: 50.61 s cold / 12.89 s warm-cache — see `docs/RUNBOOK.md`
- `/app/evidence` must be a writable volume (the LLM ledger and scan evidence are written there)

## 5. Azure live deployment (optional)

- Deployment review: [AZURE_DEPLOYMENT.md](AZURE_DEPLOYMENT.md) (Container Apps recommended)
- GitOps lane: [GIT_STRATEGY.md](GIT_STRATEGY.md) — `scripts/gitops_deploy.py deploy --image <tag>`
  (blue/green, automatic rollback when the smoke fails; `BTS_AZ_FQDN` must be the **full https URL**)
- CI: push to main → OIDC federation (zero stored secrets) → Trivy CRITICAL=0 gate → ACR `sha-<commit>` tag
- **Verify the ACR tag exists before every deploy** (`az acr repository show-tags` — a nonexistent tag
  causes an endless ImagePull → automatic rollback; measured twice on 2026-11-28)

## 6. Troubleshooting (measured)

| Symptom | Cause · fix |
|---|---|
| `serve` says invalid choice | Use `python -m bts_sbom_app serve`, not the spaced `cli serve` form |
| Thousands of collection errors from root `pytest` | Collect only `tests`: `python -m pytest tests -q` (the testpaths fix is applied) |
| Korean text broken in the Windows console | Prefix commands with `python -I -X utf8` (the README-recommended form) |
| az paths in Git Bash rewritten to C:/Program Files/... | `export MSYS_NO_PATHCONV=1` |
| Scan results look empty | Offline means check the cache DB — gaps are reported as `gap`, not 0 (by honest design) |
