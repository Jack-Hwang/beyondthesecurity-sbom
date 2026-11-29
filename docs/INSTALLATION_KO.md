# BTS-SBOM 설치 가이드 (한국어)

> English: [INSTALLATION_EN.md](INSTALLATION_EN.md) · 버전 기준: **0.6.1** (2026-11-29 실측)
> 운영 매뉴얼은 [MANUAL_KO.md](MANUAL_KO.md), 사용법 예제는 [readme.txt](../readme.txt)(평가자용)와 [WORKFLOW.md](WORKFLOW.md).

## 1. 요구 사항

| 항목 | 요구 | 비고 |
|---|---|---|
| Python | **≥ 3.10** | 표준 라이브러리만 사용 — **서드파티 런타임 의존성 0** |
| OS | Windows / Linux / macOS | 개발·CI는 Windows + ubuntu 러너 양쪽에서 실측 |
| 네트워크 | 오프라인 동작 가능 | 스캔은 OSV.dev 온라인 조회, `--offline`은 로컬 캐시 DB만 사용(캐시 없는 패키지는 "NOT verified clean"으로 정직 보고) |
| LLM (선택) | Azure OpenAI 배포 | 없으면 결정론 경로로 동작·답변은 정직 저하 |

## 2. 소스에서 설치 (권장)

```console
$ git clone https://github.com/Jack-Hwang/beyondthesecurity-sbom.git
$ cd beyondthesecurity-sbom
$ pip install -e .

$ python -m bts_sbom --version        # 0.6.1
$ python -m bts_sbom selfsbom         # 자기 자신의 CycloneDX SBOM — dependsOn: [] (의존성 0 증명)
```

설치 검증(저장소 루트에서):

```console
$ python -m pytest tests -q            # 전 테스트 (루트에서 맨 `pytest`는 금지 — .claude/worktrees까지 수집됨)
$ python -m bts_sbom_app.speclint      # 테스트 없는 AC 0 · 미등록 AC 참조 0
```

## 3. 웹 콘솔 기동 (서비스 계층)

```console
$ python -m bts_sbom_app serve --port 8800 --evidence <증거 폴더>
```

- 기본값: `--port 8800` · `--host 127.0.0.1`(localhost 전용, 인증 없음 — 외부 노출 금지)
- LLM 챗을 쓰려면: `--llm-config evidence/.llm_config.json` (Azure OpenAI endpoint/key/model 형식)
- **주의**: 기동은 `serve` **서브커맨드**다. 공백형 `bts-sbom-app cli serve`는 invalid choice 오류(2026-11-28 실측)

## 4. Docker

```console
$ docker build -f Dockerfile.bts-sbom-app -t bts-sbom-app .
$ docker run --rm -p 127.0.0.1:8811:8800 bts-sbom-app
$ curl http://127.0.0.1:8811/readyz    # 200 기대
```

- 이미지: `python:3.12-slim` · non-root UID 10001 · `HEALTHCHECK`는 `/readyz` 호출
- 빌드 실측: 50.61초(콜드) / 12.89초(웜 캐시) — `docs/RUNBOOK.md`
- `/app/evidence`는 쓰기 가능 볼륨이어야 함(LLM 장부·스캔 증거가 쓰인다)

## 5. Azure 라이브 배포 (선택)

- 배포 검토서: [AZURE_DEPLOYMENT.md](AZURE_DEPLOYMENT.md) (Container Apps 권장)
- GitOps 레인: [GIT_STRATEGY.md](GIT_STRATEGY.md) — `scripts/gitops_deploy.py deploy --image <태그>`
  (블루/그린, 스모크 실패 시 자동 롤백, `BTS_AZ_FQDN`은 **https 전체 URL**)
- CI: main 푸시 → OIDC 페더레이션(시크릿 0) → Trivy CRITICAL=0 게이트 → ACR `sha-<커밋>` 태그
- **deploy 전 ACR 태그 존재 확인이 전제** (`az acr repository show-tags` — 존재하지 않는 태그는
  ImagePull 무한 대기 → 자동 롤백, 2026-11-28 실측 2회)

## 6. 트러블슈팅 (실측 기반)

| 증상 | 원인·해법 |
|---|---|
| `serve`가 invalid choice | 공백형 `cli serve` 대신 `python -m bts_sbom_app serve` 사용 |
| 루트에서 `pytest` 수집 오류 수천 건 | `python -m pytest tests -q`로 tests 폴더만 수집(testpaths 픽스 적용됨) |
| Windows 콘솔에서 한글 깨짐 | `python -I -X utf8` 프리픽스 사용(README 권장 형식) |
| Git Bash에서 az 경로가 C:/Program Files/...로 변형 | `export MSYS_NO_PATHCONV=1` |
| 스캔 결과가 비어 보임 | 오프라인이면 캐시 DB 확인 — 갭은 0이 아니라 `gap`으로 보고되는 것이 정상(정직 설계) |
