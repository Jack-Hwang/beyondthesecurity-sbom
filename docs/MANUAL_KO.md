# BTS-SBOM 매뉴얼 가이드 (한국어)

> English: [MANUAL_EN.md](MANUAL_EN.md) · 설치는 [INSTALLATION_KO.md](INSTALLATION_KO.md) · 기준 버전 **0.6.1** (2026-11-29)
> 스크린샷 포함 5분 데모: [readme.txt](../readme.txt) · 운영: [RUNBOOK.md](RUNBOOK.md)

BTS-SBOM은 두 층으로 되어 있다.

- **코어 CLI** `bts-sbom`(모듈 `bts_sbom`) — 규제 준수 SBOM/SCA 엔진, 서드파티 의존성 0
- **서비스 CLI** `bts-sbom-app`(모듈 `bts_sbom_app`) — 위 엔진 위에 챗·승인 체인·웹 콘솔·워크플로를 얹은 계층

## 1. 코어 CLI (8개 서브커맨드)

```console
$ python -m bts_sbom sbom --help      # SPDX 2.3 SBOM 생성 (manifest/lockfile)
$ python -m bts_sbom sector --help    # 6개 규제 섹터 리포트 (cra | fda | r155 | dod | finance | robot)
$ python -m bts_sbom scan --help      # OSV 취약점 스캔 (온라인/오프라인 캐시)
$ python -m bts_sbom policy --help    # 정책 게이트 — 위반 시 exit 1 (CI 게이트 모드)
$ python -m bts_sbom vex --help       # OpenVEX 생성·검증
$ python -m bts_sbom selfsbom         # 자기 자신의 CycloneDX SBOM (의존성 0 증명)
$ python -m bts_sbom oss --help       # OSS 준수 스캐너 (source·dependency·binary·yocto·android·precheck)
$ python -m bts_sbom notice --help    # OSS notice 생성 (html/text 4형식)
```

전형적 워크플로(스캔 → 게이트 → VEX):

```console
$ python -m bts_sbom scan ./내-프로젝트 -o scan.json
$ python -m bts_sbom policy scan.json --max-critical 0     # CRITICAL 있으면 exit 1
$ python -m bts_sbom vex scan.json -o vex.json
```

## 2. 서비스 CLI (39개 서브커맨드)

`python -m bts_sbom_app --help` 전체 목록. 자주 쓰는 것만:

| 서브커맨드 | 용도 |
|---|---|
| `scan` | 소스 1개 분석(git URL·owner/repo·로컬 폴더) — SBOM·스캔·라이선스·아키텍처 한 번에 |
| `serve` | JSON API + 웹 콘솔 (기본 `127.0.0.1:8800`, §3) |
| `chat` | 근거 기반 질의응답(`--actions`로 분석·승인 패치·VEX 기록까지) |
| `patch` | 의존성 수정 플랜 생성·적용(적용은 승인 토큰 필요) |
| `arch` | 레거시 아키텍처 분석 |
| `reimpl` | 클린룸 재구현 워크벤치(인터페이스 명세 → 신규 코드 → 테스트 → 게이트) |
| `conformance` | SBOM을 NTIA 2021·CISA 2025·EU CRA·BSI TR-03183-2에 적합 검사 |
| `govgate` | 6게이트 거버넌스 체크리스트(Spec·AI-Review·Security·Compliance·Observability·Agent Access) |
| `secretscan` | 시크릿 스캔 — 파일+줄+규칙만, 값은 절대 출력 안 함 |
| `council` | 미해결 라이선스 증거에 대한 평의회 제안(제안일 뿐 결정 아님) |
| `books` | 로컬 PDF/EPUB 폴더에서 책 지식베이스 구축 |
| `mcp` | Model Context Protocol을 stdio로 서빙(JSON-RPC 2.0) |
| `ai-impact` | AI 영향평가서 생성(버전 스탬프 게이트 있음) |
| `audit` / `review` / `fleet` | 계층화 감사 표본 / 약한 매치 인간 결정 목록 / 포트폴리오 롤업 |
| `selfcheck` / `proof` | 자기 점검 / 증거 번들 |

나머지: `batch loop evalrag evalchat contextpack evallicense looplog ragloop diff vex access-token prompts evalsets datasheet maturity escalations coverage srcscan binscan trace` — `--help`로 용도 확인.

## 3. 웹 콘솔 (`serve`)

```console
$ python -m bts_sbom_app serve --port 8800 --evidence <증거 폴더> [--llm-config evidence/.llm_config.json]
```

브라우저에서 `http://127.0.0.1:8800` 오픈. 주요 화면:

- **Scan 랜딩**: 폼 하나로 스캔 시작(git URL·로컬 폴더) → Input → Configure → Analyze → Results 4단계 스트리밍
- **결과·리포트**: 취약점·라이선스·거버넌스 카드·다운로드(SBOM/VEX/리포트)
- **챗 dock / CCD 레이아웃**: 하단 dock 또는 채팅 중앙+오른쪽 드로어(⇄ 토글) — 27개 챗 도구, 스트리밍 캐럿, 승인 카드(✓/✕)
- **Code Intel 판**: 콜그래프·순환복잡도·데드코드·클론(자체 ast 재구현)·Butterfly API
- **워크벤치 판**: 클린룸 재구현(벽1 명세 → 벽2 생성 → 카피 게이트 → 오라클 루프) — UML 설계 뷰·메트릭 봉투 포함
- **Diagrams 탭**: 아키텍처·UML 다이어그램 렌더
- **db 판**: 스캔 증거를 시딩한 자연어 DB 질의(nl2sql)
- **사고 대응 판**: incidents·SLA·보고서 4종·IoC 교차조회
- **Arch Intel**: 라이선스 판정·아키텍처 개요·아이디어

## 4. 챗과 승인 체인 (HITL)

1. 질문 → 도구 라우팅(정규식 기준선 vs LLM 플래너) → 근거 기반 답변 스트리밍
2. 패치 등 효과 있는 작업은 **승인 토큰**(화면에 보인 플랜의 다이제스트)이 맞을 때만 적용 — 토큰 없는 시도도 `evidence/approvals.jsonl`에 기록
3. LLM 일일 예산 80회(임계 50/80/100% 경고) — 장부는 `BTS_SBOM_LLM_LEDGER` env로 볼륨 지정 권장(리스타트 생존)
4. **정직 계약**: 근거 없는 통과 없음 — 미확인은 `gap`·`not_evidence`로 보고된다

## 5. 품질 게이트 (이 저장소에서 일할 때)

```console
$ python -m pytest tests -q               # 전 테스트
$ python -m bts_sbom_app.speclint          # AC 양방향 추적
$ python -m bts_sbom_app doclint           # 문서 게이트
$ python -m bts_sbom_app govgate           # 6게이트 거버넌스
```

자세한 규칙은 [CLAUDE.md](../CLAUDE.md) — 측정·추론·갭 3태그, 원본 무변경(AC-1), 스킵≠통과.
