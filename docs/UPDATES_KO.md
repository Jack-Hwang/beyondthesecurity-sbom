# BTS-SBOM 업데이트 내역 (한국어)

> 영문 버전: [UPDATES_EN.md](UPDATES_EN.md) · 릴리스 단위 상세 영문 내역: [CHANGELOG.md](../CHANGELOG.md)
>
> 이 문서는 **날짜 단위 작업 내역**이다. 모든 수치는 측정값이며 측정일을 함께 쓴다.
> 측정하지 않은 것은 "미측정", 결정은 "결정"으로 표기한다 — 이 저장소의 정직 계약([CLAUDE.md](../CLAUDE.md)).

## 버전 내역 요약

| 버전 | 날짜 | 한 줄 요약 | 상세 |
|---|---|---|---|
| 0.1.x | 2026-11 초 | 코어 엔진: SPDX 2.3·CycloneDX SBOM·OSV 스캔·OpenVEX | [CHANGELOG.md](../CHANGELOG.md) |
| 0.2.0 | 2026-11-17 | 규제 섹터 리포트·정책 게이트 | CHANGELOG.md |
| 0.3.0 | 2026-11-21 | 라이선스 판정 + AI 아키텍처 탭 | CHANGELOG.md |
| 0.5.0 | 2026-11-22 | 클린룸 재구현 레인·책 KB(15권)·MCP 서버·아키텍처 도구 | CHANGELOG.md |
| 0.6.0 | 2026-11-28 | 강의 재분석 반영·CRA 준수·평가자용 readme.txt | CHANGELOG.md |
| 0.6.1 | 2026-11-28 | GitOps 배포 레인·시크릿 0 CI·ubuntu CI 복원·공개 접근 | CHANGELOG.md |

## 2026-11-28 ~ 29 작업 내역 (0.6.1 이후, 릴리스 전)

### 1. GitOps 배포 레인 안정화 (AC-1272/1273)

- Blue/Green 프로모트·롤백 원장(`evidence/deploy_ledger.jsonl`)·드리프트 게이트 — `scripts/gitops_deploy.py`
- **2026-11-28 하루 자동 롤백 실증 5회**(원장 기록): BTS_AZ_FQDN 미지정 1회, 스모크 FQDN 형식(https 전체 URL) 2회,
  존재하지 않는 이미지 태그(`sha-4eaf314c` — ACR에는 `sha-4eaf314`만 존재)로 인한 ImagePull 2회.
  **교훈: deploy 전 태그 존재 확인이 전제다** (`az acr repository show-tags`).
- 최종 라이브: **bg20261129002537 = sha-a5d23ef**(2026-11-29 실측, healthz ok·드리프트 no-drift·이전 리비전 생존)

### 2. 운영 안전망 구축 (2026-11-28 라이브 실측)

- 경고 규칙 3건(bts-sbom-restarts·memory·cpu) + 액션 그룹 1(bts-sbom-alerts, 이메일)
- Recovery Services 자격증명 1(bts-sbom-bkv) + Azure Files 일일 백업 정책
- 진단 설정: 환경 4채널(ConsoleLogs·SystemLogs·AllMetrics·**HTTPLogs**) + 앱 AllMetrics — 요청 단위 이력 수집 시작

### 3. LLM 일일 예산 장부 수선 (b2bdff2)

- **결함**: 장부가 컨테이너 로컬(`/app/evidence`) → 스케일 0 소멸로 "일일 80회 상한"이 사실상 "기동당 상한"
- **수선**: `BTS_SBOM_LLM_LEDGER` env로 Azure Files 볼륨(`/tmp/evidence`) 지정
- **라이브 실측(2026-11-28)**: gpt-5-mini 챗 1턴 후 exec로 볼륨 파일에서 `cost_usd 0.017442` 기록 확인 — 리스타트 생존

### 4. 클라이언트 UI (CCD 레이아웃, AC-581 확장)

- 채팅 중앙 주화면 + 기능 판 오른쪽 드로어(⇄ 토글)·다크 레일·＋새 대화·스트리밍 캐럿·승인 카드(✓승인/✕기각)
- 병행 레인의 P0 수선(판 전환 셀러가 `#ccDrawer`+`#view-scan` 쌍용으로 확장) 반영 — 라이브 서빙 확인(2026-11-28)

### 5. 클린룸 호환성 플래토 판정 (AC-1278~1280)

- Understand 공식 140종 메트릭 카탈로그 채택(AC-1278, 자기 실측 1,463함수)
- 메트릭 봉투 명세 채널 주입(AC-1279)·표적 행동 예제 주입(AC-1280) — mimeparse 실측 **4/29 유지**
- **모델 승급 사다리(모든 레버 고정, 배포만 교체, 2026-11-28 실측)**: gpt-5-mini 4/29 → gpt-5.1 3/29 → gpt-6-luna 1/29
  → 결론: **플래토는 프롬프트가 아니라 모델 한계**. 라이브는 gpt-5-mini 유지(전환은 소유자 결정)

### 6. 기능 레인 (병행 세션, 2026-11-28)

- 침해사고 대응: KISA RFP 매핑·incidents SLA·보고서 4종·IoC 교차조회(AC-1261~1263)
- EA17 UML 설계: EA.exe UMLProfile 34블록 회수 → 4개 측정 다이어그램(AC-1276/1277)
- 강의 재분석 라운드2: AI 영향평가·평가셋·LLM 원장·피드백·eval 진단·거버넌스·진단 7레인(AC-1264~1271, 1001 passed)
- UI/UX 라운드(AC-1281): 포커스 링·모션 저감·150ms 전환·12px 폰트 바닥값·시맨틱 토큰·aria 수정

### 7. 문서·발표 자료

- 아키텍트 에디션 v2 덱: `docs/AZURE_OPERATIONS_OVERVIEW.pptx` 34장 + HTML(PPTX/HTML 단일 모델 동시 생성·COM 게이트 off-slide 0·오버플로 0)
- 과제 종합 덱: `docs/BTS-SBOM_1-6주차_종합_과제_황병주_20261128.pptx` 54장(애저 압축 10장 + 교안 설계 산출물 반영 10장)
- `CLAUDE.md` 신설(정직 계약·게이트·다중 레인 협업 규칙)
- 위 주장 25곳을 "결함 미수선 → 수선+실측"으로 갱신(41ad43f)
- 설치·매뉴얼 가이드 4종 + 본 업데이트 내역(2026-11-29)

## 잔여 (정직 목록 — 구현 미완은 없음, 결정·운영 4건)

| # | 항목 | 성격 |
|---|---|---|
| 1 | 라이브 LLM 모델 전환(gpt-5.1/gpt-6-luna 배포는 이미 존재) | 소유자 결정 |
| 2 | 승인 패치 후 재스캔 재검증(진단 완료: 워크카피 스케일 0 소멸+전달 미호출) | 패치 레인 소유자 몫 |
| 3 | 백업 복원 훈련 1회(백업은 적용됨, 복원 리허설 미실시) | 운영 훈련 |
| 4 | 5xx 비율 경고 추가(트래픽 늘 때) | 트래픽 의존 |

조건부 트리거: 사용자 2명+ → Easy Auth · 하루 첫 요청 10회+ → 최소 레플리카 1(콜드스타트 35.4초 해소).
