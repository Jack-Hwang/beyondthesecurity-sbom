# SBOM 공급망 대응 플레이북 (진화형)

- 두 시나리오(금융 Java / 자동차 임베디드 C·C++)를 **루프로 반복 수행**하며, 각 이터레이션의 실측 수치와
  그 루프가 배운 처방(prescription)을 이 문서에 누적한다. 모든 수치는 증거 레코드의 실측값 — 추정 금지.
- 데이터 원본: `evidence/sbom_playbook.json` · 렌더러: `usertest/sbom_playbook_loop.py`

## 처방 카탈로그 (루프가 누적한 것)

| ID | 발견 | 처방 | 적용 | 효과(실측) |
|---|---|---|---|---|
| P-01 | A1 | parent/BOM 관리 버전은 레인이 manual 처방(dependencyManagement 오버라이드 핀)과 함께 돌려보낸다 — 함부로 고치지 않는다 | A2 핀 이행 | 8→6건 |
| P-02 | A1속행 | POM <name> 인간 친화 표기는 별칭 갭이 될 수 있다 — 안전한 것만 추가하고 법무 대상(독점·예외조항·커스텀)은 unmapped 유지 | 9c162b0 커밋 | 53/58·FIN-01 7→5건·NOASSERTION 12.1→8.6% |
| P-03 | A1 | apply 0건을 결함으로 선언하기 전 rounds[].results[].status/detail부터 읽는다(A2에서 manual 게이트를 결함으로 잘못 보고했다가 정정) | A2 정정 완료 | 잘못된 백로그 1건 제거 |
| P-04 | A1 | no_fix(같은 아티팩트 내 안전버전 없음)는 경계 교체 재설계 — 파서 제거 렌더러·PKIX 기본 fetcher·API 호환 rename | A1 재구현 코드 2종+pom 스니펫+UML 3종 완성 | 잔여 6건 전부 해소 경로 확정 |
| P-05 | B4 | 임베디드 OSV 적중 툴체인 집중 — 3번째 표적(curl 13건 전부 filelock)에서 재검증. u-boot·mbedtls·curl 3/3 동일 패턴 | B4 재확인 | 일반 규칙 신뢰도 상승 |
| P-06 | A1 | 단일 LLM 배포로는 라이선스 council을 실행하지 않는다(council-of-one fail-closed) — needs_human 증거 수집이 정답 | A1 council 시도 | 5종 원문 증거 수집, 거짓 매핑 0 |
| P-07 | B1 | 다중 버전 항목(certifi 2·urllib3 2·jinja2 2…)은 최신판 통합이 기본 — 컴포넌트 수 자체가 줄어든다(68→62) | B1 자동 통합 | 공급망 그래프 단순화 6병합 |
| P-08 | B2→B3 | 매니페스트 커버리지 갭(ci.requirements.txt 미지원)은 레인 확장으로 닫는다 — 매처를 접미형(*requirements.txt/in)으로 확장, 미선언 파일은 0줄 우아 실패가 안전망 | e9d69ae 커밋·B3 재실행 | manual 1건→0건, 4/4 자동 적용 |
| P-09 | B2 | OSV 데이터는 계속 갱신된다 — 11월 기록(7플랜)과 이번 재유도(4플랜)가 다르다. 매 이터레이션은 레코드를 새로 유도하고 옛 수치를 기준선으로 쓰지 않는다 | B2 실측 | 플랜 재유도 불일치 0건(P-03 준수) |
| P-10 | B4 | 같은 origin의 기존 워크디렉터는 prepare에서 그대로 재사용된다(prepare 8.3s=클론 아님 실측) — 최신 재측정은 새 --name 스캔 또는 워크디렉터 삭제 후. --no-dedupe는 컴포넌트 중복 제거 옵션이지 재사용 해제가 아니다 | B4 실측 | 옛 상태 재현 혼동 1건 예방 |
| P-11 | B4 | 플랜 0건은 결함이 아니다 — 업스트림이 이미 고쳤다면 현재 매니페스트에는 수정할 핀이 없다. 옛 기록의 취약점 수치는 그 시점의 정직한 실측이고 루프는 새 스캔으로 현재를 재판정한다 | B4 실측 | 13→0건(업스트림 자체 해소), 오탐 백로그 0건 |

## 시나리오 A — 금융 Java (application + Maven OSS)

| Iter | 날짜 | 프로젝트 | 컴포넌트 | 취약점 | 심각도 | 라이선스 | 섹터 | 패치 | 비고 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-12 | java-sec-code | 58 | 164 | CRITICAL 34·HIGH 76·MEDIUM 49·LOW 5 | 53/58 | gaps | applied(05afb54afd8b32db) | 초기 스캔 164건→패치 30스테이징→승인 다이제스트 05afb54afd8b32db→28 적용→재스캔 8건(157 해소) |
| 2 | 2026-12-12 | java-sec-code-pinned | 58 | 6 | CRITICAL 1·HIGH 3·MEDIUM 2 | 54/58 | gaps | manual_pins(None) | manual 처방 이행(json-path 2.9.0+junit 4.13.1 핀)→8→6건. 라이선스 별칭 2종 추가(9c162b0)→54/58. FIN-01 gap 유지가 정직 |

**Iter 1 상세** — 컴포넌트 58·취약점 164(C34·H76·M49·L5)·라이선스 51/58. 금융섹터 FIN-02/03 pass·FIN-01/04 gap. 적합성: NTIA·CISA·BSI gaps, CRA Annex I·VEX conformant. no_fix 3종(velocity·commons-httpclient·commons-lang) 재설계 착수. HITL: 표시 다이제스트 타이핑→격리 워크카피 적용, 원본 git diff 0 확인.

**Iter 2 상세** — 잔여 6건 소속 확정: Spring Boot 1.5→3.x 마이그레이션 2건(CVE-2022-22965 CRITICAL 포함)+no_fix 재설계 3건(코드 완성)+mysql CVE-2023-22102(수정버전 미등록). 라이선스 별칭 갭 수선(bsd 3-clause new·epl 1.0)으로 원본 재스캔 53/58·FIN-01 7→5건·NOASSERTION 12.1→8.6%. 의도적 unmapped 3종(IPLA·mysql·jdom)은 법무 검토 대상으로 테스트 고정.

## 시나리오 B — 자동차 임베디드 C/C++ (kernel-like, 빌드·CI 툴체인 포함)

| Iter | 날짜 | 프로젝트 | 컴포넌트 | 취약점 | 심각도 | 라이선스 | 섹터 | 패치 | 비고 |
|---|---|---|---|---|---|---|---|---|---|
| 0 | 2026-12-12 | u-boot | 68 | 70 | CRITICAL 2·MEDIUM 27·HIGH 15·LOW 26 | 65/68 | gaps | baseline(None) | 기준선(원본): 68컴포넌트·70취약점(C2·H15·M27·L26 — 11월 기록 43건에서 OSV 데이터 갱신으로 증가)·라이선스 65/68·GPL-2.0-or-later 다수결 |
| 1 | 2026-12-12 | u-boot-patched | 62 | 1 | MEDIUM 1 | 60/62 | gaps | applied(465bfd3416fa5225) | 기준선 70건→패치 17스테이징→승인 다이제스트 465bfd3416fa5225→17 적용→재스캔 1건(69 해소 98.6%). OSV 적중 전부 빌드·CI 툴체인(Python) |
| 2 | 2026-12-12 | mbedtls-pinned | 36 | 0 | - | 35/36 | gaps | applied_plus_manual_pin(20ae2e1e23ed4c34) | 기준선 17건(C1·H7·M8·L1)→4스테이징→승인 다이제스트 20ae2e1e23ed4c34→3 적용+1 manual(ci.requirements.txt 미지원 매니페스트)→수동 핀 이행→재스캔 0건(100%) |
| 3 | 2026-12-12 | mbedtls | 36 | 8 | CRITICAL 1·MEDIUM 4·HIGH 3 | 35/36 | gaps | applied_all(20ae2e1e23ed4c34) | P-08 폐곡선 검증: 동일 다이제스트 재실행에서 4/4 전부 자동 적용(manual 0) — pylint ci.requirements.txt '1 line(s) updated' |
| 4 | 2026-12-13 | curl-fresh | 6 | 0 | - | 6/6 | gaps | none_needed(None) | 11월 기록 13건(filelock 3.32.7)→신규 클론 재측정(filelock 4.3.0)→0건·플랜 0건은 정답(수정할 핀 없음). P-05 3차 교차 검증 |

**Iter 0 상세** — 레코드 상의 패치 플랜 17건 전부 upgrade(certifi·urllib3·jinja2·idna·requests·setuptools·pytest·pylint 등 툴체인). 자동차 섹터 R155-01/02 gap·R155-03/04 pass. 시나리오 B의 커널류 대상(u-boot: 부트로더·Kconfig·GPL 커널 유사 구조)에 금융 Java와 동일 전주기를 적용하는 라운드.

**Iter 1 상세** — 컴포넌트 68→62(다중 버전 항목 최신판 통합 6병합)·취약점 70→1(CRITICAL 0·HIGH 0·MEDIUM 1)·라이선스 60/62. OSV 적중 70건의 실체: certifi·urllib3·jinja2·idna·requests·setuptools·pytest·pylint 등 빌드·CI 툴체인(Python) — 펌웨어 C 코드 자체는 소스 빌드라 바이너리 컴포넌트 리스크가 아니다. 잔여 1건 = pylint 최신판(4.0.9)에 수정버전 미등록 1건(툴체인 잔여 패턴). 자동차 섹터(UNECE R155 CSMS/R156 SUMS): R155-03/04 pass, R155-01/02 gap — CSMS·SUMS 증거 문서는 이 스캔 범위 밖이라는 정직 판정.

**Iter 2 상세** — mbedtls(자동차 ECU TLS 표준) 실측: 컴포넌트 36·취약점 17건 전부 docs/CI Python 툴체인(docs/requirements.txt·scripts/ci.requirements.txt) — C 라이브러리 코드 자체는 OSV 적중 0. 3건(docs/requirements.txt: certifi·urllib3·requests) 자동 적용, pylint 1건은 레인이 ci.requirements.txt를 미지원 매니페스트로 정확히 manual 반환 → 환경 마커(platform_system=='Linux') 보존하며 수동 핀 4.0.9 → 재스캔 0건. 라이선스 35/36. P-05가 두 번째 표적(u-boot 부트로더→mbedtls ECU TLS)에서 교차 검증됨.

**Iter 3 상세** — e9d69ae(매니페스트 매처 확장) 이전: 3 applied+1 manual(pylint ci.requirements.txt 미지원). 이후: 같은 소스·같은 다이제스트 재실행에서 pylint 포함 4건 전부 자동 적용 — 루프가 발견한 백로그가 제품 수선으로 닫히고 실측으로 재검증되는 폐곡선 완성. edit_requirements의 미선언 파일 0줄 우아 실패 덕에 넓어진 매처의 오치환 위험은 테스트로 고정(요구사항 아닌 파일 배제·무관 파일 무손상·마커 보존). 전체 스위트 1,943 passed.

**Iter 4 상세** — curl(자동차·IoT 펌웨어 표준 HTTP/TLS 클라이언트) 실측: 11월 기록은 6컴포넌트·13취약점(filelock 3.32.7 — 전부 툴체인)이었고, 2026-12-13 신규 클론의 실제 매니페스트는 filelock==4.3.0(업스트림 자체 해소)·취약점 0건·라이선스 6/6(permissive만). 같은 origin(--name curl)으로 스캔하면 prepare 단계(8.3s 실측)가 기존 워크디렉터(deepdive/runs/work/curl, filelock==3.32.7 핀)를 그대로 재사용해 옛 상태가 재현된다 — --no-dedupe는 컴포넌트 중복 제거 옵션이지 이 재사용을 끄는 스위치가 아니다. 새 --name 스캔이 진짜 현재를 측정한다. 플래너가 플랜 0건을 낸 것은 결함이 아니라 현재 매니페스트에 수정할 핀이 없다는 정직 판정.
