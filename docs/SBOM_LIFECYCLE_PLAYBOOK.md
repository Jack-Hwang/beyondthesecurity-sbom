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
| P-12 | A3 | build.gradle도 미지원 매니페스트다 — P-08(requirements 접미형)과 같은 커버리지 확장 계열. 레인이 manual 처방(파일·편집 위치 명시)을 주면 그대로 이행한다 | jpos-patched 수동 핀 | 4→0건(100%) |
| P-13 | B5 | 매니페스트가 없는 순수 C 저장소는 매니페스트 레인의 검출이 0건이다 — 결함이 아니라 구조다. 컴포넌트 검출은 srcscan(라이선스 파일·include 사이트)·binscan(빌드 산출물) 레인 확장 백로그 | B5 정직 0건 기록 | 거짓 검출 0건 |
| P-14 | A4 | 클린 0건도 플레이북 데이터다 — 활동 유지 프로젝트의 베이스라인을 기록해두면 다음 이터레이션에서 신규 취약점 발생 시 즉시 탐지된다(드리프트 베이스라인) | A4 기록 | 베이스라인 1건 확보 |
| P-15 | B6 | 매니페스트 없는 순수 C는 2/2 사례(FreeRTOS·MAVLink) — 국방·자동차 임베디드 표적 스캔은 srcscan/binscan 레인 확장이 선행 과제다 | B6 정직 0건 | P-13 근거 강화 |

## 시나리오 A — 금융 Java (application + Maven OSS)

| Iter | 날짜 | 프로젝트 | 컴포넌트 | 취약점 | 심각도 | 라이선스 | 섹터 | 패치 | 비고 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-12 | java-sec-code | 58 | 164 | CRITICAL 34·HIGH 76·MEDIUM 49·LOW 5 | 53/58 | gaps | applied(05afb54afd8b32db) | 초기 스캔 164건→패치 30스테이징→승인 다이제스트 05afb54afd8b32db→28 적용→재스캔 8건(157 해소) |
| 2 | 2026-12-12 | java-sec-code-pinned | 58 | 6 | CRITICAL 1·HIGH 3·MEDIUM 2 | 54/58 | gaps | manual_pins(None) | manual 처방 이행(json-path 2.9.0+junit 4.13.1 핀)→8→6건. 라이선스 별칭 2종 추가(9c162b0)→54/58. FIN-01 gap 유지가 정직 |
| 3 | 2026-12-13 | jpos-patched | 2 | 0 | - | 2/2 | gaps | manual_pin_gradle(da022eb827a16ba5) | jPOS(금융 ISO-8583 메시징, Java) 신규 표적: 4건(xerces 2.11.0)→1스테이징→승인 다이제스트 da022eb827a16ba5→manual(build.gradle 미지원)→처방대로 수동 핀 2.12.2→재스캔 0건(100%) |
| 4 | 2026-12-13 | fineract | 24 | 0 | - | 20/24 | gaps | none_needed(None) | Apache Fineract(코어뱅킹 플랫폼, Java/Maven) 신규 표적: 24컴포넌트·0취약점·라이선스 20/24 — 활동 중인 Apache 프로젝트의 클린 베이스라인 |

**Iter 1 상세** — 컴포넌트 58·취약점 164(C34·H76·M49·L5)·라이선스 51/58. 금융섹터 FIN-02/03 pass·FIN-01/04 gap. 적합성: NTIA·CISA·BSI gaps, CRA Annex I·VEX conformant. no_fix 3종(velocity·commons-httpclient·commons-lang) 재설계 착수. HITL: 표시 다이제스트 타이핑→격리 워크카피 적용, 원본 git diff 0 확인.

**Iter 2 상세** — 잔여 6건 소속 확정: Spring Boot 1.5→3.x 마이그레이션 2건(CVE-2022-22965 CRITICAL 포함)+no_fix 재설계 3건(코드 완성)+mysql CVE-2023-22102(수정버전 미등록). 라이선스 별칭 갭 수선(bsd 3-clause new·epl 1.0)으로 원본 재스캔 53/58·FIN-01 7→5건·NOASSERTION 12.1→8.6%. 의도적 unmapped 3종(IPLA·mysql·jdom)은 법무 검토 대상으로 테스트 고정.

**Iter 3 상세** — 컴포넌트 2·취약점 4건 전부 xerces:xercesImpl 2.11.0(CVE 4건, doc/buildSrc/build.gradle 핀). 패치 레인이 build.gradle을 미지원 매니페스트로 정확히 manual 반환(처방: build.gradle에서 의존성 버전 편집) → 수동 핀 2.12.2 이행 → 재스캔 0건. 라이선스 2/2. 금융 섹터 FIN-01/04 구조적 갭 유지(supplier·라이선스 완전성은 스캔 범위 밖 증거 문서). 신규 백로그: 패치 레인 build.gradle 지원(P-08과 같은 매니페스트 커버리지 확장 계열).

**Iter 4 상세** — 컴포넌트 24(deps.dev 해소)·취약점 0건 — 활동적으로 패치 유지되는 Apache 재단 프로젝트의 예상된 클린 상태. 라이선스 20/24(4건 미식별 — A-1과 같은 POM 표기 갭 계열로 별칭 후보 수집 필요). 플랜 0건은 P-11(업스트림이 이미 깨끗하면 핀이 없다)의 정직 적용. 금융 섹터 리포트는 evidence 증거 문서 없이 gap 유지가 정직.

## 시나리오 B — 자동차 임베디드 C/C++ (kernel-like, 빌드·CI 툴체인 포함)

| Iter | 날짜 | 프로젝트 | 컴포넌트 | 취약점 | 심각도 | 라이선스 | 섹터 | 패치 | 비고 |
|---|---|---|---|---|---|---|---|---|---|
| 0 | 2026-12-12 | u-boot | 68 | 70 | CRITICAL 2·MEDIUM 27·HIGH 15·LOW 26 | 65/68 | gaps | baseline(None) | 기준선(원본): 68컴포넌트·70취약점(C2·H15·M27·L26 — 11월 기록 43건에서 OSV 데이터 갱신으로 증가)·라이선스 65/68·GPL-2.0-or-later 다수결 |
| 1 | 2026-12-12 | u-boot-patched | 62 | 1 | MEDIUM 1 | 60/62 | gaps | applied(465bfd3416fa5225) | 기준선 70건→패치 17스테이징→승인 다이제스트 465bfd3416fa5225→17 적용→재스캔 1건(69 해소 98.6%). OSV 적중 전부 빌드·CI 툴체인(Python) |
| 2 | 2026-12-12 | mbedtls-pinned | 36 | 0 | - | 35/36 | gaps | applied_plus_manual_pin(20ae2e1e23ed4c34) | 기준선 17건(C1·H7·M8·L1)→4스테이징→승인 다이제스트 20ae2e1e23ed4c34→3 적용+1 manual(ci.requirements.txt 미지원 매니페스트)→수동 핀 이행→재스캔 0건(100%) |
| 3 | 2026-12-12 | mbedtls | 36 | 8 | CRITICAL 1·MEDIUM 4·HIGH 3 | 35/36 | gaps | applied_all(20ae2e1e23ed4c34) | P-08 폐곡선 검증: 동일 다이제스트 재실행에서 4/4 전부 자동 적용(manual 0) — pylint ci.requirements.txt '1 line(s) updated' |
| 4 | 2026-12-13 | curl-fresh | 6 | 0 | - | 6/6 | gaps | none_needed(None) | 11월 기록 13건(filelock 3.32.7)→신규 클론 재측정(filelock 4.3.0)→0건·플랜 0건은 정답(수정할 핀 없음). P-05 3차 교차 검증 |
| 5 | 2026-12-13 | freertos-kernel | 0 | 0 | - | 0/0 | gaps | none_needed(None) | FreeRTOS-Kernel(자동차·국방 ECU RTOS) 신규 스캔: 컴포넌트 0건·취약점 0건 — 순수 C 저장소는 매니페스트가 없어 매니페스트 레인이 검출할 것이 없다(정직 판정) |
| 6 | 2026-12-13 | mavlink-c | 0 | 0 | - | 0/0 | gaps | none_needed(None) | MAVLink c_library(드론·국방 프로토콜, 순수 C 헤더): 컴포넌트 0건 — P-13(매니페스트 없는 순수 C)의 2번째 사례로 재확인 |

**Iter 0 상세** — 레코드 상의 패치 플랜 17건 전부 upgrade(certifi·urllib3·jinja2·idna·requests·setuptools·pytest·pylint 등 툴체인). 자동차 섹터 R155-01/02 gap·R155-03/04 pass. 시나리오 B의 커널류 대상(u-boot: 부트로더·Kconfig·GPL 커널 유사 구조)에 금융 Java와 동일 전주기를 적용하는 라운드.

**Iter 1 상세** — 컴포넌트 68→62(다중 버전 항목 최신판 통합 6병합)·취약점 70→1(CRITICAL 0·HIGH 0·MEDIUM 1)·라이선스 60/62. OSV 적중 70건의 실체: certifi·urllib3·jinja2·idna·requests·setuptools·pytest·pylint 등 빌드·CI 툴체인(Python) — 펌웨어 C 코드 자체는 소스 빌드라 바이너리 컴포넌트 리스크가 아니다. 잔여 1건 = pylint 최신판(4.0.9)에 수정버전 미등록 1건(툴체인 잔여 패턴). 자동차 섹터(UNECE R155 CSMS/R156 SUMS): R155-03/04 pass, R155-01/02 gap — CSMS·SUMS 증거 문서는 이 스캔 범위 밖이라는 정직 판정.

**Iter 2 상세** — mbedtls(자동차 ECU TLS 표준) 실측: 컴포넌트 36·취약점 17건 전부 docs/CI Python 툴체인(docs/requirements.txt·scripts/ci.requirements.txt) — C 라이브러리 코드 자체는 OSV 적중 0. 3건(docs/requirements.txt: certifi·urllib3·requests) 자동 적용, pylint 1건은 레인이 ci.requirements.txt를 미지원 매니페스트로 정확히 manual 반환 → 환경 마커(platform_system=='Linux') 보존하며 수동 핀 4.0.9 → 재스캔 0건. 라이선스 35/36. P-05가 두 번째 표적(u-boot 부트로더→mbedtls ECU TLS)에서 교차 검증됨.

**Iter 3 상세** — e9d69ae(매니페스트 매처 확장) 이전: 3 applied+1 manual(pylint ci.requirements.txt 미지원). 이후: 같은 소스·같은 다이제스트 재실행에서 pylint 포함 4건 전부 자동 적용 — 루프가 발견한 백로그가 제품 수선으로 닫히고 실측으로 재검증되는 폐곡선 완성. edit_requirements의 미선언 파일 0줄 우아 실패 덕에 넓어진 매처의 오치환 위험은 테스트로 고정(요구사항 아닌 파일 배제·무관 파일 무손상·마커 보존). 전체 스위트 1,943 passed.

**Iter 4 상세** — curl(자동차·IoT 펌웨어 표준 HTTP/TLS 클라이언트) 실측: 11월 기록은 6컴포넌트·13취약점(filelock 3.32.7 — 전부 툴체인)이었고, 2026-12-13 신규 클론의 실제 매니페스트는 filelock==4.3.0(업스트림 자체 해소)·취약점 0건·라이선스 6/6(permissive만). 같은 origin(--name curl)으로 스캔하면 prepare 단계(8.3s 실측)가 기존 워크디렉터(deepdive/runs/work/curl, filelock==3.32.7 핀)를 그대로 재사용해 옛 상태가 재현된다 — --no-dedupe는 컴포넌트 중복 제거 옵션이지 이 재사용을 끄는 스위치가 아니다. 새 --name 스캔이 진짜 현재를 측정한다. 플래너가 플랜 0건을 낸 것은 결함이 아니라 현재 매니페스트에 수정할 핀이 없다는 정직 판정.

**Iter 5 상세** — FreeRTOS-Kernel 클론(1589파일) 스캔 실측: 컴포넌트 0·취약점 0·라이선스 0/0. 원인은 도구 결함이 아니라 구조다 — 이 저장소는 package.json·requirements.txt·pom.xml 같은 매니페스트가 없는 순수 C 소스 트리이고, 매니페스트 레인의 검출 대상이 존재하지 않는다. 임베디드 C의 실제 컴포넌트 검출은 소스 레인(srcscan: LICENSE 파일·include 사이트) 또는 빌드 산출물 레인(binscan)이 담당한다 — 다음 레인 확장 백로그. 5표적 누적 처방 P-05(툴체인 집중)는 매니페스트가 있는 저장소에만 적용되는 규칙으로 정밀화됐다.

**Iter 6 상세** — c_library_v2 클론(순수 C 헤더+코드젠 XML) 스캔: 컴포넌트 0건 — FreeRTOS-Kernel과 동일 구조. 매니페스트 레인 한계가 2/2 사례로 재확인됐고, 국방/자동차 임베디드 C의 컴포넌트 검출은 srcscan·binscan 레인 확장이 필수라는 백로그의 근거가 강화됐다. 국방 도메인 특기사항: 코드젠 XML(mavlink 메시지 정의)은 자체 형식이라 의존성 매니페스트가 아니며, 벤더 코드를 SHA 핀으로 관리하는 P-05의 '펌웨어 코드' 쪽에 해당한다.
