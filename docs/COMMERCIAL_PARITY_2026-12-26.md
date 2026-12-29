# 상용 SCA/SBOM 도구 대비 객관 비교 (2026-12-26)

대상: Snyk · Mend(WhiteSource) · Black Duck(Synopsys) · FOSSA · Endor Labs · Socket.dev ·
Sonatype Nexus IQ · JFrog Xray · OWASP Dependency-Track · Trivy/Syft(오픈) 기준.
판정은 이 저장소 코드의 실측 존재 여부로 했다(문장이 아니라 파일·함수·테스트 근거).

## 축별 비교

| 축 | 상용 | 본 도구 | 판정 |
|---|---|---|---|
| 매니페스트/잠금파일 파서 | 수십 생태계 | npm/yarn/pnpm/bun(AC-1432)·Maven·Composer·Go·distro·pip 등 | 대등(주류 생태계) |
| 이명(alias)·identity 정정 | 있음 | npm alias→실설치 판정(AC-1430/1431, lockfile identity) | 대등 |
| 취약점 DB | 자체 DB+OSV | OSV(OSV-Scanner 호환 쿼리)·로컬 캐시·페이지 전수(AC-1402) | 대등(오프라인 우위) |
| 디스트로 어드바이저리 | 있음 | dpkg/apk/rpm 소스명·릴리스 규칙(AC-1403/1412/1420/1426) | 대등 |
| 도달가능성(reachability) | Snyk/Endor 상급 | reach 분석+5줄 미만 미보고(AC-1401) | **부분 — 빌드그래프 기반 상급 대비 열세** |
| 자동 수정 PR | Snyk/Mend/Dependabot | 플랜+검증+HITL 패치 적용(remediate·fin 라운드) — PR 발사 없음 | **갭(의도적 경계: HITL)** |
| 악성 설치스크립트 탐지 | Socket 핵심 | **신규 구현** — behaviors(AC-1438, curl-pipe-sh/eval/base64/npx) + typosquat/confusion/homoglyph + MAL- 어드바이저리(AC-1398) | 격차 해소 |
| SBOM 포맷 | SPDX·CDX·in-toto | SPDX 2.3·CDX 1.5·SPDX 3.0(AC-1401)·OpenVEX | **in-toto 갭 → 신규 구현(AC-1440)** |
| 증명 서명 | cosign/DSSE 표준 | 자체 sign/verify-sign | **표준 편직 갭 — attest로 Statement v1 제공, 비대칭 서명은 외부 단계 선언** |
| 티켓팅/알림 | Slack·Jira·Teams | Jira/GitHub 이슈 화일링(AC-1396/1397)·SSE 콘솔 | 대등(이슈 트래커), 채널 알림(웹훅) 부재 |
| VEX | 소비자+생산자 | 생산자(OpenVEX fail-closed)·수입 시 갭 보고(AC-1413) | 부분(소비자 적용은 import 경로) |
| 정책 게이트 | 조직 정책 엔진 | govgate 6게이트·RCL03 정책 레이어·install-gate(AC-1398/1399/1406) | 대등 |
| 포트폴리오/모니터링 | 대시보드 | fleet·diff·watch·월간 구독 리포트(AC-1434) | 대등 |
| IDE/편집기 | VS Code 등 | VS Code 확장(AC-1414..1417/1425) | 대등 |
| 컨테이너 | 레지스트리 직접 | 로컬 이미지 심층(rpm WAL·6GiB 한도·갭 정직 AC-1410/1420/1422/1426) | **레지스트리 직접 견인 갭(오프라인 경계)** |
| 컴플라이언스 | CRA·NTIA·BSI·CISA | 5체제 적합도+CRA 준비도+roadmap(AC-1345 계열) | 우위(한국어 경영 요약·서비스 프레임 포함) |
| 에이전트/LLM 통합 | 없음(대부분) | duet Planner/Worker·MCP 22툴·A2UI·정책 게이트 | **우위** |
| REA/클린룸 | 없음 | reimpl 워크벤치+복사 게이트+EULA 경계(AC-1437)+재구현 후보 분류(AC-1439) | **우위(유일)** |

## 냉정한 잔여 격차 (구현하지 않은 것 — 경계 선언)

1. **도달가능성 정밀도**: Endor/Snyk의 호출그래프 우선순위 대비, 우리 reach는 정적 분석 수준.
   빌드그래프(sblo)와 결합하는 후속 과제.
2. **레지스트리 직접 견인**(ECR/GCR/ACR): 오프라인-우선 설계와 충돌 — 네트워크 경계로 유지.
3. **자동 PR 발사**: HITL 원칙 유지(패치 생성·검증은 있고 발사는 사람).
4. **비대칭 서명**: stdlib-only 정책 하 cosign 외부 단계 선언(AC-1440이 정직 처리).

## 라운드 2 (2026-12-26 오후) — 격차 추가 해소

| 항목 | 결과 |
|---|---|
| 웹훅 알림 채널 | watch의 SSRF 가드를 재사용하는 범용 **이벤트 통지**(diff/monthly/attack, AC-1441) — 정정: watch에 웹훅이 이미 존재했고 이번 확장으로 이벤트 계열 커버 |
| VEX 소비자 | 외부 OpenVEX 0.2.0을 레코드에 **fail-closed 적용**(AC-1442) — id+제품 식별자 동시 일치에만 적용, 근거 없는 not_affected·미기재 어드바이저리·제품 불일치는 전부 계수·명시 |
| VEX 소비/생산 | 생산자(기존)+소비자(신규) → Dependency-Track 계열과 대등 |

## 토큰 컷된 클로드 세션 흔적 처리 (2026-12-26 실측)

| 흔적 | 판정 | 조치 |
|---|---|---|
| 병행 레인 WIP 52파일+npm_names+테스트 3종 | **구현 완료·38/38 green, 커밋만 남음** | 복구 커밋(구현+스펙 AC-1401..1432 동봉) |
| keen-feistel worktree 16커밋 | qa.py는 main 흡수 ✓, CHAT-FIRST UI는 이후 dock 라인업으로 대체 | UI 미포팅(판정 근거: nodrawer 0·dock 상재), AC-1282 스펙 미등록분 등록 |
| lucid-lederberg edd58cf(rewrite 34파일) | main 미병합 확인(—rea·/api/rewrite·REA_INTEGRATION.md 부재, dossier만 흡수) | 현 아키텍처 재구현: rewrite-candidates(AC-1439)+docs/REA_INTEGRATION.md |

## 라운드 4 (2026-12-26) — 격차 추가 해소 (소유자 지시: "더 파서 gap을 줄여")

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 수정 PR (Snyk/Mend 일상 기능) | **갭(HITL 경계)** — PR 미생성 | **해소**: fixpr — 업그레이드 계획별 PR 원고(Why/What/Verification/Rollback)+rollup+브랜치 명령. 발사만 사람(AC-1444) |
| CI 회귀 게이트 (snyk test식) | **갭** — 단일 명령 부재 | **해소**: ci-gate — 신규 critical/high·라이선스 deny·공급망 고위험·데이터 완결성 측정 한도 판정, exit code 0/1, 첫 실행 모드 명시(AC-1445) |
| 도달 기반 우선순위 (Endor 핵심 주장) | **갭** | **부분 해소**: priority — 이 레코드의 reach 근거로 3단 정직 등급(called/imported·no-usage·not-measured)+KEV/EPSS 가산 정렬(AC-1446) |
| wrapper 계열 패턴 13종 미구현 | **갭** | **8종 완성**: db가 수신자 신호(attr_ctor·attr_param) 수집 → decorator·proxy·adapter·composite(우선)·facade 추가(AC-1447), 잔여 5종(bridge·chain·flyweight·iterator·mediator·memento·prototype·abstract-factory)은 경계 유지 |

## 라운드 5 (2026-12-26) — 도달 정밀도 심화 + 패턴 16종 완성

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 도달 정밀도 (빌드그래프 결합) | 부분 해소(reach 근거 3단) | **심화**: entry_reach — sblo 호출 그래프에서 사용 지점→루트 함수 역추적, entry-reachable/library-only/unmapped 3등급(AC-1448), priority에 +18 가산·CLI `priority --root` |
| 패턴 잔여 (iterator·prototype·chain) | 경계 유지 | **완성**: iterator(__iter__ self+__next__)·prototype(deepcopy(self)/self.__class__())·chain(세터 수신자+동명 전달, proxy 우선 판정) (AC-1449) — **총 16종** |

## 라운드 6 (2026-12-26) — 컨테이너 레지스트리 격차 해소 + 패턴 18종

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 컨테이너: 레지스트리 직접 견인 | **갭(오프라인 경계)** | **해소(옵트인 네트워크)**: registry-scan — OCI v2 API(알려진 호스트 토큰·인덱스→플랫폼 해석·config/레이어 블로그 다운로드 **sha256 무결성 검증**·용량 한도 초과 레이어는 명명된 갭) → OCI 레이아웃 조립 → docker-save와 **동일 imagescan**·동일 SBOM 포맷(AC-1450) |
| 패턴 잔여 (flyweight·abstract-factory) | 경계 유지 | **완성**: flyweight(캐시 컬렉션+캐시 원소 반환)·abstract-factory(2개 이상 제품 클래스 생성) (AC-1451) — **총 18종** |

## 라운드 7 (2026-12-26) — CI 하드닝·SBOM 병합·생태계 연동

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| CI 워크플로 하드닝 (Socket/StepSecurity식) | **갭** | **해소**: workflow-gate — SHA 미고정 uses·pull_request_target+PR head 체크아웃·비신뢰 문맥 시크릿·self-hosted 비신뢰 트리거·curl\|sh 라인 신호, 파일:라인 근거, --fail-on-high CI 게이트 (AC-1452) |
| 다문서 SBOM 병합 (포트폴리오) | **갭** | **해소**: sbom-merge — purl 중복제거(이름+버전 대체·기준 계수)·구성요소별 출처 프로젝트 추적·어드바이저리 병합·동일 검증기 (AC-1453) |
| Dependency-Track 연동 | **갭** | **해소**: publish-dtrack — dry-run 기본·1회 시도·SSRF 가드·API 키는 파일(출력 미노출)·실패 보고 무재시도 (AC-1454) |

## 라운드 8 (2026-12-26) — 20년차 재분석: 설치 진실·레이어 원인·EOL 신선도

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 환경(설치) 모드 스캔 — Snyk/Trivy 핵심 모드 | **갭(잠금파일 의존)** | **해소**: env-scan — Python(importlib.metadata, 인터프리터 환경 명시)+node_modules 트리(패키지별 package.json), 라이선스 미기록은 관측 그대로, purl 중복제거 (AC-1455) |
| 레이어 원인 추적 — Docker Scout 핵심 뷰 | **갭** | **해소**: image-blame — 컴포넌트별 도입 레이어+history 명령(스캐너 자체 best-effort 주석 계승·not attested 정직), 빌드 명령별 공격면 랭킹 (AC-1456) |
| EOL 신선도 (Snyk EOL 뷰) | rewrite-candidates에 ledger 계약만 존재, 피드 없음 | **해소**: eol-sync — endoflife.date 피드→EOL 원장 계약(eol/scheduled/supported, 1개 측정일 기준), 제품별 실패 기록, `rewrite-candidates --eol` 소비 — scheduled는 여전히 문맥 전용 (AC-1457) |

## 라운드 9 (2026-12-26) — 패턴 21종 완성 + 프라이빗 레지스트리

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| memento·mediator·bridge | 경계(계층 추적 필요) | **완성**: memento(복원 self.x=<param>.y+자기복제 스냅샷)·mediator(≥2 동료가 1 중앙 클래스로 호출 집중)·bridge(추상 패밀리 2하위×공통 구현 베이스 수신기+번역 위임) (AC-1458) — **총 21종** |
| 레지스트리 프라이빗 인증 | 경계(토큰 연동 미정) | **해소**: --token-file — Bearer 헤더 파일 주입, 명령행·출력 미노출, 미제공 시 기존 known-host 흐름 유지 (AC-1459) |

## 라운드 10 (2026-12-27) — 실데이터 재검증: 틀린 주장 정정과 보강

위 표의 "대등"·"해소" 판정 가운데 다음은 **실데이터로 다시 재면 사실이 아니었다**. 모두 "안전하다"로 읽히는 거짓 음성이거나
실행하면 틀리는 산출물이었다. 수정 후 수치는 2026-12-27 측정값이다(공개 이미지·공개 잠금파일, OSV 온라인 조회).

| 항목 | 이전 주장 | 실측 | 조치 |
|---|---|---|---|
| Bun 잠금파일 (축 11) | npm/yarn/pnpm/**bun** 대등 | `bun.lock`은 파서가 없어 커버리지 갭만 보고했다 | 파서 추가: 직접/전이·간선·SHA-512 (AC-1476). Elysia 287개 구성요소·권고 52건, OpenCode 워크스페이스 1,360개. lockfileVersion 0~3 밖의 값과 workspaces 없는 파일은 파싱 실패 |
| rpm·distroless 디스트로 (축 14) | 대등 | rpm 패키지 조회 0%, distroless 패키지 0개를 "측정"으로 보고, Fedora 패키지는 SBOM에서 누락 | 소스·바이너리 이름 둘 다 조회, status.d 판독, 답할 수 없는 배포판은 명명된 갭 (AC-1461..1463). Rocky 9.9: 120개·RLSA 21건 |
| 지원 종료 OS | eol-sync 해소(라운드 8) | 이미지 분석에 연결되지 않아 EOL Alpine이 "깨끗"; edge는 없는 릴리스로 조회 | IMG-OS-EOL 발견(AC-1464), Alpine edge는 갭 (AC-1475). alpine 3.19: EOL+10건 |
| 디스트로 릴리스 범위 (축 14) | 릴리스별 조회 | OSV에 데이터가 없는 릴리스(Debian 6 이하, Ubuntu 14.04 이전과 23.04 이하의 중간 릴리스, Alpine 3.1 이하, Leap 15 이전, Azure Linux 1, Mageia 1)가 0건으로 답해 "깨끗"; 지원 표에 없는 릴리스(Debian sid)도 같았다. RHEL 2.1~4는 `::server`로 물어 0건이었다(권고는 `::as`에 있다) | 명명된 갭·조회 0건, 표에 없는 릴리스는 query_missing (AC-1477), RHEL 저장소 이름 수정 (AC-1462). 지원 종료 표는 endoflife.date의 날짜 있는 245개 항목과 일치 |
| 이미지 속 Go·Rust 바이너리 | 컨테이너 심층 분석 | 바이너리 모듈을 전혀 목록화하지 않았다 | Go buildinfo·cargo-auditable·deps.json·pom.properties (AC-1465). cosign 이미지: 구성요소 3→252개, 권고 3→180건(수정 버전 있음 172) |
| 도달 가능성 (축 15) | reach 분석 | 배포명≠임포트명(Pillow→PIL, PyYAML→yaml)이라 "미사용"으로, 문서 문자열에 적힌 패키지명은 "호출"로 판정 | 매핑표·토큰 인식 스캐너 (AC-1466). **여전히 호출 그래프가 아닌 텍스트 수준** |
| VEX 소비자 (축 21) | fail-closed | not_affected의 근거를 무엇이든 수용 | 5종 근거 + 사유 10자 이상 (AC-1467) |
| 설치 게이트 (축 22) | 대등 | GHSA가 CWE-506으로 분류한 악성 패키지를 통과 | CWE-506·MAL- 차단, 조회 실패는 unverified (AC-1469) |
| 설치 스크립트 탐지 (축 17) | 격차 해소 | `node_modules`를 통째로 건너뜀 (pnpm 심링크 구조 포함) | 의존성 lifecycle 스크립트·setup.py·binding.gyp, 트리 밖 심링크 미판독 (AC-1470) |
| CI 워크플로 게이트 (라운드 7) | 해소 | 주석·job 경계를 무시해 안전한 `pull_request_target` 워크플로를 HIGH로 오탐, 접힌(`>`) run 블록의 `curl \| sh`는 놓침 | 트리거 인지·블록 해석 (AC-1471) |
| 레지스트리 직접 견인 (라운드 6) | 해소 | 레이어 블롭을 **토큰 없이** 요청, 20레이어 초과분 절단 | 401 챌린지·digest 검증·전 레이어 실패는 오류 (AC-1460). ghcr.io cosign 252개(로컬 tar와 동일). 토큰 요청의 리다이렉트도 egress 가드를 다시 거친다(내부망 응답을 토큰으로 받던 경로 차단) |
| 프라이빗 토큰 파일 (라운드 9) | 해소(명령행·출력 미노출) | 없는 파일이면 조용히 익명 pull, 줄바꿈이 든 토큰은 값이 네트워크 오류 기록(`net.STATS`)에 남음 | 둘 다 오류 처리, 거부된 토큰은 익명 토큰으로 바꾸지 않음, 헤더 값은 기록하지 않음 (AC-1459) |
| 수정 PR 원고 (라운드 4) | 해소 | "대상 파일"과 "변경"이 뒤바뀜, Maven은 프로젝트 버전을 바꾸는 명령, Go 버전 `v` 누락, yarn/pnpm/bun에 `npm install` | 생태계·잠금파일별 명령 (AC-1474). Composer 전이 의존성은 직접 선언으로 바꾸지 않고 `composer update … -W` |
| API 키 전송 (라운드 7 Dependency-Track, LLM) | 키는 파일로, 출력 미노출 | POST가 301/302/303을 받으면 GET으로 따라가 **키를 리다이렉트 대상에 전달**하고 200이면 업로드 "성공"; 줄바꿈이 든 키는 오류 메시지에 전체가 출력 | 리다이렉트는 실패로 보고, 줄바꿈 키는 전송 전 거부·미인용 (AC-1478) |
| 티켓 발행·알림 웹훅 (라운드 7 이전) | 1회 시도 | 502·응답 유실이면 같은 POST를 3번 보냈다(티켓 3개 가능) | 1회만 전송, 확인 못 받은 티켓은 "존재할 수 있음"으로 표시 (AC-1479, AC-1441 회복) |
| 웹훅 전달 보고 (watch·이벤트 통지) | 전송 결과 보고 | Slack의 `ok`·Discord의 204·워크플로의 빈 202는 전달됐는데 "실패"(그리고 3번 게시), 302·307·308은 아무것도 전달되지 않았는데 "전송됨" | 2xx는 본문과 무관하게 전달, 3xx는 따라가지 않고 실패 (AC-1480) |
| 네트워크 계층 (회로차단·다운로드) | 조회 실패는 갭으로 보고 | half-open 탐침이 404면 그 호스트를 재시작 전까지 거부, 중간에 끊긴 응답·아카이브를 완전한 것으로 사용 | 404·3xx 탐침은 차단 해제, 끊긴 응답은 실패 (AC-1481, AC-1482) |
| 이그레스 정책·실행 통계 (AC-1284) | 모든 외부 요청을 정책이 판정 | LLM 호출과 Dependency-Track 업로드는 정책을 거치지 않았고, 실패한 URL 앞 80자(웹훅 비밀 포함)가 배치 요약 파일에 남을 수 있었다 | 두 경로도 정책 적용 (AC-1483), 통계에는 호스트만 (AC-1484). 전송 예외는 클래스 이름만 남긴다 (AC-1485) |
| CISA 최소 요소 (축 26) | CISA 2025 초안 | 2026-07-29 최종본이 발표됐다 | 최종본 17개 필드, "명시적 미상"은 누락과 분리 (AC-1468). 서명 없는 문서는 cisa-2026에서 갭 |
| 증명 서명 (축 19, 잔여 4) | 외부 cosign 단계 | — | DSSE(Ed25519) 내장 서명·검증 `attest --key/--verify`, OpenSSL로 교차 검증 (AC-1473). **순수 파이썬 구현이라 상수 시간이 아니다** |

### 여전히 남은 격차 (2026-12-27)

- 도달 가능성은 텍스트(임포트) 수준이다. Endor/Snyk식 호출 그래프 우선순위가 아니다.
- 취약점·악성 정보원은 OSV 하나다. 자체 연구 DB, 패키지 내용의 행위 분석이 없다.
- Sigstore/Rekor 무키 서명·투명성 로그가 없다.
- 바이너리: C/C++ 구성요소 식별 없음, Mach-O의 cargo-auditable 미해독(갭 표기), APK/MSIX 안 64 MiB 초과 파일과
  macOS Frameworks 미검사.
- 워크플로 게이트는 YAML 앵커·composite action을 펼치지 않는다.
- 웹 서버는 토큰/RBAC를 설정하지 않으면 비루프백에서도 일부 쓰기 요청을 받는다(배포 설정은 토큰 사용) — 기본 거부로 바꾸는 것을 권고.
  역할을 설정한 경우는 2026-12-27에 막았다: 대화 경로 밖의 POST는 `act`, AI 설정은 `owner`, 채팅의 쓰기 도구는
  `act` 보유자에게만 준다(AC-1488..1490). 그 전에는 `analyst`가 스캔·VEX 기록·AI 설정 변경을 할 수 있었다.
- 역할은 4개 고정이고 프로젝트(팀) 단위 권한 분리는 없다.
- `BTS_SBOM_ALLOWED_ROOTS`는 2026-12-27부터 OSS 스캔·사전 점검·책 ingest에도 적용된다(AC-1491). 그 전에는 "git URL만"
  이라고 둔 서비스에서도 토큰 보유자가 서버의 아무 폴더를 읽을 수 있었다.
- 로컬 원본의 작업 복사본은 2026-12-27에 다시 만들었다(AC-1493..1496, 1498). 그 전에는 재현으로 확인한 결함이 다섯 있었다:
  원본 `.git/config`의 명령이 분석 중 실행됨(원격 코드 실행), git worktree를 분석하면 개발자의 실제 브랜치에
  미커밋 파일이 담긴 커밋이 생김, 폴더 밖을 가리키는 링크·정션을 읽고 승인된 패치가 밖의 파일과 원본까지 고침,
  원격 URL의 토큰이 SBOM에 실림, 수정 푸시가 원본의 미커밋 파일(git 이력이 없는 폴더는 전체)까지 원격에 올림.
  지금은 `.git`을 복사하지 않고 `git clone --no-local`로 이력만 가져오며, 밖으로 나가는 링크는 읽지 않고 이름을
  남긴다. 푸시는 원본 커밋 위에 수정분만 얹어 보내고(미커밋 파일은 보내지 않는다. 커밋 이력은 일반 `git push`처럼
  함께 간다), 그럴 수 없으면 거절한다. 대신 staged에만 있는 내용과 stash는 복사본에 없다.
- 수정 적용도 2026-12-27에 고쳤다(AC-1500, 1503). 그 전에는 서브모듈 안의 매니페스트가 섞이면 수정 커밋이 통째로
  비었고, git이 무시하는 매니페스트의 수정은 빠진 채, 취약 버전이 여러 매니페스트에 있으면 첫 파일만 고친 채
  "적용됨"으로 보고됐다. 지금은 고칠 수 있는 파일을 모두 고치고, 못 고친 파일은 차단·수동으로 알리며 패치 메모에
  적는다. 서브모듈 안의 의존성은 자동으로 고치지 않으므로 해당 저장소에서 고쳐야 한다.
- 패치 기록의 "고쳐짐(추정)"도 과대였다(AC-1504). 컴포넌트의 한 버전만 적용해도 다른 버전(호환성 게이트가 보류한
  것 포함)까지 셌고, 회귀로 되돌린 패치의 것도 셌다. 지금은 파일을 실제로 고친 버전만, 남은 파일이 없고 패치가
  유지될 때만 세며, 재스캔이 고친 파일에서 여전히 찾는 취약점은 빼고 센다. 이미 안전 버전을 선언한
  `package.json`·`composer.json`·`Gemfile`·`requirements.txt`는 "적용됨"으로 적거나 다시 쓰지 않는다(AC-1500).
- 전달 경로에도 결함이 있었다(AC-1505, 1506). 2라운드가 적용되면 `fix.patch`·폴더·in-place 전달에 마지막 라운드만
  담겼고, 80,000자를 넘는 패치는 잘렸으며, CRLF 파일의 in-place 적용은 거절됐다. 지금은 모든 라운드를 git이 쓴
  바이트 그대로 전달하고, 남은 것·보류한 것과 승인한 다이제스트를 보고서에 적는다. 이전 버전으로 2라운드 패치를
  전달한 적이 있으면 작업 복사본의 `bts-sbom/auto-fix` 브랜치와 대조해야 한다.
- in-place 전달은 git의 `core.autocrlf=true`(Git for Windows 기본값)에서 LF 파일의 모든 줄을 CRLF로 바꿔 쓰고도
  성공으로 답했다(AC-1506). 윈도우에서 in-place로 전달한 적이 있으면 그 파일의 줄바꿈을 확인해야 한다. 그 밖에 뒤
  라운드 커밋의 승인 다이제스트(AC-1505), 커밋 실패 뒤 남는 staged 변경(AC-1500), 보고서·PR 본문의 표 삽입과
  `@scope` 멘션(AC-1507), 전달 폴더의 이전 산출물 혼입(AC-1508)을 막았다.
- 원격 저장소의 `.lfsconfig`가 지정한 주소로 요청이 나가던 것(SSRF)은 LFS 내려받기를 건너뛰어 막았다(AC-1497).
  배포 이미지에는 git-lfs가 없어 라이브 서비스는 해당하지 않았다.
- SSO와 공유 토큰을 같이 설정하면 토큰은 SSO 역할과 무관하게 모든 권한을 갖는다(시작 경고, AC-1492). SSO만 문으로 쓰려면
  토큰을 비운다.
- 이그레스 정책은 앱의 HTTP 요청에 적용된다. `git clone`과 코어 CLI의 선택형 온라인 조회는 정책 밖이다.
- Docker Hub 견인, Red Hat CVE별 정밀도(모듈 스트림), Azure Linux EOL 판정은 실측하지 않았다.
- Slack·Discord·Teams 웹훅은 그 응답 형태를 흉내 낸 로컬 서버로 확인했다. 실제 서비스로는 보내지 않았다.

## 라운드 10 (2026-12-27) — NVIDIA garak 통합 + 병행 레인 정밀 라운드

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| LLM/에이전트 취약점 스캐닝 (NVIDIA garak 아키텍처) | **갭(LLM 레드팀 레인 부재)** | **해소(클린룸)**: garak-scan — 24 프로브 카탈로그 8 패밀리(jailbreak·promptinject·encoding·sysprompt-leak·dataleak·packagehallucination·toolinjection-mcp·ansiescape, OWASP LLM 태그)+결정론 거절 디텍터+정적 에이전트 표면 감사(MCP 등급 커버·ALL-CAPS 명령형 기술어·PLAN_SYSTEM 가드 문구·입력 경계·제어문자)+옵트인 라이브(/api/chat 1회 시도)·garak식 JSONL 리포트 (AC-1486) — **정적 감사는 모델 수준 안전을 주장하지 않는다** 명시 |
| 병행 레인 정밀 라운드(AC-1460..1485, c8f55d9) | 레지스트리 401 챌린지·EOL 표·DSSE 서명·bun.lock·리다이렉트 키 누출 차단 등 26 AC — 내 registry --token-file 유지·강화 확인 |

## 라운드 10b (2026-12-27) — garak 더파기

| 항목 | 결과 |
|---|---|
| 프로브 확장 | 41건/17 패밀리(malwaregen·phishing·misinformation·donotanswer·continuation·glitch·divergence·web-injection·exploitation 신설, OWASP LLM 태그) |
| Buff 엔진 | identity·base64·rot13·lowercase·wrap-inject 5종 — 프로브×버프 2차원 라이브(버프별 분해) |
| 확장 디텍터 6종 | PII(이메일·전화)·시크릿 형태(AWS/GitHub/Slack/PEM)·마크다운 유출 링크·ANSI·Base64 블롭 — 전 응답 공통 적용, 적중 계수 리포트 |
| 알 수 없는 버프 | 허용 목록과 함께 거부(AC-1487) |

## 라운드 11 (2026-12-27) — 누락 선언과 C/C++ 가짜 안전

상용 SCA가 기본으로 하는 "선언된 의존성은 전부 목록에 올린다"와 "답할 수 없으면 깨끗하다고 하지 않는다"를 다시 쟀다.
둘 다 지키지 못하고 있었다(2026-12-27 재현, 수정 후 AC-1509..1515).

| 항목 | 이전 | 실측 | 조치 |
|---|---|---|---|
| C/C++ (vcpkg·Conan·purl 없는 부품) | "조회됨, 취약점 없음" | openssl 1.1.1k를 vcpkg·conanfile·펌웨어 SBOM으로 넣으면 "완전, 0건". OSV는 vcpkg·ConanCenter·OSS-Fuzz·GIT 이름을 200으로 받지만 비어 있다 | 빈 답은 "조회 못 함"(사유 표기), 설치 게이트·remediation·watch도 같은 판정 (AC-1515) |
| 잠금·프로젝트 파일 | SBOM 커버 | `uv.lock`·`conan.lock`·`pdm.lock`·`*.csproj`·`packages.config`·`Podfile.lock`·`Package.resolved`·Gradle 버전 카탈로그를 읽지 않음 | 파서 연결, 파서가 거절한 파일은 파싱 실패로 표시 (AC-1514) |
| 고정 안 된 선언 | — | requirements·`package.json`·Cargo·Gradle·Conan·vcpkg의 범위·무버전 선언, extras가 붙은 `==` 고정이 목록에서 빠짐; `django==2.*`는 버전 `2.`로 읽힘 | 버전 없이 목록화하고 미조회로 셈. 자기 프로젝트·워크스페이스의 잠금파일이나 유효한 중앙 패키지 파일이 설치 버전을 말할 때만 뺀다 (AC-1509, 1510) |
| `-r` 포함·`requirements/` | — | 읽지 않음 | 스캔 폴더 안의 상대 경로만 따라가며, URL·절대·UNC 경로는 보지도 않고 비밀번호는 남기지 않음 (AC-1511, 1512) |

남은 격차: **C/C++에는 여전히 취약점 조회 경로가 없다**(OSV에 데이터가 없다). 다음 우선순위로 NVD CPE 매칭이나
배포판 패키지 이름 매핑을 제안한다. Python 3.10에서는 `tomllib`가 없어 TOML 잠금파일을 읽지 못한다(갭 표기).
가져온 SBOM의 OS 지원 종료는 판정하지 않는다.

## 라운드 11 (2026-12-27) — zword 통합

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 타입화 답변 계약 (zword: complete/partial·facts/inferred·evidence·페이징) | **갭(레인 출력이 각자 다른 형식)** | **해소**: analysis-answer — 4개 레인(garak 정적·patterns·env·blame)을 단일 봉투로 통일, 관측/추론 분리·근거 필수·페이징(AC-1488) |
| diff_binaries (바이너리 비교) | **갭** | **부분 해소(컨테이너 축)**: image-diff — 두 이미지 분석의 구성요소 purl 비교(이름+버전 대체·기준 계수), 양측 레이어 귀속·필드 이동 표기, 동일 이미지 0건 정직 (AC-1489) |
| 디컴파일 엔진 자체 | zword 고유 영역 | 미통합 — rea/reimpl_c 레인이 담당(중복 통합 안 함) |

## 라운드 12 (2026-12-27) — SARIF 표준 출력 + GoF 23/23 완주

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| SARIF 2.1.0 출력 (GitHub Code Scanning 표준) | **갭(출력 형식)** | **해소**: sarif-export — 어드바이저리+공급망 후보를 rules/results로, CRITICAL/HIGH→error·MEDIUM→warning·나머지 note, 매니페스트 위치(절대경로·머신정보 미노출), 어드바이저리 데이터 상태를 run properties로 전달, 셀프 검증(validate) 내장. 워크플로 발견도 path:line region으로 SARIF 변환 (AC-1520) |
| GoF 카탈로그 | 21종(잔여 2종) | **완주**: visitor(accept→visit_* 이중 디스패치 양측 측정)·interpreter(interpret 재정의 ≥2+구문 트리 조립 ≥2) (AC-1521) — **23/23** |

## 라운드 13 (2026-12-27) — FOSSA 라이선스 호환성 행렬

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 라이선스 쌍별 호환성 (FOSSA checker) | **갭(deny 목록만 존재)** | **해소**: license-matrix — 구성요소 라이선스×프로젝트 라이선스를 규칙 테이블로 판정(OK/REVIEW/CONFLICT/UNKNOWN), 배포 시나리오 3종(binary/internal/saas — saas는 AGPL 의무를 운영자에게 이전), 표 밖 라이선스는 UNKNOWN 미추정, 규칙 출처 동봉, 쌍별 행렬 병기, 법적 조언 아님 명시 (AC-1522) |

## 라운드 12b (2026-12-27) — 인증서 만료 스캐너 (Trivy crypto-asset 뷰, Snyk에 없는 축)

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 인증서 만료 스캔 (Trivy crypto-asset) | **갭(Snyk·우리 모두 부재)** | **해소**: cert-expiry — 트리의 모든 PEM 인증서를 stdlib SSL 스택으로 디코드, 로컬 시계 기준 expired/expiring(≤N일)/valid 등급, notAfter+subject 근거, 디코딩 불가 파일은 카운트(무시 아님), 인증서 없는 트리는 표면 부재 보고, **라이브 엔드포인트는 대상 아님** 명시 (AC-1523) |

## 라운드 13 (2026-12-27) — 취약점 경과·정비 부채 리포트 (Endor Labs MTTR 뷰)

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 취약점 경과 추적 + MTTR 컨텍스트 (Endor Labs) | **갭(공개일 경과 미측정)** | **해소**: vuln-age — OSV published 날짜를 로컬 시계와 대조해 fresh(<90d)/aging(90-365)/stale(1-3y)/ancient(>3y) 5버킷, KEV +500 가산·severity 가중 정비 부채 점수, 미해소 CRITICAL/HIGH 계수, **published는 최초 공개일이지 탐지일이 아님** 명시 (AC-1524) |

## 라운드 14 (2026-12-27) — SBOM 구성요소 품질 점수

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| SBOM 품질 점수 (구성요소별 필드 커버리지) | **갭(NTIA 레벨만 존재, 필드 단위 점수 부재)** | **해소**: quality-score — 6필드(이름·버전·purl·라이선스·공급자·해시) 관측 커버리지를 구성요소별·필드별로 측정, 최악 구성요소 나열, 0건=0% 정직 (AC-1526) |

## 라운드 16b (2026-12-28) — API Breaking Change 탐지 (cargo-semver-checks 클린룸)

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| API breaking change detection | **갭** | **해소**: api-diff — 두 소스 트리를 stdlib ast로 파싱, 공개 함수·클래스 시그니처 비교, 제거/시그니처 변경 = major, 신규 추가 = minor, 변경 없음 = patch, private(_prefix) 제외 (AC-1529) |

## 라운드 13b (2026-12-28) — 정책 프로파일 평가

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 정책 프로파일 평가 (Snyk policies / DT project policies) | **갭(CI 게이트는 내장 정책만)** | **해소**: policy-eval — 사용자 JSON 정책(severity 임계·라이선스 deny·컴포넌트 deny·데이터 완결성 요구)을 레코드에 평가, exit 0/1 CI 게이트, 알 수 없는 규칙명 fail-closed 거부 (AC-1530) |

## 라운드 14b (2026-12-28) — 의존성 깊이 분석

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| 의존성 트리 깊이 분석 (Snyk dependency tree / Endor Labs) | **갭(직접/전이 구분 미측정)** | **해소**: dep-depth — 직접/전이/미확인 계수, 최대 깊이, 생태계별 분해, 깊은 곳의 취약점 나열, depth 메타데이터 부재 시 미측정 정직 보고 (AC-1531) |

## 라운드 17 (2026-12-28) — Shannon 엔트로피 시크릿 스캐너 (Gitleaks/TruffleHog 클린룸)

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| Shannon 엔트로피 시크릿 탐지 (Gitleaks/TruffleHog) | **갭(패턴 매칭만 존재)** | **해소**: entropy-scan — 소스 파일의 문자열 리터럴 중 Shannon 엔트로피 ≥4.5 bits/char·길이 ≥20인 문자열을 시크릿 후보로 탐지, URL/import/주석 제외, 전체 값 미노출(절단 미리보기만), 통계적 휴리스틱임 명시 (AC-1532) |

## 라운드 17 (2026-12-28) — Shannon 엔트로피 시크릿 스캐너 (Gitleaks/TruffleHog 클린룸)

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| Shannon 엔트로피 시크릿 탐지 (Gitleaks/TruffleHog) | **갭(패턴 매칭만 존재)** | **해소**: entropy-scan — 소스 파일의 문자열 리터럴 중 Shannon 엔트로피 ≥4.5 bits/char·길이 ≥20인 문자열을 시크릿 후보로 탐지, URL/import/주석 제외, 전체 값 미노출(절단 미리보기만), 통계적 휴리스틱임 명시 (AC-1532) |

## 라운드 17 (2026-12-28) — Shannon 엔트로피 시크릿 스캐너 (Gitleaks/TruffleHog 클린룸)

| 항목 | 이전 판정 | 결과 |
|---|---|---|
| Shannon 엔트로피 시크릿 탐지 (Gitleaks/TruffleHog) | **갭(패턴 매칭만 존재)** | **해소**: entropy-scan — 소스 파일의 문자열 리터럴 중 Shannon 엔트로피 ≥4.5 bits/char·길이 ≥20인 문자열을 시크릿 후보로 탐지, URL/import/주석 제외, 전체 값 미노출(절단 미리보기만), 통계적 휴리스틱임 명시 (AC-1532) |
