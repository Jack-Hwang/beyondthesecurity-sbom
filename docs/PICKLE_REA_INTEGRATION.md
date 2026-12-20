# PICKLE REA 통합 기록 (2026-12-20)

> 원천: `F:\REA projects\PICKLE\산출물\최종` — Pickle(`com.pickle.client`) REA 산출물 8종
> (v1.1.19 → 최신 APK v110 재분석 포함, 2026-12-19). ZIP 내부 8개 Markdown(~500KB) 전독 완료.
> 통합: **PICKLE-derived audit 서브시스템** — `bts_sbom_app/sblo/pickle_audit.py` (AC-1329/1330/1331).

## 1. 산출물 8종 분류

| 문서 | 내용 | 우리 도구에 채택된 것 |
|---|---|---|
| PICKLE_패턴_카탈로그.md | 24패턴(D1~D12 구조 + A1~A12 AI·컴패니언), 패턴마다 재사용 처방 | **전량**: 24패턴 카탈로그 + 처방문 → 시그니처 탐지기 |
| PICKLE_보안_하네스_아키텍처.md | 9계층 H0~H8 + 구현/부분/미관찰 상태 규칙 + SD-01~06 + HV-01~15 + GAP-01~07 | **전량**: H0~H8 감사 루브릭 + HV 15종 체크리스트 + GAP 자동 프로브 |
| PICKLE_SDD_AI_Native_설계.md | ADR-01~13 + SDUI 8단계 파이프라인 + 기계 판정 게이트 G-01~10 + 재구현 6원칙 | G-05(공급망 서명)/G-01(청크 무결성) → HV 프로브로 흡수, 6원칙은 문서로 참조 |
| PICKLE_요구사항명세서.md | EARS 16기능 그룹 FG-01~16 + NFR 16 + SECR 14 | FG-15(SDK SBOM)은 우리 스캐너와 동일 목적 — 근거 대조용으로 참조 |
| PICKLE_인터페이스_명세서.md | 5대 경계 IF-A~E 55인터페이스 + 엔드포인트 매트릭스 | 참조(경계 지도 어휘 — 차기 경계 분류 기능의 후보) |
| PICKLE_플랫폼_L0L6_지도.md | L0~L6 7계층 지도 | 참조(계층 어휘 — sblo leaf-first 레이어와 상호 매핑 후보) |
| PICKLE_강의반영_생애주기_감사.md | 14강의×7단계 98셀 감사 매트릭스 | 참조(감사 방법론 — 증거 등급 O/D/I 정직 원칙 흡수) |
| PICKLE_REA_v110_업데이트.md | 최신 APK 재분석(protected_screens 10종·ECDSA 2종·policy.js) | 참조(HV/GAP 최신 근거) |

## 2. 채택 설계 (mechanism, not text)

1. **24패턴 시그니처 탐지기** (`detect_patterns`): 패턴마다 신호 그룹(정규식 대안들)을 정의하고
   그룹 전체가 트리에서 매치되면 `present`, 일부면 `partial`, 없으면 `absent`. 근거는 첫 매치
   file:line. 카탈로그 각 행은 원문의 **재사용 처방**을 그대로 운반한다(이름만 남기지 않음).
2. **H0~H8 하네스 감사** (`audit_harness`): 원문의 상태 규칙을 그대로 기계화 — **구현=프로브 2종
   이상 매치, 부분=1종, 미관찰=0종**. 증거 등급은 [O](시그니처 관찰 — 존재 증명이지 정확성
   검증이 아님을 명시).
3. **HV/GAP 자동화의 정직한 경계**: HV-15종 중 정적 프로브 가능한 4종(HV-11/12/13/15)만
   `signal_found/signal_absent`로 판정하고 11종은 `not_automated`. GAP-02/04/05/06은
   "요구 시그니처 존재 ∧ 반대 시그니처 부재"일 때만 `potential_gap`([I] 추론 등급 명시),
   GAP-01/03/07은 동적 계측 필요 — `not_automated`로 정직 기록.

## 3. 정책 규칙 3종 (rules/, 태그 `Source: PICKLE-REA`)

| 규칙 | 원천 | 불변식 |
|---|---|---|
| `sbom_cdx_ota_bundle_signature` (SBOM_CDX_003/NIST_004) | HV-12/13, G-05 | 배포 가능한 스크립트·정책 번들은 해시 또는 BOM 서명 증거 필수 |
| `sbom_nist_secure_wipe_guard` (SBOM_NIST_005) | D12, HV-10 | 자격증명·키 저장소에는 wipe/erase/revoke 대응 컴포넌트가 BOM 어딘가 존재 |
| `sbom_nist_sandbox_resource_limits` (SBOM_NIST_006) | GAP-05 | 샌드박스·인터프리터·VM에는 메모리/스택 한도·인터럽트·워치독 대응 존재 |

## 4. 표면 (surface)

- CLI: `sblo patterns --root ... [--out ...]`, `sblo audit --root ... [--out ...]`
- MCP: `sblo_patterns`, `sblo_harness` (db 아닌 root 인자 — 도구 수 17→19)
- 테스트: `tests/bts_sbom_app/test_pickle_audit.py` 13종 (심플랜트 양방향 + 음성 통제 + uvalid + CLI/MCP e2e)

## 5. 실측 (2026-12-20)

### 5.1 PICKLE 코퍼스 자기검증 (교차 타당성)

산출물 Markdown 8종 자체를 탐지기에 통과시켰다 — **문서가 묘사하는 24패턴 모두 absent 0건**:
19 present + 5 partial(D9/D11/A5/A11/A12 — 시그니처 쌍이 원문 인용에 일부만 등장) + 0 absent.
HV 자동 4종 전부 signal_found. GAP-06 발화 — 코퍼스가 스스로 문서화한 capability 선언·런타임
강제 분리 갭을 탐지기가 재발견. **원천 문서와 도구 판정이 교차 일치.**

### 5.2 우리 레포 자기감사 (실전 판정)

`patterns present 6종` (D1 어휘·프로파일 XML, D2 SHA-256 매니페스트, D3 허용목록+i18n,
D7 동기화 epoch, D8 outbox, A2 위임 TTL) / `partial 14종` / `absent 4종`.
하네스: **H0·H1·H2·H4·H6·H7·H8 구현(7), H3·H5 부분(2), 미관찰 0**. GAP-05 potential —
sandbox성 엔진에 자원 한도 시그니처 부재(정직한 지적: ai.py 안전 평가·MCP 호스트에 한도 계약 명시는 후속).

### 5.3 합성 픽스처 (양방향)

심플랜트 9(→10)패턴 전부 present + 근거 file:line 일치, 미심플랜트 전부 absent, 무심플랜트
통제 트리는 전멸(absent 24 / 미관찰 9) — 위양성 0.

## 6. AC

- **AC-1329** 24패턴 카탈로그 + 시그니처 탐지기 (13 테스트 중 3)
- **AC-1330** H0~H8 하네스 감사 + HV 체크리스트 + GAP 자동 프로브
- **AC-1331** PICKLE 유래 규칙 3종 + CLI/MCP 표면

## 7. 후속 후보 (미채택 — 기록)

- IF-A~E 5대 경계 분류기 (컴포넌트를 경계 역할로 분류하는 기능)
- L0~L6 ↔ sblo leaf-first 레이어 상호 매핑 뷰
- chat 도구화 (`harness_audit` 질의) — 기존 4핀(chat_features 카탈로그·질문 행·지식 레인
  허용목록·eval 30) 갱신을 동반해야 해 별도 라운드로 분리
- 우리 도구 자체의 GAP-05 해소 (MCP 호스트·LLM 안전 평가에 자원 한도 계약 명시)

---

## 8. 2차 통합 — 최신 에이전트 기능 (2026-12-20, AC-1332/1333)

원천 추가 정독: **에이전트 덱 2종**(에이전트_설계_아키텍처.pptx 45장·플랫폼_에이전트_아키텍처.pptx 42장,
v110 재관측 — 프로시저 32종 G1~G8·capability 11등급 슬롯 게이트·에이전트 이벤트 원장·확장 지점 6종
E1~E6·HTML 아티팩트 제4표면) + **SDD §3.4/§5.2** (에이전트 도구 체계: 빌트인 10종+연결 201종 /
환각·오작동 방어 5지점 Threat → Guard → Fail-Closed).

### 8.1 방어 5지점 감사 (AD1~AD5) — `pickle_audit.AGENT_DEFENSES`

| ID | 방어 | 위협 | Fail-Closed 복구 |
|---|---|---|---|
| AD1 | 어휘·타입 컴파일 게이트 | 환각된 UI·임의 상태 변조 | 디스크 0B 기록, 기존 세대 유지 |
| AD2 | 무예외 평가기+슬롯 게이트 | 런타임 크래시·플랫폼 불일치 | 국소 격리, 미구현 액션 unprovided |
| AD3 | 이중 서명·투명성·제로트러스트 금고 | 공급망 침해·자격증명 유출 | 검증 실패 즉시 거부 |
| AD4 | HITL 어휘 내장 승인+낙관적 동시성 | 에이전트 오작동·덮어쓰기 | 부작용 미실행, 카드 상태 확정 |
| AD5 | 단조 원장 정합+정규화 필터 | 상태 역행·재생·우회 텍스트 | 오버레이 즉시 삭제 |

상태 규칙은 하네스와 동일(구현≥2프로브/부분 1/미관찰 0). **근거는 코드 우선** — 문서(.md 등)
매치는 코드 매치가 없는 그룹만 보조하며 `kind` 필드와 `doc_only_probes`로 정직 구분.
`_attic`은 사후 코드로 스킵.

### 8.2 우리 에이전트 표면 강화 — `bts_sbom_app/agent_guard.py` (GAP-06 자기 해소)

1. **capability 등급 + ja.g() 슬롯 게이트**: MCP 19종+챗 카탈로그 전량 등급화(read/write/mutating;
   apply_patch·confirm_decision=mutating, sblo_export·reparse_changed·run_scan=write).
   컨텍스트가 제공하지 않는 슬롯(`BTS_SBOM_AGENT_SLOTS` env, 기본 전체 제공=현행 불변)은 실행 대신
   코퍼스 정규화 실패 **`unprovided`** 반환 — MCP와 챗 run_tool 두 지점에 삽입(챗은 RCL03 정책 게이트 뒤).
2. **단조 이벤트 원장(AD5)**: `append_ledger` — seq 자동 증가, 역행/중복 seq는 명명 ValueError로 거부,
   찢어진 줄은 건너뜀. `card_states` 랭킹 CASE 규칙의 원장 버전.
3. **A5 input_context 계약**: 챗 본문의 선택적 `input_context`(origin/kind/option_id/item_path/quote,
   200자 상한)를 /api/chat·/api/chat/stream 양쪽에서 검증(위반 400) → evidence
   `agent_context_ledger.jsonl`에 1급 필드로 기록 + /api/chat 응답에 에코.

### 8.3 2차 실측 (2026-12-20)

- **코퍼스 자기검증**: AD1~AD5 **전부 구현(5/5)** — 방어 모델을 문서화한 문서에서 탐지기가 전부 재발견.
- **우리 레포 자기감사**: AD1~AD5 **전부 구현, doc_only 0, 라이브 코드 근거**
  (AD2→agent_guard.py, AD4→actions.py 승인 체인, AD5→osvscanner/원장 코드 — 이번 라운드에서
  실제로 슬롯 게이트·원장·input_context를 구현했으므로 자기감사가 이를 관찰한다).
- **게이트**: test_agent_guard.py 7종 + test_pickle_audit.py 확장(AD 픽스처·음성 통제·MCP AD3/AD5 판정) 21종 통과.

### 8.4 미채택(기록)

- G1~G8 기능 묶음 재분류·E1~E6 확장 지점 인벤토리: 표적 인벤토리 기능으로 3차 후보.
- 원격 브라우저 라이브 뷰(A4)·트랙패드 제어 회수: 우리 도구에 원격 브라우저 표면이 없어 해당 없음.
- 5화폐 경제 헤드: 과금 도메인 부재로 해당 없음.

---

## 9. 3차 통합 — 확장 지점·렌더 게이트·묶음 분류 (2026-12-20, AC-1334/1335/1336)

원천: 플랫폼 에이전트 덱의 **확장 지점 6종 E1~E6 MECE + v110 5단 검증 관문**, **HTML 아티팩트
제4표면(기능 박탈형 신뢰 모델: sandbox iframe + policy.js + nonce CSP)**, **224종 액션 G1~G8
MECE 재분류 방법론**.

### 9.1 확장 지점 레지스트리 — `bts_sbom_app/extension_registry.py` (E1~E6 포트)

"앱 재빌드 없이 갱신되는 범위가 곧 확장 경계" 규칙을 우리 도구에 적용: 6축(E1 rules/ 정책 규칙,
E2 RCL03 정책 레이어, E3 LLM 설정, E4 Book KB, E5 EA 교환 프로파일, E6 A2UI 카탈로그)을
외부 공급 4종/코드 정의 2종으로 정직 분리하고, 각 축의 적재기·검증 관문·fail-closed 동작을
등록. **verify_gates()는 살아있는 프로브를 실행**: 손상 rules 폴더는 명명 ValueError,
찢어진 정책 레이어는 error:JSONDecodeError로 기록되고 옆 레이어의 deny 규칙은 온전히 적재,
찢어진 LLM 설정은 결정론 프로바이더로 저하 — 부분 적재 0. MCP `extension_points` 도구(20번째).

### 9.2 렌더 게이트 — `usertest/render_gate.py` (기능 박탈형 포트)

콘솔이 스캔 데이터(컴포넌트명·경로·오류 문자열)를 innerHTML에 흘려보내지 않는다는 규율을
게이트로 고정: 검증된 생산자 화이트리스트(esc/note/heading/kv/pill/cell/table 등 전부 원문
독해로 검증) + 순수 리터럴 + 1단계 변수 추적(함수 경계 미폐쇄·DOM 바인딩 스킵) + 연결 연속문
전수 스캔. 인라인 이벤트 핸들러·싱크 내 `<script`·esc 6문자 커버리지도 검사. **라이브 자산
14/14 PASS, 적대 픽스처(원시 컴포넌트명 싱크)는 정확히 FAIL**. 이번 라운드 소스 경화 2건:
워크플로 단계 라벨·run 버튼 label/act까지 esc() 규율 통일. (D2 원자 교체는 선구현 확인 +
크래시 안전 핀 테스트로 고정.)

### 9.3 G1~G8식 묶음 분류 — `agent_guard.BUNDLES`

224종 재분류 방법론을 우리 도구 어휘에 적용: MCP 20종+챗 카탈로그 전량을 8묶음에 MECE 배정
(G8 변경·승인 / G5 산출 / G4 스캔 / G3 감사·무결성 / G2 아키텍처·추론 / G6 지식 / G1 조회 /
G7 운영 catch-all). `sblo_get_tool_help`가 등급(grade)·묶음(bundle)을 함께 자기기술.

### 9.4 3차 실측

- 확장 지점 6축 중 외부 공급 4축의 살아있는 검증 관문 프로브 **3/3 pass**
- 렌더 게이트 라이브 자산 **14/14 pass**, 적대 픽스처 FAIL 확인
- D2 원자 교체: 선구현(mkstemp+os.replace) 확인 + 크래시 핀 테스트(이전 세대 생존, .tmp_ 잔여 0)
- 묶음 분류: 양 표면 전 도구 MECE 배정, 8묶음 전부 활성

### 9.5 남은 미채택 (최종 기록)

3모드 동기화(Delta/Page/Snapshot)·log_epoch/projection_version: 동기화 피어가 없는 로컬
단일 노트 도구라 해당 없음. 세션 폴링 상태 머신: 스캔 잡이 이미 단계 투명. 5화폐·원격
브라우저·보호 화면: 도메인 부재. PICKLE 통합은 여기서 완결(3라운드 총 5 AC).

---

## 10. 4차 통합 — 잔여 어휘 전량 (2026-12-20, AC-1337/1338)

1차~3차에서 미통합으로 남았던 네 어휘를 전부 흡수해 PICKLE 통합을 완결한다.

### 10.1 5대 경계 분류기 (IF-A~E) — `classify_boundaries`

인터페이스 명세서 §1.2의 5대 경계(사용자 표면/스크립트 샌드박스/백엔드 API·스트림/커스터디·
인클레이브/OS·외부 SDK)를 표적 트리에 채점. 하네스와 동일 상태 규칙(구현≥2프로브).

### 10.2 플랫폼 계층 지도 (L0~L6) — `map_platform_layers`

모든 스캔 파일을 순서 규칙(첫 매치)으로 정확히 하나의 계층에 배정. L1 네이티브→L6 UI→L4
실행엔진→L3 영속·네트워크→L0 OS·KeyStore→L2 서드파티→**L5 도메인(MECE 기본값)**.
휴리스틱 분류임을 [I]로 명시. 파일별 계수+예시 5종.

### 10.3 7단계 생애주기 감사 + 갭 원인 태그 — `audit_lifecycle`

강의반영 감사 포트: 요구/설계/데이터/구현/평가/배포/운영 7단계 신호등 채점 + 4종 갭 원인 태그
([S]/[C]/[S/C]/[N]). **정직 규칙**: 미관찰 단계에 [C](클라 부재)를 붙이는 것은 트리에 코드가
있을 때만 — 문서 전용 트리는 "판정 보류"로, 가짜 클라-부재 판정을 금지한다.

### 10.4 SD-01~06 보안 결정 체크리스트 — `security_decision_coverage`

하네스 §3.2의 6대 보안 결정을 계층 매핑으로 환산: 각 SD의 담당 계층(H0~H8) 프로브 적중률을
covered/partial/uncovered로 보고하고 제목·불변식(Fail-Closed 조건)을 데이터로 운반.

### 10.5 4차 실측 (2026-12-20)

- **PICKLE 코퍼스 교차검증**: 경계 **5/5 구현**, SD 커버리지 covered 4·partial 2(uncovered 0),
  생애주기 6/7 구현 + S4는 문서 전용 트리라 "판정 보류" (코드 인용구가 부족해 정직 판정),
  계층 지도 8파일 전부 L5(문서 트리의 올바른 기본값)
- 우리 레포: `sblo audit`로 전 8섹션 일괄 산출 확인
- 게이트: test_pickle_audit 19종(+4), 전체 스위트·speclint·doclint 녹색

### 10.6 완결 선언

PICKLE 산출물 8문서+에이전트 덱 2종의 **모든 기계 흡수 가능 어휘**가 도구에 들어갔다:
24패턴·H0~H8·HV/GAP·AD1~AD5·E1~E6·G1~G8·IF-A~E·L0~L6·생애주기 7단계·SD-01~06 (총 10 어휘
체계, AC 7개 1329~1338). 남은 것은 제품 고유 콘텐츠(캐릭터 렌더러·5화폐·원격 브라우저·보호
화면 10종 UI)로, 우리 도구에 도메인이 없어 §9.5 대로 기록만 유지한다.
