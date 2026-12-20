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
