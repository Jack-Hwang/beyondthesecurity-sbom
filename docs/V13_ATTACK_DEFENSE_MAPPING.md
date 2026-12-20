# v13 공격방어 → BTS-SBOM 방어 게이트 매핑 (2026-12-20)

원천: Understand v13 N01~N10 (`F:/REA projects/understand_rea/v13_공격방어/`) ·
EA v13 E01~E10 (`C:/firebaseprojects/REA/scitools/v13_공격방어/`) — 각 기법은
ATT&CK 매핑·근거·재현 스크립트를 동반한 REA 공격방어 카탈로그.
본 문서는 **각 공격기법의 방어가 우리 도구의 어느 게이트로 커버되는지**의 대조표다.
"우리 게이트"란 BTS-SBOM 자신의 방어와, 우리가 타 표적을 감사할 때 쓰는 탐지기 둘을 함께 가리킨다.

## Understand N01~N10

| ID | 공격 기법 | 우리의 방어 게이트 | 커버 |
|---|---|---|---|
| N01 | 분석결과 공급망 위조 | 서명·해시 검증 계열(H6 프로브) + `sbom_cdx_ota_bundle_signature` 규칙 + 키트 SBOM(selfsbom 릴리스 동봉) | 부분 — 분석 결과 자체의 서명 체계는 미도입(갭) |
| N02 | buildspy 하이재킹 | `sblo/buildspy.py`는 JSONL 기록 후 실컴파일러 위임 — 래퍼 경로 고정·기록-위임 분리 | 부분 — 래퍼 자체 무결성 검증은 미도입 |
| N03 | compilers cfg 주입 | `sblo/toolchain.py`는 번들 cfg + absorb 감사 코멘트 — 외부 cfg 주입 경로 없음 | 커버 |
| N04 | undDB 파서 공격 | 우리는 독점 .und 대신 SQLite로 대체 설계(애초에 파서 공격 표면 없음) | 커버(설계 우회) |
| N05 | CodeCheck 우회 | 9함수 계약 + uvalid 마커 하네스(`sblo/rules.py`) + 규칙 폴더 계약 검증(E1 프로브) | 커버 |
| N06 | undmcp 남용 | 우리 MCP: capability 등급 + ja.g 슬롯 게이트(`agent_guard.py`) + RCL03 정책 + 오용방지 설명문 | 커버 |
| N07 | upython 샌드박스 탈출 | 우리에선 외부 스크립트 런타임을 출하하지 않음 — 해당 없음 [N] | 구조적 비대응 |
| N08 | libgit2 공급망 | stdlib 전용 정책(의존성 0) + selfsbom 증명 | 커버(설계 우회) |
| N09 | 라이선스 Trial 조작 | 라이선스 체계 자체가 없는 오픈 도구 — 해당 없음 [N] | 구조적 비대응 |
| N10 | SBOM 게이트 회귀 | 공급망 게이트(pass)·CI 규율(main 전용 푸시·경량 매트릭스) + 키트 SBOM | 부분 — SBOM 회귀 자동 비교 게이트는 후보 |

## EA E01~E10

| ID | 공격 기법 | 우리의 방어 게이트 | 커버 |
|---|---|---|---|
| E01 | ROT 하이재킹 | EA 자동화는 문서화된 계약(automation/CONTRACT.md) — **호출자 검증 부재는 R6 발견 그대로**: 우리 COM 레인 설계 시 호출자 검증 명시 의무화 | 부분(설계 지침) |
| E02 | 모델 DB 직접 조작 | 우리 model_db는 SQLite(암호화 미적용) — **PICKLE GAP-02 포트 규칙(`sbom_nist_secure_wipe_guard`·GAP-02 프로브)이 저장 시 암호화 부재를 탐지** | 부분 |
| E03 | tlb 스푸핑 | 단일 진실원 원칙(R6-3) 문서화 — tlb 해시 고정은 미도입(갭) | 부분 |
| E04 | 프로파일 XML 주입 | UMLProfile 적재는 EA 측 — 우리 profiles/는 코드 미적재(E5 레지스트리: 교환 아티팩트) | 커버(경로 부재) |
| E05 | 애드인 계약 남용 | 우리에선 애드인 모델 미채택 [N] | 구조적 비대응 |
| E06~E09 | 스크립팅·권한·리포트 경로 | 미채택 도메인 [N] | 구조적 비대응 |
| E10 | CVE 재발(88794류) | 우리 DTD/XML 파서는 stdlib + fail-closed — 외부 엔티티 확장 미사용 | 커버 |

## 요약

- **커버 12 / 부분 5 / 구조적 비대응[N] 6** — 갭 2건(N01 분석결과 서명 체계, N10 SBOM 회귀 자동 비교)은
  후보로 기록. 억지 구현 금지 원칙(갭 원인 태그 [N])에 따라 미채택 도메인은 의도적 제외로 표기.
- 원천 카탈로그의 ATT&CK ID·재현 스크립트는 원문 문서 참조(본 매핑은 방어 대조만 담당).
