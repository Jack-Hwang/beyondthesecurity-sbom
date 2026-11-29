# SBLO 규칙 작성 가이드 (Understand CodeCheck의 9함수 계약 채택, REA R2-1/R5)

규칙 = **폴더 1개**: `check.py`(구현) + 픽스처(테스트 엔티티) + `options.json`(선택).

## 9함수 계약 (check.py가 반드시 노출하는 함수)

| 함수 | 역할 |
|---|---|
| `ids()` | 튜플 — 멀티 표준 ID (예: `("SBOM_SPDX_001", "SBOM_CDX_LIC_001", "SBOM_NIST_001_L")`, MISRA 다중표준 패턴) |
| `name(id)` | 표준별 트리 경로 (`Published Policies/SPDX 2.3/...`) |
| `tags(id)` | 태그 리스트 — `Language: sbom`·`Standard: SPDX 2.3`·`Category: License` (필터는 전부 태그) |
| `detailed_description(id)` | HTML/텍스트 상세 |
| `test_language()` | `"sbom"` 고정 |
| `test_entity()` | 픽스처 엔티티(dict) — `_source`에 **SBLO_Violation 마커 주석**으로 기대 위반 표기(uvalid 계약), `_bom`에 문서 컨텍스트 |
| `check(bom, ent, options)` | 위반 리스트 반환: `[(id, text, file), ...]` |
| `define_options()` | 옵션 스키마 (형식·기본값·설명) |
| `test_global()` | 문서 전역 패스 규칙용 (없으면 빈 리스트) |

## 검증 (uvalid 모방)

`python -c "from bts_sbom_app.sblo import rules; r = rules.load_rule('rules/<폴더>'); print(rules.validate_rule(r))"`
— 픽스처 마커 수와 실제 위반 수를 대조해 ok/불일치를 보고한다. `sblo check --db ... --rules rules`는
전체 규칙을 스토어에 적용해 violations.csv를 남긴다.

## 정직 규칙

- 픽스처가 위반을 하나도 만들지 못하면 규칙은 실패가 아니라 **검증 불가**를 이름과 함께 보고한다.
- 옵션 5분의 1 원칙(Understand 실측): 판정 기준(임계값·목록)은 define_options로 빼라 — 하드코딩 금지.
- ID는 `SBOM_<표준>_<번호>`: 다음 빈 번호는 기존 rules/의 grep으로 확인한다.
