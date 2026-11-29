# wamr

- source: `https://github.com/bytecodealliance/wasm-micro-runtime` (commit `3f5e2bd23b`)
- components: 9 - vulnerabilities: 4 HIGH 1, MEDIUM 3
- license resolved: 8 of 9 (0.889) from deps.dev 8
- project license: Apache-2.0 (root license file)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Top vulnerabilities

| id | package | version | severity | CVSS | fixed in |
|---|---|---|---|---|---|
| CVE-2023-33976 | tensorflow | 2.11.1 | HIGH | 7.5 | 2.12.1 |
| CVE-2024-35195 | requests | 2.31.0 | MEDIUM | 5.6 | 2.32.0 |
| CVE-2026-25645 | requests | 2.31.0 | MEDIUM | 5.5 | 2.33.0 |
| CVE-2024-47081 | requests | 2.31.0 | MEDIUM | 5.3 | 2.32.4 |

## Remediation plan (verified against OSV)

| component | from | to | clears | major | verified clean |
|---|---|---|---|---|---|
| tensorflow | 2.11.1 | 2.12.1 | 1 | False | True |
| requests | 2.31.0 | 2.33.0 | 3 | False | True |

## Architecture

- 777 files, 238220 LOC, 1290 import edges, 3 cycles (tangle 0.023)
- hotspot `core/iwasm/interpreter/wasm_loader.c`: 32 commits, 10872 LOC, score 100.0
- hotspot `core/iwasm/interpreter/wasm_mini_loader.c`: 22 commits, 7819 LOC, score 99.7
- hotspot `core/iwasm/interpreter/wasm_interp_classic.c`: 21 commits, 4946 LOC, score 99.1
- hotspot `core/iwasm/common/wasm_runtime_common.c`: 17 commits, 6337 LOC, score 99.1
- hotspot `core/iwasm/common/wasm_c_api.c`: 12 commits, 5262 LOC, score 98.3
- runtime go 1.15: unknown (none)
- runtime python 3.9: eol (embedded-table (UNVERIFIED))
- runtime python 3.5: unknown (none)
- runtime nodejs 16: eol (embedded-table (UNVERIFIED))
- note: shallow clone: hotspots/coupling use only the last 203 commits
- note: code intel: 696 files of other languages were not function-analysed (Python-only lane)
- note: code intel: test-tools/component-test/framework/suite.py: parse failed (SyntaxError) - file skipped, never invented
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 962 Python functions analysed, max complexity 45 (test_assert_return), 261 dead, 43 clone group(s); other languages stay at module-level analysis

## Industry reports

| industry | verdict | pass | gap | not_evidence | draft |
|---|---|---|---|---|---|
| defense | gaps | 2 | 2 | 0 | False |
| automotive | gaps | 2 | 2 | 0 | False |
| medical | gaps | 2 | 2 | 1 | False |
| finance | gaps | 2 | 2 | 0 | False |
| maritime | gaps | 3 | 3 | 1 | True |
| cra | gaps | 2 | 2 | 1 | False |
| robot | gaps | 2 | 1 | 1 | False |

## Proposals (deterministic - no LLM client configured)

- [upgrade/low] tensorflow 2.11.1 -> 2.12.1 - OSV 재조회 결과 후보 버전 깨끗함: 1개 취약점 해소
- [upgrade/low] requests 2.31.0 -> 2.33.0 - OSV 재조회 결과 후보 버전 깨끗함: 3개 취약점 해소
- [review_license/medium] 라이선스 미식별 1개 확인 - 라이선스가 식별되지 않으면 의무 이행 여부를 판단할 수 없다
- [upgrade_runtime/medium] python 3.9 런타임 업그레이드 - 지원 종료(2025-10-31) - 보안 수정이 더 이상 나오지 않는다
- [upgrade_runtime/medium] nodejs 16 런타임 업그레이드 - 지원 종료(2023-09-11) - 보안 수정이 더 이상 나오지 않는다
- [refactor/medium] 순환 의존 분리 - 모듈 순환은 변경 영향 분석과 점진적 교체를 막는다
- [refactor/medium] 순환 의존 분리 - 모듈 순환은 변경 영향 분석과 점진적 교체를 막는다
- [extract_module/low] core/iwasm 도메인 분리 후보 - 응집도 0.79, 유입 의존 80개로 점진적 분리(strangler) 후보
