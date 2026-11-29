# curl

- source: `https://github.com/curl/curl` (commit `75a2079d5c`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: curl (spdx header majority)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 924 files, 281415 LOC, 3590 import edges, 6 cycles (tangle 0.021)
- hotspot `lib/vtls/openssl.c`: 11 commits, 5368 LOC, score 100.0
- hotspot `lib/multi.c`: 8 commits, 4349 LOC, score 99.4
- hotspot `src/tool_operate.c`: 8 commits, 3270 LOC, score 99.2
- hotspot `src/tool_getparam.c`: 11 commits, 2951 LOC, score 99.0
- hotspot `lib/setopt.c`: 6 commits, 3088 LOC, score 98.6
- note: shallow clone: hotspots/coupling use only the last 200 commits
- note: code intel: 884 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 630 Python functions analysed, max complexity 43 (print_score), 38 dead, 45 clone group(s); other languages stay at module-level analysis

## Industry reports

| industry | verdict | pass | gap | not_evidence | draft |
|---|---|---|---|---|---|
| defense | gaps | 1 | 1 | 2 | False |
| automotive | gaps | 1 | 2 | 1 | False |
| medical | gaps | 1 | 1 | 3 | False |
| finance | gaps | 1 | 1 | 2 | False |
| maritime | gaps | 2 | 1 | 4 | True |
| cra | gaps | 1 | 1 | 3 | False |
| robot | gaps | 1 | 1 | 2 | False |

## Proposals (deterministic - no LLM client configured)

- [refactor/medium] 순환 의존 분리 - 모듈 순환은 변경 영향 분석과 점진적 교체를 막는다
- [refactor/medium] 순환 의존 분리 - 모듈 순환은 변경 영향 분석과 점진적 교체를 막는다
- [extract_module/low] src 도메인 분리 후보 - 응집도 0.76, 유입 의존 4개로 점진적 분리(strangler) 후보
