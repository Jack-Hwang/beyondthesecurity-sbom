# c-ares

- source: `https://github.com/c-ares/c-ares` (commit `bc91829cce`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: MIT (root license file)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 168 files, 71488 LOC, 293 import edges, 0 cycles (tangle 0.0)
- hotspot `src/lib/ares_process.c`: 25 commits, 1935 LOC, score 99.4
- hotspot `test/ares-test-mock.cc`: 18 commits, 5783 LOC, score 98.2
- hotspot `src/lib/str/ares_buf.c`: 11 commits, 1516 LOC, score 94.1
- hotspot `test/ares-test-internal.cc`: 23 commits, 2346 LOC, score 94.0
- hotspot `test/ares-test.cc`: 11 commits, 1358 LOC, score 90.1
- note: shallow clone: hotspots/coupling use only the last 200 commits
- note: code intel: 168 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: no Python functions found - function-level lane is empty, not zero-risk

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

- [extract_module/low] src/lib 도메인 분리 후보 - 응집도 0.83, 유입 의존 24개로 점진적 분리(strangler) 후보
