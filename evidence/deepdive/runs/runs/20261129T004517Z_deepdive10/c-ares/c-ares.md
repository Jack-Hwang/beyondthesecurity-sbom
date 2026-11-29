# c-ares

- source: `https://github.com/c-ares/c-ares` (commit `b82840329a`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: MIT (root license file)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 168 files, 64124 LOC, 292 import edges, 0 cycles (tangle 0.0)
- hotspot `src/lib/ares_process.c`: 26 commits, 1374 LOC, score 96.5
- hotspot `src/tools/adig.c`: 16 commits, 1576 LOC, score 96.5
- hotspot `test/ares-test-internal.cc`: 15 commits, 1849 LOC, score 90.2
- hotspot `src/lib/record/ares_dns_record.c`: 8 commits, 1662 LOC, score 88.7
- hotspot `test/ares-test-mock.cc`: 14 commits, 2404 LOC, score 88.2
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
