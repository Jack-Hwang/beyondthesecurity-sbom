# libexpat

- source: `https://github.com/libexpat/libexpat` (commit `f31adfd584`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: not detected (-)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 83 files, 39966 LOC, 148 import edges, 0 cycles (tangle 0.0)
- hotspot `expat/lib/xmlparse.c`: 67 commits, 9268 LOC, score 100.0
- hotspot `expat/tests/basic_tests.c`: 18 commits, 6543 LOC, score 89.2
- hotspot `expat/tests/alloc_tests.c`: 8 commits, 2391 LOC, score 65.2
- hotspot `expat/xmlwf/xmlwf.c`: 9 commits, 1328 LOC, score 60.5
- hotspot `expat/lib/expat.h`: 12 commits, 1092 LOC, score 59.9
- note: shallow clone: hotspots/coupling use only the last 400 commits
- note: code intel: 81 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 2 Python functions analysed, max complexity 2 (_read_lines), 0 dead, 0 clone group(s); other languages stay at module-level analysis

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

- [extract_module/low] expat/tests 도메인 분리 후보 - 응집도 0.73, 유입 의존 0개로 점진적 분리(strangler) 후보
