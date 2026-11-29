# zlib

- source: `https://github.com/madler/zlib` (commit `51b7f2abda`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: not detected (-)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 83 files, 40836 LOC, 93 import edges, 0 cycles (tangle 0.0)
- hotspot `zlib.h`: 24 commits, 1939 LOC, score 98.8
- hotspot `deflate.c`: 22 commits, 2140 LOC, score 98.8
- hotspot `contrib/minizip/unzip.c`: 14 commits, 1986 LOC, score 94.0
- hotspot `crc32.c`: 18 commits, 1050 LOC, score 90.4
- hotspot `contrib/minizip/zip.c`: 12 commits, 1957 LOC, score 89.3
- note: shallow clone: hotspots/coupling use only the last 200 commits
- note: code intel: 83 files of other languages were not function-analysed (Python-only lane)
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

- [extract_module/low] contrib/minizip 도메인 분리 후보 - 응집도 0.65, 유입 의존 0개로 점진적 분리(strangler) 후보
