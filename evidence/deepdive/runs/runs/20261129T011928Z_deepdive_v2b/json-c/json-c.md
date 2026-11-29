# json-c

- source: `https://github.com/json-c/json-c` (commit `aa716cd8d6`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: not detected (-)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 75 files, 15658 LOC, 117 import edges, 0 cycles (tangle 0.0)
- hotspot `json_object.c`: 51 commits, 2083 LOC, score 98.5
- hotspot `json_tokener.c`: 35 commits, 1417 LOC, score 95.5
- hotspot `json_object.h`: 22 commits, 1118 LOC, score 92.6
- hotspot `tests/test_parse.c`: 20 commits, 791 LOC, score 85.3
- hotspot `json_pointer.c`: 16 commits, 476 LOC, score 84.0
- note: shallow clone: hotspots/coupling use only the last 400 commits
- note: code intel: 75 files of other languages were not function-analysed (Python-only lane)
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

