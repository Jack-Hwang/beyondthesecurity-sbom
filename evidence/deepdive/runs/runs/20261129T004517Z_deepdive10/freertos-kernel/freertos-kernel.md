# freertos-kernel

- source: `https://github.com/FreeRTOS/FreeRTOS-Kernel` (commit `dbf70559b2`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: MIT (root license file)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 590 files, 286871 LOC, 804 import edges, 2 cycles (tangle 0.01)
- hotspot `tasks.c`: 55 commits, 8697 LOC, score 100.0
- hotspot `include/task.h`: 20 commits, 3775 LOC, score 99.3
- hotspot `portable/Common/mpu_wrappers_v2.c`: 19 commits, 5268 LOC, score 99.2
- hotspot `queue.c`: 13 commits, 3365 LOC, score 98.3
- hotspot `portable/IAR/ARM_CM85_NTZ/non_secure/port.c`: 11 commits, 2145 LOC, score 97.8
- note: shallow clone: hotspots/coupling use only the last 200 commits
- note: code intel: 589 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 5 Python functions analysed, max complexity 6 (copy_files_in_dir), 0 dead, 0 clone group(s); other languages stay at module-level analysis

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
