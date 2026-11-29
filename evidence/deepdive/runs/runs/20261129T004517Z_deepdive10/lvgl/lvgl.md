# lvgl

- source: `https://github.com/lvgl/lvgl` (commit `aa7446344c`)
- components: 0 - vulnerabilities: 0 -
- license resolved: 0 of 0 (None) from -
- project license: MIT (root license file)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Architecture

- 1447 files, 508534 LOC, 3386 import edges, 7 cycles (tangle 0.021)
- hotspot `src/lv_conf_internal.h`: 19 commits, 3701 LOC, score 99.0
- hotspot `src/indev/lv_indev.c`: 9 commits, 1747 LOC, score 98.9
- hotspot `src/libs/lodepng/lodepng.c`: 6 commits, 7658 LOC, score 98.1
- hotspot `src/core/lv_refr.c`: 11 commits, 1240 LOC, score 97.5
- hotspot `src/draw/vg_lite/lv_vg_lite_utils.c`: 10 commits, 1233 LOC, score 97.2
- note: shallow clone: hotspots/coupling use only the last 200 commits
- note: ruby: only require/require_relative edges are resolved; Rails autoloaded constants are not (graph is partial)
- note: code intel: 1411 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 330 Python functions analysed, max complexity 58 (to_dict), 46 dead, 8 clone group(s); other languages stay at module-level analysis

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
- [extract_module/low] demos/music 도메인 분리 후보 - 응집도 0.95, 유입 의존 1개로 점진적 분리(strangler) 후보
