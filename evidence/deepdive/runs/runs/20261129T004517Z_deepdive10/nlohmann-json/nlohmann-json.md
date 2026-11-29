# nlohmann-json

- source: `https://github.com/nlohmann/json` (commit `9cca280a4d`)
- components: 52 - vulnerabilities: 157 CRITICAL 8, HIGH 93, LOW 8, MEDIUM 48
- license resolved: 50 of 52 (0.962) from deps.dev 44, registry:pypi 6
- project license: MIT (root license file)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Top vulnerabilities

| id | package | version | severity | CVSS | fixed in |
|---|---|---|---|---|---|
| CVE-2025-14009 | nltk | 3.8.1 | CRITICAL | 10.0 | 3.9.3 |
| CVE-2026-0848 | nltk | 3.8.1 | CRITICAL | 10.0 | 3.9.3 |
| CVE-2026-78676 | gitpython | 3.1.40 | CRITICAL | 9.8 | 3.1.59 |
| CVE-2026-42284 | gitpython | 3.1.40 | CRITICAL | 9.8 | 3.1.47 |
| CVE-2026-79675 | nltk | 3.8.1 | CRITICAL | 9.8 | 3.10.3 |
| CVE-2026-78683 | nltk | 3.8.1 | CRITICAL | 9.4 | 3.10.0 |
| CVE-2026-79657 | nltk | 3.8.1 | CRITICAL | 9.3 | 3.10.3 |
| GHSA-6q48-6c7w-9gw2 | certifi | 2023.7.22 | CRITICAL | 9.1 | 2026.10.18 |
| CVE-2025-66471 | urllib3 | 2.0.7 | HIGH | 8.9 | 2.6.0 |
| CVE-2025-66418 | urllib3 | 2.0.7 | HIGH | 8.9 | 2.6.0 |
| CVE-2026-97689 | urllib3 | 2.0.7 | HIGH | 8.9 | 2.8.0 |
| CVE-2026-87817 | gitpython | 3.1.40 | HIGH | 8.8 | 3.1.60 |
| CVE-2026-67325 | gitpython | 3.1.40 | HIGH | 8.8 | 3.1.51 |
| CVE-2026-73623 | gitpython | 3.1.40 | HIGH | 8.8 | 3.1.54 |
| CVE-2026-76221 | gitpython | 3.1.40 | HIGH | 8.8 | 3.1.58 |

## Remediation plan (verified against OSV)

| component | from | to | clears | major | verified clean |
|---|---|---|---|---|---|
| nltk | 3.8.1 | 3.10.4 | 67 | False | True |
| gitpython | 3.1.40 | 3.2.1 | 38 | False | True |
| certifi | 2023.7.22 | 2026.10.18 | 2 | True | True |
| tornado | 6.3.3 | 6.6.1 | 22 | False | True |
| urllib3 | 2.0.7 | 2.8.0 | 8 | False | True |
| jinja2 | 3.1.2 | 3.1.6 | 5 | False | True |
| pymdown-extensions | 10.3.1 | 11.0.1 | 4 | True | True |
| idna | 3.4 | 3.15 | 2 | False | True |
| httplib2 | 0.22.0 | 0.32.0 | 1 | False | True |
| markdown | 3.5 | 3.8.1 | 1 | False | True |
| requests | 2.31.0 | 2.33.0 | 3 | False | True |
| mkdocs-material | 9.4.7 | 9.7.7 | 1 | False | True |
| zipp | 3.17.0 | 3.19.1 | 1 | False | True |
| pygments | 2.16.1 | 2.20.0 | 1 | False | True |
| tqdm | 4.66.1 | 4.66.3 | 1 | False | True |

## Architecture

- 364 files, 96179 LOC, 29 import edges, 0 cycles (tangle 0.0)
- hotspot `single_include/nlohmann/json.hpp`: 150 commits, 10450 LOC, score 99.6
- hotspot `include/nlohmann/json.hpp`: 72 commits, 5259 LOC, score 98.8
- hotspot `include/nlohmann/detail/input/binary_reader.hpp`: 31 commits, 3010 LOC, score 98.0
- hotspot `tests/src/unit-bjdata.cpp`: 22 commits, 3582 LOC, score 95.7
- hotspot `include/nlohmann/detail/output/binary_writer.hpp`: 19 commits, 1839 LOC, score 95.0
- note: shallow clone: hotspots/coupling use only the last 400 commits
- note: code intel: 359 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 47 Python functions analysed, max complexity 48 (check_structure), 14 dead, 0 clone group(s); other languages stay at module-level analysis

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

- [upgrade/low] nltk 3.8.1 -> 3.10.4 - OSV 재조회 결과 후보 버전 깨끗함: 67개 취약점 해소
- [upgrade/low] gitpython 3.1.40 -> 3.2.1 - OSV 재조회 결과 후보 버전 깨끗함: 38개 취약점 해소
- [upgrade/high] certifi 2023.7.22 -> 2026.10.18 - OSV 재조회 결과 후보 버전 깨끗함: 2개 취약점 해소 (메이저 업그레이드 - 호환성 검토 필요)
- [upgrade/low] tornado 6.3.3 -> 6.6.1 - OSV 재조회 결과 후보 버전 깨끗함: 22개 취약점 해소
- [upgrade/low] urllib3 2.0.7 -> 2.8.0 - OSV 재조회 결과 후보 버전 깨끗함: 8개 취약점 해소
- [upgrade/low] jinja2 3.1.2 -> 3.1.6 - OSV 재조회 결과 후보 버전 깨끗함: 5개 취약점 해소
- [upgrade/high] pymdown-extensions 10.3.1 -> 11.0.1 - OSV 재조회 결과 후보 버전 깨끗함: 4개 취약점 해소 (메이저 업그레이드 - 호환성 검토 필요)
- [upgrade/low] idna 3.4 -> 3.15 - OSV 재조회 결과 후보 버전 깨끗함: 2개 취약점 해소
- [review_license/medium] 라이선스 미식별 2개 확인 - 라이선스가 식별되지 않으면 의무 이행 여부를 판단할 수 없다
- [extract_module/low] tests/src 도메인 분리 후보 - 응집도 1.0, 유입 의존 0개로 점진적 분리(strangler) 후보
