# mbedtls

- source: `https://github.com/Mbed-TLS/mbedtls` (commit `107ea89daa`)
- components: 35 - vulnerabilities: 17 CRITICAL 1, HIGH 7, LOW 1, MEDIUM 8
- license resolved: 34 of 35 (0.971) from deps.dev 22, registry:pypi 12
- project license: GPL-2.0-only (root license file)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Top vulnerabilities

| id | package | version | severity | CVSS | fixed in |
|---|---|---|---|---|---|
| GHSA-6q48-6c7w-9gw2 | certifi | 2024.7.4 | CRITICAL | 9.1 | 2026.10.18 |
| CVE-2025-66471 | urllib3 | 2.2.2 | HIGH | 8.9 | 2.6.0 |
| CVE-2025-66418 | urllib3 | 2.2.2 | HIGH | 8.9 | 2.6.0 |
| CVE-2026-97689 | urllib3 | 2.2.2 | HIGH | 8.9 | 2.8.0 |
| CVE-2024-56201 | jinja2 | 3.1.4 | HIGH | 8.8 | 3.1.5 |
| CVE-2024-56326 | jinja2 | 3.1.4 | HIGH | 7.8 | 3.1.5 |
| CVE-2026-97687 | urllib3 | 2.2.2 | HIGH | 7.6 | 2.8.0 |
| CVE-2026-21441 | urllib3 | 2.2.2 | HIGH | 7.5 | 2.6.3 |
| CVE-2026-25645 | requests | 2.32.3 | MEDIUM | 5.5 | 2.33.0 |
| CVE-2025-27516 | jinja2 | 3.1.4 | MEDIUM | 5.4 | 3.1.6 |
| CVE-2026-114608 | pylint | 2.4.4 | MEDIUM | 5.4 | 4.0.9 |
| CVE-2026-45409 | idna | 3.7 | MEDIUM | 5.3 | 3.15 |
| CVE-2024-47081 | requests | 2.32.3 | MEDIUM | 5.3 | 2.32.4 |
| CVE-2025-50182 | urllib3 | 2.2.2 | MEDIUM | 5.3 | 2.5.0 |
| CVE-2025-50181 | urllib3 | 2.2.2 | MEDIUM | 5.3 | 2.5.0 |

## Remediation plan (verified against OSV)

| component | from | to | clears | major | verified clean |
|---|---|---|---|---|---|
| certifi | 2024.7.4 | 2026.10.18 | 1 | True | True |
| urllib3 | 2.2.2 | 2.8.0 | 8 | False | True |
| jinja2 | 3.1.4 | 3.1.6 | 3 | False | True |
| requests | 2.32.3 | 2.33.0 | 2 | False | True |
| idna | 3.7 | 3.15 | 1 | False | True |
| pylint | 2.4.4 | 4.0.9 | 1 | True | True |
| pygments | 2.18.0 | 2.20.0 | 1 | False | True |

## Architecture

- 509 files, 277059 LOC, 1692 import edges, 0 cycles (tangle 0.0)
- hotspot `library/ssl_tls.c`: 20 commits, 9970 LOC, score 100.0
- hotspot `library/psa_crypto.c`: 9 commits, 9234 LOC, score 95.0
- hotspot `include/mbedtls/ssl.h`: 13 commits, 5660 LOC, score 94.2
- hotspot `programs/ssl/ssl_client2.c`: 8 commits, 3261 LOC, score 89.4
- hotspot `library/ssl_misc.h`: 8 commits, 3068 LOC, score 83.8
- note: shallow clone: hotspots/coupling use only the last 400 commits
- note: code intel: 480 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 441 Python functions analysed, max complexity 21 (write_comparison), 26 dead, 9 clone group(s); other languages stay at module-level analysis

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

- [upgrade/high] certifi 2024.7.4 -> 2026.10.18 - OSV 재조회 결과 후보 버전 깨끗함: 1개 취약점 해소 (메이저 업그레이드 - 호환성 검토 필요)
- [upgrade/low] urllib3 2.2.2 -> 2.8.0 - OSV 재조회 결과 후보 버전 깨끗함: 8개 취약점 해소
- [upgrade/low] jinja2 3.1.4 -> 3.1.6 - OSV 재조회 결과 후보 버전 깨끗함: 3개 취약점 해소
- [upgrade/low] requests 2.32.3 -> 2.33.0 - OSV 재조회 결과 후보 버전 깨끗함: 2개 취약점 해소
- [upgrade/low] idna 3.7 -> 3.15 - OSV 재조회 결과 후보 버전 깨끗함: 1개 취약점 해소
- [upgrade/high] pylint 2.4.4 -> 4.0.9 - OSV 재조회 결과 후보 버전 깨끗함: 1개 취약점 해소 (메이저 업그레이드 - 호환성 검토 필요)
- [upgrade/low] pygments 2.18.0 -> 2.20.0 - OSV 재조회 결과 후보 버전 깨끗함: 1개 취약점 해소
- [review_license/medium] 라이선스 미식별 1개 확인 - 라이선스가 식별되지 않으면 의무 이행 여부를 판단할 수 없다
- [extract_module/low] 3rdparty/everest 도메인 분리 후보 - 응집도 0.88, 유입 의존 1개로 점진적 분리(strangler) 후보
