# curl

- source: `https://github.com/curl/curl` (commit `3163ec0656`)
- components: 6 - vulnerabilities: 13 HIGH 1, LOW 3, MEDIUM 9
- license resolved: 6 of 6 (1.0) from deps.dev 6
- project license: curl (spdx header majority)
- SBOM: CycloneDX valid=True, SPDX valid=True, affects refs resolved=1.0

## Top vulnerabilities

| id | package | version | severity | CVSS | fixed in |
|---|---|---|---|---|---|
| CVE-2026-112940 | filelock | 3.32.7 | HIGH | 7.1 | 4.2.1 |
| CVE-2026-112911 | filelock | 3.32.7 | MEDIUM | 6.3 | 4.2.1 |
| CVE-2026-112909 | filelock | 3.32.7 | MEDIUM | 6.1 | 4.2.1 |
| CVE-2026-112936 | filelock | 3.32.7 | MEDIUM | 6.1 | 4.0.9 |
| CVE-2026-112938 | filelock | 3.32.7 | MEDIUM | 5.8 | 4.2.1 |
| CVE-2026-112915 | filelock | 3.32.7 | MEDIUM | 5.5 | 4.2.1 |
| CVE-2026-112908 | filelock | 3.32.7 | MEDIUM | 5.3 | 4.2.1 |
| CVE-2026-112910 | filelock | 3.32.7 | MEDIUM | 5.3 | 4.2.1 |
| CVE-2026-112935 | filelock | 3.32.7 | MEDIUM | 4.7 | 4.2.1 |
| CVE-2026-112939 | filelock | 3.32.7 | MEDIUM | 4.7 | 4.2.1 |
| CVE-2026-112913 | filelock | 3.32.7 | LOW | 3.3 | 4.2.1 |
| CVE-2026-112907 | filelock | 3.32.7 | LOW | 2.5 | 4.2.1 |
| CVE-2026-112912 | filelock | 3.32.7 | LOW | 2.5 | 4.2.1 |

## Remediation plan (verified against OSV)

| component | from | to | clears | major | verified clean |
|---|---|---|---|---|---|
| filelock | 3.32.7 | 4.2.1 | 13 | True | True |

## Architecture

- 1120 files, 317527 LOC, 3111 import edges, 2 cycles (tangle 0.009)
- hotspot `lib/http.c`: 5 commits, 5135 LOC, score 99.7
- hotspot `lib/multi.c`: 6 commits, 4273 LOC, score 99.6
- hotspot `lib/vtls/openssl.c`: 5 commits, 5588 LOC, score 99.3
- hotspot `lib/http2.c`: 4 commits, 3017 LOC, score 97.7
- hotspot `lib/vquic/cf-ngtcp2-cmn.c`: 5 commits, 2129 LOC, score 97.6
- note: shallow clone: hotspots/coupling use only the last 200 commits
- note: code intel: 1068 files of other languages were not function-analysed (Python-only lane)
- note: code intel: dead-code exclusions: main/cli/run/setup/teardown, dunders, test_*, decorated functions (frameworks register them implicitly)
- note: code intel: 981 Python functions analysed, max complexity 58 (run_score), 52 dead, 72 clone group(s); other languages stay at module-level analysis

## Industry reports

| industry | verdict | pass | gap | not_evidence | draft |
|---|---|---|---|---|---|
| defense | gaps | 2 | 2 | 0 | False |
| automotive | gaps | 2 | 2 | 0 | False |
| medical | gaps | 2 | 2 | 1 | False |
| finance | gaps | 3 | 1 | 0 | False |
| maritime | gaps | 4 | 2 | 1 | True |
| cra | gaps | 2 | 2 | 1 | False |
| robot | gaps | 2 | 1 | 1 | False |

## Proposals (deterministic - no LLM client configured)

- [upgrade/high] filelock 3.32.7 -> 4.2.1 - OSV 재조회 결과 후보 버전 깨끗함: 13개 취약점 해소 (메이저 업그레이드 - 호환성 검토 필요)
- [refactor/medium] 순환 의존 분리 - 모듈 순환은 변경 영향 분석과 점진적 교체를 막는다
- [refactor/medium] 순환 의존 분리 - 모듈 순환은 변경 영향 분석과 점진적 교체를 막는다
- [extract_module/low] tests/libtest 도메인 분리 후보 - 응집도 0.76, 유입 의존 87개로 점진적 분리(strangler) 후보
