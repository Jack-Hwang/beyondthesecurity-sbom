# Understand 통합 E2E 실측 — 실물 json-c·zlib (2026-12-20)

표적: `evidence/deepdive/runs/work/json-c`(실제 json-c 클론, C 44파일)·`zlib`(43 C파일) — 네트워크 0, 디스크의 실물 소스.
모든 숫자는 명령 실행 결과 그대로다.

## 1. 그래프 스캔 → 빌드 기반 SBOM (`sblo scan` + `sblo gen`)

```
$ sblo scan --root .../json-c --db jsonc.sblo
{"files": 85, "components": 85, "cycle_files": 3, "layers": 6}

$ sblo gen --db jsonc.sblo --out jsonc.cdx.json
BOM: CycloneDX 1.6 | components: 85
in_cycle components: 3 — json_object.c · json_tokener.c · json_util.c
```

- **85개 파일이 함수·매크로·변수·include 엣지까지 파싱**되어 그래프 저장소에 들어감(E2E에서 발견한
  실버그 수정: 숫자 상수 매크로 `#define X 42`의 value가 int로 평가될 때 스캔이 크래시 — 회귀 테스트 추가).
- **순환 3개**(json_object↔json_tokener↔json_util, reach 15) — "ship-blocker risk" 판정은 arch_qa가
  그래프에서 측정해 내놓은 것(LLM 생성 아님).

## 2. 클론 탐색 (`sblo clones` — R7 duplicates.py 이식)

```
$ sblo clones --root .../json-c --min-lines 6
{"groups": 37, "top": [
  {"length": 7,  "weight": 5, "locations": ["json_tokener.c:543","json_tokener.c:579","json_tokener.c:677","json_tokener.c:917","json_tokener.c:934"]},
  {"length": 17, "weight": 2, "locations": ["json_tokener.c:691","json_tokener.c:1250"]},
  {"length": 15, "weight": 2, "locations": ["json_visit.c:63","json_visit.c:86"]}]}
```

**진위 검증**: json_tokener.c:691과 1250의 17줄을 `sed`로 직접 대조 — **바이트 단위 동일**한
상태머신 블록(엄격 모드 제어문자 차단 + ADVANCE_CHAR/PEEK_CHAR 진행 블록). 실제 json-c 소스의
복제 코드를 탐지기가 잡아냈다. zlib에서는 **94그룹**(최장 209줄, crc32.h 내부 2곳).

## 3. 결정론 아키텍처 질의 (`sblo_arch_qa`)

```
Q: cycles → "3 component(s) sit in dependency cycles - ship-blocker risk."
   facts: json_object.c(L3,reach15) · json_tokener.c(L3,15) · json_util.c(L3,15)
layers: {0: 49, 1: 7, 2: 5, 3: 6, 4: 14, 5: 3}  (리프 우선 위상 레이어)
```

## 4. 규칙 검사 (`sblo check`)

6규칙 → **88 위반**(소스 트리 전체가 버전 미고정 소스 컴포넌트로 포착 — 이 트리의 정직한 모양).

## 5. provenance (실 git — 우리 레포)

```
chat.py | authors: ['byungjoo hwang'] | commits: 31 | 마지막 수정: 0.2일 전
가장 오래된 라인: (1행, 33.7일 전)
```
(json-c 클론은 .git이 분석용으로 비활성화되어 있어 빈 값을 정직 반환 — git이 있으면 채워진다.)

## 6. lambda 엔티티 (1270 패리티)

```
f = lambda x: x * 2                      → lambda entity line 1
sizes = sorted(items, key=lambda it:...) → lambda entity line 2
```

## 이 통합이 없었을 때 vs 있을 때

| 능력 | Understand 통합 전 | 통합 후 |
|---|---|---|
| 그래프 스캔(SBOM 위험 필드) | 없음 — 매니페스트 의존성만 | 85파일→함수/매크로/변수/include 그래프, in_cycle·layer·reach 필드 |
| 순환·레이어 판정 | 없음 | SCC 3그룹·6레이어 실측 + ship-blocker 문구 |
| 클론 탐지(code_intel은 함수 단위·Python 한정) | C 트리 미대응 | **라인 런 37/94그룹, C 파일 포함, 근거 file:line** |
| 결정론 아키텍처 Q&A | 없음 | cycles/layers/what_calls 질의 — 측정값 답변 |
| provenance | 없음 | 저자·커밋수·라인 나이(실 git blame) |
| 람다 엔티티 | 없음 | 1270 패리티 |

E2E에서 발견·수선한 제품 결함 1건: 숫자 매크로 value 크래시(회귀 테스트 `test_scan_c_numeric_macro_value_survives`).
증거 파일: `evidence/e2e_demo/{jsonc.cdx.json, jsonc.clones.json}` (스토어 .sblo는 재생성 가능해 미커밋).
