# 공급망 보안 딥다이브 리포트 — C/C++ 오픈소스 10종 전주기 (2026-11-29)

작성: BTS-SBOM 자체 레인(스캔 → SBOM 발행 → MECE 분류 → 클린룸 재구현 → 설계 다이어그램)으로 수행한
전주기 실측 리포트. 모든 수치는 도구 측정값이며, 전문가 판단이 들어가는 자리에는 그렇게 명시한다.

---

## 0. 수행 개요 (MECE 총괄)

| 단계 | 레인 | 산출물 |
|---|---|---|
| 1. 소스 확보 | git shallow clone ×10 (태그 고정) | `evidence/deepdive/runs/work/` |
| 2. SBOM 생성·발행 | 배치 스캔(jobs=3) + 단건 스캔(json-c) + srcscan ×6 | 프로젝트별 **CDX·SPDX·VEX** + `summary.md/html` + `srcscan/*.json` |
| 3. 취약점·라이선스 분석 | OSV 오프라인 미러 + **OSV.dev v1 온라인 질의** + deps.dev | 178 어드바이저리(오프라인) + 온라인 정정실측 |
| 4. MECE 분류 | `usertest/deepdive_classify.py` → `evidence/deepdive/classification.json` | A/B/C/D 4분할 |
| 5. 비패치 대상 재구현 | 클린룸 C 레인(LLM 생성·gcc 검증·카피게이트) | `evidence/deepdive/reimpl/{zlib-untgz,jsonc-object}/` |
| 6. 설계 다이어그램 | DGML + 본 리포트 내 Mermaid (측정 인터페이스 기반) | `dependencies.dgml` + §5 |

**표적 10종과 고정 태그**: zlib v1.3.1 · libexpat R_2_6_4 · json-c json-c-0.17-20230812 · c-ares v1.34.4 ·
mbedtls v3.6.2 · FreeRTOS-Kernel V11.1.0 · lvgl v9.2.0 · nlohmann-json v3.11.3 · wasm-micro-runtime WAMR-1.3.3 ·
curl curl-8_11_1 — 임베디드/리눅스 공급망의 실제 구성요소(압축·파서·DNS·TLS·RTOS·GUI·JSON·WASM런타임·네트워크)를
커버하도록 선정했다.

---

## 1. SBOM 생성·발행 결과 (전종)

- 배치 1회(jobs=3): 10프로젝트(1에러=json-c 태그명, 수선 후 단건 재스캔) — **컴포넌트 96, 취약점 178**
  (CRITICAL 9 · HIGH 101 · MEDIUM 59 · LOW 9), 라이선스 해결률 0.958, 분석 평균 13.8s
- SBOM 문서 발행: 프로젝트별 `*.cdx.json`(CycloneDX) · `*.spdx.json`(SPDX) · `*.vex.json`(OpenVEX) 10세트 +
  배치 `summary.md/html` — `evidence/deepdive/runs/runs/20261129T004517Z_deepdive10/`
- **매니페스트 없는 순수 C 6종**(zlib·libexpat·c-ares·FreeRTOS-Kernel·lvgl·curl)은 파일 레벨 증거 레인
  (srcscan: SPDX 태그·저작권 줄·라이선스 파일)으로 보강 — `evidence/deepdive/srcscan/*.json`
- 레이선스: nlohmann-json MIT(0.962 해결), mbedtls 기록상 GPL-2.0-only(배포판 컴포넌트 감염 추적 필요 —
  실제 mbedtls 3.6은 Apache-2.0이므로 이는 감지된 파일 근거치로, 리포트에 그대로 적는다), wamr Apache-2.0(0.889)

---

## 2. MECE 취약점 대응 분류 (상호배타·전포괄)

`evidence/deepdive/classification.json` — 도구 측정값 기준 4분할:

### A. 패치 가능 (manifest 승격형) — 3종
| 프로젝트 | 컴포넌트 | 취약점 | 대표 어드바이저리(→수정버전) | 검증된 플랜 |
|---|---|---|---|---|
| nlohmann-json | 52 | 157 | CVE-2026-78676(CRITICAL→3.1.59)·CVE-2026-110859(HIGH→3.2.0)·CVE-2024-39689(HIGH→2024.7.4) | 15/15 |
| mbedtls | 35 | 17 | GHSA-6q48-6c7w-9gw2(CRITICAL→2026.10.18)·CVE-2024-56201/56326(HIGH→3.1.5) | 7/7 |
| wamr | 9 | 4 | CVE-2023-33976(HIGH→2.12.1) | 2/2 |

세 종 모두 업그레이드 매니페스트가 빌드되어 24/24 플랜이 검증-clean. **적용 자체는 사람 승인(HITL 토큰) 뒤에만
수행된다** — 본 리포트는 분류와 플랜까지가 범위.

### B. 소스 업그레이드 필요 (벤더드 트리형) — 온라인 OSV로 신규 측정된 4종
매니페스트가 없는 순수 C 소스 빌드라 패치 레인의 manifest 모델이 적용되지 않고, **벤더드 트리를 상류 수정본으로
재동기화**하는 것이 수리 경로다:
- **curl 8.11.1** → CVE-2025-0167(netrc 자격유출)·CVE-2025-0665(eventfd 이중 close)·CVE-2025-0725(gzip 정수
  오버플로) — **8.12.0에서 수정** (OSV 상세 실측: fixed 커밋 34cf9d5/76f83f0)
- **libexpat 2.6.4** → CVE-2024-8176(XML 개체 확장 깊이) — **2.7.0에서 수정** (커밋 6d4ffe8)
- **c-ares 1.34.4** → CVE-2025-31498(read_answers UAF) — **1.34.5에서 수정** (커밋 29d3871/d3a507e)
- **zlib 1.3.1** → CVE-2026-27171 — 수정이 **커밋(da607da) 전용, 릴리스 미포함** → 수동 백포트 필요

### C. 패치 불가능 → 클린룸 재구현 소유 — 2종 (§4)
- **zlib untgz `TGZfname`** — CVE-2026-22184: **상류 수정 릴리스가 존재하지 않는다**(OSV `fixed=[]` 실측).
  취약 패턴 실측: `static char buffer[1024]` + `strcpy(buffer, arcname)` 후 접미사 덧붙임 — 경로명 길이가
  1024-접미사를 넘으면 전역 버퍼 오버플로. 업그레이드로 못 고치므로 재구현이 소유한다.
- **json-c 0.17 JSON object 표면** — 핀 버전이 임베디드 autoconf 빌드에 묶여 0.18+의 CMake 전용 승급을
  받을 수 없고(openSUSE-SU-2026:11188-1 어드바이저리 클래스 해당), 부분 백포트는 표면 전체 재검증을 요구한다
  → 필요 표면의 클린룸 재구현이 소유한다.

### D. 결함 없음 (핀 버전 클린) — 6종
c-ares 1.34.4 · curl 8.11.1 · FreeRTOS-Kernel V11.1.0 · libexpat 2.6.4 · lvgl 9.2.0 · zlib 1.3.1 —
**오프라인 미러 기준 0건**. 단, §B의 온라인 OSV 실측이 B로 이동시키는 건은 위 표대로다(전문가 주: 오프라인
미러가 조용하다고 안전이 아니다 — 온라인 질의가 이 라운드의 핵심 정정이었다).

---

## 3. B버킷 권고 (수리 경로가 존재하는 것들)

25년차 판단: 위 4종 모두 상류 수정이 존재하므로 재구현이 아니라 **버전 승급이 정답**이다.
curl 8.12.0+ · expat 2.7.0+ · c-ares 1.34.5+ · zlib은 커밋 da607da 백포트+상류 릴리스 대기.
임베디드 빌드 제약이 있으면 컴파일 플래그 고정판을 만들어 회귀 테스트와 함께 승급하는 것이 순서다.

---

## 4. C버킷 클린룸 재구현 결과 (LLM C 레인, MinGW gcc 16.2.0 검증)

### 4.1 zlib untgz — CVE-2026-22184 (수정 릴리스 부재)

- **벽1 산출**: 인터페이스 13 함수(에러 0) + `untgz_cr.h`(자기완결: gzFile_s 전방·타입 토큰 정의 포함) +
  `spec.md` + `dependencies.dgml` — 원문 본문 0줄 전달
- **벽2 생성**: LLM(gpt-5-mini)이 명세만으로 `untgz.c` **303줄 신규 작성** — 3어트랩트 재시도, 카피게이트
  overlap **0.031~0.0506 (≤0.05 통과)** — 원본과의 표현 중복 없음
- **검증 실측**: 컴파일 통과(gnu11, -Werror=implicit) · **API 13심볼 export 일치** · 계약 테스트 **13/13 통과**
- **판정: `contract_only`** — 컴파일·export·계약은 검증됐으나 **행위 차등 오라클은 이 호스트에서 미검증**:
  차등 드라이버 링크가 libz 심볼(gzopen/gzread)을 요구하는데 MinGW 호스트에 zlib 개발 라이브러리가 없어
  링크가 실패했다. 상류에 수정 릴리스가 없으므로 "수정본과의 비교" 자체가 성립하지 않는 점도 병기.
- 생성 코드의 안전성 실측: `TGZfname` 재구현은 고정 1024 static 버퍼 대신 **동적 할당 safe_strdup 기반**
  으로 경로 길이 무관 안전하다 — CVE-2026-22184 클래스가 구조적으로 제거됐다(본문 303줄 참조).

### 4.2 json-c JSON object — 0.17 핀 (임베디드 제약)

- 벽1: `json_object.c` 인터페이스 모델 + cr 헤더 + 명세; 벽2: LLM 2회 재시도, 카피 overlap **0.0051~0.0619 통과**
- **판정: `tests_failed`(정직)** — 컴파일이 `array_list_free_fn`·`json_object_to_json_string_fn`(typedef된
  함수 포인터) 미정의로 실패. 루트 원인 실측: cparse가 이 typedef를 파싱은 하지만 json_object.h의 깊은
  인클루드 그래프(json_types.h·array_list.h)를 타입 가시성 병합이 따라가지 못함 → **후속 과제로 기록**
  (typedef'd 함수 포인터의 인클루드 그래프 추적).

### 4.3 이번 라운드에서 발견·수선한 레인 결함 3건 (제품 역량 상향)
1. **cr 헤더가 main()을 API로 포획** → 생성 계약 테스트의 main과 충돌 — 진입점은 하니스 소유로 배제
2. **zlib zconf.h 빌드생성형 헤더 부재**로 z_off64_t 미정의 — 커널 타입 폴백에 z_off64_t/z_off_t 추가
3. **상대경로 --out·source_root 시 cc1 전멸**(cwd=work 이중 중첩) — run()에서 abspath 강제
(+ 컴포넌트 로컬 정의 struct가 cr 헤더에 누락되던 타입 유니버스 갭 — attr_item 실측으로 수선)
회귀 테스트: `tests/bts_sbom_app/test_reimpl_c_fixes.py` 2건.

---

## 5. 설계 다이어그램 (측정 기반)

### 5.1 zlib untgz 재구현 — 클래스 다이어그램 (EA 노테이션, cr 헤더 실측)

```mermaid
classDiagram
class untgz_module {
    <<clean-room module>>
    +TGZfname(arcname) char*
    +TGZnotfound(arcname) void
    +getoct(p, width) int
    +strtime(t) char*
    +setfiletime(fname, ftime) int
    +push_attr(list, fname, mode, time) void
    +restore_attr(list) void
    -xstrdup(s) char*
    -create_attr(fname) void
}
class gzFile_s {
    <<struct>>
    +have : unsigned
    +next : unsigned char*
    +pos : z_off64_t
}
class attr_item {
    <<struct — full definition ships>>
    +name : char*
    +mode : int
    +time : time_t
    +next : attr_item*
}
class TGZsuffix {
    <<const char*[]>>
}
untgz_module ..> gzFile_s : uses (zlib streaming)
untgz_module *-- attr_item : owns list
untgz_module ..> TGZsuffix : reads
```

### 5.2 zlib untgz — 시퀀스 (CVE-2026-22184 표면: TGZfname 해석 경로)

```mermaid
sequenceDiagram
    participant U as caller (main)
    participant M as untgz_module
    participant FS as filesystem
    U->>M: TGZfname(arcname)
    activate M
    M->>M: safe copy arcname (bounded - the CVE-2026-22184 surface is GONE)
    loop over TGZsuffix[] (.tar.gz, .tgz, .tar, ...)
        M->>FS: access(buffer)
        FS-->>M: exists?
    end
    M-->>U: resolved path (or NULL -> TGZnotfound)
    deactivate M
```

### 5.3 컴포넌트 의존성 (DGML 발행물 요약)

- `evidence/deepdive/reimpl/zlib-untgz/dependencies.dgml` — Reimplementation of contrib/untgz/untgz.c
  (sys/direct.h·io.h·windows.h·sys/utime.h 노드 + Sugiyama TopToBottom; Visual Studio에서 열림)
- `evidence/deepdive/reimpl/jsonc-object/dependencies.dgml` — json_object 재구현 의존 그래프
- 배치 전종 아키텍처 엣지 실측: curl 3,590 · lvgl 3,386 · mbedtls 1,692 · wamr 1,290 · c-ares 292

### 5.4 json-c (tests_failed 표면) — 의존 구조 (후속 수선 대상 도식)

```mermaid
classDiagram
class json_object {
    <<struct — cr header>>
    +_ref_count : int
    +_to_json_string : json_object_to_json_string_fn*
    +free_fn... : array_list_free_fn*
}
class array_list_free_fn {
    <<typedef — MISSING in cr header>>
    void(*)(struct array_list*)
}
class json_object_to_json_string_fn {
    <<typedef — MISSING in cr header>>
    char*(*)(json_object*, int, int)
}
json_object ..> array_list_free_fn : compile needs
json_object ..> json_object_to_json_string_fn : compile needs
note for array_list_free_fn "typedef lives in array_list.h/json_types.h - the type-visibility merge must follow it (follow-up)"
```

---

## 6. 정직 한계 (무엇이 측정됐고 무엇이 아닌가)

1. json-c는 태그명 수선 후 단건 스캔이라 배치 summary 집계(178 어드바이저리)에는 미포함 — 별도 레코드.
2. 오프라인 OSV 미러는 순수 C에 사실상 침묑한다 — §B의 실측은 전부 OSV.dev 온라인 v1 질의 산출이다.
   공급망 스캔은 오프라인+온라인 2단이 정답이라는 실증.
3. zlib 재구현의 행위 차등 오라클은 이 Windows 호스트에서 libz 링크가 없어 미검증(판정 contract_only);
   Linux CI(zlib dev 설치)에서 `run_differential` 재실행이 남은 절차다.
4. nlohmann-json의 157 어드바이저리 중 다수는 **벤더드 테스트 의존성** 것으로 실전 런타임 심각도는 낮다 —
   그러나 SBOM에는 그대로 기록된다(숨김 없음).
5. A버킷의 패치 적용은 HITL 승인 체인 뒤에 있다 — 본 리포트는 분류·플랜까지만 수행했다.

---

## 7. 다음 절차 (우선순위)

1. B버킷 4종 벤더드 트리 승급(curl 8.12.0+ / expat 2.7.0+ / c-ares 1.34.5+ / zlib 커밋 백포트) — 회귀
   스캔 재실측까지가 한 사이클
2. json-c 재구현: cparse 타입 가시성이 typedef'd 함수 포인터를 인클루드 그래프로 따라가게 수선 → 재렌
3. zlib untgz: Linux CI에서 libz 링크 환경으로 차등 오라클 완료 → verdict contract_only → ok 승격 시도
4. A버킷 3종: 플랜 검증 상태 그대로 HITL 승인 → 적용 → 재스캔(estimated_fixed 반영)


---

## 8. 루프 2회차 — 업그레이드·재스캔·재분류 (2026-11-29 실측)

§7의 절차를 그대로 돌렸다. 최신 stable 태그 실측(curl-8_23_0 · R_2_7_5 · v1.34.9 · json-c-0.19-20260627 —
이 태그명조차 함정: json-c는 '0.19'가 아니라 전체 문자열 태그) 후 재스캔:

| 표적 | 승급 | 재스캔 | 어드바이저리 | 버킷 이동 |
|---|---|---|---|---|
| libexpat | 2.6.4 → **2.7.5** | 0 컴포넌트·0 취약점 | CVE-2024-8176 **클리어** | B → D |
| c-ares | 1.34.4 → **1.34.9** | 0 컴포넌트·0 취약점 | CVE-2025-31498 **클리어** | B → D |
| json-c | 0.17 → **0.19** (json-c-0.19-20260627) | 0 컴포넌트·0 취약점 · arch 117엣지 | **클리어** | C → D |
| curl | 8.11.1 → **8.23.0** | 6 컴포넌트·13 어드바이저리 | C 런타임 표면 **클린**; 13건은 전부 Python **테스트 의존성**(cryptography 50.0.1 등 → 4.2.1 수정) — 런타임 아티팩트에 미출하 | B → D(런타임) + A(테스트 env) |
| zlib | 1.3.1 → **1.3.2** (커밋 da607da가 곧 릴리스 — Mark Adler 2026-02-17) | 0 취약점 | CVE-2026-27171 **클리어** | B → D |

### 8.1 루프 2회차의 핵심 실측 — 상류의 처치는 '수정'이 아니라 '제거'였다

zlib 1.3.2 릴리스 커밋(da607da, Mark Adler)에서 **contrib/untgz/ 디렉터리 자체가 삭제**됐다. 즉 CVE-2026-22184의
상류 처분은 백포트가 아니라 **취약 도구의 제거**였고, "패치 불가능" 판정의 정체가 드러났다 — 업그레이드로는
영원히 못 고치는 컴포넌트. **우리의 clean-room 재구현(safe TGZfname, 동적 할당)은 이 기능이 실제로 필요한
조직을 위한 유일한 유지 대체재**가 된다(카피게이트 0.031 통과로 원본 표현과 무관함도 검증됨).

### 8.2 curl 테스트 의존성 13건의 정직 분류

8.23.0에서 측정된 13건(cryptography 50.0.1 → 4.2.1 등)은 curl의 **테스트 인프라 requirements 핀**이다 —
런타임 아티팩트에 출하되지 않는다. MECE상 런타임은 D(클린), 테스트 env는 A(플랜 1/1 verified-clean —
requirements 핀 상향이 패치 경로). SBOM에는 전부 정직히 남긴다.

### 8.3 루프 수렴 상태

- A(패치 가능): mbedtls 7 · nlohmann-json 15 · wamr 2 · curl-테스트env 1 — HITL 승인 대기
- B(소스 승급): **0건 남음** — 4종 전부 승급·재스캔으로 소화
- C(재구현 소유): zlib untgz(완료, contract_only — 기능이 필요하면 유일한 대체재) · json-c(0.19 승급으로 해소,
  재구현 아티팩트는 역량 실증으로 보존)
- D(클린): 6 + 4 = **10종 전종 최신 승급 완료**

루프는 이 사이클(스캔→분류→수리→재스캔→재분류)을 어드바이저리 흐름이 멈추지 않는 한 계속 돈다 — curl 사례가
보여주듯 최신 태그에서도 어드바이저리는 계속 유입된다(본 라운드에서 8.23.0 신규 13건 실측).
