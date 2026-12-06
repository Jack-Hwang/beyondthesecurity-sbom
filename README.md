# Understand 8.1.1269 REA Pack
## SciTools Understand 정품 설치본 전수 역분석 결과물 — 다른 프로그램이 바로 소비 가능한 패키지

이 zip은 SciTools Understand 8.1.1269 (Windows x64, 2026-03-10 빌드)의 정품 설치본(3.9GB)을
7라운드에 걸쳐 전수 역분석한 결과물입니다. **라이선스 우회·바이너리 패치·무수정 복사 없이**
공개 계약(udb.h C API 96함수), 설정 JSON(메트릭 140·그래프 72·툴체인 77), Python 플러그인
소스(und_lib 4,198줄)를 분석하여 **다른 도구가 동급 엔진을 구현할 수 있는 사양서와 데이터**를 담습니다.

## 디렉터리 구조

```
docs/           7라운드 REA 사양서 (아키텍처 맵·데이터모델·API 표면·규칙엔진·MCP·und_lib 전수)
metrics/        공식 메트릭 카탈로그 140종 (metrics.json: id·설명·카테고리·집계) + 범주 + 언어별 가용
graphs/         그래프 정의 72종 × 4뷰엔진 (graphs.json + options + properties + styles)
ai/             AI 질의 템플릿 (undprompts.json: kind 질의 → 결정론 답변, LLM 아님)
compilers/      툴체인 흡수 cfg 77종 (Compiler:/Asm:/Extension:/Ignore: 문법 — IAR·GHS·Keil·CUDA...)
und_lib/        Understand 출하물의 Python 알고리즘 라이브러리 (SCC·레이어·companion·git 나이·deviation)
samples/        골든 메트릭 데이터셋 (samples.json: 같은 소스 → 같은 수치 = 회귀 검증)
tools/          ID 추출 도구 (check_ids.py: 2,264개 CodeCheck 체크 ID 파서)
our_impl/       BTS-SBOM에 구현된 재구현체 (그래프 엔진·QA·provenance·툴체인·규칙엔진·CLI·schema)
README.md       이 파일
```

## 핵심 발견 요약

1. **아키텍처**: buildspy(빌드감시) → 언어 워커 파서(undcwork 94MB=clang 계열) → 독점 .und DB
   → API(C udb_api 26MB/Python understand.pyd/Perl) → 상위 기능(Metrics 140·CodeCheck 2,264·
   Graphs 72·Architectures·Reports) → GUI/CLI. **AI는 제4의 파서가 아니라 DB 위의 질의템플릿+임베딩+3B LLM 요약.**
2. **데이터모델**: Entity 6중 이름(short/simple/long/absolute/relative/unique) + Reference=(from,kind,to,file,line,col)
   + Kind 문자열 질의 문법(`"c function ~unresolved"`) — API·플러그인·AI프롬프트 전체가 이 언어를 공유.
3. **메트릭**: 140종 정의 JSON 공개, 계산은 워커 바이너리 내부. "메트릭 목록은 설정, 계산은 엔진"의 분리.
4. **규칙 4원 흡수**: 직접 구현(check.upy 1,165폴더·ID 2,264) + clang-tidy 매핑(misra 141·autosar·sei-cert)
   + clang static analyzer(path-sensitive 8종) + 컴파일러 경고(warnings.json 702종).
5. **툴체인**: cfg 텍스트만 추가로 IAR/GHS/Keil/Diab/CUDA/TI/AVR 77종 흡수 — 파서 수정 0.
6. **그래프**: 72종 정의가 전부 데이터(JSON), 렌더러는 4종 뷰엔진(Tree/Decl/Alias/Depends).
7. **증분**: `und analyze -changed` / `-gitfiles` 1급 명령 — CI에서 PR 변경분만 검사.
8. **MCP 서버**: undmcp.exe — 도구 17종, 모델 모드 5종(generic/large/small/ib/ibagent),
   오용 방지 지침이 도구 설명문에 내장.

## 우리 구현체 (our_impl/)

BTS-SBOM 프로젝트에 구현된 결과물 — stdlib 전용, 의존성 0:

| 파일 | 이식한 Understand 기능 |
|---|---|
| graph.py | SCC·응축·레이어·도달성 (und_lib graph_algorithms 계약 재구현) |
| db.py | SQLite 그래프 저장소 (PART 9 §1 스키마: files/entities/refs/metrics/provenance/components) |
| qa.py | kind 질의 결정론 답변 (undprompts 패턴 일반화: 7질문) |
| provenance.py | git provenance (gitAuthors/gitHashes/gitIsoDates/daysSinceModifiedLineDict 계약) |
| toolchain.py | cfg 문법 파서 + absorb() (77종 cfg 문법 채택) |
| buildspy.py | 컴파일러 래퍼 (JSONL 기록 후 원 호출 전달 — 빌드형 SBOM) |
| rules.py | 정책 규칙 엔진 (폴더 패키징·9함수 계약·SBLO_Violation 마커·uvalid 하네스) |
| sblo_cli.py | CLI (create/scan/gen/diff/check/export — und 표면 복제) |
| schema.sql | SQLite DDL (PART 9 §1: files/entities/refs/metrics/arch/build/provenance/components/bom_deps) |
| rules_*.py | 정책 규칙 3패밀리 (SPDX 금지라이선스·CDX 미고정 버전·NIST CVE+KEV 임계) |

## 정직 기록

- `.und` DB 내부 바이트 포맷 미해독(독점 — udb_api/udb.h 공개 API로만 접근)
- clang 워커(undcwork.exe 94MB) 내부 미디컴파일 — 동작은 공개 API·설정·플러그인·문서로 역산
- 라이선스 없이는 analyze 미실행 (trial 자동발급 불가 실측 2026-11-29)
- 140 메트릭의 계산식은 바이너리 내부 — 정의·카테고리·집계만 JSON으로 확보
- und_lib Python 소스는 알고리즘 계약을 이식하는 것이 원칙 (무수정 복사 금지, 재작성+출처 헤더)

## 재구현 검증

BTS-SBOM에 구현된 결과물의 실측:
- 전체 스위트 1,083 passed (sblo 12테스트 포함 — 손계산 그래프·실제 git repo·cfg·마커·CLI e2e·MCP 체인)
- speclint 양방향 0 (AC-1287/1288/1289 등록)
- 자기 실측: 1,463함수·최장 체인 17깊이·자기재귀 39건·CC 평균 9.65/9.33/10.36(3변형)
- zlib untgz.c: 14함수 추출 ✓, 의존성 레이어 0 (리프), 사이클 없음
- mimeparse 모델 사다리: gpt-5-mini 4 → gpt-5.1 3 → gpt-6-luna 1/29
"""
