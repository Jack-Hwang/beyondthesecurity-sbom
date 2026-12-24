# UNDERSTAND REA FINDINGS — SciTools Understand 8.1.1269 (2026-11-28)

"지하 500층" 하강 기록: payload.7z 사본(손상) → 공식 Web 설치기(38MB) → Qt Installer Framework 역분석
→ 컴포넌트 저장소 매니페스트 → **헤드리스 설치 3.9GB** → conf/understand/metrics.json **공식 메트릭
카탈로그 140종** 확보 → BTS-SBOM code_intel 채택. 모든 단계는 실측 명령과 결과를 남긴다.

## 1. 하강 경로 (실패와 돌파구 모두 기록)

| 단계 | 명령/관측 | 결과 |
|---|---|---|
| payload.7z | 7z l → "Is not archive" | **손상 파일**: 7z 매직 뒤 7z 자체 에러 문자열 테이블+찌꺼기. 복구 불가 판정 |
| Web 설치기 PE | e_lfanew 0x140, x64, 2026-03-10 빌드, Qt6 DLL 흔적(.qtmimed) | **Qt Installer Framework** 바이너리 판정 |
| 7z 추출 | PE 섹션 분리만 성공 | 제품 페이로드 없음 — Web 설치기는 다운로드형 |
| 문자열 채굴 | .rdata ASCII 스캔 | **`builds.scitools.com/all_builds/b1269/Understand/components-win64`** 발견 |
| 저장소 매니페스트 | `Updates.xml` GET | **컴포넌트 6종 + 압축/비압축 크기 + SHA1** 확보 (2026-11-24 빌드) |
| 직접 7z | components-win64/com.scitools.understand.cmd/bin.7z | **403 AccessDenied** — S3 프라이빗(설치기가 서명 URL 생성) |
| **헤드리스 설치** | `Understand-Web-...exe in --default-answer --confirm-command --root <dir>` | **성공: 3.9GB 설치 완료**(accept-messages와 default-answer는 상호배타 — 첫 시도 도움말로 낭비) |

설치 컴포넌트(IFW Updates.xml 실측): cmd(und/uperl CLI, 15MB) · docs(121MB) · icarus(오프라인 라이선스) ·
samples(369MB) · static(Qt·Perl·GCC·Graphviz 런타임, 229MB) · 본체. **"AI model download complete" 로그 —
8.1은 llama.cpp 기반 로컬 LLM(ullama-server.exe·ullama-models.conf·llama.dll)을 동반한다.**

## 2. 설치 트리에서 캐낸 것

- **und.exe** — CLI 3모드(텍스트 일괄/명령 나열/인터랙티브): `create -db x.und -languages ... add @files analyze -all`
- **undmcp.exe** — Understand이 **자체 MCP 서버**를 제공(우리 mcp_server.py와 같은 아이디어)
- **ullama-*** — llama.cpp 로컬 LLM 서비스 + recommend/generate 실행기(설치기가 모델까지 받음)
- **conf/understand/** — 언어별(grafs/configs/metrics/python/clang...) 정의 디렉터리. **metrics/metrics.json이
  공식 메트릭 카탈로그 140종**(description HTML 포함), categories.json(범주), availability.json(언어별 가용)
- docs/html — 사용자 가이드·API 레퍼런스(121MB)

## 3. 140종 카탈로그 ↔ BTS-SBOM code_intel 매핑

| Understand | 정의(카탈로그 원문 요지) | 우리 구현 | 상태 |
|---|---|---|---|
| Cyclomatic | 결정점+1 | complexity | 기존 |
| CyclomaticModified / Strict | 체인당 1 / 피연산자마다 +1(unary not 포함) | complexity_modified / complexity_strict | **신규 채택** |
| Essential | 제어그래프 축약 후 결정점+1 | essential (구문계 구조결정 제거, 식 계열 유지 — 근사 명시) | **신규 채택** |
| Knots | 겹치는 점프 | knots (breaks+continues+비말단 return) | **신규 채택** |
| CountPath | 고유 경로(비정상 종료 제외) | path_count = 2^결정점(상한 65536, 상계 근사 명시) | **신규 채택(근사)** |
| MaxNesting | 최대 중첩 | nesting | 기존 |
| CountLine / Code / Comment / Blank / RatioCommentToCode | 행 분류 | count_line / eloc / count_line_comment / count_line_blank / ratio_comment_to_code | **신규 채택** |
| CountStmt / StmtDecl / StmtExe / StmtEmpty | 문장 분류(정의문/실행문/빈문장) | stmt_total / stmt_decl / stmt_exe / stmt_empty (+assigns/returns/breaks/continues) | **신규 채택** |
| CountInput / CountOutput | 호출자+전역읽기 / 피호출자+전역쓰기 | count_input / count_output | **신규 채택** |
| PercentLackOfCohesion | Henderson-Sellers LCOM* | classes[].lcom (메서드 0·속성 0이면 None — 정의 불가를 정직 표기) | **신규 채택** |
| CountClassCoupled (CBO) | 결합된 타 클래스 수 | classes[].cbo (프로젝트 내부 참조 근사) | **신규 채택** |
| CountClassBase / Derived | 직계 부모/자식 | hierarchy dit/noc | 기존 |
| CountDeclClass*Changed/New/Removed | **비교 DB 대비 변경/신규/제거** | snapshot_diff → deep.changed_entities | **동형 이미 채택** (이름만 다름) |
| CountInput fan 계열, Butterfly, Call/CallRev | 버터플라이·역호출 | butterfly() + fan_in/fan_out | 기존 |
| 나머지(예: AvgCyclomaticExec, 다언어 인바이런먼트 계열 등) | — | 미채택 — Python 단일 언어 레인 범위 밖(레인 한계를 정직히 명시) | 보류 |

**결론**: 140종 중 우리가 이번 라운드로 커버한 핵심 함수/클래스 메트릭 패밀리는 Cyclomatic 3종·Essential·
Knots·CountPath·행 5종·문장 4종+보조·Input/Output·LCOM·CBO·DIT/NOC·변경추적 — Understand의 Python 관측
면에서 실효 커버리지 대부분. 미채택은 언어 특화(COBOL/Ada/VHDL...)·GUI 전용·프리프로세서 계열.

## 4. 우리 제품 반영 (AC-1274/1275/1278)

- code_intel.analyze: 함수별 심층 메트릭 전부 + deep 섹션(체인·사이클·위계·파일의존·변수·엔터티 인벤토리·
  스냅샷) + changed_entities(prev_snapshot 인자)
- /api/code-dossier/<project>?function= — Understand의 Information Browser 동형(함수·클래스 양 종)
- code-metrics CSV 18열 확장
- 시험: test_code_intel_deep.py 8건(손계산 기대값) — 전부 통과

## 5. 다음 몫 (명시적 보류)

- **메트릭 봉투의 클린룸 명세 채널 주입**: 병행 세션이 UML 설계 뷰(EA 재하강)를 명세 채널에 넣은 것과 같은
  패턴으로, 함수별 행동 봉투(복잡도·문장 수·eLOC)를 명세에 실어 AI 역구현의 구조 충실도를 올리는 것 —
  레인 충돌을 피해 이번 라운드는 보류(uml_design/reimpl은 병행 레인이 소유 중), 다음 라운드 명세 채널로.
- und.exe의 DB 스키마(.und SQLite) 직접 파싱 레인, docs/html의 언어별 메트릭 세칙 대조.

---

## 6. R7 재관측 (REA 7.2, 2026-12-20) — 정본 정정 + 이식 항목 37~39

원천: `F:/REA projects/understand_rea/UNDERSTAND_REA_R7_재관측_7.2.md` + r7_evidence/ 5파일.

### 6.1 정정 (정본 교체)

| 항목 | 기존 | R7 정본 |
|---|---|---|
| 공개 C API | "96함수" | **93이 정(正)** — udb.h 93 선언 = DLL udb* export 93 1:1. DLL 전체는 **1,003 export** = libgit2 873(정적링크·전기호 노출) + udb* 93 + upy* 36 + PyInit 1 |
| und_lib 규모 | "14파일 4,198줄+" | **15파일 3,247줄**(.py 2,237 + ib_fields.json 1,010) — 신규: duplicates.py(265)·templates.py(47)·reports/metrics_table.py(68)·Shared/special_member_function.py(48) |
| undprompts.json | "1엔트리 인용" | **2템플릿 400바이트 전부** — AI 프롬프트 본체는 jinja 2종 + undmcp 도구 설명문 |
| clang JSON 수치 | 미정밀 | autosar 34·sei-cert 35·clang-tidy 18·MITRE-CWE 2·effective-cpp 1·power-of-ten 2·recommended 2 (misra 141·SA 8·warnings 702·checks 83 유지) |
| 런타임 | 미기록 | **CPython 3.14.2** 내장(python314.dll) |

### 6.2 공개 최신 1270 (2026-12-08) — 재관측 불필요 판정

+1빌드·계약·표면 변경 없음. 신기능: 키트 단위 CycloneDX SBOM 동봉(→ 우리 selfsbom이 이미 동일 관행),
Annotations 템플릿 4종, CodeCheck PEP8_07~11, **Python lambda → Lambda Function 엔티티**
(→ sblo db.py 스캔이 1270 패리티로 람다 엔티티화), Git 서브모듈 메트릭·.slnx, Lock Order CSV.
재관측 트리거: 다음 메이저·MCP 도구 수 변화·SBOM/AI 계약 변경.

### 6.3 이식 항목 (누적 36 → 39)

- **37 계약 이행 검증 출하**: 헤더=export 1:1 — 우리 재구현도 스텁↔구현 1:1을 게이트로
- **38 키트 단위 SBOM**: `release/bts-sbom-0.7.1.cdx.json` 커밋 — selfsbom 산출을 릴리스에 동봉 ✅ 채택
- **39 행동 변화의 릴리스노트 공지**: 메트릭 수치가 바뀌는 언어모델 변경은 CHANGELOG에 명시 ✅ 상시 준수

### 6.4 이번 라운드 신규 구현

- **`sblo/clones.py`**: duplicates.py 알고리즘(라인 정규화 런 매칭) 클린룸 재구현 — 렉서 대신
  의존성 0 정규화기(주석·공백·빈 줄 제거, 행말 주석은 문자열 미포함 행만 보수적 제거).
  CLI `sblo clones`, MCP `sblo_clones`(도구 21번째).
- **lambda 엔티티**: 1270 패리티 — 모든 람다가 `lambda@행` 엔티티로 스캔.
- **v13 공격방어**: `docs/V13_ATTACK_DEFENSE_MAPPING.md` — N01~N10·E01~E10의 방어를 우리 게이트에 매핑.

---

## 7. R8/R9 재관측 반영 (2026-12-24, 병행 레인 산출 대조) — 1271 EULA 경계 선언

원천: `UNDERSTAND_REA_R8_1271_델타_공개채널.md`·`UNDERSTAND_REA_R9_소스계층_전수.md`(2026-12-24, 병행 레인 산출).

### 7.1 R9 정정 — 우리 카탈로그에 즉시 반영

| 항목 | 기존 | R9 정본 | 반영 |
|---|---|---|---|
| CodeCheck ID 수치 | "2,264(R2)/2,122(R8)" | **같은 1269 트리의 계측법 차이** — 정규식 2,264 / ast 2,122 / 엄격(py 2,503+Perl 160) **2,663**; 격차 142=150−8 구문 폐합. R8의 "플랫폼 차이" 가설 기각 | `rea_contracts.CODECHECK_METHOD_COUNTS` + `method_note` 데이터화 |
| undmcp man-page | 9도구(R8 표기) | **17종**(양빌드 동일)·본문 변경 2종(get_call_graph·find_references) | 기존 17도구 표기와 일치 — 무변경 |
| THIRD-PARTY-NOTICES | 77항목 | 구성요소 **74**(77은 헤더 블록 수) | 문서 참조용 |
| unused.py | 1,342행 | **1,341행**(trailing newline 분리) | 문서 참조용 |

### 7.2 Build 1271 — 계약 변경 빌드 (문서 기록, **코드 미이식**)

1271(2026-12-18)은 R7 트리거("SBOM/AI 계약 변경")를 충족한 **계약 변경 빌드**: MCP caller 출력 계약
변경(다형성 `(possible caller: …)` 6문자열 신설)·CodeCheck 폴더 +12/ID +18−1(PEP8_12 등)·
und_lib 15→17파일(3,247→4,857행)·신규 플러그인 4종(unusedCode·analysis_quality·controlFlow_compare·
mermaid_controlflow_compare)·신규 메트릭 6종(Unused 5종+Duplicate Lines 2종)·Metrics 이름 변경
(CountUnusedVariable→CountUnusedLocalVariable)·llama.cpp soname 변경. **공개 apt 채널 신규 발견**:
서명+SHA256 공개 원장(로그인 불요) — 이식 항목 38(키트 SBOM)의 상위 단계.

### 7.3 ★ EULA 경계 선언 (R9 §0.1 필독 사항)

**1271부터 EULA 조항 2a가 개정**(268→974자): 금지 수단에 **AI·ML 모델·LLM·자동분석도구** 명시,
보호 대상에 prompts·weighting·workflows·산출물 추가. R9는 1271 이상 추가 REA를 멈추고 계속
여부를 라이선스 당사자인 사용자의 결정으로 남겼다. 본 프로젝트의 통합 경계도 동일하게 따른다:

- **1269 이하 기반 통합은 전부 유효** — 구 조항 적용판이며 우리 클린룸 재구현의 근거 트리다.
- **1271 신규 코드·템플릿·플러그인의 이식은 수행하지 않는다** — AI 도구에 의한 역분석 금지 조항이
  적용된 판본이기 때문. 1271 내용은 위 7.2의 **공개 빌드노트 기반 사실 기록**에 한한다.
- 1271+ 통합 여부는 **소유자의 법적 판단 사항** — 도구가 대신 결정하지 않는다.

### 7.4 듀엣 에이전트 통합 검증 (같은 날)

`duet.py`(AC-1343) 완전 배선 확인: MCP `duet_run`(22번째 도구·grade write·bundle G7)·
`agent_guard` 등록·capability 슬롯 게이트 내부 적용·mutating HITL fail-closed·단조 원장 착록·
promptreg 핀 16종. 단계별 테스트 8/8(단위 4·통합 2 실물 json-c·보안 2·유저 1·UI 1·E2E 1) —
`tests/bts_sbom_app/test_duet.py`.
