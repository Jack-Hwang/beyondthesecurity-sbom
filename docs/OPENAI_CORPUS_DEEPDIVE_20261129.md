# OpenAI 코퍼스 딥다이브 — 분석 → 기능 고도화 통합 (2026-11-29)

대상: `C:\Users\Administrator\Documents\HBJ_2025하반기부터\메타넷AI앱개발과정\OpenAI.zip` (요청: "통째로 딥다이브")
모든 수치는 2026-11-29 실측이다. 추론은 "추론"으로 표기한다.

## 1. 코퍼스 정체 (실측)

| 항목 | 값 |
|---|---|
| zip 크기 | 10,287,361,869 bytes (10.29 GB) · 엔트리 481,497개 · 압축 해제 시 14.0 GB |
| 최상위 | `manifest/`(5) · `README.md` · `repos/`(481,407) · `reverse/`(81) · `tools/`(3) |
| 언어 분포 | .lean 165,813 · .sql 71,981 · .kt 44,456 · 확장자 없음 62,457 · .txt 26,127 · .py 10,811 · .md 9,297 · .tex 8,049 · .json 8,023 · .rs 7,615 · .ts 6,588 · .png 4,299 |
| 내용 | **OpenAI 조직의 공개 저장소 246개 얕은 복제**(17개 묶음 S01~S18: SDK·Agents·ChatKit·Codex CLI·쿡북·평가·연구·보관 포함) + **비공개 서비스 4건의 클린룸 재현**(reverse/ROA01~04) + 복제·검증 도구 |

## 2. 원칙 대조 — 이 코퍼스는 우리의 정직 계약과 같은 교리다

| 코퍼스의 원칙 (README/CONVENTIONS.md) | 우리의 대응 |
|---|---|
| 디컴파일·통신 가로채기 금지, 공개 문서·SDK만 근거로 겉동작 재현 | 클린룸 워크벤치의 벽1(명세)/벽2(생성)/카피 게이트와 동일 |
| `repos/` 코드는 실행하지 않고 데이터로만 읽음 | 원본 무변경(AC-1), 격리 작업 복사본 |
| 비밀 값 출력 금지(개수만 기록) | secretscan(값 미출력)·pii_guard.redact |
| 근거마다 출처+확인 수준(원문·요약·추론) 표기 | 덱·명세의 측정/추론/갭 3태그 |
| `verify.py` 검증기 + 행동별 shall 명세(측정값 포함) | AC+EARS 명세·pytest 양방향 추적(speclint) |

4개 ROA의 자체 검증 결과(코퍼스 verify_result.json 인용): ROA01 41시험·15동작 PASS, ROA02 25·20 PASS, ROA03 25·25 PASS, ROA04 20·18 PASS.

## 3. 4개 클린룸 재현의 계약 요지와 채택 판정

| 프로젝트 | 재현 대상 | 핵심 계약 | 우리 채택 |
|---|---|---|---|
| ROA01 openai-responses-api | OpenAI API 서버 창구(비공개, SDK만 공개) | Bearer 검사·오류 봉투(code/param)·Responses 생성/조회/삭제·이어쓰기·함수 강제 호출·SSE 이벤트 순서(sequence_number)·Chat 스트리밍·토큰=단어 규칙·max_output_tokens 16 미만 거부 | ✅ **AC-1283**: 오프라인 목 LLM 프로바이더로 이식(아래 §4) |
| ROA02 chatgpt-workspace-rbac | 워크스페이스 권한(비공개) | 역할 4종·권한 합산(any-allow)·Default 상속·5분 반영·Codex 좌석 전용·SCIM 전제(검증 도메인)·**감사 로그 append-only·30일 보존·복구 불가** | ✅ **AC-1285**: 30일 보존 뷰(삭제 없음 — 우리 원장은 증거라 삭제하지 않는다, "창 밖"만 표시). RBAC 전체는 잔여(§5) |
| ROA03 codex-cloud-environment | Codex Cloud 작업실 규칙(비공개) | 단계별 네트워크 정책·허용 도메인(같은 호스트+하위만, 유사명 거부)·메서드 제한(GET/HEAD/OPTIONS)·시크릿 placeholder+HTTPS 443 치환·12h 캐시·원본 무변경·**정책 판정 기록에 비밀 0회** | ✅ **AC-1284**: egress 정책 게이트로 이식(아래 §4). 캐시 지문·접근 관문은 잔여(§5) |
| ROA04 chatgpt-writing-code-blocks | Canvas 후속 편집기(비공개) | 부분/전체 편집·AI 편집 Undo/Redo·미리보기 5종 판별·Python 실행(`python -I`, 시간·출력 한도)·네트워크 블록 승인 필요·`[stub:…]` 마커 | ✅ `[mock]`/stub 마커 관행 → AC-1283 · **Run 계약(B11~B14) → AC-1286**: `-I` 격리+명시 경로 부트스트랩·출력 64KiB 상한+truncated 플래그·타임아웃 킬 (2026-11-29 2차). 편집기·Undo는 잔여(§5) |

## 4. 이번 라운드의 통합 (구현+테스트 완료, 2026-11-29)

### AC-1283 — 오프라인 목 LLM 프로바이더 (llm.py)

- `BTS_SBOM_LLM_MOCK=1` → 어떤 설정보다 우선해 `provider="mock"` 클라이언트(키·네트워크·예산 0).
- 답변: `[mock] ` + 요청 에코(json_mode는 결정론적 JSON 봉투) — ROA04의 stub 마커 관행으로 **모형 출력을 모델 출력으로 오인 못 하게** 한다.
- 토큰=공백 단어(ROA01 규칙)·사용량은 실제와 같은 경로로 원장 기록(cost는 None — 실제 토큰이 없으므로 발명하지 않는다)·호출도 원장에 계수.
- `max_tokens` 초과 시 실제 `finish_reason=length`와 **동일한 LLMTruncated** — C41 절단 경로를 네트워크·예산 없이 시험할 수 있게 됐다(정확히 맞으면 절단 아님 — ROA01-B05의 경계 규칙).
- 값: 7시험 통과. 활용처: evalchat/council/ragloop의 LTM 경로 오프라인 시연, 라이브 데모 시 Azure 일일 예산 80회 보호.

### AC-1284 — egress 정책 게이트 (net.py)

- `BTS_SBOM_NET_POLICY=<json 경로>`: `{"default":"deny"|"allow","allowed_domains":[…],"allowed_methods":[…]}`.
- 판정 순서: scheme/host → 메서드 목록(비어 있으면 제한 없음) → 도메인 허용목록(**같은 호스트 또는 진짜 하위 도메인만 — 유사어 접두/접미 불일치**, ROA03-B05) → default.
- 거부 시 소켓·주입 transport 도달 전에 access-failure Outcome(reason 동봉). 정책 문서가 객체가 아니면 ValueError(조용한 전면허용 금지).
- 판정마다 `<정책>.decisions.jsonl`에 1행 기록(scheme·host·method·verdict·reason — **쿼리 문자열·자격증명 미포함**, ROA03-B23의 가림 규칙).
- 정책 미설정 시 행동 불변(기존 678시험 회귀 0). 값: 6시험 통과.

### AC-1285 — 감사 원장 30일 보존 뷰 (escalation.py)

- `retention_view(load(evidence))` → `within`/`past_retention`/`unparsable` — **삭제는 없다**(우리 원장은 증거, append-only 유지). 경계값(정확히 30일)은 과거 쪽(ROA02-B18), 시간표가 없거나 파싱 불가하면 창 안으로 읽지 않는다(부재 증거는 신선함의 증거가 아니다).
- 값: 2시험 통과(원장 바이트 불변 단정 포함).

## 5. 잔여 (정직 목록 — 미채택, 트리거 명시)

| 항목 | 트리거 |
|---|---|
| ROA02 전체 RBAC(역할 합산·SCIM·좌석)를 우리 접근 계층에 | 사용자 2명 이상(Easy Auth 트리거와 동일) |
| ~~ROA03 캐시 지문~~ → **AC-1291로 채택 완료(2026-11-29 3차)**: LLM 응답 캐시(12h·임의 입력 변경 무효화·digest만 저장) — 라이브 80회/일 예산이 동일 프롬프트에 재소비되지 않음 |
| ROA04 편집 버전/Undo를 패치 승인 UX에 (Run 계약은 AC-1286으로 채택 완료) | 패치 레인의 후속 |
| repos/ 246종을 우리 배치 스캔으로 실측(공급망 딥다이브 후속) | 다음 딥다이브 라운드(10종 실측은 2026-11-29 e687814 완료) |
| 코퍼스의 형제 물질: ../Claude 짝 폴더·../산출물/OpenAI | 별도 zip/폴더 — 이번 요청 범위 밖(존재만 확인) |
