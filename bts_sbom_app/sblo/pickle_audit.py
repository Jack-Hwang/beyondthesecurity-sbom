"""The PICKLE-derived audit subsystem (the F:\\REA projects\\PICKLE REA port).

The PICKLE corpus (com.pickle.client REA, 2026-12-19) contributes three machine-checkable
vocabulary sets that any scanned target can now be audited against:

1. the 30-pattern catalog (the v110 set: D1~D15 structural + A1~A15 AI/companion, each with a
   reuse prescription quoted from PICKLE_패턴_카탈로그.md),
2. the 9-layer security harness rubric (H0~H8 with the 구현/부분/미관찰 status rule and
   evidence grades from PICKLE_보안_하네스_아키텍처.md),
3. the HV-01~HV-15 verification checklist and GAP-01~GAP-07 gap findings, of which the
   statically probeable ones (HV-11/12/13/15, GAP-02/04/05/06) run here as deterministic
   signature probes; the rest are reported as not_automated - honest by construction.
4. the 5 agent-defense points (AD1~AD5, SDD §5.2) as a detectable rubric for ANY target's
   agent surface - vocabulary/type compile gate, exception-free evaluator + capability slot
   gate, dual-signature/transparency/enclave custody, HITL vocabulary + optimistic
   concurrency, monotonic ledger + normalized word filter.

Everything is deterministic signature matching over the target tree (bounded walk, text
files only). A match is an observation grade ``[O]`` - presence of a mechanism's signature,
never a claim about its correctness. No network, no execution, no external tools.
AC: BSA-AC-1329 (the pattern catalog + detectors),
AC: BSA-AC-1330 (the H0~H8 harness audit + HV checklist + automated GAP probes),
AC: BSA-AC-1331 (the PICKLE-derived policy rules + the CLI/MCP surfaces),
AC: BSA-AC-1332 (the AD1~AD5 agent-defense rubric).
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Tuple

SOURCE = "PICKLE REA corpus (F:/REA projects/PICKLE/산출물/최종, 2026-12-19)"
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
             "dist-info", ".mypy_cache", ".pytest_cache", "build", ".next", "target",
             "_attic"}                                   # dead archived code is not the target
TEXT_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".c", ".h", ".cpp", ".hpp",
             ".cc", ".java", ".kt", ".kts", ".go", ".rs", ".rb", ".php", ".swift", ".m", ".mm",
             ".json", ".yml", ".yaml", ".toml", ".xml", ".html", ".css", ".sql", ".ndjson",
             ".gradle", ".properties", ".md", ".txt", ".sh", ".bat", ".ps1", ".cmake", ".cfg",
             ".ini", ".proto", ".dart", ".svelte", ".vue"}
MAX_FILE_BYTES = 262144                                       # 256KB per file cap
DOC_EXTS = {".md", ".txt", ".rst", ".adoc"}                   # prose files corroborate, code files decide


def _sig(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


# ── 1. the 30-pattern catalog (PICKLE_패턴_카탈로그.md + the v110 extension deck) ────────────────────────
# signals: groups AND-ed (a group = one alternation regex). A pattern is "present" when every
# group matched somewhere in the tree, "partial" when some matched, "absent" when none.
PATTERNS: List[Dict[str, Any]] = [
    {"id": "D1", "family": "D", "name": "사전-프로그램 분리 SDUI",
     "summary": "화면 구조(어휘 사전)와 데이터(프로그램 번들)를 분리해 OTA로 안전 교체",
     "prescription": "온보딩·실험·정책 화면 변경이 잦다면 atoms·actions·sources 3축 최소 어휘 사전으로 시작하고, 요청 헤더로 어휘 해시를 전달해 서버가 구버전 호환 번들을 선택하게 설계한다.",
     "signals": [(r'"atoms"|"actions"\s*:|vocabulary|dictionary\.json|components\.json', ),
                 (r'\.ndjson|"chunks"|manifest\.json', )]},
    {"id": "D2", "family": "D", "name": "청크 콘텐츠 주소화 + Generation 원자 교체",
     "summary": "모든 OTA 자산을 SHA-256 내용 주소화하고 매니페스트 마지막 rename으로 원자 교체",
     "prescription": "모든 OTA 데이터 자산에 NDJSON 줄=SHA-256 키 + have[] 델타 + 컴파일 선행 + 매니페스트 마지막 rename(tmp→rename) 파이프라인을 공통 인프라로 표준화한다.",
     "signals": [(r'sha256|sha-256|hashlib|"hash"', ),
                 (r'"chunks"|chunks\[|"manifest"|content.?address', )]},
    {"id": "D3", "family": "D", "name": "타입 수준 하드코딩 차단",
     "summary": "literal·template·local_name(+requires_type)·data_ref·write_path 5타입 분리로 위반을 컴파일 타임 차단",
     "prescription": "자체 DSL이나 스키마 설계 시 5개 타입을 1일 차부터 분리하고, OS 리소스 파일에는 매니페스트·크래시 안전망 외 제품 문구를 두지 않는다.",
     "signals": [(r'local_name|requires_type|write_path|allow.?list|whitelist', ),
                 (r'i18n|locale|translations|messages\.(json|po)|strings\.xml', )]},
    {"id": "D4", "family": "D", "name": "암호화 티어 번들 시드",
     "summary": "계정·시장별 민감 화면 구조를 암호 시드(HPKE/X25519+AAD)로 배포",
     "prescription": "시드 키는 사용자 보안 마스터 키와 분리하고, 평문 무결성 확인을 위해 seed_id == SHA-256(seed) + AAD 바인딩을 고정한다.",
     "signals": [(r'hpke|x25519|ecdh|sealed.?box', ),
                 (r'account\.seed|encrypted.?seed|"seed"|seed_key', )]},
    {"id": "D5", "family": "D", "name": "닫힌 브릿지 서명 스크립트 샌드박스",
     "summary": "서명된 스크립트를 폐쇄 브릿지 샌드박스에서 직렬 실행하고 로그 본문은 파기",
     "prescription": "원시 암호는 호스트 네이티브 + JSON/base64url 단일 브릿지 + serial() 직렬화 + 로그 본문 파기를 채택하되, 운영 방어로 메모리 제한과 인터럽트 핸들러를 반드시 추가한다.",
     "signals": [(r'quickjs|duktape|"sandbox"|js.?sandbox|interpreter|wasm', ),
                 (r'bridge|__secure|native_bridge', ),
                 (r'serial\(\)|run_serial|single.?queue|serialized', )]},
    {"id": "D6", "family": "D", "name": "자기문서화 계약서 번들",
     "summary": "번들 헤더에 계약 명세를 싣고 서명+투명성 로그로 적재 게이트 구성",
     "prescription": "기기에서 실행되는 모든 OTA 스크립트·정책 번들은 고정 공개키 도메인-태그 서명 + 투명성 로그 포함 증명 + 단조 버전 하한 3종 세트를 적재 게이트로 두고, 소스 헤더에 계약·릴리스 태그를 명시한다.",
     "signals": [(r'sigstore|rekor|transparency.?log|in.?toto', ),
                 (r'sig\.json|signature\.json|\.sig\b|"signature"', )]},
    {"id": "D7", "family": "D", "name": "다중 커서 3모드 동기화 엔진",
     "summary": "seq 단조 커서 + Delta/Page/Snapshot 3모드 + epoch/projection_version 원장 정합",
     "prescription": "실시간 이벤트 스트림 설계 시 seq 단조 커서 + 3모드 DTO + log_epoch/projection_version을 초기 프로토콜에 박아 넣고, 서버 요약 DTO가 로컬 캐시 스키마를 1:1 정의하도록 역방향 계약을 세운다.",
     "signals": [(r'log_epoch|projection_version|"epoch"', ),
                 (r'"delta"|"page"|"snapshot"|send_after_seq|"cursor"', )]},
    {"id": "D8", "family": "D", "name": "Outbox 오프라인 우선 + 단조 Seq 충돌 해소",
     "summary": "오프라인 발행 큐(outbox)에 seq 가드·상태 랭킹·정산을 세트로 묶음",
     "prescription": "오프라인 우선 앱의 병합 쿼리는 ①단조 seq 가드 ②상태 전이 CASE 랭킹 ③origin별 아웃박스 정산 ④마이그레이션 내 in-flight 실패 정산을 세트로 묶어 구현한다.",
     "signals": [(r'outbox|send_state|pending_queue|retry_queue', ),
                 (r'idempoten|monotonic|"seq"|conflict', )]},
    {"id": "D9", "family": "D", "name": "Push-as-Sync-Signal",
     "summary": "푸시는 페이로드가 아닌 동기화 트리거로만 사용해 민감 데이터 노출을 차단",
     "prescription": "민감 동기화가 핵심인 앱은 푸시를 신호 전용으로 두고 엄격 타임아웃을 걸며, 보안 이벤트도 동일 push 라우팅으로 분기해 즉시 검증을 당긴다.",
     "signals": [(r'fcm|firebase.?messag|push.?notification|apns', ),
                 (r'sync.?trigger|"data_message"|trigger_sync|silent.?push', )]},
    {"id": "D10", "family": "D", "name": "Shadow/Overlay 정산 패턴",
     "summary": "즉각 피드백은 오버레이(그림자 테이블)에 기록하고 확정 시 정산(DELETE)으로 수렴",
     "prescription": "즉각 피드백 상호작용은 정본 테이블 + *_overlay 그림자 테이블 + 확정 시 DELETE 정산 쌍으로 설계하고, 사용자 의사결정 카드는 응답 페이로드에 생성 메시지를 함께 반환하게 계약한다.",
     "signals": [(r'_overlay|"overlay"|shadow_table', ),
                 (r'reconcil|settle|clear_overlay|"settlement"', )]},
    {"id": "D11", "family": "D", "name": "하이브리드 네이티브-OTA 자원 분할",
     "summary": "핵심 폰트·렌더러는 클라 내장, 문구·대용량 미디어는 서버/온디맨드로 분할",
     "prescription": "타깃 언어 가변 폰트+호환 alias를 클라에 고정하고, 제품 문구·정책은 100% 서버화, 대용량 보조 미디어는 1개 기본 내장 + SHA-256 검증 온디맨드 캐시로 분할한다.",
     "signals": [(r'ota|on.?demand|"cache_dir"|downloadable', ),
                 (r'"fallback"|default_asset|bundled.?asset|"remote_asset"', )]},
    {"id": "D12", "family": "D", "name": "생명주기 보안 청소 가드",
     "summary": "멀티-키 용도별 alias 분리 + account_end 시점의 키 파기(erase) 훅 필수 편입",
     "prescription": "멀티-키 용도를 별도 KeyStore alias로 분리하고, control 프로브 + accountMismatch 가드가 붙은 account_end 정리 훅을 세션 종료 상태 머신에 필수 편입한다.",
     "signals": [(r'erase[_a-z]*key|wipe|secure_delete|destroy[_a-z]*key', ),
                 (r'keystore|keychain|secure.?storage|"alias"', ),
                 (r'account_end|account_mismatch|on_logout|session_end', )]},
    {"id": "A1", "family": "A", "name": "제로-트러스트 AI 커스터디",
     "summary": "에이전트 대리 행사 자격증명을 인클레이스 어테스테이션+봉인으로 보호(읽을 수 없는 금고)",
     "prescription": "비-OAuth 자격증명 대행으로 확장할 때 기기 마스터키 + PCR 검증 인클레이브 + Object Lock 해시 체인 3기둥을 도입한다.",
     "signals": [(r'nitro|enclave|attestation_doc|secure.?enclave', ),
                 (r'pcr0|cose_sign1|"pcr"|attestation', )]},
    {"id": "A2", "family": "A", "name": "시간 제한 위임 Grant & 세션키 Transfer",
     "summary": "에이전트 위임에 최대 수명 상한+반감기 갱신+선기록 원장+PAKE 이전 표준화",
     "prescription": "위임 세션은 반드시 최대 수명 상한(예: 30일)과 반감기 갱신(min(24h, 수명/2)), 선기록 원장, 인증 게이트가 붙은 PAKE 기기 이전 흐름을 표준 프로토콜로 채택한다.",
     "signals": [(r'grant_days|delegat|max_ttl|session_ttl', ),
                 (r'revok|expires_at|"expiry"|rotation', )]},
    {"id": "A3", "family": "A", "name": "서버 주도 UI-에이전트 융합",
     "summary": "텍스트+타입드 요청 카드+선언형 블록 페이지+버튼 내장 확인의 4층 에이전트 UI",
     "prescription": "에이전트 채팅 UI는 처음부터 4층으로 설계하고, 장기 RPC는 푸시 cue와 짧은 백오프 폴링의 경주(race)로 완료를 확정한다.",
     "signals": [(r'agent_page|control_path|agent_request', ),
                 (r'confirm_|approval|approve_action|"confirm"', )]},
    {"id": "A4", "family": "A", "name": "원격 브라우저 라이브 스트리밍",
     "summary": "웹 자동화 에이전트에 stream_ready·trackpad 등 5대 제어 슬롯 표준 노출",
     "prescription": "단순 영상 플레이어가 아니라 stream_ready·answer_retrying·trackpad_mode·paste_signal·done_signal 5대 제어 슬롯을 표준 인터페이스로 노출한다.",
     "signals": [(r'browser_live_view|remote_browser|browser_stream', ),
                 (r'trackpad|stream_ready|screencast', )]},
    {"id": "A5", "family": "A", "name": "UI-Origin 컨텍스트 태깅",
     "summary": "전송 본문과 로컬 원장에 입력 맥락(origin/kind/option)을 1급 필드로 분리",
     "prescription": "채팅 프로토콜 설계 시 input_context(origin, kind, id, optionId, itemPath, quote) 필드를 1급으로 분리해 프롬프트 오염 없이 UI-에이전트 맥락을 전달한다.",
     "signals": [(r'send_context|input_context|chat_context', ),
                 (r'"origin"|origin_kind|context_origin', )]},
    {"id": "A6", "family": "A", "name": "과금/티켓 일급 시민 프로토콜",
     "summary": "대화 스트림 내 notice 전용 열 + 비용 예고 + 서버 주도 SKU 카탈로그 결합",
     "prescription": "과금 시스템은 notice 전용 직렬화 열 + 예상 비용 예고(estimate_pct) + 서버 주도 SKU 카탈로그+자동 소비 우선순위 3종을 결합해 투명성과 기민성을 동시에 확보한다.",
     "signals": [(r'ticket_notice|billing_notice|estimate_pct', ),
                 (r'"sku"|auto_use_order|"billing"|"purchase"', )]},
    {"id": "A7", "family": "A", "name": "어휘화된 캐릭터 모션 엔진",
     "summary": "유한 motion_kinds 어휘 + 평탄 float 스트라이드 트랙(N-float/frame lerp)",
     "prescription": "재질×형태 최소 시트 + 셰이더 절차적 얼굴/재조명 + 크기 검증식이 곧 명세인 평탄 float JSON 트랙 구조를 채택하고, UI 모션은 유한 어휘로 제한한다.",
     "signals": [(r'motion_kind|matcap|motion_clip', ),
                 (r'lerp|interpolat|"frames"|keyframe', )]},
    {"id": "A8", "family": "A", "name": "OS 레벨 상시 음성 비서 진입",
     "summary": "시스템 음성 비서 진입 + 통화 포그라운드 서비스 + E2EE 통화 3계층",
     "prescription": "음성 중심 앱은 VoiceInteractionService + STT 프록시, 통화 FGS + Telecom, ECDH 봉인 방 키 기반 WebRTC E2EE 3계층을 네이티브 셸 표준으로 구축한다.",
     "signals": [(r'voice_interaction|assistant_service|wake_word|hotword', ),
                 (r'foreground_service|telecom|speech|stt', )]},
    {"id": "A9", "family": "A", "name": "실시간 태스크 진행 라이브 표면",
     "summary": "display_id 기반 진행 알림 + SSE 다중 컬렉션 배치 DTO + 콜드 스타트 상태 머신",
     "prescription": "비동기 에이전트 작업 UI에는 display_id 기반 업데이트/종료 알림 + 닫음 만료 기억 리시버 + SSE 배치 DTO + 콜드 스타트 명시 상태 머신을 패키지로 도입한다.",
     "signals": [(r'task_progress|live_display|progress_live', ),
                 (r'\bsse\b|server.?sent|event_stream|"batch"', )]},
    {"id": "A10", "family": "A", "name": "OTA 다국어 안전 필터",
     "summary": "클라 3단 정규화(leet·confusables·자판 환원) + OTA 금지어 청크 + 서버 최종 검증",
     "prescription": "사용자 생성 이름·입력 필드가 있는 글로벌 서비스는 2중 안전 필터를 기본 구성으로 채택하고 allow 예외 오탐(scunthorpe)을 회귀 테스트로 고정한다.",
     "signals": [(r'blocked_words|word.?filter|profanity', ),
                 (r'normalize|leet|confusable', )]},
    {"id": "A11", "family": "A", "name": "상태 헤드 기반 반응형 표현식 엔진",
     "summary": "함수 0 + null-안전 단락 평가 + 사전 화이트리스트 헤드 경로 표현식 언어",
     "prescription": "선언적 UI 표현식 엔진은 함수 0 + null-안전 단락 평가 + 사전 화이트리스트 헤드 경로 + 전방 호환 + 서버 사전 포맷 문자열 5원칙으로 설계한다.",
     "signals": [(r'false_when_absent|"heads"|expression_engine|null_safe', ),
                 (r'safe_eval|restricted.?eval|allow.?list|whitelist', )]},
    {"id": "A12", "family": "A", "name": "점진적 페이로드 진화",
     "summary": "동기화 키는 관계형 컬럼 + 복합 페이로드는 JSON 열 + 확장점 1개(JsonValue)",
     "prescription": "로컬 저장소는 동기화 키 관계형 컬럼 + 복합 페이로드 직렬화 JSON 열 + 명명된 카탈로그 + 확장점 1개 하이브리드 모델로 설계한다.",
     "signals": [(r'json_column|json_value|payload_json|"payload"', ),
                 (r'schema_version|migrat|serializ', )]},
    # ── v110 신설 6패턴 (디자인_AI_패턴_해설 v2: 24 -> 30, 2026-12-19 재관측) ──
    {"id": "D13", "family": "D", "name": "듀얼 빌드 트랙 (byBuild)",
     "summary": "프로시저 전 항목을 byBuild(신규, 호환) 2-튜플로 — 호환 코드의 만료를 코드 상수로 품는다",
     "prescription": "모든 프로시저 항목을 byBuild(신규, 호환) 2-튜플로 선언하고, 호환 트랙의 만료를 코드 상수(MIGRATE_UNTIL)로 풉니다 — 제거 계획 자체가 코드로 존재해 기술 부채가 자동 소멸한다.",
     "signals": [(r'by_build|bybuild|dual.?track|compat_[a-z]|user_procedure|screen_procedure', ),
                 (r'migrate_until|compat_until|deprecat\w*.{0,20}until|removal_date|retire\w*.{0,20}(date|constant)', )]},
    {"id": "D14", "family": "D", "name": "기능 박탈형 HTML 샌드박스",
     "summary": "서버 제공 HTML에서 P2P·GPU·진동 채널을 정의 자체를 삭제+동결하고 CSP nonce를 자동 스탬핑",
     "prescription": "허용 목록이 아니라 박탈이 기본값 — WebRTC·WebGPU 채널을 delete 후 동결하고 getContext를 null로, CSP nonce를 렌더러 훅으로 자동 스탬핑한다. (우리 콘솔의 렌더 게이트가 이 패턴의 정적 채택.)",
     "signals": [(r'iframe.{0,30}sandbox|sandbox="allow|capability.?strip|rtcpeerconnection|webrtc.{0,20}(delete|remove|strip)', ),
                 (r'csp.{0,20}nonce|nonce.{0,20}csp|getcontext.{0,20}null|navigator\.gpu|referrerpolicy', )]},
    {"id": "D15", "family": "D", "name": "서명된 환경 부트스트랩",
     "summary": "가장 먼저 신뢰되는 부트스트랩 문서에 서명 2건·CA 핀·TTL·serial을 문서 단위로 내장",
     "prescription": "부트스트랩 문서에 서명·CA 핀·TTL·serial을 내장하고, 서명 불일치·만료·미등재 호스트는 문서 전체를 기각한다 — 무서명 구성 문서는 첫 패킷부터 공격 표면이다.",
     "signals": [(r'signed.?environment|environment.{0,20}document|bootstrap.{0,20}(doc|sign)|pinned_ca|pinned.?spki', ),
                 (r'ttl_s|"serial"|api_origin|host_suffix', )]},
    {"id": "A13", "family": "A", "name": "에너지 가시성 어휘",
     "summary": "과금 상태를 서버 공급 pct·estimate_pct 2값 + 어휘 계약(4변형 게이지)으로 상시 표시",
     "prescription": "과금 가시성은 사용 전 예상치가 핵심 — 서버가 현재값과 예상값 2개를 공급하고 클라는 하나의 어휘 계약으로 화면별 변형을 표시만 한다. 수치 계산의 클라 새어나감을 금지한다.",
     "signals": [(r'energy_gauge|energy_pct|"estimate_pct"|usage_energy|cost_estimate', ),
                 (r'"gauge"|billing.?gauge|budget.?tier|"budget"', )]},
    {"id": "A14", "family": "A", "name": "도구 사용 노출 계약",
     "summary": "에이전트의 도구 사용 여부가 채팅 상태 헤드로 1급 공급 (activity_tool_used)",
     "prescription": "도구 사용이 보이지 않으면 신뢰·디버깅·과금 설명이 모두 어둠 속에서 일어난다 — tool_used를 채팅 응답의 1급 필드로 노출한다. (우리 챗 응답의 tools 필드가 이 계약.)",
     "signals": [(r'tools_used|tool_used|activity_tool|"tools":|tool.?exposure', ),
                 (r'activity_kind|activity_label|"activity"|tool.?trace|tool.?log', )]},
    {"id": "A15", "family": "A", "name": "보호 화면 최소 어휘 (감소된 언어)",
     "summary": "금고·키 화면은 removed_props로 승인 장치를 제거한 감소된 언어로만 컴파일",
     "prescription": "보호 화면은 감소된 언어로만 컴파일한다 — removed_props로 승인 장치(confirm_*·마크다운·금지어 입력)를 설치 전 제거하고 secure_run 보안 관문만 남긴다.",
     "signals": [(r'removed_props|removed_style|reduced.?vocab\w*|protected.?screen|protected_screen', ),
                 (r'confirm_destructive|"secure_run"|secure_run\b|deny.{0,20}removed', )]},
]

# ── 2. the 9-layer security harness rubric (PICKLE_보안_하네스_아키텍처.md) ─────
# status rule from the source doc: 구현 = >=2 probe families matched, 부분 = 1, 미관찰 = 0.
HARNESS: List[Dict[str, Any]] = [
    {"id": "H0", "name": "신원·인증", "scope": "OAuth/앱 증명/요청 서명/토큰 회전",
     "probes": [(r'oauth|oidc|jwt|session_token|"login"', ),
                (r'attestation|play.?integrity|devicecheck|app.?attest', ),
                (r'request.?sign|hmac|signature.?header|"nonce"', )]},
    {"id": "H1", "name": "권한·액션 정책", "scope": "어휘 화이트리스트·capability·타입 가드",
     "probes": [(r'capability|policy_gate|"policy"|schema_validat', ),
                (r'\brbac\b|access_control|"acl"|role.?based', ),
                (r'vocabulary|"actions"\s*:|allow.?list|whitelist', )]},
    {"id": "H2", "name": "전송·네트워크", "scope": "TLS 강제·핀닝·SSE/WS 전송 경로",
     "probes": [(r'https|tls|\bssl\b', ),
                (r'cert.?pin|spki|pinning|network_security_config', ),
                (r'\bsse\b|websocket|server.?sent', )]},
    {"id": "H3", "name": "암호·커스터디", "scope": "PAKE·HPKE·AEAD·KDF·인클레이브 커스터디",
     "probes": [(r'hpke|aead|\bgcm\b|chacha|x25519|ecdh|\bpake\b', ),
                (r'enclave|attestation|\btpm\b|secure.?element', ),
                (r'\bhkdf\b|argon2|pbkdf|derive.?key|key.?derivation', )]},
    {"id": "H4", "name": "로컬 저장·키 관리", "scope": "키 저장소 분리·DB 저장·저장 시 암호화",
     "probes": [(r'keystore|keychain|secure.?storage|credential.?store', ),
                (r'sqlite|sqlcipher|room\.db|"database"', ),
                (r'encrypt|cipher|\baes\b|chacha', )]},
    {"id": "H5", "name": "코드 실행 격리", "scope": "샌드박스·자원 한도·브릿지 폐쇄·직렬 실행",
     "probes": [(r'sandbox|quickjs|duktape|interpreter|wasm|js.?engine', ),
                (r'memory.?limit|stack.?limit|interrupt.?handler|watchdog|"timeout"', ),
                (r'bridge|__secure|serial\(\)', )]},
    {"id": "H6", "name": "무결성·공급망", "scope": "서명·투명성 로그·해시 검증·락파일",
     "probes": [(r'sigstore|rekor|in.?toto|attestation|"signature"', ),
                (r'sha256|sha-256|checksum|integrity|hashlib', ),
                (r'package.?lock|gradle\.lockfile|requirements\.txt|cargo\.lock|\.lock\b', )]},
    {"id": "H7", "name": "관측·안전장치", "scope": "감사 로그·안전 필터·유출 방지·레이트 한도",
     "probes": [(r'audit.?log|telemetry|analytics|observab', ),
                (r'blocked_words|word.?filter|profanity|rate.?limit', ),
                (r'screenshot.?detect|capture.?detect|screen.?protect|redact', )]},
    {"id": "H8", "name": "HITL·사용자 통제", "scope": "승인 경계·위임 상한·과금 알림 통제",
     "probes": [(r'confirm_|approval|\bconsent\b|human.?approval|hitl', ),
                (r'grant_days|delegat|max_ttl|\brevoke\b', ),
                (r'billing|ticket_notice|"notice"|estimate_pct', )]},
]

# ── 3. HV-01~HV-15 checklist + GAP-01~GAP-07 (PICKLE_보안_하네스 §4-5) ──────────
# automated rows carry a probe key evaluated during the audit; the rest are honest
# not_automated entries (the source corpus itself ran them only statically or dynamically).
HV_PROBES: Dict[str, Tuple[str, str]] = {
    # HV id -> (probe signal, pass wording)
    "HV-11": (r'bridge|__secure|serial\(\)', "닫힌 브릿지·직렬 실행 시그니처 관찰"),
    "HV-12": (r'sigstore|rekor|sig\.json|signature\.json', "서명·투명성 로그 시그니처 관찰"),
    "HV-13": (r'sha256|sha-256|"chunks"|manifest\.json', "청크 해시 매니페스트 시그니처 관찰"),
    "HV-15": (r'grant_days|max_ttl|session_ttl|deviceownerauth', "위임 TTL 상한 시그니처 관찰"),
}
HVS: List[Dict[str, Any]] = [
    {"id": "HV-01", "layer": "H0", "title": "앱 키스토어 건강 프로브", "automated": False},
    {"id": "HV-02", "layer": "H0", "title": "API 요청 서명·재전송 차단", "automated": False},
    {"id": "HV-03", "layer": "H0", "title": "미배포 빌드 DEV 강제 격리", "automated": False},
    {"id": "HV-04", "layer": "H1", "title": "UI 어휘 컴파일·타입 가드", "automated": False},
    {"id": "HV-05", "layer": "H1", "title": "표현식 엔진 안전 평가", "automated": False},
    {"id": "HV-06", "layer": "H2", "title": "HTTPS 강제 및 E2EE", "automated": False},
    {"id": "HV-07", "layer": "H2", "title": "딥링크 스킴·호스트 검증", "automated": False},
    {"id": "HV-08", "layer": "H3", "title": "마스터 키 유도·원장 AEAD", "automated": False},
    {"id": "HV-09", "layer": "H3", "title": "인클레이스 PCR 검증 거부", "automated": False},
    {"id": "HV-10", "layer": "H4", "title": "키 랩핑·계정 불일치 보호", "automated": False},
    {"id": "HV-11", "layer": "H5", "title": "샌드박스 닫힌 브릿지·직렬 실행", "automated": True},
    {"id": "HV-12", "layer": "H6", "title": "서명·투명성 로그 검증", "automated": True},
    {"id": "HV-13", "layer": "H6", "title": "청크 SHA-256 및 원자 교체", "automated": True},
    {"id": "HV-14", "layer": "H7", "title": "금지어 우회 탐지·로그 해시 체인", "automated": False},
    {"id": "HV-15", "layer": "H8", "title": "위임 TTL 상한·생체인증·과금 알림", "automated": True},
]
GAP_PROBES: List[Dict[str, Any]] = [
    {"id": "GAP-02", "severity": "높음", "layer": "H4",
     "title": "로컬 DB 저장 시 암호화 미확인",
     "require": r'sqlite|room\.db|"database"', "forbid": r'sqlcipher|encrypt|cipher|\baes\b',
     "note": "로컬 DB 시그니처는 있으나 저장 시 암호화(SQLCipher/AEAD) 시그니처가 관찰되지 않음 [I] "
             "(원천 상태: Pickle v110에서 libsqliteJni → libsqlcipher 교체로 원천 측에서는 해소됨)"},
    {"id": "GAP-04", "severity": "중간", "layer": "H2·H6",
     "title": "TLS 인증서 핀닝 미확인",
     "require": r'https|tls|\bssl\b', "forbid": r'cert.?pin|spki|pinning|network_security_config',
     "note": "TLS 사용 시그니처는 있으나 인증서 핀닝 시그니처가 관찰되지 않음 [I]"},
    {"id": "GAP-05", "severity": "중간", "layer": "H5",
     "title": "샌드박스 자원 한도·선점 불가",
     "require": r'sandbox|quickjs|duktape|interpreter|wasm|js.?engine',
     "forbid": r'memory.?limit|stack.?limit|interrupt.?handler|watchdog',
     "note": "스크립트 샌드박스 시그니처는 있으나 메모리/스택 한도·인터럽트 핸들러 시그니처가 관찰되지 않음 [I]"},
    {"id": "GAP-06", "severity": "중간", "layer": "H1",
     "title": "capability 선언과 런타임 강제 분리",
     "require": r'\bcapability\b', "forbid": r'policy_gate|enforce|"deny"|access_control',
     "note": "capability 시그니처는 있으나 실행 단계 정책 게이트 시그니처가 관찰되지 않음 [I]"},
]
GAPS_STATIC: List[Dict[str, Any]] = [
    {"id": "GAP-01", "severity": "높음", "layer": "공통", "title": "동적 계측·실서버 검증 미수행"},
    {"id": "GAP-03", "severity": "중간", "layer": "H4·H2", "title": "오프라인 발행 큐 무결성 보호 한계"},
    {"id": "GAP-07", "severity": "낮음~중간", "layer": "H6·H7·H8", "title": "계정 티어 UI 미복호화·비공개 명세"},
]

# ── 4. the 5 agent-defense points (PICKLE_SDD_AI_Native_설계.md §5.2, Threat → Guard →
# Fail-Closed Recovery). Status rule identical to the harness: 구현 >=2 probes, 부분 1, 미관찰 0.
AGENT_DEFENSES: List[Dict[str, Any]] = [
    {"id": "AD1", "name": "어휘·타입 컴파일 게이트",
     "threat": "환각된 UI·임의 상태 변조",
     "recovery": "디스크 0바이트 기록, 기존 유효 세대 유지",
     "probes": [(r'vocabulary|schema_validat|"compile"|compile_error|validate.?bundle', ),
                (r'write_path|"confin"|allowlist|whitelist', )]},
    {"id": "AD2", "name": "무예외 평가기 + 슬롯 게이트",
     "threat": "런타임 크래시·플랫폼 불일치",
     "recovery": "개별 노드 국소 격리, 미구현 액션 unprovided",
     "probes": [(r'safe_eval|ast\.literal_eval|jsonnull|no.?exception|unprovided', ),
                (r'capability|slot.?gate|provided_slots|policy_gate', )]},
    {"id": "AD3", "name": "이중 서명·투명성 로그·제로트러스트 금고",
     "threat": "공급망 침해·자격증명 유출",
     "recovery": "검증 실패 즉시 거부 및 런타임 종료",
     "probes": [(r'ed25519|ecdsa|p-256|"signature"', ),
                (r'rekor|transparency.?log|in.?toto', ),
                (r'enclave|attestation|\bpcr0?\b', )]},
    {"id": "AD4", "name": "HITL 어휘 내장 승인 + 낙관적 동시성",
     "threat": "고위험 에이전트 오작동·동시 수정 덮어쓰기",
     "recovery": "거부·충돌 시 부작용 미실행, 카드 상태 확정",
     "probes": [(r'confirm_|approval|human.?approval|hitl', ),
                (r'expected_revision|optimistic|digest.?mismatch|approval.?token', ),
                (r'live_view|trackpad|abort|control.?recovery|stop.?button', )]},
    {"id": "AD5", "name": "단조 원장 정합 + 다층 정규화 필터",
     "threat": "상태 역행·재생 공격·우회 텍스트",
     "recovery": "오버레이 즉시 삭제, 원장과 영구 괴리 차단",
     "probes": [(r'on.?conflict|monotonic|seq.?regression|append.?only|log_epoch', ),
                (r'"rank"|rank_|superseded|downgrade|dismissed', ),
                (r'blocked_words|leet|confusable|normalize', )]},
]


# ── the bounded walk + signature matcher ──────────────────────────────────────
def _iter_files(root: str, max_files: int):
    """Yield (rel_path, text) for bounded text files under root."""
    walked = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            if walked >= max_files:
                return
            full = os.path.join(dp, fn)
            if os.path.splitext(fn)[1].lower() not in TEXT_EXTS:
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:         # OSError: removed since the listing, or a dead link
                    continue
                with open(full, encoding="utf-8", errors="strict") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError):
                continue                                   # unreadable/binary: skipped, listed nowhere
            walked += 1
            yield os.path.relpath(full, root).replace("\\", "/"), text


def _match_all(root: str, sigs: List[Tuple[str, ...]], max_files: int = 2000,
               preloaded: Optional[List[Tuple[str, str]]] = None
               ) -> Tuple[List[Dict[str, Any]], int]:
    """Match every signal group across the tree. CODE files decide first; a prose file
    (.md/.txt/.rst/.adoc) supplies evidence only for groups no code file matched, and the
    row's ``kind`` says which ("code" | "doc") - a doc-only hit never masquerades as code.
    The audit's own catalog module (pickle_audit.py) is EXCLUDED - its data holds every
    pattern's signal strings and would otherwise self-detect (AC-1339).
    Returns (per-group first evidence, files_read)."""
    groups = [(gi, [_sig(alt) for alt in alts]) for gi, alts in enumerate(sigs)]
    best_code: List[Optional[Tuple[str, int]]] = [None] * len(sigs)
    best_doc: List[Optional[Tuple[str, int]]] = [None] * len(sigs)
    read = 0
    stream = preloaded if preloaded is not None else _iter_files(root, max_files)
    for rel, text in stream:
        if rel.replace("\\", "/").endswith("pickle_audit.py"):
            continue                                            # self-detection artifact: skip
        read += 1
        is_doc = os.path.splitext(rel)[1].lower() in DOC_EXTS
        lines: Optional[List[str]] = None
        for gi, alt_pats in groups:
            if is_doc:
                if best_doc[gi] is not None or best_code[gi] is not None:
                    continue
            elif best_code[gi] is not None:
                continue
            for pat in alt_pats:
                if lines is None:
                    lines = text.splitlines()
                for n, line in enumerate(lines):
                    if pat.search(line):
                        (best_doc if is_doc else best_code)[gi] = (rel, n + 1)
                        break
                if (best_doc if is_doc else best_code)[gi] is not None:
                    break
    out = []
    for i in range(len(sigs)):
        hit, kind = (best_code[i], "code") if best_code[i] else (best_doc[i], "doc")
        out.append({"group": i, "matched": hit is not None, "kind": kind if hit else None,
                    "file": hit[0] if hit else None, "line": hit[1] if hit else None})
    return out, read


def _group_status(groups: List[Dict[str, Any]]) -> str:
    hit = sum(1 for g in groups if g["matched"])
    if hit == len(groups):
        return "present"
    if hit:
        return "partial"
    return "absent"


def detect_patterns(root: str, *, max_files: int = 2000,
                    preloaded: Optional[List[Tuple[str, str]]] = None) -> Dict[str, Any]:
    """Run the 30-pattern catalog detectors over a target tree (AC-1329)."""
    details = []
    for p in PATTERNS:
        groups, _ = _match_all(root, p["signals"], max_files=max_files, preloaded=preloaded)
        doc_only = sum(1 for g in groups if g["matched"] and g["kind"] == "doc")
        details.append({"id": p["id"], "family": p["family"], "name": p["name"],
                        "status": _group_status(groups), "evidence": groups,
                        "doc_only": doc_only,
                        "note": "시그니처가 문서에만 관찰됨 - 코드 구현 근거 아님"
                                if doc_only == sum(1 for g in groups if g["matched"]) and doc_only else "",
                        "summary": p["summary"], "prescription": p["prescription"]})
    counts = {s: [d["id"] for d in details if d["status"] == s]
              for s in ("present", "partial", "absent")}
    return {"count": len(details), "summary": counts, "details": details, "source": SOURCE}


def audit_harness(root: str, *, max_files: int = 2000,
                  preloaded: Optional[List[Tuple[str, str]]] = None) -> Dict[str, Any]:
    """Run the H0~H8 harness rubric, the HV checklist probes and the automated GAP probes
    over a target tree (AC-1330)."""
    # one pass over the tree, all layer probes at once
    all_sigs: List[Tuple[str, ...]] = []
    for layer in HARNESS:
        all_sigs.extend(layer["probes"])
    for hv_id, (sig, _w) in HV_PROBES.items():
        all_sigs.append((sig, ))
    for gap in GAP_PROBES:
        all_sigs.append((gap["require"], ))
        all_sigs.append((gap["forbid"], ))
    results, files_read = _match_all(root, all_sigs, max_files=max_files, preloaded=preloaded)
    cursor = 0

    layers = []
    for layer in HARNESS:
        probes = results[cursor:cursor + len(layer["probes"])]
        cursor += len(layer["probes"])
        hit = sum(1 for g in probes if g["matched"])
        status = "구현" if hit >= 2 else ("부분" if hit == 1 else "미관찰")
        layers.append({"id": layer["id"], "name": layer["name"], "scope": layer["scope"],
                       "status": status, "probes": probes,
                       "grade": "O" if hit else "미관찰",
                       "note": "시그니처 관찰 [O] - 존재 증명이지 정확성 검증이 아님" if hit else ""})

    hv_probe_results: Dict[str, Dict[str, Any]] = {}
    for hv_id in HV_PROBES:                                   # consume in HV_PROBES order
        hv_probe_results[hv_id] = results[cursor]
        cursor += 1
    hvs = []
    for hv in HVS:
        if hv["automated"]:
            g = hv_probe_results[hv["id"]]
            hvs.append({"id": hv["id"], "layer": hv["layer"], "title": hv["title"],
                        "status": "signal_found" if g["matched"] else "signal_absent",
                        "evidence": g["file"]})
        else:
            hvs.append({"id": hv["id"], "layer": hv["layer"], "title": hv["title"],
                        "status": "not_automated", "evidence": None})

    gaps = []
    for gap in GAP_PROBES:
        req, forb = results[cursor], results[cursor + 1]
        cursor += 2
        status = ("potential_gap" if req["matched"] and not forb["matched"]
                  else "no_finding" if req["matched"] else "not_applicable")
        gaps.append({"id": gap["id"], "severity": gap["severity"], "layer": gap["layer"],
                     "title": gap["title"], "status": status, "note": gap["note"],
                     "evidence": req["file"]})
    gaps.extend([{**g, "status": "not_automated", "note": "정적 시그니처로 자동 판정 불가", "evidence": None}
                 for g in GAPS_STATIC])

    summary = {"구현": sum(1 for l in layers if l["status"] == "구현"),
               "부분": sum(1 for l in layers if l["status"] == "부분"),
               "미관찰": sum(1 for l in layers if l["status"] == "미관찰")}
    return {"layers": layers, "summary": summary, "hvs": hvs, "gaps": gaps,
            "files_read": files_read, "source": SOURCE}


def audit_agent_defenses(root: str, *, max_files: int = 2000,
                         preloaded: Optional[List[Tuple[str, str]]] = None) -> Dict[str, Any]:
    """Audit a target's agent surface against the 5-defense model (AD1~AD5, AC-1332)."""
    all_sigs: List[Tuple[str, ...]] = []
    for d in AGENT_DEFENSES:
        all_sigs.extend(d["probes"])
    results, files_read = _match_all(root, all_sigs, max_files=max_files, preloaded=preloaded)
    details = []
    cursor = 0
    for d in AGENT_DEFENSES:
        probes = results[cursor:cursor + len(d["probes"])]
        cursor += len(d["probes"])
        hit = sum(1 for g in probes if g["matched"])
        doc_only = sum(1 for g in probes if g["matched"] and g["kind"] == "doc")
        details.append({"id": d["id"], "name": d["name"], "threat": d["threat"],
                        "recovery": d["recovery"],
                        "status": "구현" if hit >= 2 else ("부분" if hit == 1 else "미관찰"),
                        "probes": probes,
                        "doc_only_probes": doc_only,
                        "note": "시그니처가 문서에만 관찰됨 - 코드 구현 근거 아님" if hit == doc_only and hit else "",
                        "grade": "O" if hit else "미관찰"})
    return {"defenses": details,
            "summary": {"구현": sum(1 for d in details if d["status"] == "구현"),
                        "부분": sum(1 for d in details if d["status"] == "부분"),
                        "미관찰": sum(1 for d in details if d["status"] == "미관찰")},
            "files_read": files_read, "source": SOURCE}


# ── 5. the remaining corpus vocabularies (round 4, AC-1337/1338) ──────────────
# (a) the 5 interface boundaries (PICKLE_인터페이스_명세서 §1.2/§2), (b) the 7 platform layers
# (PICKLE_플랫폼_L0L6_지도 §1), (c) the 7 lifecycle stages with traffic lights + gap-cause tags
# (PICKLE_강의반영_생애주기_감사 §1-3/1-4), (d) the SD-01~06 security-decision checklist mapped
# onto harness layers (PICKLE_보안_하네스 §3.2).
BOUNDARIES: List[Dict[str, Any]] = [
    {"id": "IF-A", "name": "사용자 표면 (사용자↔앱)",
     "probes": [(r'compose|widget|activity|fragment|"view"|render', ),
                (r'\.html|\.css|template|voice|"deeplink"|intent', )]},
    {"id": "IF-B", "name": "스크립트 샌드박스 (앱↔보안 런타임)",
     "probes": [(r'quickjs|wasm|sandbox|interpreter|duktape', ),
                (r'bridge|__secure|serial\(|js_bridge', )]},
    {"id": "IF-C", "name": "백엔드 API·스트림 (앱↔서버)",
     "probes": [(r'\bapi\b|rest|endpoint|"/api', ),
                (r'\bsse\b|websocket|server.?sent|http', )]},
    {"id": "IF-D", "name": "커스터디·인클레이브 (앱↔금고)",
     "probes": [(r'enclave|attestation|\bpcr0?\b|cose_sign', ),
                (r'hpke|sealed.?grant|custody|"grant"', )]},
    {"id": "IF-E", "name": "OS·외부 SDK",
     "probes": [(r'keystore|keychain|telecom|billing|\bfcm\b', ),
                (r'\.so\b|jni|native.?lib|sdk', )]},
]
PLATFORM_LAYERS: List[Dict[str, Any]] = [          # ordered: first match classifies the file
    {"id": "L1", "name": "네이티브 런타임 (.so·C/C++)", "path": r'\.(c|cc|cpp|h|hpp|so)$'},
    {"id": "L6", "name": "사용자 표면 (UI)",
     "path": r'(web/|ui/|templates?/|static/)|\.(html|css|vue|svelte|tsx)$'},
    {"id": "L4", "name": "실행 엔진 (인터프리터·샌드박스·표현식)",
     "path": r'(sandbox|interpreter|engine|expr|evaluat|quickjs|a2ui)'},
    {"id": "L3", "name": "로컬 영속·네트워크",
     "path": r'(sqlite|_db|database|cache|http|sse|client|fetch|ledger|osv)'},
    {"id": "L0", "name": "OS·하드웨어·KeyStore",
     "path": r'(keystore|keychain|hardware|permission|attestation)'},
    {"id": "L2", "name": "외부 SDK (서드파티)",
     "path": r'(vendor|third[_a-z]*party|site[-_]packages|node_modules)/'},
    {"id": "L5", "name": "도메인 기능", "path": r'.'},   # the MECE default for any other code file
]
LIFECYCLE_STAGES: List[Dict[str, Any]] = [
    {"id": "S1", "name": "요구", "what": "수용 기준·제약·도메인 정책",
     "probes": [(r'requirement|acceptance.?criteria|\bAC[-_]\d|spec\b|EARS', ),
                (r'제약|수용기준|"shall"|\bmust\b', )]},
    {"id": "S2", "name": "설계", "what": "아키텍처·계약·신뢰 경계",
     "probes": [(r'architecture|adr[-_ ]?\d|design.?doc|"boundary"|trust.?boundary', ),
                (r'profile|schema.?design|"contract"', )]},
    {"id": "S3", "name": "데이터", "what": "스키마·원장·에셋·메타데이터",
     "probes": [(r'CREATE TABLE|schema\.sql|migrat|"schema_version"', ),
                (r'asset|manifest|"seed"|chunk', )]},
    {"id": "S4", "name": "구현", "what": "코드·런타임·프로토콜 실현",
     "probes": [(r'def\s+\w+\(|function\s+\w+\(|class\s+\w+', ),
                (r'\.py$|\.js$|\.c$|\.java$|\.kt$', )]},
    {"id": "S5", "name": "평가", "what": "자동 검증·품질 지표·회귀 게이트",
     "probes": [(r'pytest|unittest|def test_|it\(|describe\(', ), (r'gate|bench|coverage|assert', )]},
    {"id": "S6", "name": "배포", "what": "패키징·무결성·릴리스·환경 격리",
     "probes": [(r'Dockerfile|docker.?compose|\.github/workflows|\bCI\b|release', ),
                (r'sigstore|rekor|"tag v"|rollout', )]},
    {"id": "S7", "name": "운영", "what": "관측·장애복구·자가치유·거버넌스",
     "probes": [(r'runbook|monitor|telemetry|observab|healthz|rollback', ),
                (r'alert|backup|drift|"canary"', )]},
]
GAP_CAUSE_TAGS = [
    {"tag": "[S]", "meaning": "서버 측 실체 미관찰 - 정적 트리 감사로 판정 불가"},
    {"tag": "[C]", "meaning": "클라이언트(대상 트리) 실제 부재 - 최우선 보강 대상"},
    {"tag": "[S/C]", "meaning": "서버·클라 복합 부재 - 와이어 계약+게이트 병행 보강"},
    {"tag": "[N]", "meaning": "구조적 비대응 - 의도적 제외, 억지 구현 금지"},
]
SECURITY_DECISIONS: List[Dict[str, Any]] = [
    {"id": "SD-01", "title": "앱 정품 증명 + 전 API 요청 서명", "layers": ["H0", "H2", "H4"],
     "invariant": "재전송 감지 시 재시도 금지; 키 프로브 실패 시 키 자동 폐기"},
    {"id": "SD-02", "title": "서명된 보안 프로그램 3중 신뢰 고리", "layers": ["H5", "H6"],
     "invariant": "서명·투명성·버전 중 하나라도 실패 시 런타임 미적재"},
    {"id": "SD-03", "title": "인클레이브 PCR 검증 후 HPKE 봉인 위임", "layers": ["H3", "H5", "H8"],
     "invariant": "승인 목록 노드에만 키 전달; 전송 전 원장 선기록"},
    {"id": "SD-04", "title": "기기 간 마스터키 이전 (PAKE+생체인증)", "layers": ["H3", "H4", "H8"],
     "invariant": "HMAC+AEAD+키ID 3조건 모두 충족 시에만 저장"},
    {"id": "SD-05", "title": "UI 번들 내용 주소 원자 교체 + 시드 격리", "layers": ["H1", "H4", "H6"],
     "invariant": "컴파일 실패 시 디스크 미기록; 소유자 불일치 시 즉시 파기"},
    {"id": "SD-06", "title": "에이전트 HITL 승인·인라인 통제", "layers": ["H8"],
     "invariant": "고위험 에이전트 행동은 UI 어휘 수준의 승인 경계 필수"},
]


def classify_boundaries(root: str, *, max_files: int = 2000,
                        preloaded: Optional[List[Tuple[str, str]]] = None) -> Dict[str, Any]:
    """The 5-boundary interface map of a target tree (AC-1337)."""
    all_sigs: List[Tuple[str, ...]] = []
    for b in BOUNDARIES:
        all_sigs.extend(b["probes"])
    results, files_read = _match_all(root, all_sigs, max_files=max_files, preloaded=preloaded)
    details, cursor = [], 0
    for b in BOUNDARIES:
        probes = results[cursor:cursor + len(b["probes"])]
        cursor += len(b["probes"])
        hit = sum(1 for g in probes if g["matched"])
        details.append({"id": b["id"], "name": b["name"],
                        "status": "구현" if hit >= 2 else ("부분" if hit == 1 else "미관찰"),
                        "probes": probes, "grade": "O" if hit else "미관찰"})
    return {"boundaries": details,
            "summary": {"구현": sum(1 for d in details if d["status"] == "구현"),
                        "부분": sum(1 for d in details if d["status"] == "부분"),
                        "미관찰": sum(1 for d in details if d["status"] == "미관찰")},
            "files_read": files_read, "source": SOURCE}


def map_platform_layers(root: str, *, max_files: int = 4000) -> Dict[str, Any]:
    """Assign every scanned file to exactly ONE platform layer L0~L6 (AC-1337) - ordered rules,
    first match wins, L5 is the MECE default for other code files. Heuristic classification [I]."""
    counts: Dict[str, List[str]] = {l["id"]: [] for l in PLATFORM_LAYERS}
    rules = [(l["id"], re.compile(l["path"], re.IGNORECASE)) for l in PLATFORM_LAYERS]
    for rel, _text in _iter_files(root, max_files):
        norm = rel.replace("\\", "/")
        for lid, pat in rules:
            if pat.search(norm):
                counts[lid].append(norm)
                break
    return {"layers": [{"id": l["id"], "name": l["name"], "files": len(counts[l["id"]]),
                        "examples": counts[l["id"]][:5]} for l in PLATFORM_LAYERS],
            "files_classified": sum(len(v) for v in counts.values()),
            "note": "경로 휴리스틱 분류 [I] - 첫 매치 규칙, L5가 MECE 기본값", "source": SOURCE}


def _has_code_files(root: str, *, max_files: int = 500) -> bool:
    """True when the tree contains at least one code (non-prose) text file - a docs-only tree
    cannot honestly carry the [C] client-absence tag."""
    for rel, _text in _iter_files(root, max_files):
        if os.path.splitext(rel)[1].lower() not in DOC_EXTS:
            return True
    return False


def audit_lifecycle(root: str, *, max_files: int = 2000,
                    preloaded: Optional[List[Tuple[str, str]]] = None) -> Dict[str, Any]:
    """The 7-stage lifecycle coverage audit with traffic lights; an absent stage carries the
    [C] gap-cause tag ONLY in a tree that holds code (the corpus' honest-audit rule - a
    docs-only tree gets 판정 보류 instead, never a fake client-absence verdict) (AC-1338)."""
    all_sigs: List[Tuple[str, ...]] = []
    for s in LIFECYCLE_STAGES:
        all_sigs.extend(s["probes"])
    results, files_read = _match_all(root, all_sigs, max_files=max_files, preloaded=preloaded)
    code_tree = _has_code_files(root) if preloaded is None else \
        any(os.path.splitext(rel)[1].lower() not in DOC_EXTS for rel, _t in preloaded)
    details, cursor = [], 0
    for s in LIFECYCLE_STAGES:
        probes = results[cursor:cursor + len(s["probes"])]
        cursor += len(s["probes"])
        hit = sum(1 for g in probes if g["matched"])
        status = "구현" if hit >= 2 else ("부분" if hit == 1 else "미관찰")
        details.append({"id": s["id"], "name": s["name"], "what": s["what"], "status": status,
                        "probes": probes,
                        "gap_cause": ("[C]" if status == "미관찰" and code_tree else
                                      ("판정 보류(문서 전용 트리)" if status == "미관찰" else None)),
                        "grade": "O" if hit else "미관찰"})
    return {"stages": details,
            "summary": {"구현": sum(1 for d in details if d["status"] == "구현"),
                        "부분": sum(1 for d in details if d["status"] == "부분"),
                        "미관찰": sum(1 for d in details if d["status"] == "미관찰")},
            "gap_cause_tags": GAP_CAUSE_TAGS, "code_tree": code_tree,
            "files_read": files_read, "source": SOURCE}


def security_decision_coverage(harness: Dict[str, Any]) -> Dict[str, Any]:
    """Map SD-01~06 onto the harness layer results: an SD's probe coverage is the union of its
    layers' probe hits (AC-1338)."""
    layer_probe_total = {l["id"]: len(l["probes"]) for l in HARNESS}
    layer_hit = {l["id"]: sum(1 for p in l["probes"] if p["matched"]) for l in harness["layers"]}
    out = []
    for sd in SECURITY_DECISIONS:
        total = sum(layer_probe_total.get(lid, 0) for lid in sd["layers"])
        hits = sum(layer_hit.get(lid, 0) for lid in sd["layers"])
        out.append({**sd, "probes_hit": hits, "probes_total": total,
                    "coverage": "covered" if hits == total else
                                ("partial" if hits else "uncovered")})
    return {"decisions": out, "source": SOURCE}


def audit_target(root: str, *, max_files: int = 2000) -> Dict[str, Any]:
    """The full PICKLE-derived audit: 24 patterns + H0~H8 harness + AD1~AD5 + boundaries +
    platform layers + lifecycle + SD checklist + HV/GAP probes (AC-1329/1330/1332/1337/1338)."""
    h = audit_harness(root, max_files=max_files)
    return {"meta": {"root": os.path.abspath(root), "grading": "O=정적 관찰(시그니처 존재), I=추론",
                     "source": SOURCE},
            "patterns": detect_patterns(root, max_files=max_files),
            "harness": h,
            "agent_defenses": audit_agent_defenses(root, max_files=max_files),
            "boundaries": classify_boundaries(root, max_files=max_files),
            "platform_layers": map_platform_layers(root, max_files=max_files),
            "lifecycle": audit_lifecycle(root, max_files=max_files),
            "security_decisions": security_decision_coverage(h)}
