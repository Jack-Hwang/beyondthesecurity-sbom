# AI_UIUX 가이드 채택 (2026-12-20)

- 원전: `F:/REA projects/AI_UIUX_가이드` — 9_AI디자이너_실행시스템_통합가이드.md(3대상×6단계 매트릭스)·tokens/기본토큰세트.json(Spectrum 3계층 토큰)·8_접근성_법규(WCAG 하한 전수)·6_AI기업(AI 에이전트 UI 규칙)
- 채택 방식: **명세 수준 클린룸**(구조·규칙·수치는 [O] 인용, hex 시작값은 [I] 교체 대상 — 가이드 자체 정직 기록 상속)

## 채택한 것

| 층 | 채택 | 위치 |
|---|---|---|
| 토큰 v2 | 시맨틱 6역할(negative/notice/positive/informative/accent/neutral)·surface 역할·간격 13토큰·모션 15 duration+이징 5·radius·tap(24/44px)·읽기 폭 72ch·CJK 행간 1.7·focus ring | `web/css/tokens.css` v2 시맨틱 레이어(기존 --c-* 평면 팔레트는 ADR-0005 동작 중립 유지, 신규 코드는 --sem-*/--sp-*/--dur-*만) |
| 접근성 | lang=ko·h1 1개·aria-live polite(독 로그+스트리밍 답변)·focus-visible·reduced-motion | `web/index.html`·`bts_chat_panel.js`·`bts_console.css` |
| AI 에이전트 UI | UX-5 스트림 정지(AbortController·부분 결과 보존)·UX-6 오류 3버튼(다시 시도/재생성/질문 수정)·UX-3 즉시 플레이스홀더(기존)·UX-1 3임계(스켈레톤 즉시+저하 배지 기존) | `bts_chat_panel.js` |
| 타이포그래피 | 챗 답변 72ch 상한·CJK 행간 1.7 | `bts_console.css` |

## 게이트 (가이드 7단계의 "게이트 리포트" 산출)

`usertest/uiux_gate.py` — 결정론 감사 10항목(html.lang·h1·aria-live·focus-visible·reduced-motion·**WCAG 대비 7쌍 실계산**·터치 타깃·모션 밴드·읽기 폭·토큰 존재) → `evidence/uiux_gate.json` PASS/FAIL 수치 리포트. `python usertest/uiux_gate.py` 종료코드가 게이트. 테스트 `test_uiux_gate.py`(실자산 PASS·고장 fixture FAIL).

## 정직 한계

- 대비 게이트는 시맨틱 토큰 7쌍의 계산값이며 전체 CSS 조합 전수가 아니다(조합 전수는 조합 폭발 — 샘플링 확장 백로그).
- 모션 밴드 검사는 현재 자산에 duration 리터럴 0건이라 구조 검증 상태다(리터럴 추가 시 잡는다).
- 라이트 테마 스왑(light_theme_overrides.css)은 기존 방식 유지 — 시맨틱 역할의 라이트 값 매핑은 다음 라운드.
- 터치 타깃 44px 권장치는 WARN 상한으로만 기록(현재 칩·버튼이 24px 하한 통과).
