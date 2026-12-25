# REA 통합 경계 (sbom→rewrite 채널) — 운영 계약

토큰 컷된 레인이 설계한 "SBOM→클린룸 재작성" 채널의 REA 선택 입력 계약을 현재 아키텍처 용어로
재정리한 문서다. **현재 상태: REA는 미연결이다** — 이 문서는 계약이며, 실행 보고가 아니다.

## 1. 설계 원칙 (변경 없음)

- REA(github.com/morluto/rea, MIT, Node.js)는 **선택적 외부 역분석 입력**이다. 런타임에 존재만
  탐지하고 다운로드·설치하지 않는다.
- 상태 판정: `absent / not_applicable / failed / timeout / unrecognised_shape / ok` — 실패는
  재시도하지 않고 상태로 기록한다.
- REA가 산출한 facts는 **fail-closed 허용목록**으로만 재구현 스펙에 주입된다. 원문(raw_result)은
  절대 읽지 않고, 복사 게이트(≤0.05)의 피연산자도 절대 아니다.
- 생성기(LLM/결정론 스캐폴드)는 REA facts를 받지 않는다 — facts는 **개발자 도시라리**로만 나간다.

## 2. 현재 구현 지도

| 표면 | 상태 | 위치 |
|---|---|---|
| 재구현 후보 분류(측정 근거 4종) | **구현됨** (AC-1439) | `bts_sbom_app/rewrite_candidates.py` |
| 개발자 도시라리 10절 | **구현됨** (분석 불가 절은 미측정 명시) | 동상 `dossier()` |
| REA 런타임 탐지·상태 판정 | **미연결** — 도시라리 6/7절이 미실행 상태와 실행 명령을 정직히 기재 | 동상 |
| REA facts → 스펙 허용목록 주입 | **미연결** — 본 문서의 계약으로 후속 구현 | — |
| 재구현 엔진 | **기존** | `bts_sbom_app reimpl` 워크벤치 |

## 3. 실행 명령 (현재 가능한 것)

```bash
# 재구현 후보와 근거·도시라리
python -m bts_sbom_app.cli rewrite-candidates --project <프로젝트> --out <폴더>
# 재구현 실행(기존 엔진)
python -m bts_sbom_app.cli reimpl <소스> --component <파일> --out <폴더>
```

## 4. 후속 구현 계약 (REA를 붙일 때)

1. `reimpl`에 `--rea` 플래그: PATH의 `rea` 실행 파일 존재만 확인, 없으면 `absent`로 기록하고
   나머지 절차는 동일하게 진행한다(REA 부재는 기능 축소가 아니다).
2. facts 허용목록(예: exported symbol 목록·public signature·호출 빈도)만 스펙 채널에,
   Unknowns 블록에 미제공 항목을 명시한다.
3. 복사 게이트 피연산자는 원천 코드와 신규 코드뿐 — REA 산출은 게이트에 들어가지 않는다(테스트로 고정).
4. 모든 상태와 근거를 도시라리 6절에 그대로 남긴다.
