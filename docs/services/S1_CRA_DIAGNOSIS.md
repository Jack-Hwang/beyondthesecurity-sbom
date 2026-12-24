# S1 — CRA 준비도 진단 서비스 (구현 브리프)

## 목표 (고객에게 파는 것)
분석 대상 저장소에 대해 **EU CRA 준비도 진단 보고서 팩**을 1~2주 내 인도한다.
핵심 인도물은 `consulting-pack` 산출물 + **갭→수정 로드맵**(기간별) + 고객 서명용 표지 문서.

## 이미 있는 것 (재구현 금지)
- `consulting_pack.py`(AC-1345): SBOM·5레짐 컴플라이언스·CRA readiness(8체크)·VEX·자가점검 CSV·경영 요약
- `cra.py readiness()`: pass/partial/gap 3값 판정 + fix 문구
- `conformance.py`: 6레짐 매트릭스 + fix-once 목록

## 신규 구현 (이번 세션의 일)

### 1. 갭→수정 로드맵 생성기
- **파일**: `bts_sbom_app/roadmap.py` (신규)
- **함수**: `build_roadmap(readiness: dict, conformance: dict, weeks: int = 12) -> dict`
- **규칙**: gap 체크를 3단계(즉시/30일/90일)로 배치. partial 체크는 30일. fix 문구가 비면
  "자료 보완 필요"로 표기(억지 기간 부여 금지). 산출: `{"immediate": [...], "days30": [...], "days90": [...]}`.
- **마크다운 렌더**: `render_md(roadmap) -> str` — 표 1개(체크ID·제목·기간·수정안).

### 2. 고객 온보딩 플로우 (스캔→진단 번들 일괄)
- **파일**: `bts_sbom_app/roadmap.py`에 `client_onboarding(src, out_dir, client_name) -> manifest`
- 내부: `pipeline.run_project(src, ...)` 실행 → `consulting_pack.build_pack` → `build_roadmap` →
  `render_md` → `표지 문서(client_name·날짜·면책 문구 1줄)`까지 out_dir에 7파일 산출.
- 면책 문구: "본 보고서는 자동 측정값이며 법적 자문이 아니다" 1줄 필수.

### 3. CLI 연결
- `cli_ext.py` COMMANDS에 `"cra-roadmap"` 추가, parser: `--project`(이름)·`--weeks`(기본 12)·`--out`.
- dispatch: readiness JSON을 roadmap으로 변환해 마크다운 출력.

## 테스트 (단계별)
- 단위: gap 3건 픽스처 → 3단계 배치 검증, partial → days30 검증
- 통합: NodeGoat 실측 레코드 → 로드맵 7갭 전수 배치·마크다운 렌더
- E2E: CLI `cra-roadmap --project NodeGoat --out ...` → 7파일 인도물 폴더

## 마무리
- AC 등록(최종+1), pkg/speclint/doclint 게이트, 경로 한정 커밋, main+feature 푸시

---

## 실행 프롬프트 (새 클로드 세션에 붙여 넣기)

```
bts-sbom 저장소(C:\firebaseprojects\beyondthesecurity-sbom, 브랜치 feature/aiagent)에서
S1 CRA 준비도 진단 서비스를 구현해줘. 브리프는 docs/services/S1_CRA_DIAGNOSIS.md를 읽고
따른다. 요약: (1) bts_sbom_app/roadmap.py 신설 — build_roadmap(readiness, conformance,
weeks=12)은 gap 체크를 즉시/30일/90일 3단계로 배치하고 render_md로 표 1개 마크다운을
렌더한다. fix 문구가 비면 "자료 보완 필요" 표기. (2) client_onboarding(src, out_dir,
client_name) — pipeline.run_project 실행→consulting_pack.build_pack→로드맵→표지 문서
(면책 1줄 필수). (3) cli_ext에 cra-roadmap 동사 추가. 테스트는 단위(3갭 픽스처)+통합
(NodeGoat 실측)+E2E(CLI). AC는 최종번호+1 등록 전에 재확인. 게이트(pkg/speclint/doclint/
신규 테스트) 통과 후 경로 한정 커밋하고 main+feature에 푸시한다. 방어 관점만, 측정값만,
미판정≠통과 준수.
```
