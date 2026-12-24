# S4 — 공급망 공격 탐지 서비스 (구현 브리프)

## 목표 (고객에게 파는 것)
고객 의존성에 대한 **공급망 공격 탐지 리포트**(typosquatting·dependency-confusion·
homoglyph·복제 코드·서명/해시 무결성)를 1회성 인도하고, v13 공격방어 카탈로그 대조
결과(우리 게이트 커버 현황)를 부록으로 붙인다.

## 이미 있는 것
- 탐지기: `bts_sbom/_internal/`의 typosquat·dependency-confusion·homoglyph 탐지
- `sblo/clones.py`(라인 런 복제 탐지)·`rea_contracts`(공급망 정정 카탈로그)
- `rules/` PICKLE-REA 3종(번들 서명·wipe 가드·샌드박스 한도)
- `docs/V13_ATTACK_DEFENSE_MAPPING.md`(N01~N10·E01~E10 → 우리 게이트)

## 신규 구현

### 1. 탐지 리포트 고객판 통합
- **파일**: `bts_sbom_app/attack_report.py` (신규)
- **함수**: `attack_report(rec: dict, root: str, out_dir: str) -> dict`
- 내용(5절): ①typosquat 후보(거리 상위 10) ②dependency-confusion 후보(내부명=공개명)
  ③homoglyph 의심 목록 ④복제 코드 상위 그룹(clones, length×weight 순) ⑤서명·해시·
  잠금파일 무결성 체크표(H6 관점). 모든 절에 "관찰 [O]/추론 [I]" 등급 표기.
- 마크다운 렌더 + 부록: V13 매핑 요약(12 커버/5 부분/6 비대응·갭 2건).

### 2. CLI 연결
- `cli_ext.py`에 `"attack-report"` 동사: `--root`(소스 트리)·`--evidence`+`--project`(분석 레코드)·`--out`.

## 테스트 (단계별)
- 단위: 의도적 typosquat 픽스처(예: `reqests` vs `requests` 유사도) → 탐지 검증
- 통합: 실물 json-c 트리 → 복제 그룹 절이 실측값(37그룹)과 일치
- E2E: CLI `attack-report --root ... --out ...` → 5절 리포트 생성

## 마무리
- AC 등록(최종+1), 게이트, 경로 한정 커밋, main+feature 푸시

---

## 실행 프롬프트 (새 클로드 세션에 붙여 넣기)

```
bts-sbom 저장소(C:\firebaseprojects\beyondthesecurity-sbom, 브랜치 feature/aiagent)에서
S4 공급망 공격 탐지 서비스를 구현해줘. 브리프는 docs/services/S4_ATTACK_DETECTION.md를
읽고 따른다. 요약: (1) bts_sbom_app/attack_report.py 신설 — attack_report(rec, root,
out_dir)이 5절 리포트(①typosquat 상위 10 ②dependency-confusion 후보 ③homoglyph 의심
④복제 코드 상위(sblo.clones) ⑤서명·해시·잠금파일 무결성표)를 마크다운으로 산출하고
관찰[O]/추론[I] 등급을 절마다 표기한다. 부록에 V13 매핑 요약. (2) cli_ext에 attack-report
동사. 테스트는 단위(의도적 typosquat 픽스처 탐지)+통합(실물 json-c 복제 37그룹 일치)+E2E
(CLI). 기존 탐지기 로직을 재구현하지 말고 bts_sbom/_internal의 기존 탐지기를 호출해
통합한다. AC는 최종번호+1. 게이트 통과 후 경로 한정 커밋하고 main+feature 푸시. 방어
관점만 준수(공격 코드 작성 금지 — 탐지 리포트가 산출물).
```
