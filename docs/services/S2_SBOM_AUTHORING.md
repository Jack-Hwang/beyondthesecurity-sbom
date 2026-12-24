# S2 — SBOM 생성·관리 구축 서비스 (구현 브리프)

## 목표 (고객에게 파는 것)
고객 저장소에 **SBOM 생성 파이프라인을 구축**하고, 에어갭 환경에서도 동작하는
설치 번들 + 생성 표준(고객 내부 규격)을 인도한다.

## 이미 있는 것
- `pipeline.run_project`(스캔→라이선스→OSV→SBOM 원스톱)·`sblo`(빌드기반 그래프 SBOM)·
  `selfsbom`(도구 자체 의존성 0 증명)·SPDX 2.3+CycloneDX 듀얼 포맷·NTIA 최소요소 채점
- offline 모드(네트워크 차단 환경 대응 이미 구현)

## 신규 구현

### 1. 고객 설치 번들 생성기
- **파일**: `bts_sbom_app/install_bundle.py` (신규)
- **함수**: `make_bundle(out_dir: str) -> manifest` — 도구 자체를 휴대용 폴더로 복제:
  (a) `pip wheel` 대신 소스 트리 복사(의존성 0이므로 가능) (b) `selfsbom` 산출 SBOM 동봉
  (c) `INSTALL_에어갭.md`(오프라인 실행법·OSV 캐시 시딩법) (d) SHA256SUMS 원장.
- OSV 캐시 시딩: `osv_local_db.py`가 이미 있으므로 "캐시 폴더 복제법" 문서화+검증 함수.

### 2. 고객 생성 표준 템플릿
- **파일**: `docs/services/S2_generation_standard.md` (문서) — 고객 CI에 넣을
  `bts-sbom scan/gen` 표준 호출 예제(GitHub Actions·GitLab CI·Jenkins 3종 스니펫)와
  SBOM 보관 규격(파일명·보존 기간·diff 리포트 주기).

### 3. CLI 연결
- `cli_ext.py`에 `"install-bundle"` 동사: `--out` 필수, 실행하면 번들 생성+원장 출력.

## 테스트 (단계별)
- 단위: make_bundle이 폴더·SBOM·원장·문서 4종 생성 검증, SHA256 원장 재계산 일치
- 통합: 번들 폴더에서 `python -m bts_sbom selfsbom` 재실행 → 동일 포맷 파싱 성공
- E2E: CLI `install-bundle --out ...` → 폴더 존재·원장 검증

## 마무리
- AC 등록(최종+1), 게이트, 경로 한정 커밋, main+feature 푸시

---

## 실행 프롬프트 (새 클로드 세션에 붙여 넣기)

```
bts-sbom 저장소(C:\firebaseprojects\beyondthesecurity-sbom, 브랜치 feature/aiagent)에서
S2 SBOM 생성·관리 구축 서비스를 구현해줘. 브리프는 docs/services/S2_SBOM_AUTHORING.md를
읽고 따른다. 요약: (1) bts_sbom_app/install_bundle.py 신설 — make_bundle(out_dir)이 도구
소스 트리를 휴대용 폴더로 복제하고 selfsbom 산출 SBOM·에어갭 실행법 문서·SHA256SUMS 원장을
동봉한다. (2) OSV 캐시 시딩법 문서화+검증 함수. (3) cli_ext에 install-bundle 동사 추가.
(4) docs/services/S2_generation_standard.md에 CI 3종(GitHub Actions·GitLab·Jenkins) 스니펫
작성. 테스트는 단위(번들 4종 생성·원장 재계산)+통합(번들 폴더에서 selfsbom 재실행)+E2E(CLI).
AC는 최종번호+1. 게이트 통과 후 경로 한정 커밋하고 main+feature 푸시. 의존성 0 정책과
방어 관점 준수.
```
