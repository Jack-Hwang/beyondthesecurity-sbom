# S3 — 공급망 모니터링 구독 서비스 (구현 브리프)

## 목표 (고객에게 파는 것)
고객 저장소를 **주기적으로 재스캔→변경·신규 CVE 감지→월간 모니터링 리포트**를 만들어
구독 인도한다. 구독의 핵심 인도물은 "월간 모니터링 리포트"라는 고정 형식 문서다.

## 이미 있는 것
- `fleet`(포트폴리오 롤업)·`diff`(변경 감지 + 임계 알림)·`govgate`(6게이트)·
  `osvscanner`(OSV 조회)·jobs+SSE(파이프라인 이벤트 스트리밍)·야간 drift 워크플로(기존 커밋)

## 신규 구현

### 1. 월간 모니터링 리포트 생성기
- **파일**: `bts_sbom_app/monthly_report.py` (신규)
- **함수**: `monthly_report(project: str, evidence: str, out_dir: str, month: str = None) -> dict`
- 내용(고정 6절): ①구성요소·취약점 총계(전월 대비) ②신규/해소 CVE 목록(diff 기반)
  ③정책 게이트 결과(govgate 6게이트) ④공급망 위험 상위 10(스코어순) ⑤라이선스 분포 변화
  ⑥다음 달 권고. 모든 수치 측정값, 변화 없으면 "변화 없음" 명시(패딩 금지).

### 2. 구독 일괄 실행기
- **함수**: `run_subscription(projects: list, evidence: str, out_root: str, month: str) -> dict`
  — 프로젝트 N개를 순회해 `월간/month_<YYYY-MM>/<프로젝트>/` 구조로 리포트 폴더를 만들고
  인덱스(총계 표)를 반환.

### 3. CLI 연결
- `cli_ext.py`에 `"monthly-report"` 동사: `--project`(반복 가능, 생략 시 전체)·`--month`·`--out`.

## 테스트 (단계별)
- 단위: 전월 데이터 없는 첫 달 → "첫 리포트" 모드(비교 절 생략 명시)
- 통합: NodeGoat 기존 레코드 2회 스캔본 → 전월 대비 섹션 실측
- E2E: CLI `monthly-report --out ...` → 폴더 구조·인덱스 검증

## 마무리
- AC 등록(최종+1), 게이트, 경로 한정 커밋, main+feature 푸시

---

## 실행 프롬프트 (새 클로드 세션에 붙여 넣기)

```
bts-sbom 저장소(C:\firebaseprojects\beyondthesecurity-sbom, 브랜치 feature/aiagent)에서
S3 공급망 모니터링 구독 서비스를 구현해줘. 브리프는 docs/services/S3_MONITORING_SUB.md를
읽고 따른다. 요약: (1) bts_sbom_app/monthly_report.py 신설 — monthly_report(project,
evidence, out_dir, month)이 고정 6절(총계·신규/해소 CVE·정책 게이트·위험 상위 10·라이선스
변화·권고) 월간 리포트를 만든다. 첫 달은 "첫 리포트" 모드. 변화 없으면 "변화 없음" 명시,
패딩 금지, 모든 수치 측정값. (2) run_subscription(projects, evidence, out_root, month)로
N프로젝트 일괄 + 인덱스. (3) cli_ext에 monthly-report 동사(--project 반복 가능).
테스트는 단위(첫 달 모드)+통합(NodeGoat 전월 대비)+E2E(CLI 폴더 구조). AC는 최종번호+1.
게이트 통과 후 경로 한정 커밋하고 main+feature 푸시. 측정값만 원칙 준수.
```
