# S5 — 침해사고 대응 서비스 (구현 브리프)

## 목표 (고객에게 파는 것)
KISA 침해사고 대응 RFP 수주용 **제안서 팩**과, 수주 후 즉시 사용 가능한
**대응 킷**(SLA 단계 머신·IoC 교차조회·4종 보고서)을 준비·인도한다.

## 이미 있는 것
- `incidents.py`: SLA 단계 머신(접수→초동→원인분석→보고→종결, 1일 배정·7일 분석·14일 장기)
  + IoC 레지스트리(md5/sha1/sha256·ip·c2·domain·package, 케이스 비민감 중복 제거, 50건 한도)
  + 공급망 교차조회(IoC package를 분석 프로젝트 구성요소·어드바이저리와 대조) + 4종 보고서
  빌더(초동보고서·원인분석 결과보고서·증거체크리스트 5유형·대응방안 모음집) + 🚨 사고 대응 팬
- `tests/bts_sbom_app/test_qa_sec_*.py` 등 QA 계약 테스트

## 신규 구현

### 1. RFP 제안서 팩 생성기
- **파일**: `bts_sbom_app/rfp_pack.py` (신규)
- **함수**: `rfp_pack(rfp_txt_path: str, out_dir: str) -> dict`
- 내용(5절 마크다운): ①요구사항 대응표(RFP 라인을 incidents.py 기능에 매핑 — 수작업 매핑
  절차 안내 포함, 자동 매핑이 아니라 "매핑 템플릿"을 산출) ②SLA 대응 표(도구가 이미 구현한
  1일/7일/14일 시계 그대로) ③인도물 목록(4종 보고서+IoC 교차조회 실측 예) ④도구 증명
  (selfsbom·의존성 0·테스트 수) ⑤면책·경계(AI 판정 아님·측정값만)
- **정직 규칙**: RFP 원문을 파싱해 "대응 가능"을 자동 주장하지 않는다 — 매핑은 템플릿+사람
  확정 2단계이며, 생성기는 템플릿과 근거 링크만 만든다.

### 2. 대응 킷 내보내기
- **함수**: `response_kit(incident_id: str, evidence: str, out_dir: str) -> dict`
  — 진행 중 사고의 단계 상태·IoC 목록·작성된 보고서를 폴더로 일괄 내보내기(제출용).

### 3. CLI 연결
- `cli_ext.py`에 `"rfp-pack"` 동사와 incidents 확장 `export-kit` 서브커맨드.

## 테스트 (단계별)
- 단위: rfp_pack이 5절 마크다운+매핑 템플릿 생성, RFP 원문 인용이 템플릿에 그대로 남는지
- 통합: 실제 사고 1건 생성→단계 진행→export-kit 폴더 검증
- E2E: CLI `rfp-pack --rfp 샘플.txt --out ...`

## 마무리
- AC 등록(최종+1), 게이트, 경로 한정 커밋, main+feature 푸시

---

## 실행 프롬프트 (새 클로드 세션에 붙여 넣기)

```
bts-sbom 저장소(C:\firebaseprojects\beyondthesecurity-sbom, 브랜치 feature/aiagent)에서
S5 침해사고 대응 서비스를 구현해줘. 브리프는 docs/services/S5_INCIDENT_RESPONSE.md를 읽고
따른다. 요약: (1) bts_sbom_app/rfp_pack.py 신설 — rfp_pack(rfp_txt_path, out_dir)이 RFP
제안서 팩(요구사항 매핑 템플릿+SLA 표+인도물 목록+도구 증명+면책) 5절 마크다운을 만든다.
정직 규칙: 자동 매핑 주장 금지 — 템플릿+사람 확정 2단계. (2) response_kit(incident_id,
evidence, out_dir)로 진행 중 사고의 상태·IoC·보고서를 제출용 폴더로 일괄 내보내기.
(3) cli_ext에 rfp-pack 동사와 incidents export-kit 서브커맨드 추가. 테스트는 단위+통합+
E2E. AC는 최종번호+1. 게이트 통과 후 경로 한정 커밋하고 main+feature 푸시. 기존
incidents.py를 재구현하지 말고 호출해 통합한다.
```
