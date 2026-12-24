# S6 — 클린룸 재구현 서비스 (구현 브리프)

## 목표 (고객에게 파는 것)
고객이 **법적 리스크 없이** 오픈소스 컴포넌트를 재구현하도록 돕는 고난도 컨설팅:
인터페이스 명세 추출→클린룸 신규 코드 생성→복사 게이트 검증→오라클 테스트→개발자 도시라리.
이 브리프는 **사업화 절차 프레임**(제안→계약→수행→인도)과 EULA·라이선스 경계 절차를 추가한다.
핵심 재구현 엔진(reimpl 워크벤치)은 이미 있으므로 재구현 금지.

## 이미 있는 것
- `reimpl.py`·`reimpl_c.py`: 명세→코드→copy gate(≤0.05)→테스트·duet·EA 모델 채널
- `docs/CLEANROOM_C_CPP.md`·`CLEANROOM_C_CPP` 클린룸 방법론·GPL/AGPL REA 판정(메모리)
- metrics_envelope·arch facts가 명세 채널에 이미 주입됨(AC-1279 계열)

## 신규 구현

### 1. 서비스 계약 프레임 문서 + 생성기
- **파일**: `bts_sbom_app/cleanroom_service.py` (신규)
- **함수**: `service_frame(rec: dict, folder: str, out_dir: str, client: str) -> dict`
- 산출(5파일): ①제안서(재구현 범위·원천 판본·EULA/라이선스 경계 확인표) ②작업분할(WBS:
  명세 추출→생성→검증→도시라리 각 단계의 도구 명령 나열) ③법적 확인표(원천 라이선스·
  EULA AI 조항 유무·판본 경계 — Understand 1271+이면 대상 제외 자동 표기) ④인도물 목록
  (명세·코드·테스트·도시라리) ⑤경영 요약.
- **정직 규칙**: 확인표는 측정 기반(라이선스 필드·EULA 파일 존재)이며 법적 판단이 아니라는
  문구 필수.

### 2. CLI 연결
- `cli_ext.py`에 `"cleanroom-frame"` 동사: `--project`·`--client`·`--out`.

### 3. EULA 경계 절차 문서
- `docs/services/S6_eula_boundary.md`: 1271+ 조항 2a(AI 역분석 금지) 요지·대상 제외 절차·
  소유자 결정 사항 목록 — 이미 선언된 경계의 서비스 운영版.

## 테스트 (단계별)
- 단위: service_frame이 5파일 생성, 1271 경계 표기가 라이선스/EULA 확인 결과를 반영
- 통합: 실제 분석 레코드(NodeGoat) → 프레임 5파일 + 기존 reimpl 산출과 참조 일치
- E2E: CLI `cleanroom-frame --project ... --client ... --out ...`

## 마무리
- AC 등록(최종+1), 게이트, 경로 한정 커밋, main+feature 푸시

---

## 실행 프롬프트 (새 클로드 세션에 붙여 넣기)

```
bts-sbom 저장소(C:\firebaseprojects\beyondthesecurity-sbom, 브랜치 feature/aiagent)에서
S6 클린룸 재구현 서비스의 사업화 프레임을 구현해줘. 브리프는 docs/services/S6_CLEANROOM.md를
읽고 따른다. 요약: (1) bts_sbom_app/cleanroom_service.py 신설 — service_frame(rec, folder,
out_dir, client)이 제안서·WBS·법적 확인표·인도물 목록·경영 요약 5파일을 만든다. 확인표는
측정 기반(라이선스 필드·EULA 존재)이고 법적 판단 문구는 금지. Understand 1271+ 판본은
자동으로 "대상 제외" 표기(R9 EULA 경계). (2) cli_ext에 cleanroom-frame 동사. (3)
docs/services/S6_eula_boundary.md 작성. 재구현 엔진(reimpl 워크벤치)은 이미 있으니
재구현하지 말고 프레임만 만든다. 테스트는 단위+통합(NodeGoat 레코드)+E2E(CLI). AC는
최종번호+1. 게이트 통과 후 경로 한정 커밋하고 main+feature 푸시.
```
