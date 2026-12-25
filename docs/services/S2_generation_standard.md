# S2 — 고객 SBOM 생성 표준 (고객 CI 삽입용)

고객 저장소의 CI에 넣는 표준 호출과 보관 규격. 도구는 **의존성 0(stdlib-only)** 이므로
CI 러너에 pip 설치 없이 소스 체크아웃만으로 동작한다.

## 표준 호출 규격

```bash
# 1) 스캔→라이선스→OSV→SBOM 원스톱 (기록은 evidence/에 저장)
python -m bts_sbom_app.cli scan <프로젝트 폴더> --json

# 2) SBOM 발행 (SPDX 2.3 + CycloneDX 듀얼 포맷)
python -m bts_sbom_app.cli sbom <프로젝트 폴더> --format cdx
python -m bts_sbom_app.cli sbom <프로젝트 폴더> --format spdx
```

규칙: 분석은 **항상 대상 트리 밖에서** 실행한다(도구가 분석 폴더 내 모듈 임포트·파일 생성을
자체 차단한다). OSV 캐시가 없어도 실행되며, 미확인 취약점은 0이 아니라 unknown으로 보고된다.

## CI 스니펫

### GitHub Actions

```yaml
name: sbom
on: [push]
jobs:
  sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {path: app}
      - uses: actions/checkout@v4
        with: {repository: Jack-Hwang/beyondthesecurity-sbom, path: bts-sbom}
      - run: |
          cd bts-sbom
          python -m bts_sbom_app.cli scan ../app --json
          python -m bts_sbom_app.cli sbom ../app --format cdx
      - uses: actions/upload-artifact@v4
        with: {name: sbom, path: bts-sbom/evidence}
```

### GitLab CI

```yaml
sbom:
  stage: test
  script:
    - git clone --depth 1 https://github.com/Jack-Hwang/beyondthesecurity-sbom.git bts-sbom
    - cd bts-sbom && python -m bts_sbom_app.cli scan ../ --json
    - python -m bts_sbom_app.cli sbom ../ --format cdx
  artifacts:
    paths: [bts-sbom/evidence]
```

### Jenkins

```groovy
stage('SBOM') {
  steps {
    sh 'git clone --depth 1 https://github.com/Jack-Hwang/beyondthesecurity-sbom.git bts-sbom || true'
    sh 'cd bts-sbom && python -m bts_sbom_app.cli scan "$WORKSPACE" --json'
    sh 'cd bts-sbom && python -m bts_sbom_app.cli sbom "$WORKSPACE" --format cdx'
    archiveArtifacts artifacts: 'bts-sbom/evidence/**'
  }
}
```

## SBOM 보관 규격 (고객 내부 표준 제안)

| 항목 | 규격 |
|---|---|
| 파일명 | `<프로젝트>-sbom-<YYYYMMDD>.cdx.json` (CycloneDX) / `.spdx.json` |
| 위치 | 릴리스 아티팩트와 동일 저장(릴리스 태그에 동봉 권장) |
| 보존 기간 | 제품 지원기간 + 5년 (EU CRA Article 13(8) 정합) |
| 재생성 주기 | 릴리스마다 필수, main 브랜치 주간 1회 권장 |
| diff 리포트 | `python -m bts_sbom_app.cli diff <이전 기록> <이번 기록>` — 월 1회 보관 |

## 에어갭 환경

`python -m bts_sbom_app.cli install-bundle --out <번들폴더>`로 생성한 설치 번들과
`INSTALL_AIRGAP.md`(OSV 캐시 시딩법 포함)를 사용한다.
