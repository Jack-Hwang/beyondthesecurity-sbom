# SBLO — AI 온보딩 문서 (SciTools Understand의 claude-docs 패턴 채택, 2026-11-29)

> 이 문서는 SBLO 서브시스템을 AI 에이전트가 다루기 위한 읽기 순서 표와 확장 가이드다.
> 정적분석 도구 회사(SciTools)가 출하물에 Claude 온보딩 문서를 동봉한 것과 같은 패턴이다(REA R2-2).
> 저장소 루트의 `CLAUDE.md`는 세션 협업 계약이고, 이 문서는 SBLO 전용 기술 문서다.

## 읽기 순서 (작업 → 문서)

| 하려는 작업 | 읽을 것 |
|---|---|
| SBOM 스캔·생성·검사 실행 | 이 문서 §CLI |
| 의존 순환·레이어·도달성 이해 | `bts_sbom_app/sblo/graph.py` 모듈 독스트링 + `tests/bts_sbom_app/test_sblo.py` |
| 새 정책 규칙 작성 | `rules/CLAUDE.md` (9함수 계약·마커 테스트·태그 문법 전문) |
| 빌드 감시 연동 (CMake/Make) | `bts_sbom_app/sblo/buildspy.py` + §빌드 감시 |
| 새 툴체인 흡수 (IAR/GHS/Keil...) | `bts_sbom_app/sblo/toolchains/*.cfg` 문법만 추가 |
| MCP로 에이전트 연결 | `bts_sbom_app/mcp_server.py`의 `sblo_*` 도구 10종 (설명문에 오용 방지 지침 내장) |

## CLI

```bash
python -m bts_sbom_app.sblo.sblo_cli create --db g.sblo
python -m bts_sbom_app.sblo.sblo_cli scan   --root <proj> --db g.sblo [--build-log b.jsonl] [--changed]
python -m bts_sbom_app.sblo.sblo_cli gen    --db g.sblo [--out bom.cdx.json] [--changed]
python -m bts_sbom_app.sblo.sblo_cli diff   bom_old.cdx.json bom_new.cdx.json
python -m bts_sbom_app.sblo.sblo_cli check  --db g.sblo --rules rules [--tags "Standard: SPDX 2.3"]
python -m bts_sbom_app.sblo.sblo_cli export --db g.sblo --format spdx --out bom.spdx.json
```

`--changed` = git 미커밋 파일만 재스캔(und analyze -changed / codecheck -gitfiles 계약). git 없는
루트에서는 전체 스캔으로 저하하며 그 사실을 출력에 명시한다.

## 빌드 감시 (선언형이 아니라 빌드형 SBOM)

CMake는 런처 한 줄: `set(CMAKE_C_COMPILER_LAUNCHER "python;-m;bts_sbom_app.sblo.buildspy;--real;<실제CC>")`.
Make는 `CC=python -m bts_sbom_app.sblo.buildspy --real gcc`. 래퍼는 원 호출을 그대로 전달하며
JSONL 한 줄을 기록한다. 수집: `scan --build-log buildspy.jsonl`.

## 확장 규칙

1. 그래프 알고리즘은 `graph.py`에(understand und_lib 계약 재구현 — 무수정 복사 금지, 재작성+출처 헤더).
2. 저장소는 SQLite(schema.sql) — 독점 .und 포맷을 모방하지 않는다(도구가 못 읽는 포맷은 부채).
3. 규칙은 폴더 1개 = check.py + 픽스처 + options.json — 실패 시 마커 검증이 증거를 남긴다.
4. 모든 수치는 측정값이고, 정의 불가 상태(예: LCOM의 메서드 0)는 None으로 정직 표기.
5. MCP 도구 설명문에는 오용 방지 지침을 함께 쓴다(undmcp 관행: "Do NOT use X — use Y").
