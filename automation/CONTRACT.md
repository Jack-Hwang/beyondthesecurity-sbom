# SBLO Model DB — 자동화 계약 3언어 미러 (EA REA R3 자동화 계약 채택)

Sparx EA의 자동화 3계약(COM 타입라이브러리·Python API·스크립트)을 우리 모델 DB에 동일 구조로 채택한다.
명명 규칙은 EA_TLB_NAMES.md의 Get/Set/Add/Remove/Run/Execute/Sync 계열을 따른다.

## (a) COM 타입라이브러리 계약 — `ISbloRepository` ProgID `BTS.SbloRepository`

EA의 `EA.Repository` ProgID(IDispatch)와 동일 구조. 자가등록: `SBLO RegisterRepository`(ActionText 명시).

| 메서드 | EA.tlb 대응 | 설명 |
|---|---|---|
| Open(path) | OpenFile | 모델 DB 열기 (SQLite) |
| Create(path) | CreateModel | 새 모델 DB 생성 |
| Close() | CloseFile | 닫기 |
| GetPackageByID(id) | GetPackageByID | 패키지 조회 |
| GetObjectByID(id) | GetElementByID | 개체 조회 |
| GetConnectorByID(id) | GetConnectorByID | 커넥터 조회 |
| GetDiagramByID(id) | GetDiagramByID | 다이어그램 조회 |
| AddPackage(name, parent) | AddPackage | 패키지 추가 |
| AddObject(name, type, pkg) | AddElement | 개체 추가 |
| AddAttribute(obj_id, name, type) | AddAttribute | 속성 추가 |
| AddOperation(obj_id, name, type) | AddMethod | 오퍼레이션 추가 |
| AddConnector(start, end, type) | AddConnector | 커넥터 추가 |
| RemoveObject(id) | DeleteElement | 개체 제거 |
| Execute(query) | SQLQuery | 임의 SQL 조회 (읽기 전용) |
| SyncOriginal() | — (EA 미제공, 우리 확장) | _original 스냅샷 |
| DiffOriginal() | — (우리 확장) | _original 대비 diff |

## (b) Python/MCP 서버 계약 — `bts_sbom_app.sblo.model_db.ModelDb` + MCP 도구

Understand의 undmcp 패턴: 도구 설명문에 오용 방지 지침 내장.

| MCP 도구 | 대응 메서드 | 설명 |
|---|---|---|
| sblo_model_open | ModelDb(path) | 모델 DB 열기 |
| sblo_model_summary | ModelDb.model_summary() | 모델 요약 (개체/연산/속성/커넥터 수) |
| sblo_model_add_object | ModelDb.add_object() | 개체 추가 |
| sblo_model_add_connector | ModelDb.add_connector() | 커넥터 추가 |
| sblo_model_diff | ModelDb.diff_with_original() | _original 대비 diff |
| sblo_model_snapshot | ModelDb.snapshot_original() | _original 스냅샷 |
| sblo_model_restore | ModelDb.restore_from_original() | _original에서 복원 |

## (c) CLI 계약 — `python -m bts_sbom_app.sblo.sblo_cli`

| 명령 | EA und 대응 | 설명 |
|---|---|---|
| `scan --root --db` | `und create -db add analyze` | 소스 트리 → 그래프 DB |
| `gen --db --out` | `und export` | BOM 내보내기 (CDX) |
| `diff old new` | comparison_db (EA) | BOM diff |
| `check --db --rules` | `und codecheck` | 정책 규칙 적용 |
| `export --db --format` | `und export -format` | 포맷 변환 |

## 명명 규칙 (EA_TLB_NAMES.md 1,508이름 패턴)

Get*/Set*/Add*/Remove*/Delete*/Run*/Execute*/Sync*/Create* 계열:
- **Get**X: 조회 (GetElementByID, GetDiagramByID, GetConnectorByID)
- **Add**X: 추가 (AddPackage, AddElement, AddConnector, AddAttribute, AddMethod)
- **Remove**X: 제거 (RemoveObject — EA의 DeleteElement 대응)
- **Sync**X: 동기화 (SyncOriginal — 우리 확장, EA의 ExportPackageXMI 대응)
- **Execute**X: 실행 (Execute — 임의 SQL/스크립트, read-only 게이트)

## R6 재관측 부칙 (2026-12-20, REA 7.2)

- **단일 진실원 [O]**: 3언어 계약(COM 360 TypeInfo·4,784 멤버 / Java 143 클래스·이름 92.3% 일치 /
  .NET Interop GUID 수준 정확)은 모두 **EA.tlb 1원에서 파생** — 미러(jar 2024-10-07·Interop v16)는
  재빌드 정지, tlb만 살아있음. 본 문서의 3언어 미러 표는 이 구조를 추종한다.
- **Interop의 실체**: 풀 API가 아니라 17KB ROT 접속 헬퍼 — `!Sparx.EA.App:{pid}` 모니커 매칭.
  **호출자 검증 부재**가 R6 실측 발견 — COM 레인 구현 시 호출자 검증 계약을 명시할 것.
- **1722 신규 자동화 표면**(설치자 확보 후 계약표 반영 예정): Element.PropertyTypeEx·
  Element.ClassifierGuid·Repository.LoadAddinData·SecurityUser.HasPermission·Scripting Groups.
- **채번 규칙**: `17XY` = 17.X의 Y번째 빌드, ProductVersion 4째 필드 = 재포장 번호. 빌드 간격 142일.
