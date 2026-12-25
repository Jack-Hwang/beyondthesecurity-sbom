# 앱 패키지 분석 (APK · MSIX · Electron ASAR · macOS .app)

소스 저장소가 없는 **배포 파일**을 받아 SBOM과 공격 표면을 뽑는다. 정적 읽기만 한다: 실행하지 않고, 디스크에 풀지 않고,
읽는 크기에 상한을 둔다. 패키지에 적혀 있지 않은 값은 추정하지 않고 `미측정`으로 남긴다.

## 쓰는 법

```bash
python -m bts_sbom_app app-inspect <패키지> --out <폴더>   # 네트워크 0회: app_package.json · app_report.md · sbom.cdx.json
python -m bts_sbom_app scan <패키지>                        # 기존 파이프라인: 취약점(OSV)·라이선스·적합성·CRA까지
```

`scan`은 패키지 경로를 받으면 자동으로 이 분석을 앞에 붙인다. 결과 레코드의 `app_package`에 표면·점검 결과가 남고,
컨설팅 팩(`consulting-pack`, `cra-roadmap --out`)에는 `app_surface.md`가 함께 들어간다.

### 웹 콘솔에서 올리기

잠금 파일 탭의 "Analyze package"는 APK·MSIX·APPX·번들·ASAR 파일 1개를 `/api/upload`로 올린 뒤 바로 분석한다(macOS `.app`은 폴더라 올릴 수 없다).
기본 상한은 300 MB(`BTS_SBOM_UPLOAD_MAX_MB`)이고, 올린 사본은 분석 1회 후 삭제한다. 위 실측의 781 MB MSIX는 기본 상한을 넘는다.

## 무엇을 읽나

| 대상 | 식별·권한·진입점 | 구성요소 (버전 근거) | 서명·갱신 |
|---|---|---|---|
| APK | 바이너리 `AndroidManifest.xml`: 패키지·버전·SDK·권한·공개 컴포넌트·딥링크 | `META-INF/*.version`, `pom.properties`(선언), Google `*.properties`(추정), DEX 클래스 접두어(존재만), `lib/*.so`(이름) | v1/v2/v3 서명 여부, 서명 인증서 SHA-256 |
| MSIX·APPX·번들 | `AppxManifest.xml`: 식별·Capability·프로토콜·시작 작업·서비스·방화벽 규칙 | 내부 `app.asar`의 `node_modules`(선언), DLL/EXE 목록, Chromium 버전 매니페스트 | `AppxSignature.p7x`·BlockMap 존재 |
| Electron ASAR | 루트 `package.json` | `node_modules/**/package.json`(선언) | - |
| macOS `.app` | `Info.plist`(XML·바이너리): 사용 목적 문구·URL 스킴·ATS, LaunchAgent/Daemon, entitlements | Frameworks의 `Info.plist`, Electron 버전, `app.asar` | `_CodeSignature` 존재, Sparkle 피드·공개키 |

취약점 조회는 버전이 확인된 `maven`·`npm` 구성요소에만 한다. 나머지는 SBOM에 그대로 싣고 "확인하지 않았다"는 갭으로 남긴다.

## 점검 코드

| 코드 | 심각도 | 뜻 | CWE |
|---|---|---|---|
| APK-DEBUGGABLE | HIGH | 디버그 가능 빌드 | 489 |
| APK-UNSIGNED / APK-V1-ONLY | HIGH / MEDIUM | 서명 없음 / v1 서명만 (Janus) | 347 |
| APK-BACKUP · APK-CLEARTEXT | MEDIUM | 백업 허용 · 평문 통신 허용 | 530 · 319 |
| APK-EXPORTED | MEDIUM | 권한 검사 없이 공개된 컴포넌트 | 926 |
| APK-ACCESSIBILITY | MEDIUM | 접근성 서비스(화면 읽기·조작) | 250 |
| APK-DANGEROUS-PERMS · APK-TRACKER | INFO | 위험 권한 · 분석/광고 SDK | 250 · 359 |
| MSIX-UNSIGNED | HIGH | 서명 파일 없음 | 347 |
| MSIX-FIREWALL-IN · MSIX-FULL-TRUST | MEDIUM · INFO | 수신 방화벽 규칙 · runFullTrust | 284 · 250 |
| ELECTRON-NODE-INTEGRATION · -NO-ISOLATION · -NO-WEBSECURITY | HIGH | 위험한 webPreferences 문자열 | 94 · 653 · 346 |
| ELECTRON-INSECURE-CONTENT · -NO-SANDBOX | MEDIUM · LOW | 평문 콘텐츠 허용 · 샌드박스 해제 | 319 · 693 |
| MAC-UPDATE-HTTP · MAC-UPDATE-UNSIGNED · MAC-UNSIGNED | HIGH | 평문 업데이트 피드 · 업데이트 검증키 없음 · 번들 서명 없음 | 319 · 347 |
| MAC-DEBUG · MAC-ATS-OFF | HIGH · MEDIUM | get-task-allow · ATS 해제 | 489 · 319 |
| MAC-NO-LIBRARY-VALIDATION · MAC-DYLD-ENV · MAC-UNSIGNED-MEMORY · MAC-APPLE-EVENTS | MEDIUM · INFO | 라이브러리 주입·자동 조작 관련 entitlement | 427 · 693 · 250 |
| PKG-SECRET · PKG-SECRET-REVIEW | HIGH · INFO | 키·토큰 형태 / 비밀번호 대입 형태(오탐 가능) - 값은 기록하지 않는다 | 798 |

점검에 걸리지 않았다는 것은 **이 규칙 범위에서** 관측되지 않았다는 뜻이며 안전하다는 뜻이 아니다.

## 실측 (2026-12-25, 이 장비)

| 입력 | 결과 |
|---|---|
| Android APK 135MB | 2.2초. 권한 73, 구성요소 106(버전 확인 27), 딥링크 8, v1+v2 서명, 읽기 오류 0 |
| Windows MSIX 781MB | 12.7초. 구성요소 76(npm 37, Chromium 버전 1), 수신 방화벽 규칙 4, 자동 시작 2, 읽기 오류 0 |
| macOS `.app` | 합성 픽스처로만 검증했다. 실물 번들(.dmg 안)은 이 장비에서 열 수 없어 **미측정** |

## 근거 분석과의 대조 (skydive 공격·방어 카드 28종)

데스크톱 앱 역분석의 카드 제목을 기준으로, 위 점검이 **패키지만 보고** 말할 수 있는 범위를 적는다. 실행 시 동작이 필요한
카드는 `비대응`이다.

| 판정 | 카드 |
|---|---|
| 커버 3 | M05 업데이트 피드 중독(MAC-UPDATE-*) · M06 LaunchAgent 영속화(자동 실행 목록) · M11 AppleEvents 남용(MAC-APPLE-EVENTS) |
| 부분 14 | M01·M02·M03 화면 조작·캡처·권한(선언 권한 목록만) · M08 webview 주입(ELECTRON-*) · M10 토큰 노출(패키지 내장 비밀만) · M13·W12 딥링크(목록만) · M15·W01·W03 서명 위조·사칭·경로 변조(서명 존재·게시자만) · W04 서비스(목록만) · W06 빌드 분기(버전·해시 기록) · W08 추적 프라이버시(호스트·SDK) · W13 화면 자동 조작(권한·접근성) |
| 비대응 11 | M04 · M07 · M09 · M12 · M14 · W02 · W05 · W07 · W09 · W10 · W11 |

## 한계

- 난독화된 라이브러리, 네이티브 라이브러리의 버전, 실행 파일에 정적 링크된 코드는 판정하지 않는다.
- 서명은 존재(와 APK의 인증서 지문)만 확인한다. 유효성·신뢰 체인·공증은 검증하지 않는다.
- `.dmg`·`.pkg`·`.ipa`는 지원하지 않는다. `.app` 폴더로 푼 뒤 넣는다.
