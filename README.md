# CryptoTrace

[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

요청·응답을 브라우저에서 암호화하는 웹을 Burp Suite에서 평문으로 진단하게 해 주는 도구입니다.

## 개요

브라우저에서 **암호화 알고리즘·키·IV·암호화되는 필드**를 자동으로 찾아 Burp로 넘깁니다. 그러면 Burp에서
요청·응답을 평문으로 보고 고칠 수 있고, 보낼 때는 자동으로 다시 암호화됩니다.

구성은 세 가지입니다: **크롬 확장**(DevTools 패널), **Burp 확장**, **로컬 암복호화 서버**(`crypto-server.exe`).

- **외부 통신 없음**: 모든 처리는 진단자 PC 안에서만 합니다. → [PRIVACY.md](PRIVACY.md)
- 대상 서버에 새 요청을 만들지 않고, 진단자가 보내는 요청을 암호화만 합니다.
- 암호화에 실패한 요청은 평문으로 보내지 않고 막습니다.

> 허가받은 진단 범위 안에서만 사용하세요.

## 기능

| 기능 | 내용 |
|---|---|
| **자동 추출** | WebCrypto·CryptoJS·forge·JSEncrypt 등 호출을 후킹해 알고리즘·키·IV·필드 위치 수집 |
| **라이브러리 없는 암호화** | 직접 구현한 AES·SEED·ARIA 등도 상수와 함수 추적으로 찾아냄 |
| **Send to Burp** | 버튼 한 번으로 Burp에 설정 적용, 자가검증 결과 표시 |
| **Decrypted 탭** | Burp에서 요청·응답을 평문으로 보고 수정하면 자동 재암호화 |
| **자동 재암호화** | Repeater·Intruder·Scanner에서 평문 페이로드를 보내면 전송 직전 암호화 |
| **무결성 재계산** | HMAC·해시·서명을 수정 후 다시 계산(CryptoJS·WebCrypto·forge·Node crypto, `sha256=`·`t=..,v1=` 서명 형식 유지, 서명에 들어가는 타임스탬프·nonce는 요청마다 새로 생성, 로드 시 자가검증) |
| **Workbench 탭** | 브라우저 없이 찾은 키로 직접 암·복호화, HMAC·해시 계산, 서명 검증(`sha256=`·`t=..,v1=` 형식 인식). CryptoTrace 탭 안의 하위 탭. 에디터에서 선택한 값을 우클릭으로 바로 보냄 |
| **JS 정적 스캔** | 후킹이 안 되는 대상(앱 WebView 등)은 Burp에 받아 둔 JS 응답을 우클릭으로 스캔. 암호 호출의 알고리즘·키·IV를 변수까지 따라가 찾고, 같은 호스트 트래픽의 암호문을 실제로 풀어 보고 맞으면 "verified" 표시. 결과는 CryptoTrace 탭 안 JS scan 하위 탭, 더블클릭하면 Workbench로 |
| **여러 겹 포장·압축** | base64·hex로 여러 번 감싼 JSON 안의 암호문도 위치를 찾아 풀고 다시 감쌈. 암호화 전에 gzip·deflate로 압축하는 대상은 압축을 풀어 보여 주고 보낼 때 다시 압축(해제 8 MiB 상한) |
| **JWT** | 페이지가 직접 서명하는 JWT의 header·payload를 JSON으로 보여 주고, 수정하면 잡은 키로 다시 서명(HS256/384/512, 개인키가 있으면 RS·PS·ES·EdDSA). 키가 없으면 수정한 요청은 차단하고 `alg:none`으로 바꾸지 않음. exp·nbf 만료 여부 표시 |
| **세션 키** | 응답에서 바뀌는 키를 잡아 다음 요청에 자동 반영 |
| **브라우저 오라클** ⚠ACTIVE | 판정이 안 되는 커스텀 암호는 페이지의 원래 함수로 암호화(기본 꺼짐) |

지원 범위와 한계는 [docs/COVERAGE.md](docs/COVERAGE.md)에 있습니다.

## 사용법

**설치** — [Releases](https://github.com/9u4a/CryptoTrace/releases/latest)에서 세 파일을 받습니다.
1. **크롬**: `cryptotrace-chrome-<version>.zip` 압축 해제 → `chrome://extensions` → 개발자 모드 켜기 →
   **압축해제된 확장 프로그램 로드**.
2. **Burp**: **Extensions → Installed → Add** → Extension type **Java** → `cryptotrace-<version>-all.jar` 선택.
3. **서버**: Burp **CryptoTrace → Server** 탭의 Launcher에 `crypto-server.exe` 경로 지정.

요구 사항: Chrome(또는 Chromium), Burp Suite Community/Professional, Java 17+.

**처음 한 번 연결**
1. Burp CryptoTrace 탭 상단 **Copy token**.
2. 크롬 DevTools **CryptoTrace** 패널 → **Burp 설정**에 붙여 넣고 **Save & test**.

**진단 흐름**
1. 대상 페이지에서 패널의 **Hook ON** → 암호화가 일어나는 기능을 한 번 사용.
2. **Send to Burp** → 패널 아래에 `Burp: loaded · selftest n/n`이 뜨면 적용 완료.
3. Burp Proxy 기록의 **Decrypted** 탭에서 평문 확인, 우클릭 **Send to Repeater (Plain)**으로 변조·재전송.

연습용 대상: `node samples/server.mjs` → `http://127.0.0.1:8088`

## 변경 이력

버전별 변경사항은 [GitHub Releases](https://github.com/9u4a/CryptoTrace/releases)에 있습니다.
