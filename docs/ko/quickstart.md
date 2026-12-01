# 빠른 시작

[English](../en/quickstart.md) · **한국어**

아무것도 없는 상태에서 MOSAIC으로 받은 페이지를 열어 보기까지 10분이면 됩니다. 프로그램 하나를 내려받고, 내 컴퓨터 안에
시험용 망 전체를 띄워 MOSAIC 브라우저를 연 다음, 실제 망에 접속할 때와 똑같은 방법으로 클라이언트를 접속시켜 봅니다.

> ⚠️ **MOSAIC은 연구용 프로토타입입니다.** 독립 보안 감사를 받지 않았고 공개 운영 망도 아직 없습니다. 이 문서의 어떤
> 단계도 여러분을 익명으로 만들어 주지 않습니다. 익명성에 안전이 걸려 있다면 Tor Browser를 쓰십시오.

## 1. 내려받기 (v0.4.10)

쓰는 시스템을 고르십시오. 모든 파일은 [v0.4.10 릴리스 페이지](https://github.com/ljw097/MOSAIC/releases/tag/v0.4.10)에 있습니다.

| 시스템 | 파일 |
|---|---|
| Linux x86_64 (glibc 2.35 이상: Ubuntu 22.04, Debian 12 이후) | `mosaic-v0.4.10-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 | `mosaic-v0.4.10-aarch64-unknown-linux-gnu.tar.gz` |
| macOS Apple Silicon (M1 이후) | `mosaic-v0.4.10-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `mosaic-v0.4.10-x86_64-apple-darwin.tar.gz` |
| Windows x64 | `mosaic-v0.4.10-x86_64-pc-windows-msvc.zip` |

**Linux와 macOS** (`TARGET`을 표의 이름으로 바꾸십시오):

```bash
TARGET=x86_64-unknown-linux-gnu
BASE=https://github.com/ljw097/MOSAIC/releases/download/v0.4.10
curl -L -O "$BASE/mosaic-v0.4.10-$TARGET.tar.gz" -O "$BASE/SHA256SUMS"

sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
# 반드시 mosaic-v0.4.10-…: OK 가 나와야 합니다

tar xzf "mosaic-v0.4.10-$TARGET.tar.gz"
sudo install -m 0755 "mosaic-v0.4.10-$TARGET/mosaic" /usr/local/bin/mosaic
mosaic --version                                    # mosaic 0.4.10
```

macOS에서 `curl` 대신 웹 브라우저로 내려받았고 "열 수 없습니다"라는 경고가 뜬다면, 아직 공증(notarization)을 받지 않은
실행 파일이라서 그렇습니다. 내려받기 표시를 한 번 지우십시오: `xattr -d com.apple.quarantine /usr/local/bin/mosaic`

**Windows** (PowerShell):

```powershell
$base = "https://github.com/ljw097/MOSAIC/releases/download/v0.4.10"
Invoke-WebRequest "$base/mosaic-v0.4.10-x86_64-pc-windows-msvc.zip" -OutFile mosaic.zip
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
(Get-FileHash mosaic.zip -Algorithm SHA256).Hash.ToLower()
Select-String "windows-msvc.zip" SHA256SUMS          # 두 해시가 같아야 합니다
Expand-Archive mosaic.zip -DestinationPath .
cd mosaic-v0.4.10-x86_64-pc-windows-msvc
.\mosaic.exe --version
```

Windows에서는 이 문서의 `mosaic`을 모두 `.\mosaic.exe`로 바꿔 입력하십시오.

체크섬이 맞지 않으면 그 파일을 실행하지 마십시오. 다시 내려받아도 다르면 알려 주십시오.

## 2. 시험용 망을 띄우고 브라우저 열기

```bash
mosaic demo --lang ko
```

실제 망이 갖춘 것(권한 서버 3대, 게이트웨이 3대, 믹스 15대, 출구 5대)과 데모 `.mosaic` 사이트, 데모 다중 입구 사이트,
내 클라이언트를 한 프로세스에 띄웁니다. 몇 초 뒤 평소 쓰는 브라우저에 MOSAIC 브라우저가 열리고, 터미널에 다음과 같이
나옵니다.

```
  MOSAIC 0.4.10 · demo network ready
  ────────────────────────────────────────────────────────────
  browser:     http://127.0.0.1:8118/84f5…/   ← open this in your browser
  SOCKS5       socks5h://127.0.0.1:9050   (for other apps)
  Security     Fast (interactive) · 2 gateway(s) · 23 nodes
  Try          http://pqz7ml….mosaic/   (.mosaic service)
               http://demo-shop.example/   (multi-entry endpoint)
  Authorities  127.0.0.1:17000:dde6c5…
               127.0.0.1:17001:e06d86…
               127.0.0.1:17002:185f89…
```

브라우저가 열리지 않으면 `browser:` 주소를 끝의 무작위 부분까지 통째로 복사해 아무 브라우저에나 붙여 넣으십시오.
`http://127.0.0.1:8118/`만 열면 "not found"가 나옵니다. 끝의 무작위 부분이 내 컴퓨터의 다른 프로그램이 들어오지 못하게
막는 열쇠입니다.

MOSAIC 브라우저에서 해 볼 것:

1. **Try**에 나온 `.mosaic` 주소를 엽니다. 이 페이지는 **출구 노드가 없는** 사이트에서 종단 간 암호화로 왔습니다.
2. 오른쪽 위 차트 아이콘을 눌러 **네트워크 패널**을 엽니다. 아무것도 하지 않아도 커버 트래픽이 계속 흐릅니다.
3. 주소창 왼쪽의 배지를 눌러 페이지가 지나온 경로를 봅니다.

데모는 **Ctrl+C**로 멈춥니다.

데모 망은 내 컴퓨터 안에서만 돌기 때문에 **익명성은 전혀 없습니다**. MOSAIC이 어떻게 움직이는지 보여 주는 용도입니다.

> **0.4.10의 알려진 문제:** 그냥 `mosaic demo`로 띄우면 `http://demo-shop.example/`이 열리지 않습니다. 데모의 출구가 데모
> 사이트 자신의 루프백 주소를 거부하기 때문입니다. 이 사이트를 보려면 `mosaic demo --allow-private`로 띄우십시오.

## 3. 클라이언트를 망에 접속하기

MOSAIC 망은 **디렉터리 권한 서버**로 구별합니다. 운영자가 권한 서버를 `호스트:포트:공개키` 형식으로 공개합니다. 공개
운영 망은 아직 없으니 2단계의 시험용 망으로 연습해 봅니다. 실제 망에 접속할 때도 단계는 같고 권한 서버 줄만 바뀝니다.

**터미널 1**: 시험용 망을 브라우저 없이 띄우고, 프록시 포트를 옮겨 클라이언트가 기본 포트를 쓸 수 있게 합니다.

```bash
mosaic demo --no-browser --socks 9051
```

**터미널 2**: 출력된 `Authorities` 세 줄로 클라이언트 설정을 만들고 접속합니다.

```bash
mosaic init client --dir ~/.config/mosaic \
  --authority 127.0.0.1:17000:<첫째 줄의 키> \
  --authority 127.0.0.1:17001:<둘째 줄의 키> \
  --authority 127.0.0.1:17002:<셋째 줄의 키>

mosaic client --config ~/.config/mosaic/client.toml
```

브라우저가 열리고 터미널에 `MOSAIC 0.4.10 · connected`가 나옵니다. 터미널 1에 나온 `.mosaic` 주소를 열어 보십시오. 세
번째 터미널에서 `mosaic status`를 실행하면 `Loops  N of N came back`이 보여야 합니다. 클라이언트가 보낸 시험 패킷이 망을
돌아 되돌아왔다는 뜻입니다.

| 명령 | 하는 일 |
|---|---|
| `mosaic status` | 브라우저 주소, 망 크기, 트래픽, 루프 상태 |
| `mosaic open` | MOSAIC 브라우저를 다시 엶 |
| Ctrl+C | 접속 끊기 |

데모는 시작할 때마다 권한 서버 키를 새로 만듭니다. 데모를 다시 띄웠다면 `mosaic init client`를 `--force`와 함께 다시
실행하십시오. 실제 망에서는 운영자가 공개한 권한 서버 줄로 위 두 명령을 한 번만 실행하면 됩니다.

## 4. 컨테이너 (Linux 전용)

```bash
docker run --rm --network host ghcr.io/ljw097/mosaic:0.4.10 demo --no-open
```

출력에 나온 `browser:` 주소를 여십시오. 이미지는 x86_64 Linux용입니다. 브라우저와 프록시가 컨테이너 안의 `127.0.0.1`에서만
기다리므로 `-p 8118:8118`로는 접속할 수 없고 `--network host`를 써야 합니다. macOS와 Windows에서는 릴리스 실행 파일을
쓰십시오.

## 5. 문제가 생기면

| 증상 | 해결 |
|---|---|
| `mosaic: error: io: Address already in use` | 8118이나 9050 포트를 다른 프로그램이 쓰고 있습니다(Tor가 9050을 씀). `--socks 9150`이나 `--browser-port 8128`을 붙이십시오 |
| 페이지에 "not found"만 나옴 | 무작위 부분 없이 `http://127.0.0.1:8118/`을 열었습니다. `mosaic open`을 실행하십시오 |
| `mosaic status`가 실행 중인 클라이언트가 없다고 함 | 같은 사용자 계정으로 `mosaic demo`나 `mosaic client`를 먼저 띄우십시오 |
| `demo-shop.example`이 끝내 안 열림 | 0.4.10의 알려진 문제입니다. `mosaic demo --allow-private`로 띄우십시오 |
| 새 클라이언트가 `Loops 0 of 0`에 머묾 | 10~20초 기다리십시오. 클라이언트가 아직 망 정보를 받는 중입니다 |

## 다음 단계

- [사용자 가이드](user-guide.md): 브라우저, 보안 수준, 익명성 지키기
- [시작하기](getting-started.md): 소스에서 빌드하기, SOCKS5 프록시로 다른 프로그램 쓰기
- [운영 가이드](operator-guide.md): 권한 서버, 노드, `.mosaic` 사이트, 엔드포인트 운영
- [자주 묻는 질문](faq.md)
