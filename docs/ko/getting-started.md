# 시작하기

[English](../en/getting-started.md) · **한국어** · [日本語](../ja/getting-started.md) · [简体中文](../zh-CN/getting-started.md)

몇 분 안에 내 컴퓨터에서 MOSAIC을 실행해 봅니다. 먼저 내 컴퓨터 안에 망 전체를 띄워 보고, 그다음 실제 망에 접속합니다.

> ⚠️ MOSAIC은 연구용 프로토타입입니다. 독립 보안 감사를 받지 않았고, 공개 운영 망도 아직 없습니다.
> 익명성에 안전이 걸려 있다면 Tor Browser를 쓰십시오. 누구에게 맞는지는 [why.md](why.md)를 보십시오.

## 1. 설치

MOSAIC은 `mosaic`이라는 프로그램 하나입니다. 아래 중 한 가지 방법으로 받습니다.

**패키지 관리자**:

```bash
brew install ljw097/mosaic/mosaic        # macOS, Linux (Homebrew)
winget install ljw097.MOSAIC             # Windows
```

**릴리스 내려받기**(Linux x86_64/aarch64, macOS Intel/Apple Silicon, Windows): [릴리스 페이지](https://github.com/ljw097/MOSAIC/releases)에서
받아 압축을 풀고 `mosaic`을 `PATH`에 둡니다. 같은 릴리스의 `SHA256SUMS`로 내려받은 파일을 확인하십시오.
그 전에 `SHA256SUMS`가 이 저장소의 릴리스 워크플로가 서명한 것인지 [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)으로
확인합니다(키 없는 서명. 파일별로는 `gh attestation verify <archive> -R ljw097/MOSAIC`도 됩니다).

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/ljw097/MOSAIC/\.github/workflows/release\.yml@refs/(tags/v.+|heads/main)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf mosaic-v*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 mosaic-v*/mosaic /usr/local/bin/mosaic
```

**소스에서 빌드**(Rust 1.88 이상):

```bash
git clone https://github.com/ljw097/MOSAIC && cd MOSAIC
cargo build --release          # 실행 파일은 target/release/mosaic
```

**컨테이너**:

```bash
docker run --rm --network host ghcr.io/ljw097/mosaic:0.4.10 demo --no-open   # Linux only
```

설치를 확인합니다: `mosaic --version`

## 2. 체험: 내 컴퓨터 안의 망 전체

```bash
mosaic demo
```

실제 망이 갖춘 것(권한 서버 3대, 게이트웨이 3대, 3계층 믹스 15대, 출구 5대)과 데모 `.mosaic` 서비스, 데모 다중 입구
엔드포인트, 그리고 내 클라이언트를 한 프로세스에 띄웁니다. 몇 초 뒤 평소 쓰는 브라우저에 MOSAIC 브라우저가 열리고,
터미널에 다음과 같이 나옵니다.

```
  MOSAIC 0.4.10 · demo network ready
  ────────────────────────────────────────────────────────────
  browser:     http://127.0.0.1:8118/3f9c…/   (opened)
  SOCKS5       socks5h://127.0.0.1:9050   (for other apps)
  Security     Fast (interactive) · 2 gateway(s) · 23 nodes
  Try          http://kykiv2…ahc.mosaic/   (.mosaic service)
               http://demo-shop.example/   (multi-entry endpoint)
```

MOSAIC 브라우저에서 해 볼 것:

1. **Try**에 나온 `.mosaic` 주소를 엽니다. 이 페이지는 **출구 노드가 없는** 서비스에서 종단 간 암호화로 왔습니다.
2. `http://demo-shop.example/`을 엽니다. 요청이 여러 출구를 거친 조각으로 서버에 도착했습니다.
3. 오른쪽 위 그래프 아이콘으로 **네트워크 패널**을 엽니다. 아무것도 하지 않을 때도 커버 트래픽이 흐르는 것과 루프 왕복 시간이 보입니다.
4. 주소창 왼쪽 배지를 누르면 페이지가 지나온 경로가 보입니다.

데모 망은 내 컴퓨터 안에만 있으므로 **익명성은 전혀 없습니다**. MOSAIC이 어떻게 동작하는지 보기 위한 것입니다.
**Ctrl+C**로 멈춥니다.

유용한 옵션: `--no-open`(브라우저를 열지 않음), `--lang ko`(한국어 UI), `--allow-private`(데모 출구가 내 컴퓨터의 서버에도
접속하게 함, 예: 로컬 테스트 사이트).

## 3. 실제 망에 접속

MOSAIC 망은 **디렉터리 권한 서버**로 식별합니다. 망 운영자가 `호스트:포트:공개키` 형식으로 공개합니다. 그것으로 클라이언트
설정을 만듭니다.

```bash
mosaic init client --dir ~/.config/mosaic \
  --authority dir1.example.org:7000:6f1d…  \
  --authority dir2.example.org:7000:a9c4…  \
  --authority dir3.example.org:7000:1b77…
```

`~/.config/mosaic/client.toml`이 생깁니다(주석이 달려 있으니 언제든 고치면 됩니다). 그다음 접속합니다.

```bash
mosaic client --config ~/.config/mosaic/client.toml
```

브라우저가 자동으로 열립니다(설정의 `open = true`). 클라이언트가 도는 동안:

| 명령 | 하는 일 |
|---|---|
| `mosaic status` | 브라우저 주소, 망 크기, 게이트웨이, 트래픽, 루프 상태 |
| `mosaic open` | MOSAIC 브라우저를 다시 열기 |
| Ctrl+C | 접속 끊기 |

Linux에서 로그인할 때 클라이언트를 자동으로 시작하려면 `deploy/systemd/mosaic-client.service`와
[사용자 가이드](user-guide.md#클라이언트를-백그라운드로-실행)를 보십시오.

## 4. 다른 프로그램도 MOSAIC으로

클라이언트는 `127.0.0.1:9050`의 SOCKS5 프록시이기도 합니다. **socks5h**를 쓰십시오(호스트 이름을 내 컴퓨터가 아니라 출구에서 해석).

```bash
curl --socks5-hostname 127.0.0.1:9050 https://example.com
```

*모든* 연결을 프록시로 보내는 프로그램만 안전합니다. MOSAIC 브라우저가 아닌 일반 브라우저는 여러 경로로 새어 나갑니다
(DNS, WebRTC, 지문). 일반 브라우저가 꼭 필요하면 호환 모드를 쓰십시오: `mosaic client --config … --chromium`
([사용자 가이드](user-guide.md#호환-모드-chromium) 참고).

## 5. 다음 단계

- [사용자 가이드](user-guide.md): 브라우저, 보안 수준, 익명성을 지키는 법
- [운영 가이드](operator-guide.md): 권한 서버, 노드, 서비스, 엔드포인트를 실제로 운영하기
- [설정 레퍼런스](configuration.md): 모든 명령, 플래그, 설정 키
- [자주 묻는 질문](faq.md)
