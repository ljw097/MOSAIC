# MOSAIC

[English](README.md) · **한국어** · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

**M**ix-network **O**verlay with **S**phinx, **A**nonymous **I**nternet access and **C**over traffic

MOSAIC은 브라우저를 함께 갖춘 익명 통신 네트워크입니다. 네트워크 운영자, 통신사, 수동 감시자, 악성 중계 노드, 국가급
공격자까지도 통신 **내용**과 **누가 누구와 통신하는지**를 알아내지 못하게 하도록 설계했습니다.

> ⚠️ **연구용 프로토타입입니다.** 독립 보안 감사를 받지 않았고 공개 운영 망도 아직 없습니다. 익명성에 안전이 걸려 있다면
> Tor Browser를 쓰십시오. 먼저 [왜 MOSAIC인가](docs/ko/why.md)와 [위협 모델](docs/ko/threat-model.md)을 읽어 주십시오.

![.mosaic 서비스를 열고 네트워크 패널을 펼친 MOSAIC 브라우저](docs/assets/browser.png)

## 무엇이 다른가

| | |
|---|---|
| **분할 다중 경로 (◇ 마름모)** | 모든 메시지를 노드가 겹치지 않는 경로로 k-of-n 분할합니다. 어떤 노드도 메시지당 조각 하나보다 많이 보지 못하고, 경로 n−k개를 잃어도 메시지는 도착합니다 |
| **모든 계층이 포스트-양자** | 링크, 모든 Sphinx 패킷 계층, 종단 간 암호화가 X25519와 ML-KEM-768을 함께 씁니다. 둘 중 하나만 버텨도 녹화된 트래픽은 안전합니다 |
| **믹싱과 커버 트래픽** | 홉마다의 무작위 지연과 늘 흐르는 Poisson 커버 트래픽이 *언제*, *얼마나* 통신하는지를 숨깁니다 |
| **출구가 없거나, 하나에 몰리지 않음** | `.mosaic` 서비스에는 출구가 아예 없고, 다중 입구 엔드포인트는 여러 출구에서 온 조각을 직접 합칩니다. 일반 사이트는 HTTPS 전용에 사이트마다 출구가 따로입니다 |
| **새지 않는 브라우저** | 페이지 스크립트를 실행하지 않고, 모든 사용자가 같은 헤더를 보내며, 사이트마다 출구와 쿠키가 따로입니다. 정화기는 브라우저와 같은 HTML·URL 파서를 씁니다 |
| **메모리 안전, 교차 검증** | `unsafe`를 금지하고 키를 메모리에서 지우는 Rust 구현, 퍼징한 파서, 독립된 두 번째 구현에서 얻은 바이트 단위 테스트 벡터 |

## 빠른 시작

[v0.4.10 릴리스](https://github.com/ljw097/MOSAIC/releases/tag/v0.4.10)에서 내 시스템용 실행 파일(Linux, macOS, Windows)을
받아 `SHA256SUMS`로 확인한 다음:

```bash
mosaic demo --lang ko   # 내 컴퓨터 안에 망 전체. MOSAIC 브라우저가 저절로 열립니다
```

**Try** 아래 나온 `.mosaic` 주소를 열어 보십시오. 그 페이지는 출구 노드가 없는 서비스에서 왔습니다. Ctrl+C로 멈춥니다.

**처음이라면 [빠른 시작](docs/ko/quickstart.md)을 따라 하십시오.** OS별 내려받기와 검증, 브라우저 열기, 클라이언트를 망에
접속하기까지 단계별로 안내합니다. 소스 빌드와 SOCKS5 프록시는 [시작하기](docs/ko/getting-started.md)에 있습니다.

`--authority` 없이 실행한 `mosaic client`는, 권한 서버가 릴리스에 들어간 뒤부터 [공개 테스트넷](docs/ko/testnet.md)에
붙습니다. 테스트넷은 감사를 받지 않았고 자원봉사자가 운영하며 익명성을 보장하지 않습니다.

## 문서

| | |
|---|---|
| [빠른 시작](docs/ko/quickstart.md) | 내려받기, 검증, 브라우저 열기, 접속 (10분) |
| [시작하기](docs/ko/getting-started.md) | 설치, 데모 체험, 접속 |
| [사용자 가이드](docs/ko/user-guide.md) | 브라우저, 보안 수준, 익명성 지키기 |
| [운영 가이드](docs/ko/operator-guide.md) | 권한 서버, 노드, 출구, 서비스, 엔드포인트 실제 운영 (systemd, 컨테이너, 지표) |
| [설정 레퍼런스](docs/ko/configuration.md) | 모든 명령, 플래그, 설정 키, 환경 변수 |
| [호스팅 표준 (MHS-1)](docs/ko/hosting-standard.md) | `.mosaic` 사이트와 엔드포인트의 규칙. `mosaic check`가 검사 |
| [왜 MOSAIC인가](docs/ko/why.md) | VPN, Tor, Nym과 비교. 맞는 사람과 맞지 않는 사람 |
| [위협 모델](docs/ko/threat-model.md) | 누구로부터 무엇을 지키는가, 검토 기록, 한계, 로드맵 |
| [프로토콜 명세](docs/ko/protocol.md) | 패킷, 링크, 분할, 서비스, 엔드포인트, 디렉터리 |
| [구조](docs/ko/architecture.md) | 코드 구성, 요청 흐름, 검증, 릴리스 |
| [자주 묻는 질문](docs/ko/faq.md) | |
| [공개 테스트넷](docs/ko/testnet.md) | 쓰는 법, 지켜 주지 못하는 것, 노드 운영하기 |

모든 문서는 [영어](docs/en/)와 한국어로 있고, 시작하기는 [일본어](docs/ja/getting-started.md)와
[중국어 간체](docs/zh-CN/getting-started.md)로도 있습니다. 영어판이 정본입니다. 색인: [docs/](docs/README.md)

## 노드 운영과 테스트넷 지원

공개 테스트넷은 예산 없이 운영하며, 게이트웨이·믹스·출구를 자원봉사자에게서 받습니다. 고정 공인 IP가 있는 Linux
서버가 있다면 [노드 운영하기](docs/ko/testnet.md#노드-운영하기)를 보고
[노드 운영 신청 이슈](https://github.com/ljw097/MOSAIC/issues/new?template=node-operator.yml)를 열어 주십시오.
그다음으로 도움이 되는 것은 호스팅 크레딧입니다. 후원자는 설계에 권한이 없고 우선 접속도 받지 않습니다.

## 저장소 구성

```
crates/            Rust 구현: mosaic-core, mosaic-net, mosaic-browser, mosaic-cli (실행 파일 `mosaic`)
deploy/            systemd 유닛, docker-compose 예시
docs/              문서 (en, ko, ja, zh-CN)
```

## 빌드와 테스트

```bash
cargo test --release                                       # 단위·속성·벡터·망 테스트
cargo build --release -p mosaic-cli
docker build -t mosaic .                                   # 54MB distroless 이미지
```

[CONTRIBUTING.md](CONTRIBUTING.md)를 보십시오. 보안 문제는 [SECURITY.md](SECURITY.md)에 적힌 대로 비공개로 알려 주십시오.
변경 내역은 [CHANGELOG.md](CHANGELOG.md)에 있습니다.

## 라이선스

[Apache License 2.0](LICENSE).
