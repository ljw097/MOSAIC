# 설정과 명령 레퍼런스

[English](../en/configuration.md) · **한국어**

MOSAIC에 지시할 수 있는 모든 것을 한곳에 모았습니다. `mosaic <명령> --help`도 같은 내용을 보여 줍니다.

## 설정 파일

모든 명령은 `--config 파일`을 받습니다. TOML 파일이고, 키는 그 명령의 플래그 이름입니다(`public-host`와 `public_host` 모두
됨). 파일의 값이 먼저 적용되고, **명령행에 직접 준 플래그가 이깁니다**. 여러 번 줄 수 있는 플래그(`authority`, `backend`,
`endpoint-file`, `path`)는 TOML 배열로 씁니다. 켜고 끄는 플래그는 `true`로 켭니다.

```toml
# client.toml
authority = ["dir1.example.org:7000:6f1d…", "dir2.example.org:7000:a9c4…", "dir3.example.org:7000:1b77…"]
threshold = 2
profile = "interactive"
socks = 9050
browser-port = 8118
lang = "ko"
open = true
```

한 파일에 여러 역할을 담으려면 명령 이름의 표를 씁니다. 그 표가 있으면 표를, 없으면 최상위 키를 씁니다.

```toml
[node]
role = "mix"
key = "/var/lib/mosaic/node.key"

[client]
profile = "balanced"
```

`mosaic init <역할>`이 역할마다 주석이 달린 출발점을 만들어 줍니다.

## 전역 옵션

| 옵션 | 뜻 |
|---|---|
| `--config 파일` | 설정 파일(위) |
| `-v`, `--verbose` | 디버그 로그 (클라이언트에서는 목적지가 남으니 민감한 사용 중에는 피할 것) |
| `-q`, `--quiet` | 경고만 |
| `--log-format text\|json` | 로그 형식. `json`은 한 줄에 객체 하나 (journald, Loki 등) |
| `-V`, `--version` | 버전 출력 |

## 사용자용 명령

### `mosaic demo` (별칭 `testnet`)

완전한 로컬 망(권한 서버 3대, 게이트웨이, 3계층 믹스, 출구), 데모 `.mosaic` 서비스와 다중 입구 엔드포인트, 브라우저가 딸린
클라이언트를 띄웁니다. `--no-open`이 아니면 브라우저를 엽니다. 체험용이며 익명성은 없습니다.

| 옵션 | 기본값 | 뜻 |
|---|---|---|
| `--base-port` | 17000 | 데모 노드의 첫 포트 |
| `--gateways` | 3 | 게이트웨이 수 |
| `--mixes` | 5 | 계층당 믹스 수 |
| `--exits` | 5 | 출구 수 |
| `--allow-private` | 끔 | 출구가 내 컴퓨터나 LAN의 서버에도 접속 (로컬 사이트 시험용) |
| `--upstream-proxy` | — | 출구가 이 HTTP CONNECT 프록시를 거쳐 접속, `host:port` |
| + 브라우저 옵션 | | 아래 참고 |

### `mosaic client`

망에 접속하고 브라우저와 SOCKS5 프록시를 실행합니다.

| 옵션 | 기본값 | 뜻 |
|---|---|---|
| `--authority` | — | 디렉터리 권한 서버 `host:port:pubkey` (각각 반복). 주면 내장 목록은 무시한다 |
| `--network` | `testnet` | `--authority`가 없을 때 붙을 망: `testnet`(실행 파일에 내장된 [공개 테스트넷](testnet.md) 목록) 또는 `none` |
| `--threshold` | 과반수 | 노드를 받아들이려면 일치해야 하는 권한 서버 수 (기본: `--authority` 목록의 과반수. 망이 공개한 값을 쓸 것) |
| `--profile` | `interactive` | 보안 수준: `interactive`(빠름), `balanced`(균형), `paranoid`(최고) |
| `--endpoint-file` | — | 미리 등록할 신뢰 엔드포인트 기술자 JSON (반복) |
| + 브라우저 옵션 | | 아래 참고 |

### 브라우저 옵션 (`demo`와 `client`)

| 옵션 | 기본값 | 뜻 |
|---|---|---|
| `--socks` | 9050 | 로컬 SOCKS5 포트 (항상 127.0.0.1). SOCKS 사용자명은 로그인이 아니라 스트림 격리 키이고, 비밀번호는 무시한다. 이 포트에 닿는 것은 누구나 내 클라이언트를 쓸 수 있다 |
| `--browser-port` | 8118 | 로컬 브라우저 포트 (127.0.0.1) |
| `--no-browser` | — | SOCKS5만 |
| `--open` / `--no-open` | `client`: 끔, `demo`: 켬 | 평소 브라우저로 MOSAIC 브라우저 열기 |
| `--lang` | `en` | UI 언어: `en`, `ko` |
| `--chromium` | 끔 | 호환 모드: MOSAIC에 묶인 Chromium/Chrome 실행 |
| `--chromium-path` | 자동 | Chromium/Chrome 실행 파일 |
| `--allow-js` | 끔 | 호환 모드에서 자바스크립트 허용 (더 약함) |

### `mosaic status`, `mosaic open`

떠 있는 클라이언트의 상태(브라우저 주소, 보안 수준, 망 크기, 게이트웨이, 스트림, 트래픽, 루프 상태)를 보여 주거나 브라우저를
다시 엽니다. 작은 상태 파일로 클라이언트를 찾습니다(`MOSAIC_STATE_DIR` 참고). 떠 있는 클라이언트가 없으면 종료 코드 1.

## 운영자용 명령

### `mosaic init <authority|node|client|serve|endpoint>`

`--dir`(기본: 현재 디렉터리)에 키(0600)와 주석이 달린 `<역할>.toml`을 만들고, 다음에 할 일을 알려 줍니다. `--force` 없이는
이미 있는 파일을 덮어쓰지 않습니다.

| 옵션 | 쓰는 역할 | 뜻 |
|---|---|---|
| `--dir` | 모두 | 키와 설정을 쓸 곳 |
| `--role` | node | `gateway`, `mix`, `exit` |
| `--public-host` | authority, node, endpoint | 공개 호스트 이름 또는 IP |
| `--listen` | authority, node | 대기 주소 |
| `--authority` | node, client, serve | 권한 서버 스펙 (반복). 없으면 설정 파일에 `network = "testnet"`을 쓴다 |
| `--network` | node, client, serve | `testnet`(기본) 또는 `none` |
| `--threshold` | node, client, serve | 일치 기준 (기본: 권한 서버 3대 이상이면 2, 아니면 1) |
| `--target` | serve | 백엔드 `host:port` |
| `--domain`, `--backend` | endpoint | 공개 도메인. `가상포트=host:port` (반복) |
| `--force` | 모두 | 이미 있는 파일 덮어쓰기 |

### `mosaic authority`

| 옵션 | 기본값 | 뜻 |
|---|---|---|
| `--key` | 필수 | 서명 키 파일 (없으면 만듦) |
| `--listen` | `0.0.0.0:7000` | 대기 주소 |
| `--public-host` | 대기 호스트 | 권한 서버 스펙에 찍히는 이름 |
| `--max-per-subnet` | 2 | 공인 /24(IPv6 /48)당 노드 수. 0 = 제한 없음 |
| `--allowlist` | — | 허가할 노드 신원 키 목록 파일 (hex, 한 줄에 하나, `#` 주석) |
| `--allow-private-hosts` | 끔 | 사설·루프백 주소의 노드도 받는다 (**시험망 전용**) |
| `--no-verify-reachability` | 끔 | 등록하는 노드가 그 주소에서 링크 키로 응답하는지 확인하지 않는다 |
| `--max-new-per-hour` | 30 | 한 시간에 받는 새 노드 신원 수. 0 = 무제한 |
| `--probe-interval` | 600 | 등록된 모든 노드에 도달성 확인을 하는 간격(초, 가동률·생존). 0 = 끔 |
| `--state` | `<키>.state.json` | 노드 기록(처음 본 시각, 가동률, ASN). 다시 시작해도 유지 |
| `--asn-db` | — | iptoasn.com `ip2asn-combined.tsv` 형식의 IP → ASN 표. 있으면 클라이언트가 ASN으로 노드를 묶는다 |
| `--max-per-asn` | 0 | ASN당 노드 수 (`--asn-db` 필요). 0 = 무제한 |
| `--metrics` | — | Prometheus 엔드포인트, 예: `127.0.0.1:9100` |

시작할 때 `authority spec: host:port:pubkey`를 출력합니다.

### `mosaic node`

| 옵션 | 기본값 | 뜻 |
|---|---|---|
| `--role` | 필수 | `gateway`, `mix`, `exit` |
| `--key` | 필수 | 노드 키 파일 (없으면 만듦) |
| `--listen` | `0.0.0.0:7100` | 대기 주소 |
| `--public-host` | 대기 호스트 | 다른 쪽이 접속할 IP 주소. 호스트 이름은 시작할 때 한 번 해석한다. 기술자에는 IP 주소만 실린다 |
| `--authority`, `--threshold` | —, 과반수 | 권한 서버와 일치 기준 |
| `--network` | `testnet` | `--authority`가 없을 때 붙을 망: `testnet`(실행 파일에 내장된 [공개 테스트넷](testnet.md) 목록) 또는 `none` |
| `--max-conns`, `--max-conns-per-ip` | 4096, 32 | 받는 링크 수 (전체, 출발 주소당) |
| `--idle-timeout` | 120 | 프레임이 없으면 링크를 닫기까지의 초 |
| `--client-rate` | 200 | 게이트웨이: 클라이언트 링크 하나의 초당 FORWARD 프레임 (순간 허용량은 두 배) |
| `--client-rate-per-ip` | 1600 | 게이트웨이: 같은 값을 한 IPv4 주소 또는 IPv6 /64의 모든 클라이언트 링크에 합쳐서 |
| `--unauthenticated-rate` | 20000 | 노드 신원을 증명하지 않은 모든 링크를 합친 초당 프레임 |
| `--node-rate` | 5000 | 인증한 노드 하나가 (모든 링크 합쳐) 초당 보낼 수 있는 PACKET 프레임 |
| `--replay-share` | 0.25 | 출발지 하나(노드 또는 미인증 주소)가 채울 수 있는 epoch 재전송 캐시의 몫 |
| `--mailbox-budget-mb` | 256 | 게이트웨이: 우편함 메시지에 쓰는 메모리 |
| `--max-clients` | 0 | 게이트웨이: 동시에 받는 클라이언트와 서비스 수 (0 = 제한 없음). 항상 켜 둔 클라이언트 하나가 하루 약 55 GB를 쓴다. 넘으면 `BUSY`를 받는다 ([프로토콜 §3](protocol.md#3-링크-계층)). 다른 노드의 링크는 세지 않는다 |
| `--family` | — | 운영자 패밀리 (내 모든 노드에 같은 값) |
| `--loop-rate` | 1.0 | 노드 루프 커버, 초당 패킷 |
| `--downstream-rate` | 30.0 | 게이트웨이: 클라이언트마다 초당 내려보내는 패킷 |
| `--allow-private` | 끔 | 출구: 사설 목적지 허용 (**테스트망 전용**) |
| `--upstream-proxy` | — | 출구: 나가는 연결을 HTTP CONNECT 프록시로 |
| `--metrics` | — | Prometheus 엔드포인트, 예: `127.0.0.1:9101` |

### `mosaic serve`

로컬 웹 서버를 `.mosaic` 서비스로 게시하고 주소를 출력합니다.

| 옵션 | 기본값 | 뜻 |
|---|---|---|
| `--key` | 필수 | 서비스 키 파일. **그 자체가** 주소이니 백업할 것 |
| `--target` | 필수 | 백엔드 `host:port` (루프백) |
| `--authority`, `--threshold`, `--network` | —, 과반수, `testnet` | `mosaic client`와 같음 |
| `--profile` | `interactive` | 서비스 자체 클라이언트의 보안 수준 |

### `mosaic endpoint`

| 옵션 | 기본값 | 뜻 |
|---|---|---|
| `--key` | 필수 | 엔드포인트 키 파일 |
| `--domain` | 필수 | 공개 도메인 |
| `--listen` | `0.0.0.0` | 입구 포트의 대기 주소 |
| `--public-host` | 필수 | 출구가 접속할 호스트 이름 또는 IP |
| `--ports` | `7001,7002,7003` | 입구 포트 |
| `--backend` | 필수 | `가상포트=host:port` (반복), 예: `443=127.0.0.1:8443` |
| `--well-known-out` | — | 서명한 `.well-known/mosaic.json`을 여기에 씀 |

### `mosaic check`

[호스팅 표준(MHS-1)](hosting-standard.md)에 맞는지 검사합니다. MUST 위반이 있으면 종료 코드 1.

| 옵션 | 뜻 |
|---|---|
| `--target` | 직접 검사할 백엔드, `host:port` |
| `--site` | 사이트의 `.mosaic` 주소 또는 엔드포인트 도메인 |
| `--path` | 검사할 경로 (반복, 기본 `/`) |
| `--well-known` | 검증할 엔드포인트 기술자 파일 |

### `mosaic keygen --out 파일`

노드 키 파일을 만들고 노드 id를 출력합니다.

## 환경 변수

| 변수 | 기본값 | 뜻 |
|---|---|---|
| `RUST_LOG` | `info` | 로그 필터, 예: `warn`, `mosaic_net=debug` |
| `MOSAIC_CONSENSUS_PERIOD` | 300 | 합의 주기(초). **망 전체에서 같아야 함** |
| `MOSAIC_EPOCH_LEN` | 3600 | Sphinx 키 epoch(초). **망 전체에서 같아야 함** |
| `MOSAIC_STATE_DIR` | `$XDG_RUNTIME_DIR/mosaic` 또는 사용자별 임시 디렉터리 | 떠 있는 클라이언트가 `status`·`open`용으로 브라우저 주소를 적어 두는 곳 |

## 포트

| 포트 | 누가 | 노출 |
|---|---|---|
| 7000/tcp | 권한 서버 | 공개 |
| 7100/tcp | 노드 | 공개 |
| 7001–7003/tcp | 엔드포인트 입구 | 공개 |
| 9050/tcp | 클라이언트 SOCKS5 | 루프백만 |
| 8118/tcp | 클라이언트 브라우저 | 루프백만 |
| 9100/9101/tcp | 지표 (켰을 때) | 루프백 또는 내부망만 |

## 파일

| 경로 | 내용 |
|---|---|
| `<dir>/<역할>.key` | 키 (0600). hex 필드의 JSON. `authority.key`만 hex Ed25519 시드. 다른 사용자가 읽거나 쓸 수 있는 키 파일은 시작할 때 거부한다 |
| `<dir>/<역할>.toml` | `mosaic init`이 만든 설정 |
| `$MOSAIC_STATE_DIR/client.json` | 떠 있는 클라이언트의 브라우저 URL(접근 토큰 포함)과 SOCKS 주소 (0600, 종료 시 삭제) |
