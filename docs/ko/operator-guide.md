# 운영 가이드

[English](../en/operator-guide.md) · **한국어**

MOSAIC 망의 구성 요소를 실제로 운영하는 방법입니다. 디렉터리 권한 서버, 게이트웨이·믹스·출구 노드, 그리고 `.mosaic`
서비스와 다중 입구 엔드포인트를 다룹니다. 모든 역할은 같은 `mosaic` 실행 파일의 하위 명령입니다.

목차: [망 구성](#1-망-구성) · [요구 사항](#2-요구-사항) · [설치](#3-설치) · [권한 서버](#4-권한-서버-시작) ·
[노드](#5-노드-실행) · [systemd](#6-systemd로-실행) · [컨테이너](#7-컨테이너로-실행) · [키](#8-키) ·
[모니터링](#9-모니터링) · [출구](#10-출구-운영) · [서비스와 엔드포인트](#11-서비스와-엔드포인트) ·
[업그레이드](#12-업그레이드와-망-설정) · [점검표](#13-보안-점검표)

## 1. 망 구성

| 역할 | 하는 일 | 규모 |
|---|---|---|
| **권한 서버** | 노드가 서명한 기술자를 모으고, 주기마다 서명한 노드 목록(합의)을 게시 | 3대 이상, **서로 독립된** 운영 주체. 클라이언트는 그중 `threshold`대가 일치해야 받아들인다 |
| **게이트웨이** | 클라이언트가 접속하는 곳. 우편함을 맡고 Poisson 더미를 내려보낸다 | 여러 대. 클라이언트는 2–3곳을 쓴다 |
| **믹스** | 3계층. 패킷을 붙잡아 두었다가 다시 암호화해 넘긴다 | 계층마다 최소 n대(n = 분할 폭, 최고 수준에서 최대 5), 서로 다른 망·운영자 패밀리 |
| **출구** | 클라이언트 대신 일반 웹사이트와 다중 입구 엔드포인트에 연결 | 여러 대, 서로 다른 망 |

분할의 강도는 경로의 독립성만큼입니다. 노드는 선언한 운영자 **패밀리**, 그다음 공인 /16 대역으로 묶이고, 한 메시지는 같은
그룹을 두 번 지나지 않습니다. 운영하는 모든 노드에 **`family`를 선언**하고, 노드를 여러 사업자에 나누어 두십시오.

## 2. 요구 사항

- 노드마다 Linux 서버(x86_64 또는 aarch64). 적당한 부하의 믹스라면 vCPU 1개, RAM 512MB면 충분합니다. 패킷은 14KB이고
  커버 트래픽이 늘 흐르므로 대역폭은 클라이언트당 하루 GB 단위로 계획하십시오.
- **고정 공인 주소**(IP 또는 DNS 이름)와 열린 TCP 포트 하나(권한 서버 7000, 노드 7100이 기본).
- **정확한 시계**(NTP). 기술자는 ±600초를 벗어나면 거부되고, 키는 1시간마다 바뀝니다.
- 가능하면 그 기계에서 나 대신 인터넷과 통신하는 다른 소프트웨어가 없을 것.

## 3. 설치

플랫폼에 맞는 릴리스를 받아 `SHA256SUMS`로 확인하고 설치합니다.

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar xzf mosaic-v*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 mosaic-v*/mosaic /usr/local/bin/mosaic
sudo useradd --system --home-dir /var/lib/mosaic --shell /usr/sbin/nologin mosaic
sudo install -d -o mosaic -g mosaic -m 0700 /var/lib/mosaic
```

아래에서는 키와 설정을 모두 `mosaic` 사용자가 소유한 `/var/lib/mosaic`에 둡니다.

## 4. 권한 서버 시작

권한 서버 호스트마다:

```bash
sudo -u mosaic mosaic init authority --dir /var/lib/mosaic --public-host dir1.example.org
```

`authority.key`(0600)와 `authority.toml`을 만들고 **권한 서버 스펙**을 출력합니다.

```
Give clients and nodes this authority spec:  dir1.example.org:7000:6f1d…
```

모든 권한 서버의 스펙을 모아 함께 공개하십시오(웹사이트, 서명한 공지). 망의 모든 노드와 클라이언트가 전체 목록과 같은
`threshold`(권한 서버 3대면 보통 2)를 써야 합니다.

`authority.toml`의 선택 설정: `max-per-subnet`(공인 /24당 노드 수, 기본 2), `allowlist`(노드 신원 키 목록 파일. 목록 밖
노드는 거부), `metrics`. 권한 서버는 호스트가 공인 IP 주소가 아닌 기술자를 거부하고, 노드를 받기 전에 그 주소로 링크를 열어
노드가 정말 그 키로 응답하는지 확인합니다. 그래서 권한 서버는 모든 노드의 포트에 닿을 수 있어야 합니다.
`allow-private-hosts`(사설·루프백 주소)는 시험망 전용입니다.

시작합니다(systemd는 §6): `mosaic authority --config /var/lib/mosaic/authority.toml`

또는 스크립트 하나로 Docker에서 모두 처리할 수 있습니다: [`deploy/authority-setup.sh`](../../deploy/authority-setup.sh)
(`sudo bash authority-setup.sh <공인-호스트>`). iptables 포트 열기, 시계 확인, 검증한 릴리스 실행 파일로 로컬 이미지 만들기
(x86_64, aarch64), 키 생성(한 번만), ASN 표 설치(`ASN_FILE`로 첫 권한 서버의 파일을 그대로 쓰고 `ASN_SHA256`으로 확인),
컨테이너 실행, 암호화 백업, 권한 서버 스펙 출력까지 합니다.

### Sybil 저항 설정

권한 서버는 노드마다 기록(처음 본 시각, 10분마다 하는 확인에서 얻은 가동률, ASN)을 키 옆의 `authority.state.json`에 둡니다.
키와 함께 백업하십시오. 그렇지 않으면 다시 설치한 뒤 새 노드와 옛 노드가 똑같아 보입니다. 새 신원은 한 시간에 30개까지
받습니다(`max-new-per-hour`). 큰 망을 처음 세울 때는 올리십시오. 클라이언트는 일주일 이상 살아 있는 것을 본 노드를 우선하므로
**새 노드는 처음 2주 동안 트래픽을 조금만 받습니다.** 의도된 동작입니다.

ASN으로 묶으려면 iptoasn.com의 퍼블릭 도메인 표를 받아 매달 새로 받고, `asn-db`로 가리키십시오.

```bash
curl -sO https://iptoasn.com/data/ip2asn-combined.tsv.gz && gunzip -f ip2asn-combined.tsv.gz
sudo install -o mosaic -m 0644 ip2asn-combined.tsv /var/lib/mosaic/
# authority.toml:  asn-db = "/var/lib/mosaic/ip2asn-combined.tsv"   max-per-asn = 20
```

한 망의 모든 권한 서버가 같은 표를 써야 보고가 일치합니다. 지표: `mosaic_authority_known_nodes`, `mosaic_authority_mature_nodes`.

## 5. 노드 실행

```bash
sudo -u mosaic mosaic init node --role mix --dir /var/lib/mosaic \
  --public-host m1.example.org \
  --authority dir1.example.org:7000:6f1d… --authority dir2.example.org:7000:a9c4… --authority dir3.example.org:7000:1b77…
```

`--role`은 `gateway`, `mix`, `exit` 중 하나입니다. `/var/lib/mosaic/node.toml`에서 `family`(운영하는 모든 노드에 같은 값)를
정하고 나머지를 검토한 뒤 시작합니다.

```bash
sudo -u mosaic mosaic node --config /var/lib/mosaic/node.toml
```

노드는 권한 서버에 등록하고, 다음 **합의 주기**(기본 5분)가 시작될 때 노드 목록에 나타납니다. 지표 엔드포인트(§9)의
`mosaic_node_consensus_nodes`로 확인하십시오.

기술자에는 호스트 이름이 아니라 **IP 주소**가 실립니다. `public-host`가 이름이면 노드가 시작할 때 한 번 해석해 그 주소를
싣습니다 (주소가 바뀌면 노드를 다시 시작하십시오). 기술자의 포트는 권한 서버, 다른 노드, 클라이언트가 닿을 수 있어야 합니다.

자원 상한 (기본값은 대부분의 호스트에 맞습니다. [설정](configuration.md#mosaic-node) 참고): 받는 링크 `max-conns`(4096),
`max-conns-per-ip`(32), `idle-timeout`(120초), 게이트웨이의 `client-rate`(클라이언트 링크당 초당 200 프레임)와
`mailbox-budget-mb`(256). 한 NAT 뒤의 사용자가 많은 게이트웨이는 `max-conns-per-ip`를 올리십시오.

## 6. systemd로 실행

`deploy/systemd/mosaic@.service`는 어떤 역할이든 `mosaic` 사용자로, 엄격한 샌드박스(읽기 전용 시스템, 권한(capability) 없음,
시스템 호출 필터, 전용 /tmp) 안에서 실행합니다. 인스턴스 이름이 하위 명령이자 설정 파일 이름입니다.

```bash
sudo cp deploy/systemd/mosaic@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mosaic@node          # 또는 mosaic@authority, mosaic@serve, mosaic@endpoint
journalctl -u mosaic@node -f                     # JSON 로그
```

`systemctl stop`은 SIGTERM을 보내고, MOSAIC은 1초 안에 깔끔하게 종료합니다.

## 7. 컨테이너로 실행

이미지(`ghcr.io/ljw097/mosaic` 또는 `docker build -t mosaic .`)는 54MB distroless 이미지이고, 비루트 사용자로 실행되며
`/var/lib/mosaic`을 볼륨으로 씁니다.

```bash
mkdir mosaic-data
docker run --rm -v "$PWD/mosaic-data:/var/lib/mosaic" ghcr.io/ljw097/mosaic \
  init node --role mix --dir /var/lib/mosaic --listen 0.0.0.0:7100 --public-host m1.example.org --authority …
docker run -d --name mosaic-node --restart unless-stopped --network host \
  -v "$PWD/mosaic-data:/var/lib/mosaic" ghcr.io/ljw097/mosaic node --config /var/lib/mosaic/node.toml
```

`deploy/docker-compose.yml`에 같은 구성이 compose 파일로 있습니다(읽기 전용 루트 파일시스템, 모든 권한 제거).

테스트넷 노드라면 [`deploy/node-setup.sh`](../../deploy/node-setup.sh)가 위 과정을 한 번에 합니다
(`sudo bash node-setup.sh <family> [mix|gateway|exit] [공인-IP]`): Docker, iptables, 시계, 검증한 릴리스 실행 파일로
만든 이미지, 키, 설정, 컨테이너. 역할을 바꾸거나 업그레이드할 때 다시 실행하면 노드 키는 그대로 둡니다.
`CHECK_ONLY=1`은 권한 서버 목록에 올랐는지 묻습니다. [노드 운영하기](testnet.md#노드-운영하기)를 보십시오.

## 8. 키

| 파일 | 역할 | 유출되면 | 잃어버리면 |
|---|---|---|---|
| `authority.key` | 노드 목록에 서명 | 공격자가 내 이름으로 노드 목록에 서명할 수 있다(그래도 `threshold`대가 필요) | 새로 만들고 스펙을 다시 공개. 클라이언트가 갱신해야 한다 |
| `node.key` | 노드 신원, 링크 키 | 노드를 사칭할 수 있다 | 새 키 = 새 노드 id. 새 노드로 다시 합류 |
| `serve.key` | **그 자체가** `.mosaic` 주소 | 앞으로의 세션에서 서비스를 사칭할 수 있다 | **주소를 잃는다**. 반드시 백업 |
| `endpoint.key` | 엔드포인트 신원, E2E·링크 키 | 사칭할 수 있다(그래도 도메인 TLS에 묶임) | 새로 만들고 `.well-known`을 다시 게시 |

- 키는 0600으로 만들어집니다. 다른 사용자가 읽거나 쓸 수 있는 키 파일로는 시작하지 않습니다. `chmod 600 <파일>`로
  고치십시오 (Kubernetes 시크릿은 `defaultMode: 0400`).
- epoch별 Sphinx 키는 1시간마다 메모리에서 만들고 한 epoch 뒤에 지웁니다. 디스크에는 쓰지 않습니다.
- `serve.key`와 `authority.key`는 암호화된 저장소에 백업하십시오. 노드 키는 바꾸기 쉽습니다.

## 9. 모니터링

노드와 권한 서버는 `metrics`를 설정하면 Prometheus 지표를 제공합니다(루프백이나 내부망에만 여십시오).

```bash
curl -s 127.0.0.1:9101/metrics
curl -s 127.0.0.1:9101/healthz          # "ok"
```

| 지표 | 뜻 | 경보 조건 |
|---|---|---|
| `mosaic_node_packets_in_total` | 받은 Sphinx 패킷 | 증가가 멈춤 (노드 고립) |
| `mosaic_node_packets_relayed_total`, `_delivered_total` | 전달 / 배달 | — |
| `mosaic_node_send_failed_total` | 다음 홉에 보내지 못한 패킷 | 꾸준히 증가 (상대 노드 다운, 망 문제) |
| `mosaic_node_undecryptable_total` | 헤더 인증 실패 | 급증 (시계 오차, 오래된 키, 쓰레기 트래픽) |
| `mosaic_node_replays_total` | 거부한 재전송 | 급증 (능동 재전송 공격) |
| `mosaic_node_replay_cache_full_total` | 캐시가 가득 차 거부한 패킷 | 증가하면 언제든 |
| `mosaic_node_packets_dropped_total` | 정책에 따라 버린 패킷 | 증가 |
| `mosaic_node_replay_cache_entries` | 이번 epoch 재전송 캐시의 태그 수 (400만에서 새 패킷 거부) | 200만 초과 (노드도 경고를 남긴다) |
| `mosaic_node_conns_refused_total`, `mosaic_node_open_links` | 연결 상한으로 거절한 링크 / 지금 열린 링크 | 거절이 늘어남 (연결 폭주, 또는 IP당 상한을 올려야 할 NAT) |
| `mosaic_node_rate_limited_total` | 링크별 속도 제한으로 버린 프레임 | 꾸준히 증가 |
| `mosaic_node_overload_dropped_total` | 지연 대기열이나 우편함 예산이 차서 버린 패킷 | 증가하면 언제든 |
| `mosaic_node_mailboxes`, `mosaic_node_mailbox_bytes`, `mosaic_node_no_mailbox_total` | 게이트웨이 우편함 수, 쌓인 바이트, 등록되지 않은 우편함으로 온 전달 | 바이트가 예산에 가까움 |
| `mosaic_node_consensus_nodes` | 쓰고 있는 노드 목록의 노드 수 | 급감 |
| `mosaic_node_consensus_valid_after_seconds` | 쓰고 있는 주기의 시작 시각 | 지금보다 두 주기 넘게 뒤처짐 |
| `mosaic_authority_registered_nodes`, `_published_services` | 권한 서버 상태 | 급감 |

로그: `--log-format json`(systemd 유닛이 사용)은 한 줄에 JSON 객체 하나를 stderr로 씁니다. 자세함은 `RUST_LOG`로 정합니다
(기본 `info`, 예: `RUST_LOG=mosaic_net=debug`). 노드는 이상 카운터가 바뀌면 기록합니다. 로그에는 다른 노드의 id와 주소가
남지만, 클라이언트의 목적지는 남지 않습니다.

## 10. 출구 운영

출구는 익명 사용자를 대신해 인터넷에 연결하므로, 운영하기 전에 생각해 볼 일이 있습니다.

- **출구 정책**: 사설·루프백·링크 로컬 목적지는 거부합니다. `allow-private`는 테스트망 전용입니다. 운영망에서는 **절대** 켜지
  마십시오(내부망이 드러납니다).
- **신고 대응**: 중계한 트래픽 때문에 남용 신고를 받을 수 있습니다. 이를 받아들이는 사업자에서 운영하고, 역방향 DNS 이름과
  "이 호스트는 익명 네트워크의 출구"라고 설명하는 웹페이지를 두십시오. 트래픽 대부분은 출구가 읽을 수 없는 HTTPS입니다.
- **상위 프록시**: `upstream-proxy = "host:port"`로 나가는 연결을 HTTP CONNECT 프록시로 보낼 수 있습니다(출구 자체 주소를
  분리하고 싶을 때 등). 그래도 출구가 모든 목적지를 직접 해석해 그 주소에 출구 정책을 적용하고, 프록시에는 검사한 IP 주소만
  요청합니다(`CONNECT 203.0.113.7:443`). 프록시가 이름을 해석하지 않으므로 내부 주소로 유도될 수 없습니다. 따라서 프록시를
  써도 출구에서 DNS가 동작해야 합니다.
- 출구는 다중 입구 엔드포인트로 가는 조각(메시지당 하나, 종단 간 암호화)도 나릅니다.

## 11. 서비스와 엔드포인트

**`.mosaic` 서비스**는 로컬 웹 서버를 출구 없이 게시합니다.

```bash
sudo -u mosaic mosaic init serve --dir /var/lib/mosaic --target 127.0.0.1:8080 --authority …
# 출력: Your .mosaic address: http://<32자>.mosaic/
sudo systemctl enable --now mosaic@serve
```

**다중 입구 엔드포인트**는 MOSAIC 사용자가 어떤 출구 하나도 트래픽을 보지 못하게 하면서 내 공개 도메인에 오게 합니다.

```bash
sudo -u mosaic mosaic init endpoint --dir /var/lib/mosaic --domain shop.example \
  --public-host shop.example --backend 443=127.0.0.1:8443
sudo systemctl enable --now mosaic@endpoint
# /var/lib/mosaic/well-known.json 을 https://shop.example/.well-known/mosaic.json 에 게시하고
# 응답 헤더 Mosaic-Endpoint: /.well-known/mosaic.json 을 추가
```

방화벽에서 입구 포트(기본 7001–7003)를 여십시오. 그다음 [호스팅 표준(MHS-1)](hosting-standard.md)을 따르고 사이트를 검사합니다.

```bash
mosaic check --target 127.0.0.1:8080 --site <주소>.mosaic
mosaic check --target 127.0.0.1:8443 --site shop.example --well-known /var/lib/mosaic/well-known.json
```

## 12. 업그레이드와 망 설정

- **업그레이드**: 실행 파일을 바꾸고 다시 시작합니다(`systemctl restart mosaic@node`). 노드를 다시 시작하면 잠시 경로에서
  빠지지만 분할이 흡수합니다. 노드는 한 대씩 업그레이드하십시오.
- **프로토콜 판**: 노드는 다른 프로토콜 판의 링크를 거부합니다(현재 `MOSAIC/2`). 프로토콜이 바뀌면 변경 기록에 공지하고,
  망 전체가 업그레이드해야 합니다.
- **합의 주기**(`MOSAIC_CONSENSUS_PERIOD`, 기본 300초)와 **epoch 길이**(`MOSAIC_EPOCH_LEN`, 기본 3600초)는 망의 **모든 권한
  서버, 노드, 클라이언트에서 같아야** 합니다. 망 전체가 함께 바꾸지 않는 한 운영 중에 바꾸지 마십시오.
- 새 노드는 다음 주기 경계에 나타나고, 사라진 노드는 기술자가 만료되면(1시간) 빠집니다.

## 13. 보안 점검표

- [ ] 권한 서버를 서로 독립된 운영 주체가, 서로 다른 망과 관할권에서 운영한다.
- [ ] 운영하는 모든 노드에 `family`를 설정했다.
- [ ] 모든 기계의 시계를 NTP로 맞췄다.
- [ ] 키는 0600, `mosaic` 소유. `serve.key`와 `authority.key`는 암호화해 백업했다.
- [ ] 지표 엔드포인트는 루프백이나 내부망에만 묶었다.
- [ ] 테스트망이 아닌 곳에서는 `allow-private`(출구)와 `allow-private-hosts`(권한 서버)가 꺼져 있다.
- [ ] 모든 노드의 `public-host`가 공인 IP 주소(또는 그 주소로 해석되는 이름)이고, 권한 서버에서 닿는다.
- [ ] 노드·서비스 호스트에 외부로 연결하는 다른 서비스가 없다(특히 `.mosaic`).
- [ ] 서비스와 엔드포인트가 `mosaic check`(MHS-1)를 통과한다.
- [ ] 릴리스 실행 파일을 `SHA256SUMS`로 확인했고, 최신으로 유지한다.
