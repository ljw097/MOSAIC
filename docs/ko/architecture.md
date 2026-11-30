# 구조

[English](../en/architecture.md) · **한국어**

코드가 어떻게 나뉘어 있는지, 요청이 그 안을 어떻게 지나가는지, 어떻게 검증하는지를 설명합니다. 와이어 형식은
[protocol.md](protocol.md)에 있습니다.

## 저장소 구성

```
crates/
  mosaic-core/      프로토콜 로직, 입출력 없음: 암호, PQ Sphinx, 분할, 셀, E2E, 링크 핸드셰이크, 디렉터리
  mosaic-net/       tokio 위의 네트워킹: 노드, 권한 서버, 클라이언트, SOCKS5, .mosaic 서비스, 엔드포인트, 테스트망
  mosaic-browser/   브라우저 서버: HTML/CSS 정화기, HTTP 페처(rustls), 쿠키 저장소, 셸 정적 파일, 다국어 문자열
  mosaic-cli/       실행 파일 `mosaic`: 명령, 설정 파일, init, 지표, status, check(MHS-1)
reference/python/   참조 구현이자 상호운용 검증기 (pytest. Rust 상호운용과 혼합 망 포함)
deploy/             systemd 유닛, docker-compose 예시
docs/               en/(정본), ko/, ja/, zh-CN/, assets/
Dockerfile, .github/workflows/   컨테이너 이미지, CI, 태그 기반 릴리스
```

### mosaic-core (입출력 없음)

순수 함수와 상태 기계입니다. 소켓이 없고, 시각은 넘겨받을 때만 씁니다. `#![forbid(unsafe_code)]`, `clippy::unwrap_used` 금지,
비밀은 `Zeroizing` 버퍼에 둡니다.

| 모듈 | 책임 |
|---|---|
| `crypto` | CSPRNG, X25519, ML-KEM-768, Ed25519, 키 있는 BLAKE2b, HKDF, ChaCha20, LIONESS, AEAD |
| `sphinx` | 홉 키, 패킷 생성과 처리, SURB (§2) |
| `split` | k-of-n 분할(GF(2^8)의 Rabin IDA + Shamir)과 상한이 있는 재조립기 (§4) |
| `cells` | 종단 셀과 SURB 묶음 직렬화 (§5) |
| `e2e` | 하이브리드 래칫을 쓰는 서비스·엔드포인트 E2E 세션 (§6) |
| `wire` | 링크 핸드셰이크와 고정 길이 프레임 (§3) |
| `directory` | 기술자, 서명, 정규 JSON, 합의 계산과 투표 (§9) |
| `bin/mosaic-interop` | Python 상호운용 테스트가 쓰는 JSON-lines 도구 |

### mosaic-net

| 모듈 | 책임 |
|---|---|
| `node` | 게이트웨이/믹스/출구: 링크 수락, Sphinx 처리, 재전송 캐시, 우편함, Poisson 하향과 루프 커버, 합의 갱신 |
| `directory_net` | 권한 서버(주기 스냅숏), 등록, 합의 받기, 노드 키 |
| `client` | Poisson 일정의 게이트웨이 레인, 독립 그룹 기반 경로 선택, 분할, SURB 공급, 스트림, 재조립 |
| `socks` | 로컬 SOCKS5 (CONNECT, 사용자명 = 격리 키) |
| `exit` | 출구와 백엔드 로직: 목적지·백엔드로 TCP 연결, 응답 SURB, 엔드포인트 조각 |
| `service`, `endpoint`, `e2e_rx` | `.mosaic` 서비스 호스트, 다중 입구 엔드포인트 호스트, E2E 수신기 |
| `testnet` | `mosaic demo`가 쓰는 프로세스 내 망 |

### mosaic-browser

`server`(셸 경로, API, 보안 헤더), `sanitizer`(html5ever의 WHATWG 토크나이저, WHATWG URL 파서, 기본 거부 방식의 URL·CSS 재작성),
`fetcher`(SOCKS + rustls, 격리 키별 keep-alive 연결 풀, RFC 6265bis 쿠키, 상한 있는 압축 해제), `psl`(Public Suffix List),
`i18n`(`i18n/*.json`의 문자열). 셸 자체는 `static/`의 정적 HTML/CSS/JS이고 실행 파일에 들어갑니다. Python 참조 구현도 같은
파일을 씁니다.

## 웹 요청이 지나는 길

```
평소 브라우저 ──HTTP──▶ mosaic-browser (127.0.0.1:8118)
                          │ 정화·재작성, 쿠키, HTTPS 전용
                          ▼
                       SOCKS5 (127.0.0.1:9050) ──▶ 클라이언트
                          │ 셀 → k-of-n 분할 → Sphinx 패킷 n개 (독립 경로마다 하나)
                          ▼
   게이트웨이 1 ─┐     L1 ── L2 ── L3     ┌─▶ 출구 ──TCP/TLS──▶ 웹사이트
   게이트웨이 2 ─┼──▶  (Poisson 지연,     ├─▶ 서비스 (.mosaic, 출구 없음)
                ┘     서로 다른 그룹)     └─▶ 여러 출구 ──▶ 엔드포인트 입구 포트
                          ▲
   응답: SURB 묶음 ───────┘ (reply_k-of-n으로 게이트웨이의 내 우편함에, Poisson 하향)
```

커버 트래픽(드롭, 루프, 게이트웨이 더미)은 같은 링크에서 같은 패킷 크기로 늘 흐릅니다.

## 검증

| 층 | 위치 | 보이는 것 |
|---|---|---|
| 단위 테스트 | `crates/*/src` | 모듈마다 알려진 답과 경계 사례 |
| 속성 테스트(퍼징) | `crates/mosaic-core/tests/robustness.rs`, `crates/mosaic-browser/src/sanitizer.rs` | 어떤 입력에도 파서가 패닉하지 않음. 패킷·조각·E2E 메시지·프레임을 조금이라도 바꾸면 거부. 정화기 출력을 브라우저처럼 다시 읽어 능동 콘텐츠나 프록시를 거치지 않는 URL이 없음을 확인 |
| 망 시나리오 | `crates/mosaic-net/tests/scenarios.rs` | 실제 소켓 위의 실제 망에 `test-hooks` 기능으로 공격을 주입: 모든 패킷을 버리는 장악된 믹스도 전달을 막지 못하고 메시지당 조각을 ceil(n/4)개 이하로만 본다. `.mosaic` 서비스에는 출구가 관여하지 않고, 공모한 게이트웨이가 복원하는 것은 E2E 암호문뿐이다. 엔드포인트는 출구 하나가 블랙홀이어도 서로 다른 출구에서 온 조각을 합친다. 공개된 우편함 id로는 전달을 가로챌 수 없다 |
| 키 로테이션 | `crates/mosaic-net/tests/rotation.rs` | 4초 epoch에서 스트림이 경계를 넘어 이어지고, 녹화한 패킷은 키가 지워지면 열 수 없으며, 재전송은 거부되고, epoch 키는 서명된다 |
| 디렉터리 보안 | `crates/mosaic-net/tests/directory.rs` | 악성·이중 투표 권한 서버는 노드를 넣지 못하고, 깨진 기록은 격리되며, IP 전용 호스트, /24 제한·도달성 확인·허가 목록, 서명된 패밀리, 패밀리로 나눌 수 없는 독립 그룹과 그룹을 다시 쓰지 않는 경로, 큰 문서, 비암호 난수 미사용 |
| 자원 상한 | `crates/mosaic-net/tests/limits.rs` | 우편함은 REGISTER 뒤에만 생기고, 바이트 예산을 나눠 쓰며, 쓰지 않으면 지워진다. 링크는 전체·IP별로 상한이 있고 유휴 시 닫힌다. 클라이언트와 신뢰하지 않는 링크는 속도가 제한된다 |
| Sybil 저항 | `crates/mosaic-net/tests/sybil.rs` | 악성 권한 서버에 대해 보수적으로 합치는 노드 정보, ASN 하나 = 그룹 하나, 성숙한 노드 우선과 새 노드의 낮은 가중치, 새 신원·ASN별 제한, 응답 없는 노드 제외, 다시 시작해도 남는 기록 |
| 브라우저 | `crates/mosaic-browser/tests/browser.rs` | 실제 망 위에서 HTTPS 전용 차단, 정화, CSP, 재작성, 사이트별 쿠키, `.mosaic` 페이지 |
| 참조 테스트 | `reference/python/tests` | 같은 동작을 Python 참조 구현에 대해 |
| 상호운용 | `reference/python/tests/test_rust_interop.py` | 모든 형식에서 Rust와 Python이 서로의 바이트를 만들고 받아들임 |
| 혼합 망 | `reference/python/tests/test_rust_mixed_network.py` | 두 구현의 권한 서버와 노드를 번갈아 섞은 한 망에서 양쪽 클라이언트가 출구와 양쪽이 호스팅한 서비스에 도달. 어디서도 패킷이 사라지지 않음 |

```bash
cargo test --release                                   # Rust: 단위, 속성, 망 시나리오 (test-hooks)
cargo build --release -p mosaic-cli -p mosaic-core --bins
cd reference/python && pip install -e '.[test]' && pytest -q tests   # 참조, 상호운용, 혼합 망
```

CI(`.github/workflows/ci.yml`)는 포맷 검사, 경고를 오류로 보는 clippy, 모든 테스트, 최소 Rust 버전(1.88) 빌드, macOS·Windows
빌드, 참조 테스트, 컨테이너 빌드를 돌립니다.

## 릴리스

`vX.Y.Z` 태그를 푸시하면 `.github/workflows/release.yml`이 돕니다. Linux(x86_64, aarch64), macOS(x86_64, aarch64), Windows
실행 파일을 빌드해 문서·배포 파일과 함께 묶고, 체크섬(`SHA256SUMS`)을 만들어, `CHANGELOG.md`에서 뽑은 릴리스 노트와 함께
GitHub 릴리스에 올립니다. 컨테이너 이미지는 `ghcr.io`에 올립니다.

Actions → Release → Run workflow에서 버전(예: `v0.4.0`)을 넣어 직접 시작할 수도 있습니다. 그러면 워크플로가 그 커밋에 태그를
만듭니다. `Cargo.toml`과 다른 버전은 거부합니다.

```bash
git tag -a v0.4.1 -m "MOSAIC 0.4.1" && git push origin v0.4.1
```
