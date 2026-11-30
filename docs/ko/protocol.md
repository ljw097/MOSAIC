# MOSAIC 프로토콜 명세

[English](../en/protocol.md) · **한국어**

상태: 초안. 패킷 포맷 v2, 링크 프로토콜 `MOSAIC/2`. Rust 구현(`crates/`)과 Python 참조 구현(`reference/python/`)은 이 문서대로
바이트 단위로 호환된다. `reference/python/tests/test_rust_interop.py`의 상호운용 테스트가 이 문서의 실행 가능한 형태다.
영어판이 정본이며, 두 판이 다르면 영어판을 따른다.

## 1. 암호 프리미티브

| 용도 | 알고리즘 |
|---|---|
| Sphinx 홉 키 합의 | X25519 ‖ ML-KEM-768 → HKDF-SHA256 (하이브리드 KEM, §2) |
| 링크 키 합의 | X25519 (정적+임시) ‖ ML-KEM-768 → HKDF-SHA256 |
| 헤더 스트림 암호 | ChaCha20 |
| 헤더 MAC | HMAC-SHA256 |
| 페이로드 | LIONESS (ChaCha20 + 키 있는 BLAKE2b, 4라운드) |
| 링크 프레임 | ChaCha20-Poly1305, 방향별 키, 64비트 카운터 nonce |
| 서명 | Ed25519 (노드 신원, 권한 서버, 서비스·엔드포인트 기술자) |
| 키 유도 | 키 있는 BLAKE2b (`kdf(s, label)`), HKDF-SHA256 |

## 2. 패킷 포맷 v2: 하이브리드 포스트-양자 Sphinx

```
PACKET (14080B) = E_0(1120) ‖ beta(4 × 1184 = 4736) ‖ gamma(32) ‖ payload(8192)
E      = e(32, 일회용 X25519 공개키) ‖ ct(1088, ML-KEM-768 암호문)
beta의 홉 단위 = routing(32) ‖ gamma_next(32) ‖ E_next(1120)
routing = flag(1) ‖ delay_ms(4, BE) ‖ target(16) ‖ extra(11)
노드 공개키 묶음(BUNDLE, 1216B) = X25519 pk(32) ‖ ML-KEM-768 ek(1184)   (epoch마다 새로, §8b)
```

flag 값: `RELAY=1`, `DELIVER_EXIT=2`, `DELIVER_MAILBOX=3`, `FINAL_DROP=4`, `DELIVER_ENDPOINT=5`

**홉 비밀 (하이브리드 KEM 결합)**
```
송신자: e ← 무작위, dh = X25519(e, X_i), (ss, ct) = ML-KEM.Encaps(K_i)
노드:   dh = X25519(x_i, e),            ss = ML-KEM.Decaps(k_i, ct)
s_i = HKDF-SHA256(dh ‖ ss, info = "MOSAIC sphinx v2" ‖ e ‖ H(ct), 32)
rho, mu, pi, tag = kdf(s_i, label)
```
X25519와 ML-KEM을 **둘 다** 깨야 홉 비밀이 나온다. 홉마다 e와 ct가 독립이라 블라인딩 체인이 없다.

**생성 (송신자)**
1. 경로의 홉마다 위 방식으로 `(E_i, s_i)`를 만든다.
2. 필러: `phi_0 = ε`, `phi_{i+1} = (phi_i ‖ 0^1184) ⊕ ChaCha20(rho_i)[len(beta)+1184−|phi_i|−1184 : ]`.
3. 마지막 홉: `beta_{n−1} = (routing_{n−1} ‖ rand) ⊕ ChaCha20(rho_{n−1}) ‖ phi_{n−1}`, `gamma = HMAC(mu, beta)`.
4. 뒤에서 앞으로: `beta_i = (routing_i ‖ gamma_{i+1} ‖ E_{i+1} ‖ beta_{i+1}[:len−1184]) ⊕ ChaCha20(rho_i)`.
5. 페이로드는 `0^16 ‖ body`이다. 마지막 홉부터 앞 홉 순서로 `LIONESS_enc(pi_i)`를 적용한다.

**처리 (노드)**
1. `s = decap(E_0)`. `HMAC(mu, beta) == gamma`인지 확인한다 (E를 바꿔 끼우면 s가 달라져 실패한다).
2. 그 epoch 키의 재전송 캐시에 `tag`가 있으면 폐기하고, 캐시가 가득 찼으면 처리하지 않는다 (§8c).
3. `B = (beta ‖ 0^1184) ⊕ ChaCha20(rho)`. `routing = B[0:32]`, `gamma' = B[32:64]`, `E' = B[64:1184]`, `beta' = B[1184:]`.
4. `payload' = LIONESS_dec(pi, payload)`. RELAY이면 `delay_ms`만큼 붙잡아 둔 뒤 `E' ‖ beta' ‖ gamma' ‖ payload'`를 보낸다.

**게이트웨이는 Sphinx 홉이 아니다.** 클라이언트는 L1부터 시작하는 패킷을 만들어 게이트웨이에 맡긴다
(`F_FORWARD = L1 id ‖ packet`). 게이트웨이는 평균 20ms 지수분포 지연을 거쳐 전달한다. 게이트웨이는 이미
클라이언트를 알기 때문에 KEM 층을 하나 더 씌워도 얻는 것이 없고, 그 대신 헤더가 1184B 줄어든다 (MAX_HOPS = 4).

**SURB**는 `first_hop(16) ‖ header(5888) ‖ k0(32)` = 5936B다. 응답자는 `LIONESS_enc(k0, 0^16‖body)`를
헤더 뒤에 붙여 보낸다. 각 홉은 dec를 적용한다. SURB를 만든 쪽은 홉 키로 enc를 거꾸로 적용한 다음
`k0`로 dec 하고 무결성 접두어를 확인한다.

## 3. 링크 계층

```
I → R : "MOSAIC/2" ‖ e_I(32) ‖ ML-KEM.Encaps(K_R).ct(1088)
R → I : e_R(32) ‖ HMAC(k_c, "responder-confirm")
k_ir ‖ k_ri ‖ k_c = HKDF(DH(e_I,S_R) ‖ ss_kem ‖ DH(e_I,e_R), "MOSAIC link v1" ‖ H(transcript))
```

이후 모든 프레임은 평문 14104B(`type(1) ‖ body ‖ zero-pad`), 암호문 14120B로 길이가 고정된다.
`MOSAIC/2`(패킷 포맷 v2)와 다른 버전의 노드와는 링크를 맺지 않는다.

| type | 의미 |
|---|---|
| 1 PACKET | Sphinx 패킷 |
| 2 DELIVER | 게이트웨이 → 클라이언트: `surb_id(8) ‖ payload(8192)` |
| 3 REGISTER | 클라이언트 → 게이트웨이: `mailbox_secret(32)`. 우편함 id = `H("MOSAIC mailbox", secret)[:16]` (id가 공개돼도 가로챌 수 없음) |
| 4 DUMMY | 커버 |
| 5 FORWARD | 클라이언트/서비스 → 게이트웨이: `target(16) ‖ packet` (첫 홉과 패킷. 클라이언트의 모든 패킷과 SURB 응답에 쓴다) |
| 6 ENDPOINT_FRAG | 출구 → 엔드포인트 입구: 조각 하나 |
| 7 AUTH | 노드 → 노드, 노드가 연 링크의 첫 프레임: `node_id(16) ‖ Ed25519 서명(64)`. 서명 대상은 `"MOSAIC link auth v1" ‖ binding`이고 `binding = HMAC(k_c, "MOSAIC link binding")`은 양쪽이 같고 핸드셰이크마다 다르다. 받는 쪽은 합의에 있는 신원 키로 검증한다. 올바른 AUTH가 없는 링크는 신뢰하지 않는다 (§8d). 이 프레임을 모르는 상대는 무시한다 |

## 4. 마름모 분할 계층 (SSMS)

모든 종단 셀은 Sphinx에 싣기 전에 k-of-n 조각으로 나뉜다.

```
K ← random(32);  C = ChaCha20-Poly1305(K, nonce=0, m, ad="MOSAIC-split-v1")     (|C| = |m|+16)
C를 k개 행 R_0..R_{k-1}로 자른다 (길이 l = ceil(|C|/k), 0으로 채움)
Shamir: a_0 = K, a_1..a_{k-1} ← random(32)
조각 i (x = i+1, GF(2^8), 기약다항식 0x11B):
    piece_i     = Σ_j x^j · R_j          (Rabin IDA, Vandermonde 행)
    key_share_i = Σ_j x^j · a_j
FRAGMENT (Sphinx 본문, ≤8176B) = 0xF5 ‖ msg_id(16) ‖ idx(1) ‖ k(1) ‖ n(1) ‖ |C|(2) ‖ key_share(32) ‖ piece_len(2) ‖ piece
```

- 복원: 서로 다른 조각 k개로 Vandermonde 행렬의 역행렬 V⁻¹을 구한다. 그러면 R = V⁻¹·pieces,
  K = (V⁻¹·key_shares)[0]이다. 그다음 AEAD를 검증한다. 검증에 실패하면 다른 k개 조합으로 다시 시도한다
  (메시지당 최대 32회. 다 쓰면 그 메시지는 완료로 표시하고 다시 시도하지 않는다).
- 조각 하나의 용량은 8120B(8176 − 머리 56B)이고, 메시지 최대 길이는 `k·8120 − 16`이다. 조각 하나에 들어가는
  메시지는 k = 1, 즉 n개 복제로 보낸다.
- 경로 선택: 조각 i는 게이트웨이 `lanes[(off+i) mod G]`를 쓴다. 믹스는 **독립 그룹**(§9)으로 묶는다. 한 메시지의
  모든 조각의 모든 홉(L1, L2, L3, 엔드포인트면 출구까지)이 **서로 다른** 그룹이다. 그룹 하나는 메시지당 조각을 많아야
  하나 본다. 내 게이트웨이들과 목적지(출구, 서비스의 소개 게이트웨이)의 그룹은 뺀다. 배정은 이분 매칭(칸 = 층 × 조각,
  간선 = 그 층에 노드가 있는 그룹)이므로 배정이 있으면 반드시 찾는다.
  - 독립 경로가 n개보다 적으면 n을 줄인다(`paths_clamped`). k는 크기상 필요한 최소값 이상으로 둔다.
  - 그 최소값만큼도 없으면 메시지를 **보내지 않는다**(`messages_refused`). 그룹을 다시 쓰는 대체 경로는 없다.
    스트림은 셀 크기를 지금의 용량에 맞추므로, 독립 경로를 하나도 만들 수 없을 만큼 작은 망에서만 일어난다.
  - 목적지가 서비스나 엔드포인트가 아니면 모든 조각이 같은 출구로 간다 (마름모의 오른쪽 꼭짓점).
- 응답: 클라이언트는 SURB **묶음**(경로가 서로 겹치지 않는 SURB n개)을 건넨다. 출구는 응답 셀 하나를
  `reply_k`-of-n으로 나눠 묶음 안의 SURB에 하나씩 싣는다.

## 5. 종단 셀 (클라이언트 ↔ 출구)

분할 전 평문 셀 = `type(1) ‖ session(16) ‖ seq(4) ‖ len(2) ‖ data(≤ k·8120 − 39)`

- 상향: `OPEN{json host,port,reply_k}`, `DATA`, `CLOSE`, `SURBS{묶음 수(1) ‖ 묶음 크기 n(1) ‖ epoch(4) ‖ SURB(5936)…}`, `DROP` (드롭 커버는 분할하지 않음)
- 하향: `CONNECTED`, `DATA`, `CLOSE`, `ERROR`
- 방향마다 seq를 따로 매긴다. Poisson 지연 때문에 순서가 뒤바뀌므로 받는 쪽이 재정렬한다.
- 흐름 제어: 출구는 SURB 묶음이 있을 때만 TCP에서 읽는다. 그래서 클라이언트가 미리 건넨 묶음 수가 곧 하향 혼잡 창이다.
  창은 4개에서 시작해 D_DATA를 하나 받을 때마다 1씩 늘어난다 (프로파일의 `window`까지, 슬로 스타트).

## 6. 네이티브 서비스 (.mosaic)

- 주소: `base32(H("mosaic-service", identity_pk)[:20]) + ".mosaic"`. 자기 인증 주소다.
- 서비스 기술자 `{address, identity_pk, x25519_pk, mlkem_pk, intros[(gateway_id, mailbox_id)], published}`를
  Ed25519로 서명한다. 권한 서버는 이것을 합의 문서의 `services`에 실을 뿐이다. 클라이언트가 주소와 서명을
  직접 검증하므로 권한 서버를 믿을 필요가 없다. 조회도 합의 문서 전체를 받는 방식이라 어떤 서비스를 찾는지 드러나지 않는다.
- 정방향: 조각 i는 `client G_i → L1 → L2 → L3 → intro_gateway_(i mod m)`로 간다. 최종 지시는
  `DELIVER_MAILBOX(intro mailbox)`이다. 서비스가 조각을 모아 SSMS를 풀고 E2E를 연다.
- E2E:
  ```
  INIT   = 0xE1 ‖ conn(16) ‖ nonce(12) ‖ e_c(32) ‖ ML-KEM ct(1088) ‖ AEAD(k_up, ts(8) ‖ ek_c(1184) ‖ cell)
  UP     = 0xE2 ‖ conn ‖ nonce ‖ AEAD(k_up, cell)                  (래칫 전)
  DOWN_R = 0xE4 ‖ conn ‖ nonce ‖ e_s(32) ‖ ct2(1088) ‖ AEAD(k2_down, cell)   (서비스의 첫 응답)
  UP2    = 0xE5 ‖ conn ‖ nonce ‖ AEAD(k2_up, cell)    DOWN2 = 0xE6 ‖ conn ‖ nonce ‖ AEAD(k2_down, cell)
  k_up ‖ k_down   = HKDF(X25519(e_c, S) ‖ ss_kem, "MOSAIC e2e v1" ‖ conn ‖ e_c ‖ H(ct) ‖ S)
  k2_up ‖ k2_down = HKDF(X25519(e_s, e_c) ‖ ML-KEM.Decaps(ek_c, ct2),
                         "MOSAIC e2e ratchet v1" ‖ conn ‖ e_c ‖ e_s ‖ H(ct2) ‖ k_up ‖ k_down)
  ```
  INIT은 10분이 지나면 거부한다. 일회용 비밀키(e_c, ek_c, e_s)는 래칫 직후 지운다. 첫 UP2를 받은 뒤에는 UP(옛 키)를
  거부한다. 다만 래칫 전에 봉인되어 늦게 도착한 UP(믹스넷은 순서를 바꾼다)는 120초 동안 64개까지 받는다. 클라이언트는 DOWN_R보다 먼저 도착한 DOWN2를 최대 64개 보관했다가 래칫 뒤에 연다.
  conn은 셀 세션 id와 같아야 한다. 서비스는 INIT보다 먼저 도착한 UP을 연결 1000개·연결당 64개·총 16MB까지만 보관한다.
- 응답: 서비스는 SURB 패킷을 자기 게이트웨이로 보낸다 (링크 프레임 `F_FORWARD = target(16) ‖ packet`).
  게이트웨이가 대신 첫 홉에 전달하므로 믹스는 서비스 IP를 알 수 없다.

## 6b. 다중 입구 엔드포인트 (공개 서버)

- 기술자 `{domain, host, ports[], identity_pk, x25519_pk, mlkem_pk (E2E), link_fp, published}`를 Ed25519로 서명한다.
  `link_fp = H("MOSAIC link bundle", link_x25519_pk, link_mlkem_pk)`.
- 발견: HTTPS 응답 헤더 `Mosaic-Endpoint`가 있으면 `https://<domain>/.well-known/mosaic.json`을 HTTPS로 받는다.
  `domain` 일치와 서명을 확인한다. 도메인 ↔ 키 결합은 도메인의 TLS 인증서가 보증한다.
- 정방향: 메시지마다 출구를 섞은 목록에서 조각 i를 출구 `X_i`로, 입구 포트 `ports[i mod m]`로 보낸다.
  Sphinx 최종 지시는 `DELIVER_ENDPOINT(0x05)`이고, 본문은 다음과 같다.
  ```
  0xED ‖ port(2) ‖ hlen(1) ‖ host ‖ link_fp(32) ‖ FRAGMENT
  ```
  조각 용량은 `8120 − (36 + |host|)`로 줄어든다.
- 출구 → 입구 링크: 응답자가 먼저 정적 공개키 묶음(32+1184B)을 보낸다. 출구는 `link_fp`로 검증한 뒤 일반
  하이브리드 핸드셰이크를 한다. 프레임 `F_ENDPOINT_FRAG(6)`로 조각 하나를 넘긴다. 출구 정책(사설 주소, 포트)은 그대로 적용된다.
- 서버는 조각을 모아 SSMS를 풀고, E2E(§6과 같은 INIT/UP/DOWN)를 연 뒤 가상 포트별 백엔드로 연결한다.
- 응답: 서버는 SURB 패킷을 연결된 출구 링크들에 라운드로빈으로 `F_FORWARD`로 실어 보낸다. 출구가 첫 홉에 전달한다.

## 7. 브라우저 HTTPS 전용 정책

일반 인터넷은 `https://`만 쓴다. 평문 `http://`는 확인 페이지를 거쳐야 하고(`ok=1`), HTTPS→HTTP 리다이렉트와
HTTP 하위 리소스는 차단한다. `.mosaic`과 등록된 다중 입구 엔드포인트 도메인은 E2E 터널 안이므로 `http://`를 허용한다.

## 8. 트래픽 스케줄링

- 클라이언트: 게이트웨이 링크마다 독립적으로, `Exp(λ_P)` 간격마다 큐에 실제 메시지가 있으면 보내고, 없으면 DROP 커버를 보낸다.
  이와 별도로 `Exp(λ_L)` 간격으로 루프를, `Exp(λ_D)` 간격으로 드롭을 보낸다.
- 게이트웨이: 클라이언트마다 `Exp(λ_down)` 간격으로 우편함의 메시지를 보내고, 비어 있으면 DUMMY를 보낸다.
- 믹스/게이트웨이 노드: `Exp(λ_M)` 간격으로 L1→L2→L3→자신 경로의 루프를 보낸다.
- 홉 지연은 송신자가 `Exp(1/μ)`에서 뽑는다. 노드는 최대 30초로 자른다.

## 8b. Sphinx 키 로테이션 (epoch)

- `epoch = floor(time / EPOCH_LEN)`이고, 기본 `EPOCH_LEN`은 3600초다. 노드는 epoch마다 새 X25519 Sphinx 키를 **무작위로** 만든다.
  장기 키에서 유도하지 않는다. 기술자의 `sphinx_epochs`에 현재와 다음 epoch의 공개키를 서명해 싣는다.
- 노드는 `{e-1, e, e+1}` 키만 보관하고 나머지는 지운다. 재전송 캐시도 epoch별로 두고 키와 함께 지운다.
  지워진 epoch의 녹화 패킷은 노드를 압수해도 복호할 수 없다 (전방향 안전성).
- 헤더에는 epoch 표시가 없다. 노드는 보관한 키를 현재 epoch부터 차례로 시도하고, 헤더 MAC으로 맞는 키를 가린다.
- `e-1` 키는 **이미 전송 중인 패킷을 위한 유예**일 뿐이다. 새로 보내는 SURB 응답은 `epoch ≥ 현재`인 묶음만 쓴다.
  SURB 묶음 셀에는 그 묶음을 만든 epoch를 싣는다 (`count(1) ‖ size(1) ‖ epoch(4) ‖ SURB…`).
  출구는 지난 epoch 묶음을 버리고, 클라이언트도 같은 FIFO 규칙으로 만료를 세어 새 묶음을 보낸다.
- 클라이언트는 epoch의 마지막 1/4에는 다음 epoch 키로 SURB를 만든다 (pre-roll). epoch가 바뀌면 열린 스트림마다 SURB를 다시 채운다.
- 클라이언트는 패킷을 만들 때마다 경로상의 기술자를 최신 합의로 다시 조회한다. 링크·스트림이 쥔 기술자는 오래됐을 수 있기 때문이다.

## 8c. 재전송 캐시

epoch 키마다 캐시가 하나 있고 키와 함께 생기고 지워진다. 키가 살아 있는 동안 처리한 패킷 태그(앞 16바이트)를
모두 기억하며, 상한(기본 400만)에 닿으면 새 패킷을 처리하지 않는다 (fail-closed). 캐시를 채우려면 epoch마다 유효한 패킷이 수백만 개 필요하다. §8d의 속도 제한이 이를 비싸게 만들고,
`mosaic_node_replay_cache_entries` 지표와 50 %를 넘을 때의 경고 로그로 미리 알 수 있다.

## 8d. 노드 자원 상한

괄호 안은 기본값이다. 플래그는 `mosaic node --help`에 있다.

- **우편함**은 REGISTER(우편함 비밀값 증명) 뒤에만 생긴다. 등록되지 않은 id로 온 DELIVER_MAILBOX는 버리고
  (`mosaic_node_no_mailbox_total`) 아무것도 할당하지 않는다. 모든 큐가 바이트 예산 하나를 나눠 쓴다
  (`--mailbox-budget-mb`, 256 MiB). 넘는 전달은 버린다. 우편함 하나에는 메시지를 4096개까지 10분 동안 둔다. 링크가 끊긴 지
  10분이 지난 우편함은 메시지와 함께 지운다.
- **링크**: 받는 링크는 `--max-conns`(4096)개, 출발 주소 하나당 `--max-conns-per-ip`(32)개까지. `--idle-timeout`(120초)
  동안 프레임이 없는 링크는 닫는다. 노드는 그 1/4마다 자기가 연 링크에 DUMMY를 보내고, 클라이언트는 원래 커버 트래픽을
  계속 보낸다.
- **누가 노드인가**: 합의에 있는 노드가 링크에서 올바른 AUTH 프레임(§3)을 보낸 뒤에만 그 링크를 신뢰한다. 출발지 IP는
  보지 않는다. 같은 주소 뒤의 다른 기계는 면제를 받지 못한다. 합의가 아직 그 노드를 모르면, 합의가 바뀔 때 다시 검증한다.
- **속도** (토큰 버킷, 순간 허용량은 두 배). 모두 Sphinx 처리 전에 검사한다.
  - 게이트웨이 FORWARD 프레임: 클라이언트 링크 하나당 초당 200개(`--client-rate`), **그리고** 한 출발지의 모든 클라이언트
    링크를 합쳐 초당 1600개(`--client-rate-per-ip`).
  - 신뢰하지 않는 링크의 PACKET: 링크당 초당 50개, **그리고** 한 출발지의 모든 미인증 링크를 합쳐 초당 50개. 인증한 노드는
    제한하지 않는다.
  - 노드 전체: 모든 미인증 링크를 합쳐 초당 20000 프레임(`--unauthenticated-rate`).
  - 출발지는 IPv4 주소 또는 IPv6 /64다. 한 IPv6 대역 안에서 주소를 바꿔도 예산이 늘지 않는다. 출발지별 연결 상한도 같은
    단위로 센다.
- **우편함 등록**: 링크 하나에 REGISTER 한 번. 그 뒤의 것은 무시한다. 링크가 닫힌 우편함은 닫힘을 늦게 알아챘더라도 TTL 뒤에
  지운다.
- **지연 대기 패킷**: 믹싱 지연으로 기다리는 패킷은 동시에 32768개까지. 넘으면 버린다.
- **권한 서버**: 동시 연결 512개, 동시 도달성 확인 32개까지.
- **출구 세션**: 세션이 처리하는 첫 셀(seq 0)은 C_OPEN이어야 한다. 아니면 세션을 없앤다. 그 전에는 순서가 바뀐 셀을
  64개까지만 기다리고, OPEN되지 않은 세션은 30초 뒤에 지운다. 세션 하나는 SURB 묶음을 32개까지 둔다. SURB 묶음,
  기다리는 셀, 연결 전에 받은 데이터는 출구마다 256 MiB 예산 하나를 나눠 쓰고, 넘으면 버린다.
- **클라이언트 수신 버퍼**: 애플리케이션이 읽지 않은 데이터는 스트림당 4 MiB, 클라이언트 전체 64 MiB까지. 상한에 닿으면
  SURB 묶음을 더 주지 않아 보내는 쪽이 더 보낼 수 없다. 읽으면 다시 준다.

## 9. 디렉터리

- 기술자: `{node_id = H(identity_pk)[:16], role, host, port, identity/sphinx/link/mlkem 공개키,
  sphinx_epochs, published, exit_policy, family}`를 Ed25519로 서명한다.
- 권한 서버는 TTL 안의 기술자 목록과 epoch에 서명해 배포한다.
- **합의 주기 (valid_after).** 시간을 길이 P의 주기로 나눈다 (기본 300초, `MOSAIC_CONSENSUS_PERIOD`,
  epoch 키가 epoch의 1/4 안에 퍼지도록 `EPOCH_LEN/8` 이하, 최소 1초). 주기 k의 문서
  `{epoch, valid_after = k·P, descriptors, services}`에서 `descriptors`는 **노드마다 k·P 이전에 등록된 마지막 기술자**다.
  이 목록은 언제 계산해도 같으므로, 같은 주기 안에서는 모든 노드와 클라이언트가 똑같은 노드 목록을 쓴다.
  주기 중간의 합류와 재등록(키 로테이션 등)은 다음 주기부터 보인다. `services`는 라우팅에 쓰이지 않으므로 즉시 반영한다.
  - 이유: 각자 받은 순간의 목록을 쓰면, 노드가 합류하는 동안 클라이언트가 고른 다음 홉을 믹스가 몰라 패킷을 버린다.
    또 권한 서버들이 같은 노드의 서로 다른 순간의 기술자를 실으면 다이제스트 투표가 갈려 노드가 합의에서 빠질 수 있다.
  - 노드는 새 주기가 시작되면 곧바로(유지 틱 2초 이하) 새 문서를 받는다. 클라이언트는 경계 뒤 무작위 지연(최대 min(2초, P/4))
    후에 받는다. 노드가 모르는 다음 홉을 만났는데 자기 문서가 지난 주기의 것이면 즉시 새 문서를 받아 다시 찾는다.
  - **주기별 투표.** `valid_after`가 같은 문서끼리만 함께 세고, 문서가 `threshold`개 이상인 가장 새 주기를 쓴다. 서로 다른
    주기의 문서를 합칠 수 없다.
  - **최신성.** 모든 받기 경로(클라이언트 시작, 갱신, 서비스 조회, 노드)는 `valid_after`가 지금 주기보다 세 주기 + 60초 넘게
    뒤처지거나 60초 넘게 미래인 합의를 거부하고, 이미 받은 합의를 더 옛 주기의 것으로 바꾸지 않는다. 권한 서버로 가는
    경로의 공격자가 서명된 옛 문서를 나중에 다시 보내도 거부된다.
- 클라이언트는 고정(pinned)된 권한 서버 키로 서명을 검증한다. 기술자 다이제스트가 threshold 개
  이상의 문서에 들어 있어야 채택한다.
- 믹스 계층은 `H("layer", epoch, node_id)` 순서로 정렬한 뒤 라운드로빈으로 배정한다.
- 한 권한 서버는 같은 기술자에 한 표만 던진다. 형식이 깨진 문서나 기술자는 그것만 건너뛴다.
- **호스트는 IP 리터럴.** `host`가 IP 주소가 아닌 기술자는 무효다(`verify` 실패). 권한 서버가 거부하고 클라이언트도
  합의에서 뺀다. 호스트 이름을 받으면 한 기계를 여러 이름으로 등록해 아래의 주소 기반 규칙을 모두 피할 수 있다.
  `mosaic node --public-host 이름`은 시작할 때 이름을 한 번 해석해 주소를 싣는다.
- **등록 심사** (권한 서버): IP 리터럴, 미지정 주소가 아님, 포트 ≠ 0. 사설·루프백 주소는 `--allow-private-hosts`일 때만
  (시험망). 공인 /24(IPv6 /48)당 `--max-per-subnet`개까지(기본 2). 선택적 허가 목록. 그다음 **도달성 확인**: 권한 서버가
  기술자의 링크 키로 `host:port`에 링크를 연다. 그 키를 가진 노드만 핸드셰이크를 마칠 수 있으므로, 운영자가 갖지 않은
  주소(와 그 /16)를 기술자에 적을 수 없다. 결과는 `(node_id, host, port)`마다 30분 동안 기억하고, 주소가 바뀌면 다시
  확인한다. 노드는 등록하기 전에 연결을 받기 시작한다.
- **독립 그룹**은 연결 성분이다. 서명된 `family`가 같거나 **또는** 공인 /16(IPv6 /32)이 같은 노드는 (이어서) 한 그룹이다.
  그룹 이름은 성분에서 가장 작은 node_id. 패밀리 이름은 노드를 합칠 수는 있어도 한 망을 여러 그룹으로 나눌 수는 없다.
  패밀리가 없는 사설 주소 노드는 각자 한 그룹이다 (시험망).
