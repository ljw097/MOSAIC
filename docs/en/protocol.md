# MOSAIC protocol specification

**English** · [한국어](../ko/protocol.md)

Status: draft. Packet format v2, link protocol `MOSAIC/2`. The Rust implementation (`crates/`) follows this document byte for byte;
`crates/mosaic-core/tests/reference_vectors.rs` holds vectors from an independent implementation and is its executable form.

Contents: [1. Primitives](#1-cryptographic-primitives) · [2. Packets](#2-packet-format-v2-hybrid-post-quantum-sphinx) ·
[3. Links](#3-link-layer) · [4. Splitting](#4-diamond-split-layer-ssms) · [5. Cells](#5-end-to-end-cells-client--exit) ·
[6. Services](#6-native-services-mosaic) · [6b. Endpoints](#6b-multi-entry-endpoints-public-servers) ·
[7. HTTPS-only](#7-browser-https-only-policy) · [8. Scheduling](#8-traffic-scheduling) ·
[8b. Key rotation](#8b-sphinx-key-rotation-epochs) · [8c. Replay cache](#8c-replay-cache) ·
[8d. Node resource limits](#8d-node-resource-limits) · [9. Directory](#9-directory) ·
[10. Signatures v2 (planned)](#10-signatures-v2-hybrid-ed25519--ml-dsa-65-planned)

## 1. Cryptographic primitives

| Purpose | Algorithm |
|---|---|
| Sphinx per-hop key agreement | X25519 ‖ ML-KEM-768 → HKDF-SHA256 (hybrid KEM, §2) |
| Link key agreement | X25519 (static + ephemeral) ‖ ML-KEM-768 → HKDF-SHA256 |
| Header stream cipher | ChaCha20 |
| Header MAC | HMAC-SHA256 |
| Payload | LIONESS (ChaCha20 + keyed BLAKE2b, 4 rounds) |
| Link frames | ChaCha20-Poly1305, one key per direction, 64-bit counter nonce |
| Signatures | Ed25519 (node identity, authorities, service and endpoint descriptors); hybrid with ML-DSA-65 planned (§10) |
| Key derivation | keyed BLAKE2b (`kdf(s, label)`), HKDF-SHA256 |

## 2. Packet format v2: hybrid post-quantum Sphinx

```
PACKET (14080 B) = E_0(1120) ‖ beta(4 × 1184 = 4736) ‖ gamma(32) ‖ payload(8192)
E       = e(32, one-time X25519 public key) ‖ ct(1088, ML-KEM-768 ciphertext)
one hop of beta = routing(32) ‖ gamma_next(32) ‖ E_next(1120)
routing = flag(1) ‖ delay_ms(4, big-endian) ‖ target(16) ‖ extra(11)
node key bundle (BUNDLE, 1216 B) = X25519 pk(32) ‖ ML-KEM-768 ek(1184)      (new every epoch, §8b)
```

Flags: `RELAY=1`, `DELIVER_EXIT=2`, `DELIVER_MAILBOX=3`, `FINAL_DROP=4`, `DELIVER_ENDPOINT=5`.

**Hop secret (hybrid KEM combiner)**
```
sender: e ← random, dh = X25519(e, X_i), (ss, ct) = ML-KEM.Encaps(K_i)
node:   dh = X25519(x_i, e),             ss = ML-KEM.Decaps(k_i, ct)
s_i = HKDF-SHA256(dh ‖ ss, info = "MOSAIC sphinx v2" ‖ e ‖ H(ct), 32)
rho, mu, pi, tag = kdf(s_i, label)
```
An attacker must break **both** X25519 and ML-KEM to learn a hop secret. Every hop has its own independent `e`
and `ct`, so there is no blinding chain to attack.

**Creation (sender)**
1. For each hop on the path, produce `(E_i, s_i)` as above.
2. Filler: `phi_0 = ε`, `phi_{i+1} = (phi_i ‖ 0^1184) ⊕ ChaCha20(rho_i)[len(beta)+1184−|phi_i|−1184 :]`.
3. Last hop: `beta_{n−1} = (routing_{n−1} ‖ rand) ⊕ ChaCha20(rho_{n−1}) ‖ phi_{n−1}`, `gamma = HMAC(mu, beta)`.
4. Back to front: `beta_i = (routing_i ‖ gamma_{i+1} ‖ E_{i+1} ‖ beta_{i+1}[:len−1184]) ⊕ ChaCha20(rho_i)`.
5. The payload is `0^16 ‖ body`. Apply `LIONESS_enc(pi_i)` from the last hop back to the first.

**Processing (node)**
1. `s = decap(E_0)`. Check `HMAC(mu, beta) == gamma` (swapping `E` changes `s`, so the check fails).
2. If `tag` is in the replay cache of that epoch key, drop the packet. If the cache is full, refuse it (§8c).
3. `B = (beta ‖ 0^1184) ⊕ ChaCha20(rho)`; `routing = B[0:32]`, `gamma' = B[32:64]`, `E' = B[64:1184]`, `beta' = B[1184:]`.
4. `payload' = LIONESS_dec(pi, payload)`. For `RELAY`, hold the packet for `delay_ms`, then send `E' ‖ beta' ‖ gamma' ‖ payload'`.

**The gateway is not a Sphinx hop.** The client builds a packet that starts at the first mix layer (L1) and hands it
to its gateway (`F_FORWARD = L1 id ‖ packet`). The gateway forwards it after an exponentially distributed delay
(mean 20 ms). The gateway already knows the client, so an extra KEM layer for it would add nothing and would cost
1184 B of header; this is why `MAX_HOPS = 4`.

**SURB** = `first_hop(16) ‖ header(5888) ‖ k0(32)` = 5936 B. The responder sends the header followed by
`LIONESS_enc(k0, 0^16 ‖ body)`. Every hop applies `dec`. The creator of the SURB re-applies `enc` with the hop keys
in reverse, then `dec` with `k0`, and checks the integrity prefix.

## 3. Link layer

```
I → R : "MOSAIC/2" ‖ e_I(32) ‖ ML-KEM.Encaps(K_R).ct(1088)
R → I : e_R(32) ‖ HMAC(k_c, "responder-confirm")
k_ir ‖ k_ri ‖ k_c = HKDF(DH(e_I, S_R) ‖ ss_kem ‖ DH(e_I, e_R), "MOSAIC link v1" ‖ H(transcript))
```

After the handshake every frame has a fixed size: plaintext 14104 B (`type(1) ‖ body ‖ zero padding`),
ciphertext 14120 B. Nodes refuse links with any version other than `MOSAIC/2`.

| type | Meaning |
|---|---|
| 1 PACKET | A Sphinx packet |
| 2 DELIVER | Gateway → client: `surb_id(8) ‖ payload(8192)` |
| 3 REGISTER | Client → gateway: `mailbox_secret(32)`. Mailbox id = `H("MOSAIC mailbox", secret)[:16]`, so publishing the id does not let anyone claim the mailbox |
| 4 DUMMY | Cover |
| 5 FORWARD | Client/service → gateway: `target(16) ‖ packet` (first hop plus packet; used for all client packets and for SURB replies) |
| 6 ENDPOINT_FRAG | Exit → endpoint entry port: one fragment |
| 7 AUTH | Node → node, first frame on a link a node opens: `node_id(16) ‖ Ed25519 signature(64)` over `"MOSAIC link auth v1" ‖ binding`, where `binding = HMAC(k_c, "MOSAIC link binding")` is the same on both sides and unique to the handshake. The receiver checks it against the identity key in its consensus. A link without a valid AUTH is treated as untrusted (§8d); peers that don't know the frame ignore it |
| 8 BUSY | Gateway → client/service, in answer to REGISTER when the gateway already serves `--max-clients` mailbox links: empty body, then the gateway closes the link. The client marks that gateway full and reconnects with growing pauses. Clients that don't know the frame count it as a dummy and reconnect the same way |

## 4. Diamond split layer (SSMS)

Every end-to-end cell is split k-of-n before it is put into Sphinx.

```
K ← random(32);  C = ChaCha20-Poly1305(K, nonce = 0, m, ad = "MOSAIC-split-v1")      (|C| = |m| + 16)
split C into k rows R_0..R_{k-1} of length l = ceil(|C| / k), zero-padded
Shamir: a_0 = K, a_1..a_{k-1} ← random(32)
fragment i (x = i + 1, in GF(2^8) with reduction polynomial 0x11B):
    piece_i     = Σ_j x^j · R_j          (Rabin IDA, Vandermonde rows)
    key_share_i = Σ_j x^j · a_j
FRAGMENT (Sphinx body, ≤ 8176 B) = 0xF5 ‖ msg_id(16) ‖ idx(1) ‖ k(1) ‖ n(1) ‖ |C|(2) ‖ key_share(32) ‖ piece_len(2) ‖ piece
```

- Reassembly: take any k distinct fragments, invert the Vandermonde matrix: `R = V⁻¹·pieces`,
  `K = (V⁻¹·key_shares)[0]`, then verify the AEAD. If it fails, try another k-subset (at most 32 tries per message;
  a message that exhausts them is marked done and never retried).
- One fragment carries up to 8120 B (8176 − 56 B header); the largest message is `k·8120 − 16` B.
  Messages that fit in one fragment use k = 1, i.e. n replicas.
- Path selection: fragment i uses gateway `lanes[(off + i) mod G]`. Mixes are grouped into **independence groups**
  (§9). Every hop of every fragment of a message (L1, L2, L3, and for endpoints the exit) is in a **different**
  group: one group carries at most one fragment of a message. The groups of the client's own gateways and of the
  destination (the exit, or a service's intro gateways) are excluded. The assignment is a bipartite matching (slots
  = layer × fragment, edges = groups with a node in that layer), so it is found whenever one exists.
  - If fewer than n independent paths exist, n is reduced (`paths_clamped`), keeping k ≥ the size-required minimum.
  - If even the size-required minimum is not available, the message is **not sent** (`messages_refused`). There is
    no fallback that reuses a group. Streams size their cells to the current capacity so this only happens on a
    network too small to give one independent path.
  - All fragments go to the same exit (the right-hand corner of the diamond) unless the destination is a service or
    an endpoint.
- Replies: the client hands over SURB **sets** (n SURBs over disjoint paths). The exit splits each reply cell
  `reply_k`-of-n and puts one fragment into each SURB of a set.

## 5. End-to-end cells (client ↔ exit)

Plaintext cell before splitting = `type(1) ‖ session(16) ‖ seq(4) ‖ len(2) ‖ data(≤ k·8120 − 39)`

- Upstream: `OPEN {json host, port, reply_k}`, `DATA`, `CLOSE`,
  `SURBS {count(1) ‖ set size n(1) ‖ epoch(4) ‖ SURB(5936)…}`, `DROP` (drop cover is not split).
- Downstream: `CONNECTED`, `DATA`, `CLOSE`, `ERROR`.
- Each direction has its own `seq`. Poisson delays reorder cells, so the receiver reorders them.
- Flow control: the exit reads from TCP only while it holds SURB sets, so the number of sets the client has
  supplied is the downstream congestion window. It starts at 4 and grows by one per `D_DATA` received, up to the
  profile's `window` (slow start).

## 6. Native services (.mosaic)

- Address: `base32(H("mosaic-service", identity_pk)[:20]) + ".mosaic"` — a self-authenticating name.
- The service descriptor `{address, identity_pk, x25519_pk, mlkem_pk, intros[(gateway_id, mailbox_id)], published}`
  is signed with Ed25519. Authorities only carry it in the `services` list of the consensus. Clients verify the
  address and signature themselves, so authorities need not be trusted for it. Lookups download the whole
  consensus, so nobody learns which service a client looks up.
- Forward path: fragment i travels `client → G_i → L1 → L2 → L3 → intro_gateway_(i mod m)` with the final
  instruction `DELIVER_MAILBOX(intro mailbox)`. The service collects fragments, reverses SSMS and opens the E2E layer.
- E2E:
  ```
  INIT   = 0xE1 ‖ conn(16) ‖ nonce(12) ‖ e_c(32) ‖ ML-KEM ct(1088) ‖ AEAD(k_up, ts(8) ‖ ek_c(1184) ‖ cell)
  UP     = 0xE2 ‖ conn ‖ nonce ‖ AEAD(k_up, cell)                                   (before the ratchet)
  DOWN_R = 0xE4 ‖ conn ‖ nonce ‖ e_s(32) ‖ ct2(1088) ‖ AEAD(k2_down, cell)           (the service's first reply)
  UP2    = 0xE5 ‖ conn ‖ nonce ‖ AEAD(k2_up, cell)     DOWN2 = 0xE6 ‖ conn ‖ nonce ‖ AEAD(k2_down, cell)
  k_up ‖ k_down   = HKDF(X25519(e_c, S) ‖ ss_kem, "MOSAIC e2e v1" ‖ conn ‖ e_c ‖ H(ct) ‖ S)
  k2_up ‖ k2_down = HKDF(X25519(e_s, e_c) ‖ ML-KEM.Decaps(ek_c, ct2),
                         "MOSAIC e2e ratchet v1" ‖ conn ‖ e_c ‖ e_s ‖ H(ct2) ‖ k_up ‖ k_down)
  ```
  INIT older than 10 minutes is refused. One-time secrets (`e_c`, `ek_c`, `e_s`) are erased right after the
  ratchet. After the first UP2 the service refuses UP (old keys), except that UP messages sealed before the
  ratchet and arriving late (the mixnet reorders) are accepted for 120 s, at most 64 of them. The client buffers up to 64 DOWN2 messages that arrive
  before DOWN_R and opens them after the ratchet. `conn` must equal the cell's session id. Before INIT arrives,
  the service buffers UP messages up to 1000 connections, 64 per connection and 16 MB in total.
- Replies: the service sends SURB packets to its own gateway (`F_FORWARD = target(16) ‖ packet`). The gateway
  forwards them to the first hop, so no mix learns the service's IP address.

## 6b. Multi-entry endpoints (public servers)

- Descriptor `{domain, host, ports[], identity_pk, x25519_pk, mlkem_pk (E2E), link_fp, published}`, signed with
  Ed25519. `link_fp = H("MOSAIC link bundle", link_x25519_pk, link_mlkem_pk)`.
- Discovery: when an HTTPS response carries the `Mosaic-Endpoint` header, the browser fetches
  `https://<domain>/.well-known/mosaic.json` over HTTPS and checks that `domain` matches and the signature is valid.
  The domain's TLS certificate vouches for the binding between domain and keys.
- Forward path: for each message the exits are shuffled; fragment i goes to exit `X_i` and entry port
  `ports[i mod m]`. The final Sphinx instruction is `DELIVER_ENDPOINT (0x05)` with body
  ```
  0xED ‖ port(2) ‖ hlen(1) ‖ host ‖ link_fp(32) ‖ FRAGMENT
  ```
  so the fragment capacity drops to `8120 − (36 + |host|)`.
- Exit → entry link: the responder first sends its static key bundle (32 + 1184 B); the exit checks it against
  `link_fp` and then runs the normal hybrid handshake. Each `F_ENDPOINT_FRAG (6)` frame carries one fragment.
  The exit's policy (private addresses, ports) still applies.
- The server collects fragments, reverses SSMS, opens the E2E layer (the same INIT/UP/DOWN as §6) and connects to
  the backend of the virtual port.
- Replies: the server sends SURB packets round-robin over its connected exit links as `F_FORWARD`; the exits
  forward them to the first hop.

## 7. Browser HTTPS-only policy

On the ordinary internet only `https://` is used. Plain `http://` requires an explicit confirmation (`ok=1`), and
HTTPS→HTTP redirects and HTTP subresources are blocked. `.mosaic` and registered multi-entry endpoint domains
allow `http://` because they are inside an E2E tunnel.

## 8. Traffic scheduling

- Client: independently on each gateway link, every `Exp(λ_P)` interval it sends a real message if one is queued,
  otherwise a DROP cover packet. Separately it sends loops every `Exp(λ_L)` and drops every `Exp(λ_D)`.
- Gateway: for each client, every `Exp(λ_down)` it sends a message from the mailbox, or a DUMMY if it is empty.
- Mix and gateway nodes: every `Exp(λ_M)` they send a loop over L1 → L2 → L3 → themselves.
- The sender draws each hop delay from `Exp(1/μ)`; nodes cap it at 30 s.

## 8b. Sphinx key rotation (epochs)

- `epoch = floor(time / EPOCH_LEN)`, `EPOCH_LEN` = 3600 s by default. Every epoch a node generates a **fresh random**
  Sphinx key bundle (not derived from a long-term key) and lists the public bundles for the current and the next
  epoch, signed, in `sphinx_epochs` of its descriptor.
- Nodes keep only `{e−1, e, e+1}` and erase the rest, together with the replay cache of each epoch. Packets
  recorded for an erased epoch cannot be decrypted even if the node is seized (forward secrecy).
- Headers carry no epoch marker. Nodes try their keys starting with the current epoch; the header MAC picks the
  right one.
- The `e−1` key is only a **grace period for packets already in flight**. New SURB replies use only sets with
  `epoch ≥ current`; the SURBS cell carries the epoch it was built for (`count(1) ‖ size(1) ‖ epoch(4) ‖ SURB…`).
  Exits discard sets from past epochs, and clients count expiry with the same FIFO rule and send fresh sets.
- In the last quarter of an epoch, clients build SURBs with next-epoch keys (pre-roll). When the epoch changes,
  every open stream is refilled.
- Clients look up descriptors on the path in the latest consensus every time they build a packet; descriptors held
  by a link or stream may be stale.

## 8c. Replay cache

There is one cache per epoch key, created and erased with the key. It remembers the tag (first 16 bytes) of every
packet processed while the key is alive. When it reaches its limit (default 4 million) new packets are refused
(fail-closed) rather than forgetting old tags. **Each source gets a share**: an authenticated node (by node id) or an
unauthenticated link's source (IPv4 address / IPv6 /64) may fill at most `--replay-share` (25 %) of the cache per
epoch; further new packets from it are refused (`mosaic_node_replay_quota_refused_total`) while everyone else
continues. So one malicious node, even a fully authenticated one, can't make the cache refuse other nodes'
traffic; it takes at least four colluding sources. The node's own packets (returning loops) don't count against any
share. `mosaic_node_replay_cache_entries` plus a log warning above 50 % show the fill level.

## 8d. Node resource limits

Defaults in parentheses; `mosaic node --help` lists the flags.

- **Mailboxes** exist only after a REGISTER (proof of the mailbox secret). A DELIVER_MAILBOX for an unregistered id
  is dropped (`mosaic_node_no_mailbox_total`) and allocates nothing. All queues share one byte budget
  (`--mailbox-budget-mb`, 256 MiB); deliveries beyond it are dropped. Each mailbox holds at most 4096 messages for
  10 minutes. A mailbox whose link has been gone for 10 minutes is deleted with its messages.
- **Links**: at most `--max-conns` (4096) accepted links, `--max-conns-per-ip` (32) per source address. A link with
  no frame for `--idle-timeout` (120 s) is closed; nodes send a DUMMY on their outgoing links every quarter of that,
  clients already send cover traffic continuously.
- **Who is a node**: a link is trusted only after a valid AUTH frame (§3) from a node in the consensus. The source
  IP plays no part: another machine behind the same address gets no exemption. The AUTH is checked again in every
  consensus period: a node that is no longer listed (revoked, key leaked) loses the exemption on links it opened
  earlier, and a node not yet listed gains it once it is.
- **Service replies**: a `.mosaic` service queues reply packets on its gateway lanes up to 1024 in total; past that
  the reply producer waits, which stops it reading from the backend (backpressure).
- **Rates** (token bucket, bursts of twice the rate), all checked before any Sphinx work:
  - Gateway FORWARD frames: 200 per second per client link (`--client-rate`) **and** 1600 per second shared by all
    client links from one source (`--client-rate-per-ip`).
  - PACKET frames on untrusted links: 50 per second per link **and** 50 per second shared by all untrusted links
    from one source. Authenticated nodes: 5000 per second per node, shared by all its links (`--node-rate`).
  - Node-wide: 20000 frames per second from all unauthenticated links together (`--unauthenticated-rate`).
  - A source is an IPv4 address or an IPv6 /64, so rotating addresses inside one IPv6 prefix doesn't multiply the
    budget; the per-source connection cap counts the same way.
- **Mailbox registration**: one REGISTER per link; further ones are ignored. A mailbox whose link is closed is
  collected after the TTL even if the close was noticed late.
- **Delayed packets**: at most 32768 packets wait in mixing delays at once; more are dropped.
- **Authority**: at most 512 connections at once and 32 concurrent reachability checks.
- **Exit sessions**: the first cell a session handles (seq 0) must be C_OPEN, or the session is torn down; before
  that, at most 64 out-of-order cells wait, and an unopened session is dropped after 30 s. A session keeps at most
  32 SURB sets. SURB sets, waiting cells and data received before the connection opens share one 256 MiB budget per
  exit; beyond it they are dropped. Closed session ids are remembered for an hour (replay protection), at most
  100 000; sessions that never opened are not recorded, and when the record is full new sessions are refused rather
  than records dropped.
- **Reassembler**: completed message ids are kept for 6 minutes (replay protection), at most 200 000 together with
  messages in progress; at the limit new messages are refused, old records are never dropped early.
- **Client receive buffer**: data the application hasn't read is limited to 4 MiB per stream and 64 MiB per client.
  At the limit the client stops supplying SURB sets, so the sender can't send more; reading resumes the supply.

## 9. Directory

- Descriptor: `{node_id = H(identity_pk)[:16], role, host, port, identity/sphinx/link/mlkem public keys,
  sphinx_epochs, published, exit_policy, family}`, signed with Ed25519.
- Authorities sign and serve a list of descriptors within their TTL, plus the epoch.
- **Consensus period (`valid_after`).** Time is divided into periods of length P (default 300 s,
  `MOSAIC_CONSENSUS_PERIOD`, at most `EPOCH_LEN/8` so epoch keys spread within a quarter epoch, at least 1 s).
  In the document for period k, `{epoch, valid_after = k·P, descriptors, services}`, the descriptors are **for each
  node, the last descriptor registered before k·P**. That list is the same whenever it is computed, so within a
  period every node and client uses exactly the same node list. Nodes that join or re-register (e.g. key rotation)
  mid-period appear from the next period. `services` are not used for routing and are reflected immediately.
  - Why: if everyone used the list as of the moment they fetched it, a client could pick a next hop that a mix
    does not know yet while nodes are joining, and the mix would drop the packet. Also, authorities carrying
    descriptors of the same node from different moments split the digest vote, which could drop the node.
  - Nodes fetch the new document right after a period starts (maintenance tick ≤ 2 s). Clients fetch after a
    random delay of up to min(2 s, P/4) past the boundary. A node that meets an unknown next hop while holding a
    previous-period document fetches the new one immediately and looks again.
  - **Votes are counted per period.** Only documents with the same `valid_after` are counted together, and the
    newest period with at least `threshold` documents is used. Documents of different periods can't be combined.
  - **Freshness.** Every fetch (client start, refresh, service lookup, nodes) refuses a consensus whose
    `valid_after` is more than three periods plus 60 s behind the current period, or more than 60 s in the future,
    and never replaces an accepted consensus with an older period. A signed document replayed later by someone on
    the path to the authorities is therefore refused.
- **Fetching.** Clients and nodes ask every authority every 60 s (and at each period boundary) with
  `{"op":"consensus","enc":"gzip","have":D}`, where `D = hex(H("mosaic-consensus-doc", doc))` of the last document
  they got from that authority. If the authority's document is still `D`, it answers `{"same":true}`; otherwise
  `{"gzip":n}` followed by n bytes of the gzip-compressed document line. An authority that doesn't know the fields
  answers with the plain line, and so does a new authority to a request without `enc`. The document changes about
  once a period, so this cuts an authority's outgoing traffic roughly tenfold. Signatures are checked on every
  fetch, cached or not; a decompressed document is capped at 64 MB like a plain one.
- **Threshold 1.** When one authority's document is enough, a participant asks only one: the one that last answered,
  or a random one at first. It moves to the next only if that authority fails, or its document is invalid or stale.
  Each authority then serves only its share of the participants. Nodes still register with every authority.
- Clients verify signatures against pinned authority keys. A descriptor is used only if its digest appears in at
  least `threshold` documents. Each authority gets one vote per descriptor; a malformed document or descriptor is
  skipped on its own.
- Mix layers: sort mixes by `H("layer", epoch, node_id)` and assign layers round-robin.
- **Hosts are IP literals.** A descriptor whose `host` is not an IP address is invalid (`verify` fails), so
  authorities refuse it and clients drop it from the consensus. Host names would let one machine appear under many
  names and dodge every address-based rule below. `mosaic node --public-host NAME` resolves the name once at start
  and publishes the address.
- **Admission** (authority): IP-literal host, not unspecified, port ≠ 0; private and loopback addresses only with
  `--allow-private-hosts` (test networks); at most `--max-per-subnet` nodes per public /24 (IPv6 /48) (default 2);
  optional allowlist. Then a **reachability check**: the authority opens a link to `host:port` with the
  descriptor's link keys. Only a node holding those keys can complete the handshake, so a descriptor can't claim an
  address (and its /16) that its operator doesn't control. The result is cached for 30 minutes per
  `(node_id, host, port)`; a new address is checked again. Nodes start listening before they register.
- **Independence groups** are connected components: two nodes are in one group if they share the signed `family`
  **or** the public /16 (IPv6 /32), transitively. The group's name is its smallest node_id. A family label can merge
  nodes but can never split one network into several groups. Nodes on private addresses with no family are each
  their own group (test networks). With node info (below), nodes in the same **ASN** are also one group.

### 9a. Sybil resistance

A Sybil attacker runs many nodes to see more of the traffic. MOSAIC makes each extra node cost an address the
attacker really controls, in a network not already used, kept online for weeks, before it carries much traffic.

| Layer | Mechanism |
|---|---|
| Address | IP-literal hosts; reachability proof at registration with the descriptor's link keys (§9) |
| Network | At most `--max-per-subnet` nodes per /24 (/48); with an ASN table, at most `--max-per-asn` per ASN; clients group by family, /16 and ASN (one group carries at most one fragment of a message, §4) |
| Rate | At most `--max-new-per-hour` (30) **new** identities per hour per authority |
| Liveness | Every `--probe-interval` (600 s) the authority completes a link handshake with each registered node. Uptime is an exponential moving average (weight 0.02 per probe); after 3 failures in a row the node is left out of the next period's list until it answers again |
| Age | The authority records when it first saw each identity and keeps the history in a state file across restarts |
| Selection | Clients weight nodes by `clamp(age / ramp, 0.02, 1) × uptime` (`ramp` 14 days, `MOSAIC_NODE_RAMP`). A node is **mature** after half the ramp with ≥ 90 % uptime. When mature nodes alone can carry a message (enough independent groups), only they are used; otherwise all nodes, still in weight order |

**Signed node info.** Each authority document carries `nodeinfo: {node_id: {first_seen, uptime (ppm), asn}}` for
the nodes it lists. A client combines the reports of the documents in the chosen period, per node, and only if at
least `threshold` documents report on it:

- `first_seen`: the median leaning to the **newer** value, `uptime`: the median leaning to the **lower** value. A
  minority of authorities can't make a node look older or more reliable than the honest majority says.
- `asn`: only a value that at least `threshold` documents agree on.
- Nodes without enough reports are treated as brand-new (weight 0.0002, never mature). Consensuses with no node info
  at all (older authorities) select uniformly, as before.

The node list and node info are computed once per period (§9), so probes change them only at the next boundary.


## 10. Signatures v2: hybrid Ed25519 + ML-DSA-65 (planned)

**Status: planned, not implemented.** Nothing in this section is on the wire in 0.4.10. It fixes the target format so
the code can follow it in stages. Key exchange is already hybrid (§1); this section brings signatures in line (MOS-03).

**Scheme.** Every signed object carries an Ed25519 key and an ML-DSA-65 key (FIPS 204, category 3, the same level as
ML-KEM-768). Both sign the same message and **both must verify** (AND). ML-DSA signs in its deterministic mode so the
reference vectors stay reproducible. Sizes: ML-DSA-65 public key 1,952 B, signature 3,309 B.
The Ed25519 half uses strict verification (RFC 8032 cofactorless, `verify_strict`): small-order or non-canonical public
keys and non-canonical signatures are rejected, and descriptors carrying such a key are invalid.

**Identity.**

| Value | v1 (now) | v2 |
|---|---|---|
| `node_id` | `H("node-id", identity_pk)[:16]` | `H("node-id-v2", identity_pk ‖ identity_pq_pk)[:16]` |
| Service address | `base32(H("mosaic-service", identity_pk)[:20]).mosaic` | `base32(H("mosaic-service-v2", identity_pk ‖ identity_pq_pk)[:32]).mosaic` (56 characters with padding) |
| Authority pin | `host:port:<Ed25519 pk hex>` | `host:port:<H("mosaic-authority-v2", ed_pk ‖ pq_pk) hex>`; the full keys travel in the document |

A v1 identity cannot be made post-quantum: whoever recovers the Ed25519 secret from the public key can attach a new
ML-DSA key to the same id. Hence new ids. The service address grows to 32 bytes because a quantum second-preimage
search on 20 bytes costs about 2^80.

**Descriptors** (node, service, endpoint) gain `identity_pq_pk` and `sig_pq` (hex). During the transition (stages 1–3
below) `sig` is the Ed25519 signature over the **v1 body** with the v1 label, so older verifiers keep working, and
`sig_pq` is the ML-DSA signature over `"<label>-v2" ‖ canonical(v2 body with `sig`)`. From stage 4 both signatures cover
`"<label>-v2" ‖ canonical(v2 body)`.

**Node continuity.** A node moving to a v2 `node_id` publishes `prev = {node_id_v1, sig}` where `sig` is the v1
Ed25519 key's signature over `"MOSAIC-node-migrate" ‖ node_id_v2 ‖ identity_pq_pk`. An authority that accepts it carries
`first_seen` and uptime over from the v1 id (§9a), so a migrating node does not restart the Sybil ramp. Accepted only
before stage 4.

**Consensus documents** gain top-level `authority_pq` and `sig_pq` beside `authority` and `sig`. The signature covers
the raw `doc` value, so older clients ignore the new fields.

**F_AUTH** becomes `node_id(16) ‖ Ed25519 sig(64) ‖ ML-DSA sig(3,309)`. Older receivers read only the first 80 bytes.
A receiver whose consensus lists an `identity_pq_pk` for that node requires the ML-DSA part.

**Size.** A node descriptor grows from about 10.2 KB to 20.7 KB of JSON, a service descriptor from 3.0 KB to 13.5 KB.
With 100 nodes and 3 authorities a client fetches about 6.2 MB per consensus period instead of 3.0 MB, well inside
`MAX_DOC` (64 MB).

**Rollout.**

1. Authorities first, all of them: keep and re-serve the PQ fields, sign documents with both keys. Older authorities
   strip unknown fields on re-serialization, which would split the digest vote, so authorities must not be mixed.
2. Nodes and services publish hybrid descriptors and `prev`; F_AUTH carries the ML-DSA part; services publish v1 and
   v2 addresses side by side.
3. Clients verify both signatures when present, warn when absent, and switch to v2 authority pins.
4. PQ-required date, announced as a consensus parameter: descriptors without `sig_pq`, v1 addresses and `prev` are
   rejected. Must come well before a cryptographically relevant quantum computer.
