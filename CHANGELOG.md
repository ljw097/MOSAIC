# Changelog

All notable changes. The release workflow uses the section of the tagged version as the release notes.

## Unreleased

### Fixed
- **Containers use host networking.** `deploy/authority-setup.sh`, `deploy/node-setup.sh`, the compose file and the
  operator guide published ports with `-p`, so peers could reach the authority or node through Docker's proxy with
  the bridge address (172.17.0.1) as their source. Every peer then shared one per-source connection cap and one
  registration rate limit. They now run with `--network host`; run the setup script again to switch.
- **Outside connections to a Docker authority hung.** The setup scripts saved the whole iptables state, including
  Docker's forwarding rules, which then pointed at old container addresses: TCP connected but requests got no
  answer. They now save the rules without Docker's, and rewrite `/etc/iptables/rules.v4` on every run.

### Added
- **One-command node setup.** [`deploy/node-setup.sh`](deploy/node-setup.sh) sets up a testnet mix, gateway or exit
  in Docker on one Linux server (Oracle Always Free works): Docker, iptables, clock, an image from the
  checksum-verified release binary, key, config with your `family`, container. Re-running keeps the node key;
  `CHECK_ONLY=1` asks the authorities whether the node is listed.

## 0.4.10 — 2026-12-01

### Added
- **The public testnet is open.** The two testnet authorities are built in (1-of-2, list valid until 2027-03-01):
  `mosaic client` and `mosaic node` join the testnet without `--authority`. The specs are listed in
  [docs/en/testnet.md](docs/en/testnet.md#testnet-authorities).

### Changed
- **With threshold 1, participants ask one authority, not all.** The one that answered last (random at first), and
  the next only if it fails or its document is invalid or stale. Authorities share the load instead of each
  serving everyone; nodes still register with all of them.

## 0.4.9 — 2026-12-01

### Security
- **Service flood could stop the whole network (SR-01, High).** Anyone could publish thousands of cheap
  self-signed `.mosaic` service descriptors with made-up intro gateways; about 18 000 pushed the authority document
  past clients' 64 MB limit, so no client or node could fetch the consensus. Authorities now rate-limit service
  publication (1/s per source), require every intro to be a registered gateway, keep at most 4096 live services
  (16 per source) and cache the signed document for up to 5 s (cleared when a service is published).
- **Expired services are dropped (SR-02, Medium).** They counted against the service limit forever, so new
  services could eventually be refused until the authority restarted.
- **Deterministic ASN aggregation (SR-05, Low).** With a low threshold, clients could pick different ASNs for a
  node and compute different independence groups.
- The threat model now states that authorities and on-path observers learn a service's IP when it publishes its
  descriptor (SR-03, limit 12).

### Added
- **Built-in [public testnet](docs/en/testnet.md) authorities** (the list stays empty until they are set up). `--network testnet|none` on `client`, `serve`, `node` and `init` (default
  `testnet`). Without `--authority`, the authority list built into the binary is used, with a 1-of-2 threshold (two authorities, either one is enough) and a
  90-day validity after which the client warns. `--authority` replaces the built-in list entirely. While the list
  is empty, `--network testnet` stops with a message asking for `--authority`. `mosaic init` writes
  `network = "testnet"` (or `"none"`) into configs that list no authority.
- **Testnet shown everywhere.** The client's start banner, the start page, the status page and a TESTNET badge in
  the browser shell say when the built-in testnet list is in use.
- **Gateway `--max-clients`.** Volunteer gateways can cap the clients and services they serve (0 = no limit,
  the default). A client over the cap gets the new link frame `BUSY (8)` and the link is closed; links from other
  nodes don't count. The client marks that gateway full, shows **Gateway full** in the browser and at start, and
  reconnects with growing pauses. Older clients treat `BUSY` as a dummy and reconnect the same way. New metrics:
  `mosaic_node_clients`, `mosaic_node_clients_refused_total`.
- Docs: [public testnet](docs/en/testnet.md) (use, limits, running a node), a testnet section in the threat model,
  a node operator issue form and a sponsor file.
- **Signed releases.** `SHA256SUMS` is signed with Sigstore cosign (keyless, bound to the release workflow's GitHub
  identity) and shipped as `SHA256SUMS.sigstore.json`; every archive also gets a GitHub build provenance attestation
  (`gh attestation verify`), and the container image on ghcr.io is cosign-signed by digest. The release notes carry
  the verification command.
- **Homebrew and winget.** The release workflow generates a Homebrew formula and winget manifests
  (`packaging/manifests.sh`), pushes the formula to the tap when `HOMEBREW_TAP_TOKEN` is set, and opens a
  `microsoft/winget-pkgs` pull request when `WINGET_TOKEN` is set. Prereleases are skipped.

### Changed
- **Authorities send far less.** Clients and nodes re-ask for the node list every 60 s, but it changes about every
  5 minutes. They now send the digest of the document they already have and get `{"same":true}` when nothing
  changed, and a changed document comes gzip-compressed (about 56 % of its size). An authority's outgoing traffic
  drops roughly tenfold. Old clients and old authorities keep working with each other and with new ones
  ([protocol §9](docs/en/protocol.md#9-directory)).
- The Windows binary links the C runtime statically, so it runs without the Visual C++ redistributable.

### Removed
- Leftover Python bytecode and `egg-info` files under `reference/`, now ignored by `.gitignore`.

## 0.4.8 — 2026-12-01

Fixes from external reports (threat model, rounds 15 and 16).

### Security
- **Releases are gated on tests and `cargo audit` (MOS-01, Medium).** The release workflow built and published
  whatever was tagged, with no tests and no dependency audit of its own (CI already failed on advisories, but a
  release didn't wait for CI, and new advisories appear without any change to the repository). Now clippy, the test
  suite and `cargo audit --deny warnings` run on the tagged commit first; no binary or image is built otherwise.
- **SURB keys are zeroized (MOS-02, Low).** `Surb.k0` (the one-time key that wraps a reply payload) was a plain
  array, so dropped and cloned SURBs could leave it in memory; `Surb::pack` returned a plain buffer holding it, and
  each LIONESS round key was a stack copy. All three are wiped when dropped now. Not remotely exploitable: whoever
  holds a SURB (the exit or service) knows this key by design.
- **Authority connection slots per source (AUTH-01, Medium).** The authority capped connections only in total (512)
  and gave each one 10 s to send its request line, so one host could hold every slot with silent connections.
  Now at most 16 connections per source (IPv4 address, IPv6 /64) and 10 new connections/s per source, and 5 s
  for the request line. Loopback is exempt from the per-source limits (same machine).
- **Cheap checks before reachability probes (AUTH-02, Medium).** Registration probed the descriptor's address
  (an outbound link handshake, up to 5 s) before the hourly new-identity limit, and failed probes weren't
  remembered, so descriptors pointing at a host that accepts TCP but never answers could keep all 32 probe slots
  busy and block real registrations. Now, in order: 1 register request/s per source, signature and admission,
  room for a new identity this hour (checked before probing, recorded only after success), then the probe. Probe
  slots are split between new identities (16) and identities the authority already knows (16), only one probe
  runs per public /24 (/48) at a time, and a failed probe is remembered for 60 s per identity and address (not per
  address alone, so a bogus descriptor can't block the address's real owner).

### Removed
- **The Python reference implementation (`reference/python/`)** and the `mosaic-interop` tool it drove. Before
  removal, its bytes were frozen into `crates/mosaic-core/tests/reference_vectors.rs`: primitives, X25519, ML-KEM
  and Ed25519, the link key schedule and frames, Sphinx packets at every path length, SURBs, fragments, cells,
  canonical JSON, node/service/endpoint descriptors and consensus. The Rust code must still produce and accept
  exactly those bytes. Randomized flows (handshakes, E2E sessions) are no longer cross-checked between
  implementations; their building blocks are covered by the vectors and their behavior by the Rust network tests.
  The CI interop job is gone with it.

## 0.4.7 — 2026-11-30

Fixes from an external report (threat model, round 14).

### Security
- **Endpoint E2E sessions are collected (EP-01, Medium).** The Rust multi-entry endpoint never ran
  `E2eReceiver::gc`, unlike `.mosaic` services: finished and idle E2E sessions stayed until the process restarted,
  and once 20 000 had been opened every new connection was refused. The endpoint now collects them every 60 s
  (sessions still open at the exit are kept). The Python endpoint already did.
- **Endpoint entry connections are bounded (EP-02, Medium).** The entry ports accepted any number of connections
  and a link that finished the handshake could stay silent forever, holding a task and a socket. Now at most 1024
  connections in total and 32 per source (IPv4 address, IPv6 /64), counted from accept, and a link with no frame
  for 300 s is closed (the exit reconnects with its next fragment). Rust and Python.

## 0.4.6 — 2026-11-30

Fixes from an internal review in two passes (threat model, round 13).

### Security
- **Browser crash on a huge chunk size (BR-03, High).** A site could answer with a chunked body whose second chunk
  size was near `usize::MAX`; adding it to the body length overflowed, and since release builds keep overflow checks
  and abort on panic, the whole process (browser and mixnet client) stopped. The size is now compared before adding.
- **Exit endpoint relay no longer stalls (EXIT-01, Medium).** The exit connected to a multi-entry endpoint while
  holding one lock over all endpoint links, so one destination that never answered held up fragments for every
  endpoint, and each fragment spawned a task without limit. Now each destination has its own slot, at most 256
  fragments are in flight (the rest are dropped; the split path tolerates n−k losses), and at most 1024 endpoint
  links are kept. When the table is full, unused slots go first, then the least recently used open link is closed,
  so open links can't lock other endpoints out. Rust and Python.
- **Endpoint replies are rate limited (EXIT-02, Medium).** Packets an endpoint sends back over its link entered the
  mixnet without limit: 1600 packets/s per link and 20 000/s over all endpoint links. Rust and Python.
- **Exit policy on IPv6 forms of private IPv4 (EXIT-03, Medium).** NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`)
  addresses are judged by the IPv4 address they embed, so `64:ff9b::a9fe:a9fe` no longer reaches 169.254.169.254
  through a NAT64 gateway. IPv4-compatible addresses, local-use NAT64, Teredo, site-local, multicast (IPv4 and IPv6)
  and 192.88.99.0/24 are no longer public either. Same rule for descriptor hosts. Rust and Python (which used
  `ipaddress.is_global` and now shares the Rust rule).
- **Endpoint descriptor only from its own host (BR-04, Low).** `/.well-known/mosaic.json` reached through a
  redirect to another host is ignored. Rust and Python.
- **`sha2` 0.11.2 → 0.11.3:** 0.11.2 was yanked from crates.io, which failed the blocking `cargo audit` gate.
- **Destinations out of info logs (LOG-01, Low).** The Python exit logged unreachable endpoint addresses and the
  Python browser logged endpoint discovery at info level; both are debug now, as in Rust.

## 0.4.5 — 2026-11-30

Fixes from an external static review (threat model, round 12).

### Security
- **Browser connection pool bounded globally (BR-01):** at most 64 idle connections in total; expired connections
  and empty keys are purged on every access; the oldest idle connection is closed first.
- **Cookie jar bounded (BR-02):** 4 KB per cookie, 180 per site, 10 000 cookies and 16 MB in total; the least
  recently used sites lose cookies first.
- **`cargo audit` is a CI gate (CI-01):** failures block CI; exceptions only by advisory ID in `.cargo/audit.toml`
  with a reason and review date; a weekly scheduled audit of `main`.
- **CSPRNG failure handling documented (CRYPTO-01):** the process stops (fail-closed) after logging why; the comment
  that said otherwise was wrong.

## 0.4.4 — 2026-11-30

### Security
- **Link trust is re-checked every consensus period (round 11).** A node removed from the consensus (revoked, key
  leaked) no longer keeps its exemptions on links it opened before; from the next period its packets are treated
  as untrusted.
- **Service reply queue is bounded (AUDIT-02).** A `.mosaic` service queues at most 1024 reply packets on its
  gateway lanes; past that the producer waits, so a fast backend can't grow the queue without limit. Rust and Python.

## 0.4.3 — 2026-11-30

### Security
- **Replay cache can't be exhausted by one node (MOSAIC-01, round 10).** Each source (an authenticated node by id,
  or an unauthenticated link's IPv4 address / IPv6 /64) may fill at most 25 % of an epoch's replay cache
  (`--replay-share`); beyond that its new packets are refused while other sources continue. Authenticated nodes
  are now rate limited too (`--node-rate`, 5000 packets/s per node across its links). Before, a malicious or
  captured node in the directory could fill the cache with valid packets and make the victim refuse all traffic
  until the next epoch.
- Metric `mosaic_node_replay_quota_refused_total`.

## 0.4.2 — 2026-11-30

### Security
- **Upgraded the dalek crates** for RUSTSEC-2026-0620 (scalar multiplication bug in the `curve25519-dalek` AVX-512
  backend, fixed in 5.1.0): `curve25519-dalek` 4.1.3 → 5.1.0, `x25519-dalek` 2 → 3, `ed25519-dalek` 2 → 3. No API
  or wire changes; the Rust↔Python byte-level interop tests and the mixed network pass unchanged. Minimum Rust
  version stays 1.88.

## 0.4.1 — 2026-11-30

Fixes from an external static review (threat model, round 9).

### Security
- **Exit closed-session record is bounded.** Sessions that never opened (first cell not C_OPEN, or expired before
  opening) leave no record; at most 100 000 records; when full, new sessions are refused rather than records
  dropped. Before, cells with fresh session ids grew the record for an hour each.
- **Reassembler completed-id limit is real.** `max_done` now caps completed plus in-progress messages; at the limit
  new messages are refused and records are kept until they expire. The Python reference used to evict the oldest
  ids at the limit, which re-allowed replays; it now does the same as Rust.

### Added
- CI job `cargo audit` (RustSec advisories), reported but not blocking yet.

## 0.4.0 — 2026-11-30

Sybil resistance, and fixes from an external review (F-01, F-02).

### Added — Sybil resistance ([protocol §9a](docs/en/protocol.md#9a-sybil-resistance))
- **Authorities observe nodes**: when they first saw each identity, uptime from reachability probes every
  `--probe-interval` (600 s), and the ASN from an optional IP-to-ASN table (`--asn-db`, iptoasn.com format). The
  history is kept in a state file (`--state`, default `<key>.state.json`). Nodes that fail three probes in a row
  are left out of the next period's list.
- **Signed node info in the consensus** (`nodeinfo`), combined by clients per node with conservative medians, so a
  minority of authorities can't make a node look older or more reliable.
- **Clients prefer mature nodes** (seen for at least half of a 14-day ramp, ≥ 90 % uptime) whenever they can carry
  a message, and otherwise weight nodes by age × uptime. Nodes in one ASN form one independence group.
- **Admission limits**: `--max-new-per-hour` (30 new identities per hour) and `--max-per-asn`.
- Metrics `mosaic_authority_known_nodes`, `mosaic_authority_mature_nodes`.

### Security
- **F-01: plain-HTTP approval no longer follows redirects to other sites.** Approval is kept per site and checked
  for every hop; a redirect to an unapproved plain-HTTP site shows the HTTPS-only prompt for that site. Rust and
  Python.
- **F-02: SOCKS5 limits.** At most 1024 concurrent connections and a 10 s handshake deadline. Rust and Python.

### Notes
- New nodes carry little traffic for their first two weeks; bootstrap a new network with `--max-new-per-hour 0`.
- Older authorities (no `nodeinfo`) keep working; clients then select uniformly as before.

## 0.3.3 — 2026-11-30

Fixes from an external static review (threat model, round 7).

### Security
- **Exit sessions are bounded (high).** A session's first cell must be C_OPEN; unopened sessions keep at most 64
  cells for 30 s. Each session keeps at most 32 SURB sets, and SURB sets, waiting cells and pre-connect data share
  a 256 MiB budget per exit. Before, C_SURBS could grow a session's queue without limit, even without a connection.
- **Client receive backpressure (medium).** Unread data is capped at 4 MiB per stream and 64 MiB per client; at the
  cap the client stops supplying SURBs, so the sender stops; reading resumes. (`Client::set_recv_limits` adjusts.)
- **Consensus replay and rollback (medium).** Votes are counted only among documents of the same period, and the
  newest period that reaches the threshold is used. Every fetch path refuses a consensus more than three periods
  old or in the future, and never replaces an accepted consensus with an older one. Rust and Python.

## 0.3.2 — 2026-11-30

Fixes from an external static review (threat model, round 6). **Operators:** key files that other users can read
are now refused, and `--threshold` defaults to a majority of the authorities.

### Security
- **Node links authenticate (MOSAIC-01).** New frame `F_AUTH`: a node signs the handshake's channel binding with its
  identity key on every link it opens; receivers verify it against the consensus. Rate-limit exemptions no longer
  depend on the source IP. Untrusted traffic is limited per link, per source (IPv4 address or IPv6 /64, shared by
  all its links), and node-wide (`--unauthenticated-rate`); gateway FORWARD frames also per source
  (`--client-rate-per-ip`). Connection caps count IPv6 per /64. Older peers ignore `F_AUTH`.
- **Mailboxes can't be pinned (MOSAIC-02).** One REGISTER per link, and mailboxes whose link has closed are always
  collected after the TTL.
- **Majority threshold by default (MOSAIC-03)** for `client`, `node` and `serve` (Rust and Python CLIs, `mosaic
  init`); out-of-range values are refused, values below a majority warned about.
- **Release workflow least privilege (MOSAIC-04).** Read-only by default, write access only in the publishing jobs,
  no persisted checkout credentials; Dependabot for actions and crates.
- **Insecure key files are refused (MOSAIC-05)** instead of warned about.
- **Browser server limits (MOSAIC-06):** 256 concurrent connections and a 30 s deadline per request.

## 0.3.1 — 2026-11-30

### Security
- **Exit policy bypass through the upstream proxy (medium).** With `--upstream-proxy`, exits forwarded the
  requested host to the proxy before resolving it or checking that it is public, so `--allow-private` off did not
  stop loopback or internal destinations; a permissive proxy let users reach internal services. Exits now always
  resolve the destination themselves, apply the policy to the address, and send `CONNECT` only for that checked IP.
  Exits with a proxy therefore need working DNS.
- Destination strings are restricted to DNS names and IP literals, so they can't inject headers into the
  `CONNECT` request.

### Fixed
- Exits pick the first *public* address of a name instead of refusing when the first record is private.

### Added
- `crates/mosaic-net/tests/exit_policy.rs` and a Python regression test.

## 0.3.0 — 2026-11-30

Fixes from an external review of resource limits and path independence (threat model, round 5). **Breaking for
operators:** descriptors must carry IP addresses, and authorities check that nodes are reachable.

### Security
- **Sybil via host names closed.** A descriptor whose host is not an IP literal is now invalid: authorities refuse
  it and clients drop it from the consensus. Before, the per-/24 limit and the /16 independence group only parsed IP
  addresses, so one machine registered under many DNS names counted as many independent nodes.
  `mosaic node --public-host NAME` resolves the name once at start.
- **Authorities verify reachability.** Before admitting a node the authority completes a link handshake with the
  descriptor's keys at its address (cached 30 minutes per node and address; a changed address is checked again), so
  a descriptor can't claim an address its operator doesn't control. Nodes now listen before they register.
  `--no-verify-reachability` turns it off; private and loopback node addresses need `--allow-private-hosts`.
- **Independence groups can't be split by `family`.** Groups are now connected components of "same family or same
  public /16 (IPv6 /32)". Before, a self-declared family replaced the /16 group.
- **Paths never reuse a group.** One independence group carries at most one fragment of a message across all layers
  and paths (bipartite matching), and the groups of the client's gateways and of the destination are excluded.
  With too few groups n is reduced; when even the size-required minimum is unavailable the message is refused
  (`messages_refused`) instead of falling back to reused groups. Stream cells are sized to the current capacity.
- **Gateway mailboxes are bounded.** Mailboxes are created only by REGISTER; deliveries to unregistered ids allocate
  nothing. All mailboxes share a byte budget (`--mailbox-budget-mb`, 256 MiB), and expired messages and mailboxes
  whose link has been gone for 10 minutes are collected periodically. Before, any delivery created a mailbox (about
  781 MiB worst case) and expired messages stayed until a client read them.
- **Node links are bounded.** Global (`--max-conns`, 4096) and per-IP (`--max-conns-per-ip`, 32) caps, an idle
  timeout (`--idle-timeout`, 120 s) with node keepalives, per-link rate limits for client FORWARD frames
  (`--client-rate`) and for PACKET frames from addresses not in the consensus, a cap on packets waiting in mixing
  delays, and connection limits on authorities. These also make filling the fail-closed replay cache costlier; its
  fill level is now exported and logged.

### Fixed
- **Streams to `.mosaic` services and endpoints could stall** (about 1 in 30 test runs, also in earlier releases).
  After the client's first UP2 the server refused every old-key UP, but an UP sealed before the ratchet can arrive
  after a later UP2 because the mixnet reorders messages; that cell was lost for good. Late UP messages are now
  accepted for 120 s after the first UP2, at most 64 (Rust and Python).

### Added
- Metrics: `mosaic_node_conns_refused_total`, `_rate_limited_total`, `_overload_dropped_total`,
  `_no_mailbox_total`, `_open_links`, `_mailboxes`, `_mailbox_bytes`, `_replay_cache_entries`.
- Tests: `crates/mosaic-net/tests/limits.rs` (mailbox creation, budget and collection, connection caps, idle
  timeout, rate limits), directory tests for host names, family splitting, group reuse and reachability, and the
  same in the Python reference.

### Documentation
- Protocol §4 (path selection), §8d (node resource limits) and §9 (admission, groups); threat model round 5 and
  updated limits; operator guide and configuration reference for the new flags and metrics; the SOCKS username is
  documented as a stream-isolation key, not authentication.

## 0.2.1 — 2026-11-29

### Fixed
- **Streams could stall across a key-rotation boundary.** The client measured time since the consensus period
  boundary in whole seconds, so with short periods it never noticed a new period and kept a node list whose epoch
  keys nodes had already erased; packets built with them were silently undecryptable. Time is now measured with
  sub-second precision, and a node list missing the current (or pre-rolled next) epoch key is treated as stale and
  fetched again immediately. Found by the new Rust rotation test.

### Added
- **The behavior tests now run against the Rust implementation itself**, on real networks with attacks injected
  through a test-only `test-hooks` feature: captured mix, `.mosaic` service without exit and colluding gateways,
  multi-entry endpoint with a black-holed exit and colluding exits, mailbox hijack, key rotation and forward
  secrecy, replay, directory security (rogue and double-voting authorities, malformed records, admission limits,
  signed fields, independence groups, large documents), and the browser over a real network. Unit tests for the E2E
  ratchet after long-term key compromise, stale INIT, pre-INIT queue limits, INIT replay after cleanup, replay-cache
  fail-closed and reassembler combination limits.

## 0.2.0 — 2026-11-29

Rust is now the implementation you run; the project is packaged for production use and documented in four
languages.

### Changed
- **Rust is the primary implementation.** The Cargo workspace moved to the repository root (`crates/`) and the
  binary is now called **`mosaic`** (was `mosaic-rs`). The Python implementation moved to `reference/python/` as the
  reference implementation and interop oracle; its CLI is now `mosaic-py`.
- Browser shell assets and UI translations are owned by `mosaic-browser` (`static/`, `i18n/*.json`); both
  implementations ship the same files.
- Minimum Rust version is 1.88 (required by dependencies; verified in CI).

### Added — operations
- **Config files**: `--config FILE` (TOML, keys are flag names, per-command tables); command-line flags override.
- **`mosaic init <authority|node|client|serve|endpoint>`** creates keys (0600) and a commented config, and prints
  the next command.
- **Prometheus metrics** and `/healthz` for nodes and authorities (`--metrics`).
- Clean shutdown on SIGTERM; JSON logs (`--log-format json`), `-q`, `RUST_LOG`; warning for key files readable by
  others.
- **Container image** (54 MB, distroless, non-root), **hardened systemd units** (`deploy/systemd`), compose example.
- **CI** (fmt, clippy, tests, MSRV, macOS/Windows builds, interop and mixed network with the reference, image) and
  **tag-driven releases** (Linux x86_64/aarch64, macOS x86_64/aarch64, Windows, `SHA256SUMS`, ghcr.io image).

### Added — usability
- `mosaic demo` (alias `testnet`) opens the browser automatically; `mosaic status` and `mosaic open` for the
  running client; a clear startup summary.
- **Compatibility mode** in the Rust client: `--chromium` (`--chromium-path`, `--allow-js`) launches Chromium locked
  to MOSAIC with DNS, WebRTC and QUIC leaks blocked.
- Browser: works on phone-width screens; status panel fixed; loop round-trip time shown again; one name for the
  security level everywhere (Fast / Balanced / Maximum); error pages lead with the likely cause; the start page
  explains what running without JavaScript means; the About dialog shows the real version.
- Every command option has help text.

### Security and privacy
- Exit nodes no longer log the destination of failed endpoint connections; clients log destinations only at debug
  level (they were written to the user's journal).
- systemd units run as a dedicated `mosaic` user with a strict sandbox.

### Documentation
- New structure under `docs/`: English (canonical) and Korean for getting started, user guide, operator guide,
  configuration reference, hosting standard, why MOSAIC, threat model, protocol, architecture and FAQ; getting
  started in Japanese and Simplified Chinese; READMEs in all four languages; `SECURITY.md`, `CONTRIBUTING.md`.
- Protocol specification corrected to packet format v2 sizes (fragment capacity 8120 B, DELIVER payload 8192 B,
  SURB 5936 B).

## 0.1.1 — 2026-11-29

### Fixed: packet loss in newly started networks (root cause)
- **Cause**: every node and client used the node list as of the moment it fetched it. While nodes were joining, a
  mix could not know a next hop the client had chosen and dropped the packet. Authorities carrying descriptors of the
  same node from different moments could also split the digest vote and drop the node briefly. The earlier gateway
  fix and immediate refresh only narrowed this window.
- **Fix: period-fixed consensus (`valid_after`).** An authority's document for period k contains, for each node,
  the last descriptor registered before the period started. It is the same whenever fetched, so everyone in a
  period sees the same list. Nodes fetch the new document right after each boundary and, when they meet an unknown
  hop with a previous-period document, fetch immediately (both implementations). See protocol §9.
- **Verification**: a mixed network started without warm-up had 0 request failures, drops and lost loops (6 runs);
  6 mixes joining under live traffic: 0 (3 runs). The mixed network test no longer warms up and fails on any lost
  packet in any log.
- Default consensus period 300 s (`MOSAIC_CONSENSUS_PERIOD`); local test networks use 2 s.

## 0.1.0 — 2026-11-29

First public release. Research prototype, not independently audited.

### Protocol
- **Packet format v2: hybrid PQ Sphinx.** X25519 + ML-KEM-768 per hop;
  `s = HKDF(dh ‖ ss, "MOSAIC sphinx v2" ‖ e ‖ H(ct))`. 14 080-byte packets, up to 4 hops. The gateway is not a Sphinx
  hop: it forwards `F_FORWARD` packets to the first hop after its own delay. Link magic `MOSAIC/2` (incompatible
  with v1).
- Links: X25519 + ML-KEM-768 hybrid handshake, fixed-size AEAD frames.
- Diamond (◇) splitting: k-of-n per message (Rabin IDA + Shamir-shared key) over node-disjoint paths; small messages
  replicated with k = 1.
- Loopix-style Poisson cover traffic (λ_P/λ_L/λ_D), node loops, gateway downstream dummies.
- k-of-n SURB replies, SURB sets tagged with their epoch, pre-roll before epoch boundaries.
- Per-epoch Sphinx key rotation; replay caches tied to key lifetime (fail-closed when full).
- `.mosaic` native services (no exit, E2E hybrid ratchet) and multi-entry endpoints (the server reassembles fragments
  from several exits).
- Multi-authority k-of-n consensus, per-network registration limits, path selection over independence groups
  (family → /16 → node).

### Implementation
- **Rust implementation**: `mosaic-core` (sans-I/O, `forbid(unsafe_code)`, zeroize), `mosaic-net` (node, authority,
  client, SOCKS5, service, endpoint, test network), `mosaic-browser` (sanitizer, fetcher, shell), `mosaic-cli`.
- **Byte-for-byte interop** with the Python reference (14 interop vectors plus a network mixing both).
- Property-based fuzzing: network parsers never panic; tampering with Sphinx packets, fragments, E2E messages or
  link frames is rejected; the sanitizer is fuzzed with attack fragments against a browser-equivalent re-parse.
- **MOSAIC Hosting Standard (MHS-1)** and the conformance checker.

### Browser
- No script execution (sanitizer + CSP), per-site (eTLD+1, PSL) exits and cookies, uniform headers, HTTPS-only,
  download warnings, automatic `Mosaic-Endpoint` discovery.
- Shell UI with tabs, address bar and network panel; English by default, Korean available.

### Fixed just before this release
- Gateways silently dropped client packets whose first hop was missing from their own consensus (both
  implementations); they now refresh and forward, and count failures.
- Sanitizer: EOF-terminated `@import` strings and unterminated `url(` escaped rewriting; any remaining
  `@import`/`url(` is now blocked by default. The Python sanitizer also decodes CSS escapes (`u\72l(`).
- Fetcher: decompressed output capped (decompression bombs).
- Python SOCKS5: half-close wasn't propagated, so apps reading to EOF hung.
- Rust nodes registered their first descriptor without epoch keys.

### Known limits
- No independent audit; no public network (small anonymity set).
- Directory signatures are Ed25519 (ML-DSA on the roadmap).
