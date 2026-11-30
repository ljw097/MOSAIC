# Changelog

All notable changes. The release workflow uses the section of the tagged version as the release notes.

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
