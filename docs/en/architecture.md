# Architecture

**English** · [한국어](../ko/architecture.md)

How the code is organized, how a request travels through it, and how it is tested. For the wire formats see
[protocol.md](protocol.md).

## Repository layout

```
crates/
  mosaic-core/      protocol logic, no I/O: crypto, PQ Sphinx, splitting, cells, E2E, link handshake, directory
  mosaic-net/       networking on tokio: node, authority, client, SOCKS5, .mosaic service, endpoint, test network
  mosaic-browser/   browser server: HTML/CSS sanitizer, HTTP fetcher (rustls), cookie jar, shell assets, i18n
  mosaic-cli/       the `mosaic` binary: commands, config files, init, metrics, status, check (MHS-1)
reference/python/   reference implementation and interop oracle (pytest suite, incl. Rust interop and mixed network)
deploy/             systemd units, docker-compose example
docs/               en/ (canonical), ko/, ja/, zh-CN/, assets/
Dockerfile, .github/workflows/   container image, CI, tag-driven releases
```

### mosaic-core (sans-I/O)

Pure functions and state machines; no sockets, no clocks except where passed in. `#![forbid(unsafe_code)]`,
`clippy::unwrap_used` denied, secrets in `Zeroizing` buffers.

| Module | Responsibility |
|---|---|
| `crypto` | CSPRNG, X25519, ML-KEM-768, Ed25519, keyed BLAKE2b, HKDF, ChaCha20, LIONESS, AEAD |
| `sphinx` | Hop keys, packet creation and processing, SURBs (§2) |
| `split` | k-of-n splitting (Rabin IDA + Shamir in GF(2^8)) and the bounded reassembler (§4) |
| `cells` | End-to-end cells and SURB-set packing (§5) |
| `e2e` | Service/endpoint E2E sessions with the hybrid ratchet (§6) |
| `wire` | Link handshake and fixed-size frame codec (§3) |
| `directory` | Descriptors, signatures, canonical JSON, consensus building and voting (§9) |
| `bin/mosaic-interop` | JSON-lines tool used by the Python interop tests |

### mosaic-net

| Module | Responsibility |
|---|---|
| `node` | Gateway/mix/exit: link accept, Sphinx processing, replay caches, mailboxes, Poisson downstream and loop cover, consensus refresh |
| `directory_net` | Authority server (period snapshots), registration, consensus fetch, node keys |
| `client` | Gateway lanes with Poisson schedules, path selection over independence groups, splitting, SURB supply, streams, reassembly |
| `socks` | Local SOCKS5 (CONNECT, username = isolation key) |
| `exit` | Exit and backend logic: opening TCP to destinations or backends, reply SURBs, endpoint fragments |
| `service`, `endpoint`, `e2e_rx` | `.mosaic` service host, multi-entry endpoint host, E2E receiver |
| `testnet` | In-process network used by `mosaic demo` |

### mosaic-browser

`server` (shell routes, API, security headers), `sanitizer` (WHATWG tokenizer from html5ever, WHATWG URL parser,
default-deny URL and CSS rewriting), `fetcher` (SOCKS + rustls, keep-alive pool per isolation key, RFC 6265bis
cookies, bounded decompression), `psl` (Public Suffix List), `i18n` (strings in `i18n/*.json`). The shell itself is
static HTML/CSS/JS in `static/`, embedded in the binary; the Python reference uses the same files.

## How a web request travels

```
your browser ──HTTP──▶ mosaic-browser (127.0.0.1:8118)
                          │ sanitize/rewrite, cookies, HTTPS-only
                          ▼
                       SOCKS5 (127.0.0.1:9050) ──▶ client
                          │ cell → split k-of-n → n Sphinx packets (one per independent path)
                          ▼
   gateway 1 ─┐     L1 ── L2 ── L3     ┌─▶ exit ──TCP/TLS──▶ website
   gateway 2 ─┼──▶  (Poisson delays,   ├─▶ service (.mosaic, no exit)
              ┘     different groups)  └─▶ several exits ──▶ endpoint entry ports
                          ▲
   replies: SURB sets ────┘ (reply_k-of-n back to your mailbox at the gateways, Poisson downstream)
```

Cover traffic (drop, loop, gateway dummies) flows on the same links at the same packet size the whole time.

## Testing

| Layer | Where | What it shows |
|---|---|---|
| Unit tests | `crates/*/src` | Each module against known answers and edge cases |
| Property tests (fuzzing) | `crates/mosaic-core/tests/robustness.rs`, `crates/mosaic-browser/src/sanitizer.rs` | No parser panics on arbitrary input; any tampering with packets, fragments, E2E messages or frames is rejected; the sanitizer never emits active content or an un-proxied URL, checked by re-parsing its output like a browser |
| Network scenarios | `crates/mosaic-net/tests/scenarios.rs` | Real networks on real sockets, with attacks injected through the `test-hooks` feature: a captured mix dropping every packet can't stop delivery and sees ≤ ceil(n/4) fragments per message; a `.mosaic` service involves no exit and colluding gateways recover only E2E ciphertext; an endpoint reassembles from distinct exits with one exit black-holed; a public mailbox id can't hijack deliveries |
| Key rotation | `crates/mosaic-net/tests/rotation.rs` | With 4-second epochs a stream survives epoch boundaries, recorded packets become undecryptable once their key is erased, replays are refused, epoch keys are signed |
| Directory security | `crates/mosaic-net/tests/directory.rs` | A rogue or double-voting authority can't add nodes; malformed records are isolated; IP-only hosts, per-/24 limits, reachability checks and allowlists; signed families; independence groups that a family can't split and paths that never reuse one; large documents; no non-cryptographic RNG |
| Resource limits | `crates/mosaic-net/tests/limits.rs` | Mailboxes exist only after REGISTER, share a byte budget and are collected when idle; links are capped globally and per IP and closed when idle; client and untrusted links are rate limited |
| Sybil resistance | `crates/mosaic-net/tests/sybil.rs` | Node info combined conservatively against rogue authorities, one ASN = one group, mature nodes preferred and fresh ones weighted down, new-identity and per-ASN limits, liveness drop-out, history across restarts |
| Browser | `crates/mosaic-browser/tests/browser.rs` | Over a real network: HTTPS-only blocking, sanitizing, CSP, rewriting, per-site cookies, `.mosaic` pages |
| Reference suite | `reference/python/tests` | The same behaviors against the Python reference implementation |
| Interop | `reference/python/tests/test_rust_interop.py` | Rust and Python produce and accept each other's bytes for every format |
| Mixed network | `reference/python/tests/test_rust_mixed_network.py` | Authorities and nodes of both implementations interleaved in one network; clients of both reach exits and services hosted by either; no packet is lost anywhere |

```bash
cargo test --release                                   # Rust: unit, property, network scenarios (test-hooks)
cargo build --release -p mosaic-cli -p mosaic-core --bins
cd reference/python && pip install -e '.[test]' && pytest -q tests   # reference, interop, mixed network
```

CI (`.github/workflows/ci.yml`) runs formatting, clippy with warnings as errors, all tests, a build with the minimum
Rust version (1.88), builds on macOS and Windows, the reference suite and the container build.

## Releases

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`: binaries for Linux (x86_64, aarch64), macOS (x86_64,
aarch64) and Windows are built, packaged with the docs and deploy files, checksummed (`SHA256SUMS`) and attached to a
GitHub release whose notes come from `CHANGELOG.md`; the container image is pushed to `ghcr.io`.

Or start it by hand under Actions → Release → Run workflow with the version (e.g. `v0.4.0`); the workflow then
creates the tag at that commit. It refuses a version that doesn't match `Cargo.toml`.

```bash
git tag -a v0.4.2 -m "MOSAIC 0.4.2" && git push origin v0.4.2
```
