# Why MOSAIC

**English** · [한국어](../ko/why.md)

An honest account of what MOSAIC does differently, and who it is — and isn't — for. The technical specification is
in [protocol.md](protocol.md), the limits in [threat-model.md](threat-model.md).

## In one sentence

**MOSAIC cuts every message into fragments, scatters them over paths that share no node, wraps every layer in
post-quantum hybrid encryption, and removes the exit node as a place where your traffic comes together** — with a
browser that never runs page scripts, in a memory-safe Rust implementation.

## Where today's tools leave gaps

| Tool | Good at | Gap |
|---|---|---|
| **VPN** | Hiding your IP from the sites you visit | One company sees everything you do. That is moving trust, not anonymity |
| **Tor** | A huge crowd, years of scrutiny, easy to use | Relays forward immediately, so whoever watches both the entry and the exit can link sender and receiver by timing. One exit sees a circuit's whole traffic. The handshake is still classical (PQ migration is in progress) |
| **Mixnets such as Nym** | Delays and cover traffic against timing correlation | A message typically takes one path; for the ordinary web you still depend on a single exit |

MOSAIC targets these gaps one by one.

## Five things MOSAIC does differently

### 1. No node sees a whole message: diamond splitting

Each message is split k-of-n (Rabin IDA, with the key Shamir-shared) and sent over **n paths that share no node**.
No mix sees more than one fragment of a message, fewer than k fragments reveal nothing, and the message still
arrives if n−k paths fail. That defends against both **watching** and **cutting off** traffic by compromising a few
nodes. The tests check that a two-way transfer succeeds even when one mix drops every packet it sees.

### 2. The exit problem, handled structurally

The exit is Tor's weakest point. MOSAIC offers three routes depending on the destination:

- **`.mosaic` services**: no exit at all. The service reassembles fragments itself; content is end-to-end encrypted
  with X25519 + ML-KEM-768. The address is derived from the public key, so no certificate is needed.
- **Multi-entry endpoints**: a public server opens several MOSAIC entry ports. Different exits each deliver **one
  fragment** to the server, which reassembles the message itself. Even if every exit colludes, they hold only
  fragments of E2E ciphertext.
- **Ordinary HTTPS sites**: only here does one exit open the connection for you. HTTPS-only is the default, so the
  exit can't read the content, and each site (eTLD+1) gets its own exit, so your activity on different sites doesn't
  meet at one exit.

### 3. Built for "record now, decrypt later": post-quantum hybrid at every layer

Recording encrypted traffic today and decrypting it once a quantum computer exists is especially dangerous for an
anonymity network: it would reveal not only content but **who talked to whom**, retroactively.

| Layer | MOSAIC |
|---|---|
| Links between nodes | X25519 + ML-KEM-768 hybrid handshake |
| **Sphinx packets (every hop)** | X25519 + ML-KEM-768. If only the links were PQ, the layer that carries the route would still fall later |
| Service and endpoint E2E | X25519 + ML-KEM-768 + hybrid ratchet (forward secrecy after the first message) |

Hybrid means it stays safe as long as **either** primitive holds. The tests show it: an attacker holding every
X25519 secret strips a v1 (classical) packet's whole route, but cannot remove a single layer of a v2 packet by
breaking X25519 alone or ML-KEM alone. (Directory signatures are still Ed25519. Signatures are not exposed to
retroactive decryption, so they come later; ML-DSA is on the roadmap.)

### 4. Hiding "when" and "how much": cover traffic and Poisson mixing

The client sends at fixed Poisson rates even when it has nothing to send (real, loop and drop streams), and
gateways send dummies back the same way. An observer can't even tell whether you are communicating right now.
Exponential per-hop delays mean a node's inputs can't be matched to its outputs by order. Security levels (Fast,
Balanced, Maximum) choose the trade-off between delay and anonymity.

### 5. A browser that doesn't leak

However strong the network, a leaking browser ends anonymity. The MOSAIC browser:

- **never runs page scripts** (sanitizing plus CSP `script-src 'none'`), removing JavaScript-based attacks such as
  WebRTC IP leaks and canvas or font fingerprinting;
- sends identical headers for every user, and no Referer;
- keeps a separate exit and cookie jar per site, with sites determined by the Mozilla Public Suffix List;
- sanitizes with the same WHATWG HTML tokenizer and URL parser browsers use, closing the "the sanitizer read a
  different document than the browser" class of bypasses. It is fuzzed with tens of thousands of random attack
  documents, and the output is re-parsed the way a browser would to check it.

## Two implementations that check each other

- **Rust** (`crates/`, the `mosaic` binary): what you run. `#![forbid(unsafe_code)]`, secrets zeroized when dropped,
  integer overflow checks in release builds, every network parser fuzzed. Config files, metrics, systemd units,
  container image and release binaries make it deployable.
- **Python reference** (`reference/python/`): easy to read and experiment with.

The two are **byte-for-byte compatible**. Each processes the other's packets, fragments, E2E messages, link frames
and signatures, and a network that interleaves Python and Rust nodes carries traffic between clients of both to
services hosted by either. Two implementations in different languages giving the same answers is the strongest
evidence that both follow the specification — and this cross-checking found real bugs (a gateway silently dropping
packets because of an older consensus, a SOCKS proxy not passing on half-closed connections, URLs escaping through
EOF-terminated CSS strings, packet loss while nodes join).

## Who it is for

- People who **research or teach** anonymous communication: a working implementation of split multipath routing,
  PQ Sphinx and multi-entry endpoints.
- People who want to **run an experimental `.mosaic` service or endpoint**: see the
  [hosting standard](hosting-standard.md) and `mosaic check`.
- People who want to **try out** anonymity-network designs for the post-quantum era.
- Uses where a script-free web is enough and delays of a few hundred milliseconds to seconds are acceptable.

## Who it is not for (important)

- **People whose life or safety depends on it.** MOSAIC has not had an independent security audit. Use
  **Tor Browser** today.
- **Anonymity is the size of the crowd.** On a network with few users and nodes there is little to hide in, however
  good the design. There is no public MOSAIC network yet; today you run a test network yourself. This is the
  biggest limitation right now.
- Web apps that need scripts (maps, video calls, most social networks). The Chromium compatibility mode works but
  protects you less.
- Games, real-time voice or video, or anything that needs low latency or UDP.

## Known limits

- No independent audit; research prototype.
- No public network, so the real anonymity set is small.
- Directory signatures are classical Ed25519 (ML-DSA on the roadmap).
- Long-term statistical exposure to a global observer (intersection attacks) is slowed by cover traffic, not
  prevented — a limit shared by every mixnet.
- For ordinary HTTPS sites there is still an exit, which sees the site name (SNI) and traffic volume.

Details in [threat-model.md](threat-model.md).
