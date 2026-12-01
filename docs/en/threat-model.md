# Threat model and security analysis

**English** · [한국어](../ko/threat-model.md)

What MOSAIC is designed to hide, from whom, and where it stops. Read this before relying on MOSAIC for anything
that matters. The short version of the limits: MOSAIC has **not been independently audited** and there is **no
public network yet**, so the crowd you can hide in is small.

## Adversaries

| Adversary | Can see | Cannot see (design goal) |
|---|---|---|
| **Your ISP or local network** | That you connect to MOSAIC gateways; roughly your bandwidth ceiling | Destinations, content, or when you actually communicate (upstream Poisson cover, downstream dummies, all frames the same size) |
| **Malicious gateway** | Your IP; the number of packets on its own link (you use several gateways, so only part of your traffic) | Destinations and content. It can't tell loop and drop cover from real packets |
| **Malicious mix** | Previous and next hop; at most one fragment per message (diamond) | Its position on the path, path length, sender, receiver, content. Dropping or delaying fragments doesn't stop delivery until more than n−k are lost |
| **Many compromised nodes** | The fragments crossing nodes it controls | To gather k fragments of one message it must control k nodes on different paths; even then every fragment is still under Sphinx layers |
| **Malicious exit** | Destination and (without TLS) content | Your IP, your gateways, your sessions with other sites (each site uses its own exit) |
| **Destination website** | The exit's IP; uniform HTTP headers | Your IP, JavaScript fingerprints, cookies from other sites |
| **Global passive observer (state level)** | Timing and volume of every link | Linking sender to receiver for an individual message: exponential per-hop delays (Poisson mixing) and cover traffic blur input/output correlation probabilistically |
| **Active attacker (delay, block, inject)** | Partly | Replays are caught by the tag cache; header and payload tampering by the MAC and LIONESS. (n−1) attacks and selective blocking are flagged by loop-loss alerts |
| **"Harvest now, decrypt later" quantum attacker** | Recorded traffic | Link contents, packet routing and service content: links, Sphinx packets and E2E all combine X25519 with ML-KEM-768, so both must be broken |

## Exit capture: how MOSAIC differs from Tor

Ordinary web servers don't speak MOSAIC, so somebody has to open the final TCP connection to them. Tor, Nym and
I2P outproxies all have this point; no protocol can remove it for servers that don't cooperate. MOSAIC handles it
in three layers.

| | Tor | MOSAIC (server doesn't speak MOSAIC) | MOSAIC **multi-entry endpoint** | MOSAIC `.mosaic` service |
|---|---|---|---|---|
| Where a message is reassembled | Exit | Exit | **The server itself** (several entry ports) | **The service itself** |
| One exit compromised | Destination, timing, (HTTP) content | Destination, amount of TLS ciphertext | Destination, one fragment per message (E2E ciphertext) | No exit |
| **All** exits compromised | Same | Same | Fragments combine only to E2E ciphertext; to block a message they must drop n−k+1 fragments | No exit |
| Exit + entry observed | Sender identified by timing correlation | Poisson mixing, cover and splitting break the correlation (only long-term statistical attacks remain) | Same | Same |
| Plaintext exposure | If HTTP | **HTTPS-only** by default | E2E (safe even over HTTP) | E2E |
| Server IP | Public | Public | Public (it is a public server) | Hidden |

When a server supports multi-entry, the exit is no longer "the place where your message comes together". It just
carries one fragment to one of the server's entry ports. All it learns is "someone (anonymous) sent something
(one fragment of E2E ciphertext) to shop.example". Only when the server doesn't speak MOSAIC does one exit open the
connection for you, as in Tor, and even then HTTPS-only and mixing limit the damage.

## Security review log

### Round 2 (internal)

| Severity | Issue | Fix |
|---|---|---|
| High | **Mailbox hijack**: the mailbox id published in a service descriptor was enough to REGISTER at the gateway and steal or cut off the service's fragments | Mailbox id = H(secret); REGISTER requires the secret |
| High | **Sanitizer bypass → direct connection**: `<svg><a xlink:href>`, MathML `href`, attributes like `cite`/`longdesc`, and SVG SMIL (`<set>`/`<animate>`) rewriting links at runtime were missed. A click connected directly, revealing the IP; CSP does not stop navigation | URL attributes are default-deny on every element (proxy path, internal `#`, or removed); SMIL elements are removed; the shell's **navigation guard** blocks again at click/submit time |
| Medium | Secure cookies were sent over plain HTTP (an exit could steal the session) | Not sent over plaintext; plaintext responses can't set Secure cookies; public-suffix `Domain` refused |
| Medium | Downloaded files (PDF, office) opened in external programs can connect outside MOSAIC, with no warning; PDFs opened inline | A warning page before saving; subresources never trigger downloads |
| Availability | A 64 KB read limit on consensus documents broke clients once the network had ~20 nodes | Limit raised to 64 MB |
| Low | Service E2E sessions accumulated forever; cleaning them up would have allowed replaying a recorded INIT | Sessions are cleaned up with tombstones; INIT carries an authenticated timestamp and expires after 10 minutes |
| Low | Content iframes had popup permission | Removed (the shell opens new windows as tabs) |

### Round 3 (external static audit)

An external auditor statically analyzed the public repository. Every finding was checked against the code; extra
problems found along the way were fixed too. All have regression tests in `reference/python/tests/test_audit2.py`.

| ID | Severity | Issue | Fix |
|---|---|---|---|
| MOSAIC-02 | High | A hand-maintained public-suffix list missed `co.nz` and others: `attacker.co.nz` and `victim.co.nz` became the same site and `Domain=co.nz` cookies leaked across sites | Site = eTLD+1 from the Mozilla Public Suffix List (built in, never downloaded at runtime); public-suffix `Domain` cookies refused; cookie Path/Expires/Max-Age/`__Host-` per RFC 6265bis |
| MOSAIC-03 | Medium | Pre-authentication UP queue: the connection limit was checked after insertion and there was no byte limit | Checked before insertion; limits on waiting connections, items per connection and total bytes |
| MOSAIC-04 | Medium | Reassembler grew past `max_pending` after eviction | Refuse when still full after eviction (fail-closed); byte and completed-set limits |
| (extra) | Medium | Forged fragments could explode k-subset retries (C(16,8) = 12870 attempts); abandoned messages were retried | At most 32 attempts per message; abandoned messages are marked done |
| MOSAIC-05 | Low | One well-signed but malformed descriptor aborted the whole consensus computation | Each document and descriptor is isolated |
| (extra) | **High** | **One** authority listing the same descriptor several times got several votes and could pass the threshold alone, injecting fake nodes | One vote per authority per descriptor |
| MOSAIC-06 | Medium (design) | Path, gateway and exit selection, delays and splitting used a non-cryptographic PRNG | All security-relevant randomness comes from the OS CSPRNG |
| M-01 | Medium | The replay cache silently forgot old tags at its size limit, allowing replays while the same epoch key was alive | Cache lifetime = epoch key lifetime; never forgets while the key lives; refuses new packets when full |
| M-02 | — | No replay protection for E2E UP | Withdrawn by the auditor; cells are de-duplicated by `seq` |
| Structural | High | Path independence: with fewer nodes than n in a layer, nodes were reused; several nodes of one operator counted as independent | **Independence groups** (operator family, public /16, node); never reuse, reduce n instead (`paths_clamped` shown in the UI) |
| Structural | High | Sybil: no registration limits | Per-/24 (/48) limit, allowlist mode, signed family. **Not a complete solution** (limit 6 below) |
| Structural | High | A leaked service long-term key decrypted every recorded session | E2E **hybrid ratchet** with one-time X25519 + ML-KEM keys; only the INIT (the connection request) depends on the long-term key |

### Round 4 (cross-implementation testing, fuzzing and Rust scenario tests, 0.1.0–0.2.1)

Running the Rust implementation and the Python reference side by side in one network, and fuzzing every parser,
found the following. Each has a regression test.

| Severity | Issue | Fix |
|---|---|---|
| High | Every participant used the node list as of the moment it fetched it: while nodes joined, mixes dropped packets for next hops they didn't know yet, and authorities carrying different-moment descriptors could split the vote | **Period-fixed consensus** (`valid_after`): everyone in a period uses the same list ([protocol §9](protocol.md#9-directory)) |
| High | Gateways silently dropped client packets whose first hop wasn't in their (older) consensus | Refresh and retry; failures are counted and logged |
| Medium | CSS: EOF-terminated `@import` strings and unterminated `url(` escaped rewriting (valid CSS that loads the URL; CSP was the only barrier) | Default-deny for any `@import`/`url(` not produced by the rewriter; CSS escapes (`u\72l(`) decoded before checking |
| Medium | Decompression bomb: a 30 KB gzip response expanded without limit | Decompressed output capped at 25 MB |
| Low | SOCKS proxy (Python) didn't pass on half-close; clients reading to EOF hung | Half-close propagated |
| Low | Rust nodes registered their first descriptor before generating epoch keys | Keys generated first |
| Medium | Rust client measured time since the period boundary in whole seconds: with short periods it kept a node list whose epoch keys had been erased, and streams stalled at key rotation (packets were silently undecryptable) | Sub-second timing; a list missing the current or next epoch key is refetched immediately |

### Round 5 (external review of resource limits and path independence, 0.3.0)

An external reviewer read 0.2.1 and recommended holding the release for a hostile public network. Every finding was
checked against the code and confirmed except where noted. Regression tests are in
`crates/mosaic-net/tests/{directory,limits,scenarios}.rs` and `reference/python/tests/{test_audit2,test_diamond}.py`.

| Priority | Issue | Fix |
|---|---|---|
| P1 | **Sybil via host names.** The /24 limit and the /16 group parsed only IP literals; an authority admitted any descriptor whose host was a name, and clients put each such node in its own group. One machine under many DNS names counted as many independent nodes | Descriptor hosts must be IP literals (`verify` fails otherwise, so authorities refuse and clients drop them). The authority checks reachability: it completes a link handshake with the descriptor's keys at `host:port`, so a descriptor can't claim someone else's address; a changed address is checked again. `--public-host NAME` is resolved once at start |
| P1 | (found while fixing) A self-declared `family` replaced the /16 group, so giving each node in one /16 a different family made them "independent" | Groups are connected components of "same family **or** same /16": a family can only merge |
| P1 | **Mailbox memory exhaustion.** Any DELIVER_MAILBOX created a mailbox (up to 100 000 × 4096 messages, about 781 MiB in the worst case), and expired messages were removed only when a client read them | Mailboxes are created only by REGISTER (secret proof); deliveries to unknown ids allocate nothing. A global byte budget (256 MiB). Periodic GC removes expired messages and mailboxes whose link has been gone for the TTL |
| P1 | **Path independence fell back to reuse.** With fewer groups than needed, `n = max(avail, need)` and path selection reused groups | One group carries at most one fragment of a message, across all layers and paths (bipartite matching); the client's gateways and the destination are excluded. Too few groups: n shrinks; below what the message size needs, the message is refused (`messages_refused`) and streams size cells to the current capacity |
| P1 | **Unbounded links.** `accept` spawned without limit and links stayed open forever after the handshake | Global (4096) and per-IP (32) caps, a 120 s idle timeout with node keepalives, per-link rate limits for client FORWARD frames and for PACKET frames from addresses not in the consensus, a cap on packets waiting in mixing delays, and connection limits on authorities |
| P2 | **Replay cache saturation.** Filling the 4 M-tag cache with valid packets makes the node refuse traffic until the next epoch | Kept fail-closed (forgetting tags would allow replays). The rate limits above raise the cost, and the fill level is exported as a metric and logged above 50 %. Residual risk: limit 15 |
| P3 | SOCKS5 username/password isn't authentication | Confirmed and intended: the username is a stream-isolation key and the password is ignored. SOCKS binds to 127.0.0.1 by default; anyone who can reach it can use your client. Now stated in the configuration reference |
| (found while fixing) | Streams to `.mosaic` services and endpoints stalled now and then (about 1 in 30 test runs, before this release too): after the first UP2 the server refused every UP, but an UP sealed before the ratchet can arrive after a later UP2 because the mixnet reorders messages | Late UP accepted for 120 s after the first UP2, at most 64. Someone holding the service's long-term key and a recorded INIT could inject old-key cells only in that window of a live session, which they could already do before the ratchet; confidentiality after the ratchet is unchanged |
| — | Unbounded channels | Reviewed: the node's exit channel is bounded (4096); client lane queues are local and bounded by `backlog()` back-pressure (writers wait above 1024 queued packets). Delayed packets are now capped (above) |

### Round 5 follow-up (external static review, 0.3.1)

| Severity | Issue | Fix |
|---|---|---|
| Medium | **Private-network policy bypass through the upstream proxy.** With `upstream-proxy` set, the exit sent the requested host to the proxy before resolving it or checking `is_global`, so `allow-private = false` did not stop requests for loopback or internal addresses; a proxy that allowed them let MOSAIC users reach internal services | The exit always resolves the destination, picks a public address (unless `allow-private`), and sends `CONNECT` to that IP only, so the proxy can't resolve a name to an internal address either (DNS rebinding) |
| Low | (found while fixing) The destination string was written into the `CONNECT` line unchecked, so CR/LF could inject proxy headers | Destinations must be DNS names or IP literals; IPv6 is bracketed |

### Round 6 (external static review, 0.3.2)

An external reviewer statically read `main` after 0.3.1 and again recommended holding a public deployment. All six
findings were confirmed in the code. Regression tests: `crates/mosaic-net/tests/limits.rs`, `crates/mosaic-cli`
unit tests, `reference/python/tests/test_security_regressions.py`, and the interop test for the link binding.

| ID | Severity | Issue | Fix |
|---|---|---|---|
| MOSAIC-01 | High | Packet limits were per link, so one IP opening its 32 allowed links got 32× the budget; IPv6 counted per address; and links from any IP that belonged to a consensus node were exempt, including other machines behind that address | Shared per-source buckets (IPv4 address / IPv6 /64) on top of the per-link ones, a node-wide budget for unauthenticated traffic, connection caps by the same source key. Node trust now comes from **F_AUTH**: the connecting node signs the handshake's channel binding with its identity key, checked against the consensus. Source IPs are no longer trusted |
| MOSAIC-02 | High | One link could REGISTER many mailboxes, but only the last was released when the link closed; the others kept a (closed) link and GC kept them forever, so the 100 000-mailbox cap could be exhausted | One REGISTER per link. Closed links count as gone in GC and in the downstream task, so every mailbox is collected after the TTL |
| MOSAIC-03 | Medium (configuration) | `--threshold` defaulted to 1 even with several authorities, so one authority alone decided the node list | The default is a majority of the `--authority` list; values outside 1..n are refused and values below a majority are warned about. `mosaic init` writes the majority |
| MOSAIC-04 | Medium (supply chain) | The release workflow gave `contents: write` and `packages: write` to every job, including builds that run third-party actions; `actions/checkout` left the token in the git config | Workflow default `contents: read`; only the release job gets `contents: write` and only the image job `packages: write`; `persist-credentials: false` everywhere; Dependabot for actions and crates. Actions are pinned to commit SHAs since round 17 (CI-01) |
| MOSAIC-05 | Medium (local) | Key files readable by others only produced a warning | Refused with a `chmod 600` hint (Rust and Python, every key type) |
| MOSAIC-06 | Low (local) | The browser server had no connection cap and no deadline for request bodies | 256 concurrent connections; each request (headers and body) must arrive within 30 s once it starts |

### Round 7 (external static review, 0.3.3)

Three findings, all confirmed in the code. Regression tests: `crates/mosaic-net/tests/exit_sessions.rs`,
`scenarios.rs` (`unread_data_applies_backpressure`), `directory.rs` (`votes_are_counted_per_period`,
`stale_consensus_is_refused`) and the Python suite.

| Priority | Issue | Fix |
|---|---|---|
| High | **Exit SURB queue without limit.** Any cell but C_DROP created a session, and C_SURBS appended to the session's SURB queue with no cap on count or bytes; a session that never opened a connection could be kept alive and grown (one SURB is 5936 B). Earlier rounds bounded other queues, not this one | A session's first cell must be C_OPEN; unopened sessions hold at most 64 cells for 30 s. At most 32 SURB sets per session, and SURB sets, waiting cells and pre-connect data share a 256 MiB budget per exit |
| Medium | **Client receive buffer without backpressure.** Received data went into an unbounded channel and SURBs were refilled whether or not the application read it (relevant for SOCKS and `StreamHandle`; the browser's fetcher already caps bodies) | Unread data is capped per stream (4 MiB) and per client (64 MiB); at the cap the client stops supplying SURBs, which stops the sender; reading resumes it |
| Medium | **Consensus replay and rollback.** Signed documents were accepted regardless of age; votes were counted across documents of different periods; `valid_after` and `epoch` were chosen independently; the start and service-lookup paths didn't check freshness | Votes counted only within one `valid_after`; the newest period that reaches the threshold wins. Every fetch path refuses documents more than three periods old (or in the future) and never goes back to an older period |
| P3 | SOCKS5 password not verified | As documented: the username is an isolation key, not authentication; SOCKS binds to 127.0.0.1 |

### Round 17 (internal review, unreleased)

Regression tests: `directory_net::tests::service_publishing_is_bounded`, `node::tests::rate_table_is_bounded`, new vectors in
`sanitizer::tests::mutation_and_differential_vectors`.

| ID | Severity | Issue | Fix |
|---|---|---|---|
| AUTH-03 | High | `publish_service` had no per-source limit, and expired service descriptors were never removed from the authority's table (only left out of the document). Anyone could publish descriptors under fresh keys (no reachability check, ~4 KB each): about 17 000 push the consensus past the 64 MiB clients accept, so every client fails to fetch it, and 100 000 fill the table so that no service, not even an existing one, can publish until restart | 1 publish request/s per source (IPv4 address, IPv6 /64), at most 32 service addresses per source and 4096 in total (an existing address can always update), and descriptors older than an hour are removed. Loopback is exempt from the per-source limits |
| BR-05 | Low | CSS inside `<style>` in SVG/MathML was passed through without rewriting (it isn't raw text there, but browsers still apply it), so `url(https://…)` and `@import` reached the page; only the page CSP stopped the request | Child tags of such a `<style>` are dropped, its text is collected, rewritten like any other CSS and written out escaped |
| LOCAL-01 | Low | Without `XDG_RUNTIME_DIR` the client wrote its state file (browser URL with the access token) to `/tmp/mosaic-$USER`. Another local user could create that directory first and swap the state file, or plant a symlink so the client overwrote another of the user's files | On Linux the fallback is `~/.cache/mosaic`; the state file is written only to a real directory the user can make private (0700), and a symlink in its place is removed first |
| CI-01 | Medium | External GitHub Actions were referenced by tag or branch (`@v4`, `@stable`); whoever controls (or compromises) the action can move the reference and run other code in CI and in the release job, which holds `contents: write` and `packages: write` | Every action pinned to a full commit SHA (tag in a comment), toolchain passed as an input, a CI job rejects unpinned `uses:`; Dependabot proposes updates as pull requests |
| INTEROP-01 | Low | Since the Python reference was removed, handshakes and E2E sessions (which draw fresh randomness) were checked only against the Rust implementation itself | A full link handshake and a full E2E session with the ratchet, run by the reference with recorded randomness, are frozen as vectors; Rust recomputes every secret and must match every byte (`wire::tests::handshake_from_the_reference`, `e2e::tests::session_from_the_reference`). A second live implementation is not restored |
| RATE-01 | Medium | The per-source rate tables (`untrusted_per_ip`, `forward_per_ip`, the authority's `conn_rate`, `register_rate`, `publish_rate`) had no size limit, and an entry was created before the request was refused; a source with many addresses (an IPv6 /48 holds 65 536 /64s) could grow them without bound for the 60 s an entry was kept | At most 65 536 sources per table; buckets idle for 2 s (they are full again, so identical to new ones) are dropped, and when the table is still full, new sources share one source's budget. Known sources keep their own bucket |
| MOS-03 | Low (hygiene) | The Sphinx replay tag, derived from the hop secret like ρ, μ and π, was a plain array in `Keys` and `Processed` | `Zeroizing`; the replay cache keeps only its first 16 bytes, as before |
| REL-01 | Medium | The release workflow compared the tag with `Cargo.toml` only in the last job, after all builds, and the image job depended only on the builds, so a mismatched tag failed the release but still pushed a container image under that version | A first job checks the tag format, `Cargo.toml` and the CHANGELOG section; builds need it, and the image job runs only after the release job succeeds |

### Round 16 (external report, 0.4.8)

| ID | Severity | Issue | Fix |
|---|---|---|---|
| MOS-01 | Medium | The release workflow had no tests or dependency audit of its own, so a tag could publish binaries while a new advisory was open (CI's `cargo audit` already blocked merges since round 12; the report's "continue-on-error" was from an earlier state) | Clippy, tests and `cargo audit --deny warnings` run on the tagged commit before any build; release and image wait for them |
| MOS-02 | Low | `Surb.k0` was a plain array (and `Surb::pack` returned it in a plain buffer, LIONESS round keys were stack copies), so used SURB keys could stay in memory | `Zeroizing` everywhere. The key is known to the SURB's holder by design, so this is hygiene, not a remote exposure |

### Round 15 (external report, 0.4.8)

Regression tests: `crates/mosaic-net/tests/directory.rs` (`failed_probes_are_not_repeated_at_once`,
`no_probe_without_room_for_a_new_identity`, `authority_connections_are_capped_per_source`). The Python reference
implementation was removed in the same release; its bytes are kept as vectors in
`crates/mosaic-core/tests/reference_vectors.rs`.

| ID | Severity | Issue | Fix |
|---|---|---|---|
| AUTH-01 | Medium | The authority capped connections only in total (512), with 10 s to send a request line, so one host could hold every slot with silent connections | 16 connections and 10 new connections/s per source (IPv4 address, IPv6 /64); 5 s for the request line; loopback exempt from the per-source limits |
| AUTH-02 | Medium | Registration probed the descriptor's address before the hourly new-identity limit, and failed probes weren't remembered, so descriptors pointing at a silent TCP listener could keep all 32 probe slots busy | 1 register request/s per source; room for a new identity checked before probing (recorded after success); separate probe slots for new (16) and known (16) identities; one probe per public /24 (/48) at a time; failures remembered for 60 s per identity and address |

### Round 14 (external report, 0.4.7)

Regression tests: `crates/mosaic-net/tests/endpoint_limits.rs`, `reference/python/tests/test_round14.py`.

| ID | Severity | Issue | Fix |
|---|---|---|---|
| EP-01 | Medium | The Rust multi-entry endpoint never collected E2E sessions (`.mosaic` services did), so after 20 000 sessions every new connection was refused until restart | Collected every 60 s; sessions still open at the exit are kept (the Python endpoint already collected them) |
| EP-02 | Medium | Entry ports accepted connections without limit, and a link that finished the handshake could stay silent forever | 1024 connections in total and 32 per source (IPv4 address, IPv6 /64), counted from accept; links idle for 300 s are closed (Rust and Python) |

### Round 13 (internal review in two passes, 0.4.6)

The second pass re-reviewed the first pass's fixes; EXIT-01's eviction and EXIT-02's total limit came from it.
Regression tests: `crates/mosaic-net/tests/exit_sessions.rs`, `crates/mosaic-core/tests/is_global.rs`, the fetcher's
unit tests and `reference/python/tests/test_round13.py`.

| ID | Severity | Issue | Fix |
|---|---|---|---|
| BR-03 | High | A chunked response with a chunk size near `usize::MAX` after a first chunk overflowed `body.len() + size`; release builds keep overflow checks and abort on panic, so any site could stop the browser and its mixnet client | The size is compared with the remaining budget before adding |
| EXIT-01 | Medium | The exit dialled multi-entry endpoints while holding one lock over all endpoint links, so a destination that never answered held up every endpoint's fragments; each fragment spawned a task without limit, and the link table had no size limit | A slot per destination; at most 256 fragments in flight (the rest dropped); at most 1024 links, freeing unused slots and then closing the least recently used open link (Rust and Python) |
| EXIT-02 | Medium | Packets an endpoint sent back over its link entered the mixnet without a rate limit | 1600 packets/s per endpoint link, 20 000/s over all of them (Rust and Python) |
| EXIT-03 | Medium | The private-address check missed IPv6 forms of IPv4 addresses: NAT64 `64:ff9b::/96` could reach private or metadata addresses through a NAT64 gateway; 6to4, IPv4-compatible, Teredo, site-local and multicast were treated as public | Embedded IPv4 decides for NAT64 and 6to4; the other ranges are not public. The Python reference shares the rule instead of `ipaddress.is_global` |
| BR-04 | Low | An endpoint descriptor fetched through a redirect to another host was accepted (its domain field must still match) | Only from the page's own host |
| LOG-01 | Low | The Python exit and browser logged endpoint destinations at info level | Debug level, as in Rust |

### Round 12 (external static review, 0.4.5)

| ID | Severity | Issue | Fix |
|---|---|---|---|
| BR-01 | Medium | The browser's connection pool capped idle connections per key only; expired ones were closed only when the same key was used again, so a page pulling from many hosts could pile up sockets | At most 64 idle connections in total (which also bounds the keys); expired connections and empty keys are purged on every pool access; the oldest idle connection is closed first (Rust and Python) |
| BR-02 | Medium | The cookie jar had only a per-site count limit (3000) and no limit on cookie size, sites or total memory | 4 KB per cookie, 180 per site, 10 000 and 16 MB in total; beyond that the least recently used sites lose cookies first (Rust and Python) |
| CI-01 | Low | `cargo audit` didn't fail CI | Blocking, including warnings; exceptions only by advisory ID in `.cargo/audit.toml` with a reason and review date; a weekly scheduled audit of `main` |
| CRYPTO-01 | Low | The CSPRNG doc said failures were returned as errors, but the code panicked | Behaviour kept and documented: without an OS CSPRNG no key, nonce or path can be made safely, so the process stops (fail-closed) after logging why; it never falls back to weaker randomness |

### Round 11 (external static review, 0.4.4)

| ID | Severity | Issue | Fix |
|---|---|---|---|
| — | Medium | Link trust (F_AUTH) was checked once: a node later removed from the consensus (revoked, key leaked) kept its exemptions on links it had opened | Re-checked every consensus period; removed nodes' links are treated as untrusted from the next period |
| AUDIT-02 | Medium | Service replies went into unbounded lane queues drained at the Poisson rate, so a fast backend could grow them without limit | At most 1024 queued replies; the producer then waits, which propagates backpressure to the backend (Rust and Python) |

### Round 10 (external static review, 0.4.3)

| ID | Severity | Issue | Fix |
|---|---|---|---|
| MOSAIC-01 | Medium | Authenticated node links skipped every rate limit, and the replay cache had one global quota: a malicious or captured node in the directory could fill a victim's cache with valid packets built from its public epoch key, and the victim then refused all new packets until the next epoch | Per-source shares of the replay cache (25 % per authenticated node or unauthenticated address); authenticated nodes rate limited too (5000 packets/s per node). One node can only exhaust its own share |

### Round 9 (external static review, 0.4.1)

| Severity | Issue | Fix |
|---|---|---|
| Medium | Exit `closed_ids` had no size limit, and sessions torn down because their first cell wasn't C_OPEN were recorded too, so cells with fresh ids grew it for an hour each | Unopened sessions leave no record; at most 100 000 records; when full, new sessions are refused (records are not dropped) |
| Medium | `Reassembler.max_done` only triggered a GC of expired entries, so the completed-id table could grow past it; the Python reference instead evicted the oldest ids, which re-opened replays | A real limit counting completed and in-progress messages; at the limit new messages are refused, records are never dropped early (Rust and Python) |
| Low | Release version mismatch (Cargo.toml 0.3.3 vs CHANGELOG 0.4.0) | Not present on `main`: the review saw a state before the 0.4.0 merge; v0.4.0 was released from a matching commit. The release workflow refuses mismatches |
| — | No `cargo audit` in CI | Added (reported, not yet blocking) |

### Round 8 (external review, 0.4.0)

| ID | Severity | Issue | Fix |
|---|---|---|---|
| F-01 | Medium | Approving plain HTTP for one site set a request-wide flag, so a redirect from that site to another plain-HTTP site was followed without asking (Rust and Python) | Approved sites are checked for every hop of a redirect chain; an unapproved target shows the HTTPS-only prompt for that site |
| F-02 | Low (local) | The SOCKS5 proxy spawned a task per connection with no cap and waited forever for the handshake | 1024 concurrent connections; the handshake must finish within 10 s (Rust and Python) |

Also in 0.4.0: Sybil resistance ([protocol §9a](protocol.md#9a-sybil-resistance)), which addresses limit 6 as far as
a directory can without knowing the operators.

## Known limits, stated honestly

1. **Not audited.** The Rust implementation forbids `unsafe` code, erases key material from memory when it is
   dropped (`zeroize`), checks integer overflow in release builds and is fuzzed (property tests on every network
   parser and the sanitizer). It relies on established crates (RustCrypto, dalek, ml-kem, rustls) for constant-time
   primitives, but MOSAIC's own code has had no side-channel review. Nodes have connection, rate and memory limits
   (protocol §8d), but they haven't been load-tested against a determined attacker on a public network.
2. **Scope of post-quantum protection.** Links, packets (Sphinx v2) and service E2E (ratchet) all combine X25519 with
   ML-KEM-768. What remains classical are **signatures** (Ed25519: node descriptors, authority consensus, service
   addresses). A future quantum attacker could forge signatures, but that is an active attack on the directory from
   that point on; it does not decrypt traffic recorded today. Hybrid ML-DSA signatures are on the roadmap. The cost
   of PQ packets: 14 KB instead of 2.4 KB.
3. **Long-term intersection and statistical disclosure.** If you talk to the same party repeatedly for weeks or
   months, no mixnet fully stops a global observer's statistical attack. More cover (`paranoid`) and staying online
   only slow it down.
4. **The interactive profile is a trade-off.** 20 ms mean delay per hop is stronger than Tor but much weaker against
   correlation than `paranoid`.
5. **Reliability.** Links are TCP, so packets don't vanish in normal operation. When a node fails or drops packets,
   the diamond absorbs up to n−k losses per message; beyond that the stream stalls and times out (120 s). There is no
   cell-level retransmission yet (roadmap).
6. **Sybil attacks.** Addresses are verified, nodes are limited per /24, per ASN and per hour, and clients group
   by family, /16 and ASN, prefer nodes that authorities have seen online for weeks and weight the rest by age and
   uptime ([protocol §9a](protocol.md#9a-sybil-resistance)). This raises the cost of a Sybil attack to many real
   addresses in many networks and providers, kept online for weeks. It does not stop a patient, well-funded
   attacker; that needs knowing the operators. Not measured yet: bandwidth (a node that answers probes but drops
   traffic is only caught by the n−k redundancy). The ASN table is operator-supplied and only as good as its
   source.
7. **Key rotation.** Sphinx keys are fresh every epoch (1 h by default) and erased one epoch later (forward secrecy,
   with replay caches). Nodes whose clocks are far off drop packets (±1 epoch tolerated).
8. **Browser compatibility.** The default mode runs no JavaScript, so single-page apps and some logins don't work.
   `--chromium --allow-js` works but exposes a Chromium fingerprint.
9. **Your own behavior.** Logging in, typing your real name, or reusing an account can't be hidden by any protocol.
10. **The two corners of the diamond.** For the ordinary web, the exit must reassemble the message, so it receives
    every fragment (the right corner); splitting adds no confidentiality at the exit. HTTPS-only and end-to-end TLS
    carry that. Use `.mosaic` services when you need no exit at all. On the left corner, more gateways also means
    more nodes that know your IP; the default of 2 is a compromise.
11. **Cost of splitting.** Bandwidth is about n/k times. Each fragment needs three groups of its own, so a network
    with G independent mix groups carries at most G/3 fragments per message; on a small network n is reduced
    (shown in the network panel as clamped paths) and with fewer than three groups nothing is sent.
12. **`.mosaic` services.** With the ratchet a leaked long-term key doesn't expose data, but the INIT (connection
    request) still decrypts with it. A service's intro gateways know its IP and the volume it receives. Service
    descriptors are public in the consensus, so the list of services is not hidden (blinded-key directory: roadmap).
13. **Multi-entry endpoints.** The server must cooperate (open entry ports, publish `.well-known`). If all entries are
    ports on one IP, an observer in front of the server learns that it receives MOSAIC fragments and how many (not
    content or senders). Entries on different IPs and data centers make that harder (roadmap: per-entry hosts). The
    first visit uses the normal exit path (HTTPS) because `.well-known` hasn't been fetched yet; pre-register trusted
    endpoints with `--endpoint-file`.
14. **Small network.** Anonymity comes from the crowd. Until a public network with many users and independent
    operators exists, MOSAIC can't give the protection its design allows.
15. **Denial of service.** The replay cache is fail-closed, but each source (an authenticated node, or an
    unauthenticated address) may fill only 25 % of it, so exhausting it takes at least four colluding sources with
    millions of valid packets per epoch. Traffic from clients is attributed to the gateway that forwards it, so a
    flood through one gateway can exhaust that gateway's share at a mix and hurt its clients there. Rate limits only
    raise the cost. Clients route around nodes that drop packets (n−k), but a large botnet can degrade a
    small network. Per-source admission (proof of work, paid tokens) is a roadmap item.

## Roadmap

- [x] KEM-based hybrid PQ packet format (Sphinx v2: per-hop X25519 + ML-KEM-768)
- [ ] Hybrid ML-DSA signatures (directory, service addresses)
- [x] Per-epoch Sphinx key rotation, replay cache expiry, SURB epoch expiry and pre-roll
- [x] Diamond k-of-n multipath splitting (tolerates n−k lost fragments)
- [ ] Cell-level ACK and retransmission (SURB-based, for losses beyond n−k)
- [x] `.mosaic` native services: no exit, hybrid PQ E2E, anonymous in both directions
- [x] HTTPS-only mode (downgrade and mixed-content blocking)
- [x] Service E2E forward secrecy (one-time X25519 + ML-KEM hybrid ratchet)
- [x] Path independence (operator family, public /16 groups); authority per-network limits and allowlist
- [x] Period-fixed consensus (every participant uses the same node list within a period)
- [ ] Public-network Sybil resistance: operator verification, bandwidth measurement, uptime weighting
- [ ] Blinded-key service directory (you can't learn a service exists without its address)
- [x] Multi-entry endpoints: the server reassembles fragments from different exits (no exit convergence point)
- [ ] Per-entry IPs/hosts; publishing entry descriptors in DNS (HTTPS RR)
- [ ] Persistent gateway guards; AS-level path diversity
- [ ] Authority agreement protocol (one jointly signed document); bandwidth measurement
- [ ] Pluggable transports (traffic obfuscation) against blocking
- [x] Rust implementation (memory-safe, `unsafe` forbidden, keys zeroized) with property-based fuzzing
- [ ] Independent security audit; side-channel review of MOSAIC's own code
- [ ] Browser: embedded renderer sandbox (WebView), restricted JavaScript policy
