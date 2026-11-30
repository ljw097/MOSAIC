# FAQ

**English** · [한국어](../ko/faq.md)

### Is MOSAIC ready to protect me?

Not if your safety depends on it. MOSAIC hasn't had an independent audit and there's no public network yet, so the
crowd you would hide in is small. Use Tor Browser for that today. See [why.md](why.md).

### How is it different from Tor?

Tor forwards packets immediately along one circuit, so someone watching both ends can match timing, and one exit
sees a circuit's whole traffic. MOSAIC delays packets randomly at every hop, sends constant cover traffic, splits
every message over several node-disjoint paths, uses post-quantum hybrid encryption at every layer, and offers
routes with no exit (`.mosaic`) or no single exit (multi-entry endpoints). Details in the
[threat model](threat-model.md#exit-capture-how-mosaic-differs-from-tor).

### Why is it slower than a normal connection?

On purpose. Random per-hop delays and a fixed packet rate are what make timing correlation hard. The Fast level
keeps delays short for browsing; Balanced and Maximum trade more speed for more protection.

### Why doesn't site X work?

The MOSAIC browser never runs JavaScript. Pages that need scripts (maps, video calls, many logins and social
networks) won't work fully. Compatibility mode (`--chromium`) can help, at the cost of weaker protection.

### Why does it use bandwidth when I'm not doing anything?

That's cover traffic. If MOSAIC only sent packets when you were active, an observer would learn when you're active.

### What is a `.mosaic` address?

The name of a service reached entirely inside MOSAIC, with no exit node. It's derived from the service's public key,
so it can't be spoofed, and neither side learns the other's IP address. Run one with `mosaic serve`.

### What is a multi-entry endpoint?

A normal public website that also accepts MOSAIC fragments directly on a few entry ports. Each exit carries only one
fragment of each message, end-to-end encrypted, and the website reassembles them itself — so no exit sees your
traffic. Sites announce support with the `Mosaic-Endpoint` header.

### What does "post-quantum" protect against?

Someone recording encrypted traffic now and decrypting it later with a quantum computer. MOSAIC combines classical
X25519 with ML-KEM-768 on links, in every packet layer and end-to-end, so recorded traffic stays protected as long as
either one holds.

### Can I use it with my normal browser or other apps?

The client is a SOCKS5 proxy (`127.0.0.1:9050`, use `socks5h`). Ordinary browsers leak in ways a proxy can't fix
(DNS, WebRTC, fingerprints); use the MOSAIC browser, or `--chromium` compatibility mode. Command-line tools that
honor `socks5h` are fine.

### What does "⚠ Possible active attack" mean?

Packets your client sends to itself through the network (loops) stopped coming back. Something on the path may be
delaying or dropping your traffic, or part of the network is down. Pause sensitive work and consider a new identity.

### Where are my cookies and history stored?

In memory only, separately per site, and cleared by **New identity** or when the client stops. The only files the
client writes are the state file that tells `mosaic status` where the browser is (deleted on exit) and, in
compatibility mode, Chromium's temporary profile (also deleted on exit).

### How do I run a node?

See the [operator guide](operator-guide.md). In short: `mosaic init node --role mix …`, then run it under systemd or
in a container.

### Wasn't there a Python implementation too?

Until 0.4.8 there was a Python reference implementation, run side by side with Rust to check the specification; that
cross-checking caught real bugs in both. It was removed to stop maintaining two implementations. The bytes it
produced live on as test vectors (`crates/mosaic-core/tests/reference_vectors.rs`). You run the Rust `mosaic` binary.
