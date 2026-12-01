# MOSAIC

**English** · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

**M**ix-network **O**verlay with **S**phinx, **A**nonymous **I**nternet access and **C**over traffic

MOSAIC is an anonymity network with a browser built in. It is designed so that network operators, ISPs, passive
observers, malicious relays and state-level adversaries can learn neither **what** you communicate nor **who is
talking to whom**.

> ⚠️ **Research prototype.** MOSAIC has not had an independent security audit and there is no public network yet.
> If your safety depends on anonymity, use Tor Browser. Read [why MOSAIC](docs/en/why.md) and the
> [threat model](docs/en/threat-model.md) first.

![The MOSAIC browser on a .mosaic service, with the network panel open](docs/assets/browser.png)

## What it does differently

| | |
|---|---|
| **Split multipath (◇ diamond)** | Every message is split k-of-n over paths that share no node. No node ever sees more than one fragment; the message survives n−k lost paths |
| **Post-quantum at every layer** | Links, every Sphinx packet layer and end-to-end encryption combine X25519 with ML-KEM-768: recorded traffic stays safe as long as either holds |
| **Mixing and cover traffic** | Random per-hop delays and constant Poisson cover traffic hide *when* and *how much* you communicate |
| **No exit, or no single exit** | `.mosaic` services have no exit at all; multi-entry endpoints reassemble fragments from several exits themselves; ordinary sites are HTTPS-only with one exit per site |
| **A browser that doesn't leak** | Pages never run scripts; identical headers for everyone; per-site exits and cookie jars; a sanitizer built on the same HTML and URL parsers browsers use |
| **Memory-safe and cross-checked** | Rust with `unsafe` forbidden and keys zeroized, fuzzed parsers, and byte-level test vectors from an independent second implementation |

## Quick start

Download the binary for your system from the [v0.4.10 release](https://github.com/ljw097/MOSAIC/releases/tag/v0.4.10)
(Linux, macOS, Windows), check it against `SHA256SUMS`, then:

```bash
mosaic demo          # a whole network on your machine; the MOSAIC browser opens by itself
```

Open the `.mosaic` address shown under **Try**: that page came from a service with no exit node. Stop with Ctrl+C.

**New here? Follow the [quick start](docs/en/quickstart.md)**: download and verify on each OS, open the browser, and
connect a client to a network step by step. Building from source and the SOCKS5 proxy are in
[getting started](docs/en/getting-started.md).

Without `--authority`, `mosaic client` joins the [public testnet](docs/en/testnet.md) once its authorities ship in a
release. The testnet is unaudited and run by volunteers, with no anonymity guarantee.

## Documentation

| | |
|---|---|
| [Quick start](docs/en/quickstart.md) | Download, verify, open the browser, connect (10 minutes) |
| [Getting started](docs/en/getting-started.md) | Install, try the demo, connect |
| [User guide](docs/en/user-guide.md) | The browser, security levels, staying anonymous |
| [Operator guide](docs/en/operator-guide.md) | Authorities, nodes, exits, services and endpoints in production (systemd, containers, metrics) |
| [Configuration reference](docs/en/configuration.md) | Every command, flag, config key and environment variable |
| [Hosting standard (MHS-1)](docs/en/hosting-standard.md) | Rules for `.mosaic` sites and endpoints, checked by `mosaic check` |
| [Why MOSAIC](docs/en/why.md) | Compared with VPNs, Tor and Nym; who it is and isn't for |
| [Threat model](docs/en/threat-model.md) | What is protected against whom, review log, known limits, roadmap |
| [Protocol specification](docs/en/protocol.md) | Packets, links, splitting, services, endpoints, directory |
| [Architecture](docs/en/architecture.md) | Code layout, request flow, testing, releases |
| [FAQ](docs/en/faq.md) | |
| [Public testnet](docs/en/testnet.md) | How to use it, what it doesn't protect, how to run a node |

All documents exist in English and [Korean](docs/ko/); getting started also in [Japanese](docs/ja/getting-started.md)
and [Simplified Chinese](docs/zh-CN/getting-started.md). The English text is canonical. Index: [docs/](docs/README.md).

## Run a node, support the testnet

The public testnet runs on no budget: its gateways, mixes and exits come from volunteers. If you have a Linux server
with a fixed public IP, see [running a node](docs/en/testnet.md#running-a-node) and open a
[node operator issue](https://github.com/ljw097/MOSAIC/issues/new?template=node-operator.yml). Hosting credits help
next. Supporters get no say over the design and no priority access.

## Project layout

```
crates/            Rust implementation: mosaic-core, mosaic-net, mosaic-browser, mosaic-cli (the `mosaic` binary)
deploy/            systemd units, docker-compose example
docs/              documentation (en, ko, ja, zh-CN)
```

## Building and testing

```bash
cargo test --release                                       # unit, property, vector and network tests
cargo build --release -p mosaic-cli
docker build -t mosaic .                                   # 54 MB distroless image
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).
Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[Apache License 2.0](LICENSE).
