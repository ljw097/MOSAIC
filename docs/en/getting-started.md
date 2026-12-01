# Getting started

**English** · [한국어](../ko/getting-started.md) · [日本語](../ja/getting-started.md) · [简体中文](../zh-CN/getting-started.md)

This page gets MOSAIC running on your computer in a few minutes: first a complete demo network on your own machine,
then a connection to a real network.

> ⚠️ MOSAIC is a research prototype. It has not been independently audited and there is no public network yet.
> If your safety depends on anonymity, use Tor Browser. See [why.md](why.md) for who MOSAIC is for.

## 1. Install

MOSAIC is a single program called `mosaic`. Pick one way to get it.

**Package manager**:

```bash
brew install ljw097/mosaic/mosaic        # macOS and Linux (Homebrew)
winget install ljw097.MOSAIC             # Windows
```

**Download a release** (Linux x86_64/aarch64, macOS Intel/Apple Silicon, Windows) from the
[releases page](https://github.com/ljw097/MOSAIC/releases), unpack it and put `mosaic` on your `PATH`. Check the
download against `SHA256SUMS` from the same release, after checking that `SHA256SUMS` itself was signed by
this repository's release workflow ([cosign](https://docs.sigstore.dev/cosign/system_config/installation/), keyless;
`gh attestation verify <archive> -R ljw097/MOSAIC` also works per file):

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/ljw097/MOSAIC/\.github/workflows/release\.yml@refs/(tags/v.+|heads/main)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf mosaic-v*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 mosaic-v*/mosaic /usr/local/bin/mosaic
```

**Build from source** (Rust 1.88 or newer):

```bash
git clone https://github.com/ljw097/MOSAIC && cd MOSAIC
cargo build --release          # the binary is target/release/mosaic
```

**Container**:

```bash
docker run --rm --network host ghcr.io/ljw097/mosaic:0.4.10 demo --no-open   # Linux only
```

Check it works: `mosaic --version`.

## 2. Try it: a whole network on your machine

```bash
mosaic demo
```

This starts, in one process, everything a real network has — 3 directory authorities, 3 gateways, 15 mixes in
3 layers, 5 exits — plus a demo `.mosaic` service, a demo multi-entry endpoint and your client. After a few seconds
your browser opens the MOSAIC browser and the terminal shows:

```
  MOSAIC 0.4.10 · demo network ready
  ────────────────────────────────────────────────────────────
  browser:     http://127.0.0.1:8118/3f9c…/   (opened)
  SOCKS5       socks5h://127.0.0.1:9050   (for other apps)
  Security     Fast (interactive) · 2 gateway(s) · 23 nodes
  Try          http://kykiv2…ahc.mosaic/   (.mosaic service)
               http://demo-shop.example/   (multi-entry endpoint)
```

Things to try in the MOSAIC browser:

1. Open the `.mosaic` address shown under **Try**. That page came from a service with **no exit node**, end-to-end
   encrypted.
2. Open `http://demo-shop.example/`. Your request reached that server as fragments through several different exits.
3. Click the chart icon (top right) to open the **network panel**: you'll see cover traffic flowing even when you do
   nothing, and the loop round trip.
4. Click the badge at the left of the address bar to see the route your page took.

The demo network lives only on your machine, so it gives you **no anonymity** — it is for seeing how MOSAIC works.
Stop it with **Ctrl+C**.

Useful options: `--no-open` (don't open the browser), `--lang ko` (Korean UI), `--allow-private` (let the demo's
exits reach servers on your own machine, e.g. a local test site).

## 3. Connect to a real network

A MOSAIC network is identified by its **directory authorities**. Their operators publish them as
`host:port:public-key` lines. Create a client configuration with them:

```bash
mosaic init client --dir ~/.config/mosaic \
  --authority dir1.example.org:7000:6f1d…  \
  --authority dir2.example.org:7000:a9c4…  \
  --authority dir3.example.org:7000:1b77…
```

This writes `~/.config/mosaic/client.toml` (commented; edit it any time). Then connect:

```bash
mosaic client --config ~/.config/mosaic/client.toml
```

The browser opens automatically (`open = true` in the config). While the client runs:

| Command | What it does |
|---|---|
| `mosaic status` | Browser address, network size, gateways, traffic, loop health |
| `mosaic open` | Open the MOSAIC browser again |
| Ctrl+C | Disconnect |

To start the client at login on Linux, see `deploy/systemd/mosaic-client.service` and the
[user guide](user-guide.md#run-the-client-in-the-background).

## 4. Use other programs through MOSAIC

The client is also a SOCKS5 proxy on `127.0.0.1:9050`. Use **socks5h** (host names are resolved at the exit, not by
your computer):

```bash
curl --socks5-hostname 127.0.0.1:9050 https://example.com
```

Only programs that send *everything* through the proxy are safe. Browsers other than the MOSAIC browser leak in many
ways (DNS, WebRTC, fingerprints); if you need a full browser, use the compatibility mode:
`mosaic client --config … --chromium` (see the [user guide](user-guide.md#compatibility-mode-chromium)).

## 5. Next steps

- [User guide](user-guide.md): the browser, security levels, staying anonymous.
- [Operator guide](operator-guide.md): run authorities, nodes, services and endpoints in production.
- [Configuration reference](configuration.md): every command, flag and config key.
- [FAQ](faq.md).
