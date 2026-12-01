# Quick start

**English** · [한국어](../ko/quickstart.md)

Ten minutes from nothing to a page that arrived over MOSAIC. You will download one program, start a whole test
network on your own computer, open the MOSAIC browser, and then connect a client the same way you would connect to a
real network.

> ⚠️ **MOSAIC is a research prototype.** It has not had an independent security audit and there is no public network
> yet. Nothing on this page makes you anonymous. If your safety depends on anonymity, use Tor Browser.

## 1. Download (v0.4.10)

Pick your system. Every file is on the [v0.4.10 release page](https://github.com/ljw097/MOSAIC/releases/tag/v0.4.10).

| System | File |
|---|---|
| Linux x86_64 (glibc 2.35+: Ubuntu 22.04, Debian 12 or newer) | `mosaic-v0.4.10-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 | `mosaic-v0.4.10-aarch64-unknown-linux-gnu.tar.gz` |
| macOS Apple Silicon (M1 and later) | `mosaic-v0.4.10-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `mosaic-v0.4.10-x86_64-apple-darwin.tar.gz` |
| Windows x64 | `mosaic-v0.4.10-x86_64-pc-windows-msvc.zip` |

**Linux and macOS** (change `TARGET` to the name in the table):

```bash
TARGET=x86_64-unknown-linux-gnu
BASE=https://github.com/ljw097/MOSAIC/releases/download/v0.4.10
curl -L -O "$BASE/mosaic-v0.4.10-$TARGET.tar.gz" -O "$BASE/SHA256SUMS"

sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
# must print: mosaic-v0.4.10-…: OK

tar xzf "mosaic-v0.4.10-$TARGET.tar.gz"
sudo install -m 0755 "mosaic-v0.4.10-$TARGET/mosaic" /usr/local/bin/mosaic
mosaic --version                                    # mosaic 0.4.10
```

On macOS, if you downloaded with a web browser instead of `curl` and the system says the program "cannot be opened",
the binary is not notarized yet. Clear the download flag once: `xattr -d com.apple.quarantine /usr/local/bin/mosaic`.

**Windows** (PowerShell):

```powershell
$base = "https://github.com/ljw097/MOSAIC/releases/download/v0.4.10"
Invoke-WebRequest "$base/mosaic-v0.4.10-x86_64-pc-windows-msvc.zip" -OutFile mosaic.zip
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
(Get-FileHash mosaic.zip -Algorithm SHA256).Hash.ToLower()
Select-String "windows-msvc.zip" SHA256SUMS          # the two hashes must match
Expand-Archive mosaic.zip -DestinationPath .
cd mosaic-v0.4.10-x86_64-pc-windows-msvc
.\mosaic.exe --version
```

On Windows, write `.\mosaic.exe` wherever this page says `mosaic`.

If the checksum does not match, do not run the file. Download it again, and report it if it still differs.

## 2. Start a test network and open the browser

```bash
mosaic demo
```

This starts, in one process, everything a real network has (3 directory authorities, 3 gateways, 15 mixes, 5 exits),
plus a demo `.mosaic` site, a demo multi-entry site and your own client. After a few seconds your usual browser opens
the MOSAIC browser and the terminal shows:

```
  MOSAIC 0.4.10 · demo network ready
  ────────────────────────────────────────────────────────────
  browser:     http://127.0.0.1:8118/84f5…/   ← open this in your browser
  SOCKS5       socks5h://127.0.0.1:9050   (for other apps)
  Security     Fast (interactive) · 2 gateway(s) · 23 nodes
  Try          http://pqz7ml….mosaic/   (.mosaic service)
               http://demo-shop.example/   (multi-entry endpoint)
  Authorities  127.0.0.1:17000:dde6c5…
               127.0.0.1:17001:e06d86…
               127.0.0.1:17002:185f89…
```

If no browser opened, copy the whole `browser:` address, including the random part at the end, into any browser.
`http://127.0.0.1:8118/` alone shows "not found"; the random part is what keeps other programs on your computer out.

In the MOSAIC browser:

1. Open the `.mosaic` address shown under **Try**. That page came from a site with **no exit node**, encrypted end to
   end.
2. Click the chart icon (top right) to see the **network panel**. Cover traffic keeps flowing even when you do
   nothing.
3. Click the badge left of the address bar to see the route your page took.

Use `mosaic demo --lang ko` for the Korean interface. Stop the demo with **Ctrl+C**.

The demo network runs only on your computer, so it gives you **no anonymity**. It shows how MOSAIC works.

> **Known issue in 0.4.10:** `http://demo-shop.example/` does not load with plain `mosaic demo`, because the demo's
> exits refuse the demo site's own loopback address. Start the demo as `mosaic demo --allow-private` to try it.

## 3. Connect a client to a network

A MOSAIC network is named by its **directory authorities**, published by their operators as `host:port:public-key`.
There is no public network yet, so practise with the test network from step 2. The steps are the same for a real
network; only the authority lines change.

**Terminal 1**: start the test network without its own browser, and move its proxy to another port so your client
can use the usual ones:

```bash
mosaic demo --no-browser --socks 9051
```

**Terminal 2**: create a client configuration from the three `Authorities` lines it printed, then connect:

```bash
mosaic init client --dir ~/.config/mosaic \
  --authority 127.0.0.1:17000:<key from line 1> \
  --authority 127.0.0.1:17001:<key from line 2> \
  --authority 127.0.0.1:17002:<key from line 3>

mosaic client --config ~/.config/mosaic/client.toml
```

The browser opens and the terminal shows `MOSAIC 0.4.10 · connected`. Open the `.mosaic` address from terminal 1 in
it. In a third terminal, `mosaic status` should show `Loops  N of N came back`: your client's test packets travel the
network and return.

| Command | What it does |
|---|---|
| `mosaic status` | Browser address, network size, traffic, loop health |
| `mosaic open` | Open the MOSAIC browser again |
| Ctrl+C | Disconnect |

The demo creates new authority keys every time it starts. After restarting it, run `mosaic init client` again with
`--force`. For a real network, use the authority lines its operators publish and run the same two commands once.

## 4. Container (Linux only)

```bash
docker run --rm --network host ghcr.io/ljw097/mosaic:0.4.10 demo --no-open
```

Then open the `browser:` address from the output. The image is for x86_64 Linux. The browser and proxy listen only on
`127.0.0.1` inside the container, so `-p 8118:8118` does not work; use `--network host`. On macOS and Windows use the
release binary instead.

## 5. If something goes wrong

| What you see | What to do |
|---|---|
| `mosaic: error: io: Address already in use` | Port 8118 or 9050 is taken (Tor uses 9050). Add `--socks 9150` or `--browser-port 8128` |
| The page says "not found" | You opened `http://127.0.0.1:8118/` without the random part. Run `mosaic open` |
| `mosaic status` says no client is running | Start `mosaic demo` or `mosaic client` first, as the same user |
| `demo-shop.example` never loads | Known issue in 0.4.10; use `mosaic demo --allow-private` |
| A new client stays at `Loops 0 of 0` | Wait 10 to 20 seconds; the client is still learning the network |

## Next

- [User guide](user-guide.md): the browser, security levels, staying anonymous.
- [Getting started](getting-started.md): building from source and using other programs through the SOCKS5 proxy.
- [Operator guide](operator-guide.md): run authorities, nodes, `.mosaic` sites and endpoints.
- [FAQ](faq.md).
