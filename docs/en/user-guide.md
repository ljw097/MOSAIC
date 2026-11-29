# User guide

**English** · [한국어](../ko/user-guide.md)

How to use the MOSAIC browser and client day to day, and how to avoid undoing your own anonymity. If you haven't
installed MOSAIC yet, start with [getting started](getting-started.md).

![The MOSAIC browser](../assets/browser.png)

## The MOSAIC browser

`mosaic client` (or `mosaic demo`) starts a local web server and opens it in your usual browser. That page — the
**shell** — is the MOSAIC browser: tabs, an address bar and a network panel. Your usual browser only draws pages;
every request goes through MOSAIC, and pages are cleaned before they reach it.

What happens to every page:

- **Scripts never run.** `<script>`, event handlers (`onclick`…), frames, plugins and other active content are removed,
  and a Content-Security-Policy forbids scripts as a second barrier. This removes whole classes of attacks (WebRTC IP
  leaks, canvas and font fingerprinting). Most reading, search and forms work; apps that need scripts (maps, video
  calls, most social networks) don't.
- **Every link and resource is rewritten** to go back through MOSAIC. If a page still tries to navigate somewhere
  directly, the shell's navigation guard stops it and shows "A navigation that would leave the mixnet was blocked".
- **Identical headers for everyone**, and no Referer, so websites see the same request from every MOSAIC user.
- **One exit and one cookie jar per site** (per registrable domain, from the Public Suffix List). Sites can't follow
  you across each other through cookies or a shared exit.
- **HTTPS only** on the ordinary web (see below).

### Address bar and the route badge

Type an address or search terms. Words without a dot become a DuckDuckGo (HTML version) search.

The badge on the left of the address bar tells you how the current page reached you. Click it to see the route.

| Badge | Route | Who can read the content |
|---|---|---|
| **◇ Multi-entry** | The site's own server reassembles fragments arriving through several different exits | Only you and the site (end-to-end encrypted). Each exit sees one fragment of ciphertext |
| **◇ .mosaic** | A MOSAIC native service: there is no exit at all | Only you and the service. Neither learns the other's IP |
| **🔒 HTTPS** | One exit connects to the site for you | Only you and the site (TLS). The exit sees the site name and traffic volume, not who you are |
| **⚠ HTTP** | One exit connects for you, unencrypted | The exit can read and change the page. Only after you explicitly allow it |

### HTTPS-only

Plain `http://` addresses on the ordinary web stop at a warning page. **Open with HTTPS** is almost always the right
choice. **Continue over HTTP anyway** allows plain HTTP for that site for the rest of the session; the exit can then
read what you send and receive, including cookies — never log in over HTTP. HTTPS pages can't pull in HTTP
resources, and HTTPS→HTTP redirects are blocked. `.mosaic` and multi-entry sites are always allowed over `http://`
because they are end-to-end encrypted anyway.

### Security levels

Open the menu (⋮) or the network panel to choose:

| Level | Per-hop delay | Use it for |
|---|---|---|
| **Fast** (`interactive`) | 20 ms mean | Browsing. The default |
| **Balanced** (`balanced`) | 100 ms mean, more cover traffic | Everyday use when you can wait a little longer |
| **Maximum** (`paranoid`) | 800 ms mean, 3-of-5+ splitting, 3 gateways | Messaging and sensitive work, against the strongest adversaries |

Longer delays and more cover traffic make timing correlation much harder, at the cost of speed. The number of
gateways changes only after restarting the client (set `profile` in `client.toml`).

### New identity and new route

- **New identity** (toolbar): clears all cookies and per-site state and uses fresh exits for every site. Use it
  before doing something you don't want linked to what you did before.
- **New route for this site** (in the route popup): fresh exit for this one site only; cookies stay.

### Network panel

The chart icon opens the panel:

- **Packets sent per second**: real traffic (green) on top of cover traffic (grey). Cover keeps flowing when you do
  nothing, so an observer can't tell when you're active.
- **Cover share**, **loop round trip**, **fragments per message** and **loop return rate**.
- **This client**: gateways, splitting in use, nodes in the network, open streams.

**If the panel shows "⚠ Possible active attack"**, loop packets you sent to yourself stopped coming back: a node on
the path may be delaying or dropping your traffic, or part of the network is down. Pause sensitive work, wait, and
consider a new identity.

### Downloads

Files that the browser can't show (PDF, office documents, archives…) stop at a warning page before saving. The
program you open them with may load links or images inside them **directly, without MOSAIC**, revealing your IP.
Open such files offline or in an isolated environment.

### Language and shortcuts

The UI is available in English and Korean (menu → Language, or `--lang ko`).

| Keys | Action |
|---|---|
| Ctrl+T / Ctrl+W | New tab / close tab |
| Ctrl+Shift+T | Reopen closed tab |
| Ctrl+L | Focus address bar |
| Ctrl+R | Reload |
| Alt+← / Alt+→ | Back / forward |
| Ctrl+PgDn / Ctrl+PgUp | Next / previous tab |
| Ctrl+Click | Open link in a background tab |
| ? | Shortcut help |

## Compatibility mode (Chromium)

Some sites only work with JavaScript. `--chromium` starts Chromium or Chrome locked to MOSAIC:

```bash
mosaic client --config ~/.config/mosaic/client.toml --chromium            # scripts still off
mosaic client --config ~/.config/mosaic/client.toml --chromium --allow-js # scripts on (weaker)
```

It forces every connection through the MOSAIC SOCKS5 proxy, blocks local DNS, WebRTC and QUIC leaks, uses a fresh
temporary profile (deleted when you stop), and keeps JavaScript off unless you pass `--allow-js`. It is **weaker**
than the MOSAIC browser: Chromium has a recognizable fingerprint, and with scripts on, pages can probe it further. Use
`--chromium-path` if Chromium isn't found automatically.

## Using other applications

The client is a SOCKS5 proxy at `127.0.0.1:9050` (change with `socks` in the config). Configure applications to use
**SOCKS5 with remote DNS** (`socks5h://`). The SOCKS username is used as an isolation key: connections with different
usernames use different exits.

```bash
curl --socks5-hostname 127.0.0.1:9050 https://example.com
git -c http.proxy=socks5h://127.0.0.1:9050 clone https://example.com/repo.git
```

Only use applications you trust to send *everything* through the proxy.

## Run the client in the background

On Linux with systemd (per user):

```bash
mkdir -p ~/.config/systemd/user
cp deploy/systemd/mosaic-client.service ~/.config/systemd/user/
systemctl --user enable --now mosaic-client
mosaic open          # open the browser; `mosaic status` shows the connection
```

## Staying anonymous: what MOSAIC can't do for you

- **Logging in identifies you** to that site, however you got there. Use separate accounts for things that must not
  be linked, and a new identity between them.
- **What you type** (your name, distinctive writing, files with metadata) can identify you.
- **Opening downloaded files** in other programs can bypass MOSAIC (see Downloads).
- **A small network is a small crowd.** Until many people use MOSAIC, your traffic stands out more than the design
  allows.
- **Keep MOSAIC up to date.** Protocol versions change and old clients stop working.

See the [threat model](threat-model.md) for the full picture.
