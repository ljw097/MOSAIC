# Configuration and command reference

**English** · [한국어](../ko/configuration.md)

Everything MOSAIC can be told, in one place. `mosaic <command> --help` prints the same information.

## Config files

Every command accepts `--config FILE`, a TOML file whose keys are the command's flag names (`public-host` and
`public_host` both work). Values from the file are applied first; **flags on the command line win**. Flags that can
be repeated (`authority`, `backend`, `endpoint-file`, `path`) are TOML arrays. A boolean flag is set with `true`.

```toml
# client.toml
authority = ["dir1.example.org:7000:6f1d…", "dir2.example.org:7000:a9c4…", "dir3.example.org:7000:1b77…"]
threshold = 2
profile = "interactive"
socks = 9050
browser-port = 8118
lang = "en"
open = true
```

One file can hold several roles in tables named after the command; when the table exists it is used, otherwise
the top-level keys are:

```toml
[node]
role = "mix"
key = "/var/lib/mosaic/node.key"

[client]
profile = "balanced"
```

`mosaic init <role>` writes a commented starting point for each role.

## Global options

| Option | Meaning |
|---|---|
| `--config FILE` | Config file (above) |
| `-v`, `--verbose` | Debug logging (includes destinations on the client — avoid in sensitive use) |
| `-q`, `--quiet` | Warnings only |
| `--log-format text\|json` | Log format; `json` writes one object per line (for journald, Loki, etc.) |
| `-V`, `--version` | Print the version |

## Commands for users

### `mosaic demo` (alias `testnet`)

A complete local network (3 authorities, gateways, 3 mix layers, exits), a demo `.mosaic` service and multi-entry
endpoint, and a client with the browser. Opens the browser unless `--no-open`. For trying MOSAIC; it gives no
anonymity.

| Option | Default | Meaning |
|---|---|---|
| `--base-port` | 17000 | First port of the demo nodes |
| `--gateways` | 3 | Number of gateways |
| `--mixes` | 5 | Mixes per layer |
| `--exits` | 5 | Number of exits |
| `--allow-private` | off | Let exits reach servers on your machine or LAN (for testing local sites) |
| `--upstream-proxy` | — | Exits connect through this HTTP CONNECT proxy, `host:port` |
| + browser options | | See below |

### `mosaic client`

Connects to a network and runs the browser and a SOCKS5 proxy.

| Option | Default | Meaning |
|---|---|---|
| `--authority` | — | Directory authority `host:port:pubkey` (repeat for each). When given, the built-in list is ignored |
| `--network` | `testnet` | Network to join when no `--authority` is given: `testnet` (the [public testnet](testnet.md) list built into the binary) or `none` |
| `--threshold` | majority | How many authorities must agree on a node (default: a majority of the `--authority` list; use the network's published value) |
| `--profile` | `interactive` | Security level: `interactive` (Fast), `balanced`, `paranoid` (Maximum) |
| `--endpoint-file` | — | Trusted endpoint descriptor JSON to pre-register (repeat) |
| + browser options | | See below |

### Browser options (`demo` and `client`)

| Option | Default | Meaning |
|---|---|---|
| `--socks` | 9050 | Local SOCKS5 port (always on 127.0.0.1). The SOCKS username is a stream-isolation key, not a login; the password is ignored. Anything that can reach the port can use your client |
| `--browser-port` | 8118 | Local browser port (127.0.0.1) |
| `--no-browser` | — | SOCKS5 only |
| `--open` / `--no-open` | `client`: off, `demo`: on | Open the browser in your default browser |
| `--lang` | `en` | UI language: `en`, `ko` |
| `--chromium` | off | Compatibility mode: launch Chromium/Chrome locked to MOSAIC |
| `--chromium-path` | auto | Chromium/Chrome executable |
| `--allow-js` | off | Allow JavaScript in compatibility mode (weaker) |

### `mosaic status`, `mosaic open`

Show the running client (browser address, security level, network size, gateways, streams, traffic, loop health),
or open its browser again. They find the client through a small state file (see `MOSAIC_STATE_DIR`); exit code 1 if
no client is running.

## Commands for operators

### `mosaic init <authority|node|client|serve|endpoint>`

Creates the key (mode 0600) and a commented `<role>.toml` in `--dir` (default: current directory), and prints what
to do next. Refuses to overwrite existing files without `--force`.

| Option | Used by | Meaning |
|---|---|---|
| `--dir` | all | Where to write the key and config |
| `--role` | node | `gateway`, `mix` or `exit` |
| `--public-host` | authority, node, endpoint | Public host name or IP |
| `--listen` | authority, node | Listen address |
| `--authority` | node, client, serve | Authority specs (repeat). Without any, the config sets `network = "testnet"` |
| `--network` | node, client, serve | `testnet` (default) or `none` |
| `--threshold` | node, client, serve | Agreement threshold (default: 2 with 3+ authorities, else 1) |
| `--target` | serve | Backend `host:port` |
| `--domain`, `--backend` | endpoint | Public domain; `virtual-port=host:port` (repeat) |
| `--force` | all | Overwrite existing files |

### `mosaic authority`

| Option | Default | Meaning |
|---|---|---|
| `--key` | required | Signing key file (created if missing) |
| `--listen` | `0.0.0.0:7000` | Listen address |
| `--public-host` | listen host | Name printed in the authority spec |
| `--max-per-subnet` | 2 | Nodes per public /24 (IPv6 /48); 0 = unlimited |
| `--allowlist` | — | File of allowed node identity keys (hex, one per line, `#` comments) |
| `--allow-private-hosts` | off | Accept nodes on private and loopback addresses (**test networks only**) |
| `--no-verify-reachability` | off | Skip the check that a registering node answers at its address with its link key |
| `--max-new-per-hour` | 30 | New node identities admitted per hour; 0 = unlimited |
| `--probe-interval` | 600 | Seconds between reachability probes of every registered node (uptime, liveness); 0 = off |
| `--state` | `<key>.state.json` | Node history (first seen, uptime, ASN), kept across restarts |
| `--asn-db` | — | IP-to-ASN table in iptoasn.com `ip2asn-combined.tsv` format; clients then group nodes by ASN |
| `--max-per-asn` | 0 | Nodes per ASN (needs `--asn-db`); 0 = unlimited |
| `--metrics` | — | Prometheus endpoint, e.g. `127.0.0.1:9100` |

Prints `authority spec: host:port:pubkey` on start.

### `mosaic node`

| Option | Default | Meaning |
|---|---|---|
| `--role` | required | `gateway`, `mix` or `exit` |
| `--key` | required | Node key file (created if missing) |
| `--listen` | `0.0.0.0:7100` | Listen address |
| `--public-host` | listen host | IP address others connect to. A host name is resolved once at start; descriptors carry only IP addresses |
| `--authority`, `--threshold` | —, majority | Authorities and agreement threshold |
| `--network` | `testnet` | Network to join when no `--authority` is given: `testnet` (the [public testnet](testnet.md) list built into the binary) or `none` |
| `--max-conns`, `--max-conns-per-ip` | 4096, 32 | Accepted links in total and per source address |
| `--idle-timeout` | 120 | Seconds without a frame before a link is closed |
| `--client-rate` | 200 | Gateway: FORWARD frames per second per client link (bursts of twice this) |
| `--client-rate-per-ip` | 1600 | Gateway: the same, shared by all client links from one IPv4 address or IPv6 /64 |
| `--unauthenticated-rate` | 20000 | Frames per second from all links that haven't proven a node identity, together |
| `--node-rate` | 5000 | PACKET frames per second one authenticated node may send, all its links together |
| `--replay-share` | 0.25 | Share of an epoch's replay cache one source (node or unauthenticated address) may fill |
| `--mailbox-budget-mb` | 256 | Gateway: memory for queued mailbox messages |
| `--max-clients` | 0 | Gateway: most clients and services connected at once (0 = no limit). Each always-on client costs about 55 GB a day; over the limit a client gets `BUSY` ([protocol §3](protocol.md#3-link-layer)). Links from other nodes don't count |
| `--family` | — | Operator family (same on all your nodes) |
| `--loop-rate` | 1.0 | Node loop cover packets per second |
| `--downstream-rate` | 30.0 | Gateway: packets per second to each client |
| `--allow-private` | off | Exit: allow private destinations (**test networks only**) |
| `--upstream-proxy` | — | Exit: outbound through an HTTP CONNECT proxy |
| `--metrics` | — | Prometheus endpoint, e.g. `127.0.0.1:9101` |

### `mosaic serve`

Publishes a local web server as a `.mosaic` service and prints its address.

| Option | Default | Meaning |
|---|---|---|
| `--key` | required | Service key file — it **is** the address; back it up |
| `--target` | required | Backend `host:port` (loopback) |
| `--authority`, `--threshold`, `--network` | —, majority, `testnet` | As for `mosaic client` |
| `--profile` | `interactive` | Security level of the service's own client |

### `mosaic endpoint`

| Option | Default | Meaning |
|---|---|---|
| `--key` | required | Endpoint key file |
| `--domain` | required | Your public domain |
| `--listen` | `0.0.0.0` | Address of the entry ports |
| `--public-host` | required | Host name or IP exits connect to |
| `--ports` | `7001,7002,7003` | Entry ports |
| `--backend` | required | `virtual-port=host:port` (repeat), e.g. `443=127.0.0.1:8443` |
| `--well-known-out` | — | Write the signed `.well-known/mosaic.json` here |

### `mosaic check`

Checks a site against the [hosting standard (MHS-1)](hosting-standard.md); exit code 1 on any MUST violation.

| Option | Meaning |
|---|---|
| `--target` | Backend to inspect directly, `host:port` |
| `--site` | The site's `.mosaic` address or endpoint domain |
| `--path` | Paths to inspect (repeat; default `/`) |
| `--well-known` | Endpoint descriptor file to verify |

### `mosaic keygen --out FILE`

Generates a node key file and prints the node id.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `RUST_LOG` | `info` | Log filter, e.g. `warn`, `mosaic_net=debug` |
| `MOSAIC_CONSENSUS_PERIOD` | 300 | Consensus period in seconds. **Must match across the whole network** |
| `MOSAIC_EPOCH_LEN` | 3600 | Sphinx key epoch in seconds. **Must match across the whole network** |
| `MOSAIC_STATE_DIR` | `$XDG_RUNTIME_DIR/mosaic` or a per-user temp dir | Where the running client records its browser address for `status` and `open` |

## Ports

| Port | Who | Exposure |
|---|---|---|
| 7000/tcp | Authority | Public |
| 7100/tcp | Node | Public |
| 7001–7003/tcp | Endpoint entry ports | Public |
| 9050/tcp | Client SOCKS5 | Loopback only |
| 8118/tcp | Client browser | Loopback only |
| 9100/9101/tcp | Metrics (if enabled) | Loopback or internal only |

## Files

| Path | Contents |
|---|---|
| `<dir>/<role>.key` | Keys (0600). JSON with hex fields, except `authority.key` (hex Ed25519 seed). A key file that other users can read or write is refused at start |
| `<dir>/<role>.toml` | Config written by `mosaic init` |
| `$MOSAIC_STATE_DIR/client.json` | Running client's browser URL (with its access token) and SOCKS address (0600; removed on exit) |
