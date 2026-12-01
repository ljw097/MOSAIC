# Operator guide

**English** · [한국어](../ko/operator-guide.md)

How to run the parts of a MOSAIC network in production: directory authorities, gateways, mixes and exits, plus
`.mosaic` services and multi-entry endpoints. Every role is the same `mosaic` binary with a different subcommand.

Contents: [Network layout](#1-network-layout) · [Requirements](#2-requirements) · [Install](#3-install) ·
[Authorities](#4-start-the-directory-authorities) · [Nodes](#5-run-nodes) · [systemd](#6-run-under-systemd) ·
[Containers](#7-run-in-containers) · [Keys](#8-keys) · [Monitoring](#9-monitoring) · [Exits](#10-running-an-exit) ·
[Services and endpoints](#11-services-and-endpoints) · [Upgrades](#12-upgrades-and-network-settings) ·
[Checklist](#13-security-checklist)

## 1. Network layout

| Role | What it does | How many |
|---|---|---|
| **Authority** | Collects signed node descriptors, publishes a signed node list (consensus) every period | 3 or more, run by **independent** operators; clients require `threshold` of them to agree |
| **Gateway** | Clients connect here; it holds their mailboxes and sends Poisson dummies back | Several; each client uses 2–3 |
| **Mix** | Three layers; each delays and re-encrypts packets | At least n per layer (n = splitting width, up to 5 with the Maximum level), in different networks and operator families |
| **Exit** | Connects to ordinary websites, and to multi-entry endpoints, on behalf of clients | Several, in different networks |

Splitting is only as strong as the independence of the paths. Nodes are grouped by declared operator **family**,
then by public /16; a message never crosses one group twice. **Declare `family`** on all the nodes you run, and
spread nodes over providers.

## 2. Requirements

- A Linux server (x86_64 or aarch64) per node; 1 vCPU and 512 MB RAM are enough for a mix at moderate load. Each
  packet is 14 KB and cover traffic flows constantly, so plan bandwidth in GB per day per client.
- A **stable public address** (IP or DNS name) and one open TCP port (authority: 7000, node: 7100 by default).
- An **accurate clock** (NTP). Descriptors are refused more than ±600 s off, and keys rotate every hour.
- No other software on the machine that talks to the internet on your behalf, ideally.

## 3. Install

Download the release for your platform, verify it against `SHA256SUMS`, install the binary:

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar xzf mosaic-v*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 mosaic-v*/mosaic /usr/local/bin/mosaic
sudo useradd --system --home-dir /var/lib/mosaic --shell /usr/sbin/nologin mosaic
sudo install -d -o mosaic -g mosaic -m 0700 /var/lib/mosaic
```

Everything below keeps keys and configs in `/var/lib/mosaic`, owned by the `mosaic` user.

## 4. Start the directory authorities

On each authority host:

```bash
sudo -u mosaic mosaic init authority --dir /var/lib/mosaic --public-host dir1.example.org
```

This creates `authority.key` (0600) and `authority.toml`, and prints the **authority spec**:

```
Give clients and nodes this authority spec:  dir1.example.org:7000:6f1d…
```

Collect the specs of all authorities and publish them together (website, signed announcement). Every node and
client of your network needs the full list and the same `threshold` (2 for 3 authorities is typical).

Optional settings in `authority.toml`: `max-per-subnet` (nodes per public /24, default 2), `allowlist` (a file of
node identity keys; other nodes are refused), `metrics`. The authority refuses descriptors whose host is not a public
IP address, and before admitting a node it opens a link to the node's address to check that the node really answers
there with its keys, so the authority must be able to reach every node's port. `allow-private-hosts` (private and
loopback addresses) is for test networks only.

Start it (see §6 for systemd): `mosaic authority --config /var/lib/mosaic/authority.toml`.

Or do all of this in Docker with one script: [`deploy/authority-setup.sh`](../../deploy/authority-setup.sh)
(`sudo bash authority-setup.sh <public-host>`). It opens the port in iptables, checks the clock, builds a local image
from the verified release binary (x86_64 or aarch64), creates the keys once, installs the ASN table (`ASN_FILE` to
reuse the first authority's copy, `ASN_SHA256` to check it), starts the container, writes an encrypted backup and
prints the authority spec.

### Sybil resistance settings

Authorities keep a history of every node (first seen, uptime from probes every 10 minutes, ASN) in
`authority.state.json` next to the key; back it up with the key, or new and old nodes look the same after a
reinstall. New identities are limited to 30 per hour (`max-new-per-hour`); raise it while bootstrapping a large
network. Clients prefer nodes seen online for a week or more, so **new nodes carry little traffic for their first
two weeks**; that is intended.

For ASN grouping, download the public-domain table from iptoasn.com, refresh it monthly, and point `asn-db` at it:

```bash
curl -sO https://iptoasn.com/data/ip2asn-combined.tsv.gz && gunzip -f ip2asn-combined.tsv.gz
sudo install -o mosaic -m 0644 ip2asn-combined.tsv /var/lib/mosaic/
# authority.toml:  asn-db = "/var/lib/mosaic/ip2asn-combined.tsv"   max-per-asn = 20
```

All authorities of a network should use the same table so their reports agree. Metrics:
`mosaic_authority_known_nodes`, `mosaic_authority_mature_nodes`.

## 5. Run nodes

```bash
sudo -u mosaic mosaic init node --role mix --dir /var/lib/mosaic \
  --public-host m1.example.org \
  --authority dir1.example.org:7000:6f1d… --authority dir2.example.org:7000:a9c4… --authority dir3.example.org:7000:1b77…
```

Use `--role gateway`, `mix` or `exit`. Edit `/var/lib/mosaic/node.toml` to set `family` (same value on every node
you operate) and review the rest; then start it:

```bash
sudo -u mosaic mosaic node --config /var/lib/mosaic/node.toml
```

The node registers with the authorities and appears in the node list at the start of the next **consensus period**
(5 minutes by default). Check `mosaic_node_consensus_nodes` on its metrics endpoint (§9).

Descriptors carry an **IP address**, never a host name. If `public-host` is a name, the node resolves it once at
start and publishes the address (restart the node if the address changes). The port in the descriptor must be
reachable from the authorities, other nodes and clients.

Resource limits (defaults suit most hosts; see [configuration](configuration.md#mosaic-node)): `max-conns` (4096)
and `max-conns-per-ip` (32) accepted links, `idle-timeout` (120 s), and on gateways `client-rate` (200 frames/s per
client link) and `mailbox-budget-mb` (256). Raise `max-conns-per-ip` on a gateway that serves many users behind one
NAT.

## 6. Run under systemd

`deploy/systemd/mosaic@.service` runs any role as the `mosaic` user with a strict sandbox (read-only system,
no capabilities, syscall filter, private /tmp). The instance name is the subcommand and the config file name:

```bash
sudo cp deploy/systemd/mosaic@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mosaic@node          # or mosaic@authority, mosaic@serve, mosaic@endpoint
journalctl -u mosaic@node -f                     # JSON logs
```

`systemctl stop` sends SIGTERM; MOSAIC shuts down cleanly within a second.

## 7. Run in containers

The image (`ghcr.io/ljw097/mosaic`, or `docker build -t mosaic .`) is a 54 MB distroless image running as a
non-root user, with `/var/lib/mosaic` as its volume:

```bash
mkdir mosaic-data
docker run --rm -v "$PWD/mosaic-data:/var/lib/mosaic" ghcr.io/ljw097/mosaic \
  init node --role mix --dir /var/lib/mosaic --listen 0.0.0.0:7100 --public-host m1.example.org --authority …
docker run -d --name mosaic-node --restart unless-stopped --network host \
  -v "$PWD/mosaic-data:/var/lib/mosaic" ghcr.io/ljw097/mosaic node --config /var/lib/mosaic/node.toml
```

`deploy/docker-compose.yml` has the same as a compose file (read-only root filesystem, all capabilities dropped).

For a testnet node, [`deploy/node-setup.sh`](../../deploy/node-setup.sh) does all of the above in one go
(`sudo bash node-setup.sh <family> [mix|gateway|exit] [public-ip]`): Docker, iptables, clock, an image from the
verified release binary, key, config and container. Run it again to change the role or upgrade; it keeps the node
key. `CHECK_ONLY=1` asks the authorities whether the node is listed. See [running a node](testnet.md#running-a-node).

## 8. Keys

| File | Role | If it leaks | If it's lost |
|---|---|---|---|
| `authority.key` | Signs the node list | An attacker can sign node lists as you; still needs `threshold` authorities | Generate a new one and republish your spec; clients must update |
| `node.key` | Node identity, link keys | The attacker can impersonate the node | New key = new node id; it rejoins as a new node |
| `serve.key` | **Is** the `.mosaic` address | Impersonation of the service in future sessions | **The address is lost** — back it up |
| `endpoint.key` | Endpoint identity, E2E and link keys | Impersonation (still bound to your domain's TLS) | Generate a new one and republish `.well-known` |

- Keys are created 0600. MOSAIC refuses to start with a key file that other users can read or write; fix it with
  `chmod 600 <file>` (for Kubernetes secrets, set `defaultMode: 0400`).
- Per-epoch Sphinx keys are generated in memory every hour and erased after one epoch; they're never written to disk.
- Back up `serve.key` and `authority.key` to encrypted storage. Node keys are cheap to replace.

## 9. Monitoring

Nodes and authorities serve Prometheus metrics when `metrics` is set (keep it on loopback or an internal network):

```bash
curl -s 127.0.0.1:9101/metrics
curl -s 127.0.0.1:9101/healthz          # "ok"
```

| Metric | Meaning | Alert when |
|---|---|---|
| `mosaic_node_packets_in_total` | Sphinx packets received | Stops increasing (node isolated) |
| `mosaic_node_packets_relayed_total`, `_delivered_total` | Forwarded / delivered | — |
| `mosaic_node_send_failed_total` | Packets that couldn't reach the next hop | Increases steadily (peer down, network problem) |
| `mosaic_node_undecryptable_total` | Header authentication failed | Spikes (clock skew, stale keys, or garbage traffic) |
| `mosaic_node_replays_total` | Replays refused | Spikes (an active replay attack) |
| `mosaic_node_replay_cache_full_total` | Packets refused because the cache is full | Any increase |
| `mosaic_node_packets_dropped_total` | Dropped by policy | Increases |
| `mosaic_node_replay_cache_entries` | Tags in this epoch's replay cache (refuses new packets at 4 M) | Above 2 M (a node also logs a warning) |
| `mosaic_node_conns_refused_total`, `mosaic_node_open_links` | Links refused by the connection caps / open now | Refusals grow (connection flood, or a NAT that needs a higher per-IP cap) |
| `mosaic_node_rate_limited_total` | Frames dropped by per-link rate limits | Grows steadily |
| `mosaic_node_overload_dropped_total` | Dropped because the delay queue or mailbox budget was full | Any increase |
| `mosaic_node_mailboxes`, `mosaic_node_mailbox_bytes`, `mosaic_node_no_mailbox_total` | Gateway mailboxes, queued bytes, deliveries for unregistered mailboxes | Bytes near the budget |
| `mosaic_node_consensus_nodes` | Nodes in the node list in use | Drops sharply |
| `mosaic_node_consensus_valid_after_seconds` | Start of the period in use | More than two periods behind now |
| `mosaic_authority_registered_nodes`, `_published_services` | Authority state | Drops sharply |

Logs: `--log-format json` (the systemd unit uses it) writes one JSON object per line to stderr; set detail with
`RUST_LOG` (`info` by default, e.g. `RUST_LOG=mosaic_net=debug`). Nodes log their anomaly counters when they change.
Logs contain node ids and peer addresses of other nodes, never client destinations.

## 10. Running an exit

An exit connects to the open internet for anonymous users, so think about it before you run one.

- **Exit policy**: exits refuse private, loopback and link-local destinations. `allow-private` exists for test
  networks only; **never** enable it in production (it would expose your internal network).
- **Abuse**: you may receive abuse reports for traffic you relayed. Run exits on a provider that accepts this, with a
  reverse DNS name and a web page explaining that the host is an anonymity-network exit. Most traffic will be HTTPS,
  which you can't read.
- **Upstream proxy**: `upstream-proxy = "host:port"` sends outbound connections through an HTTP CONNECT proxy (for
  example to keep the exit's own address separate). The exit still resolves every destination itself, applies the
  exit policy to the address, and asks the proxy only for that checked IP address (`CONNECT 203.0.113.7:443`), so
  the proxy never resolves names and can't be steered to internal addresses. The exit therefore needs working DNS
  even with a proxy.
- Exits also carry fragments to multi-entry endpoints (one fragment per message), which is end-to-end encrypted.

## 11. Services and endpoints

**A `.mosaic` service** publishes a local web server with no exit:

```bash
sudo -u mosaic mosaic init serve --dir /var/lib/mosaic --target 127.0.0.1:8080 --authority …
# prints: Your .mosaic address: http://<32 chars>.mosaic/
sudo systemctl enable --now mosaic@serve
```

**A multi-entry endpoint** lets MOSAIC users reach your public domain without any single exit seeing their traffic:

```bash
sudo -u mosaic mosaic init endpoint --dir /var/lib/mosaic --domain shop.example \
  --public-host shop.example --backend 443=127.0.0.1:8443
sudo systemctl enable --now mosaic@endpoint
# publish /var/lib/mosaic/well-known.json at https://shop.example/.well-known/mosaic.json
# and add the response header  Mosaic-Endpoint: /.well-known/mosaic.json
```

Open the entry ports (7001–7003 by default) in your firewall. Then follow the
[hosting standard (MHS-1)](hosting-standard.md) and check your site:

```bash
mosaic check --target 127.0.0.1:8080 --site <address>.mosaic
mosaic check --target 127.0.0.1:8443 --site shop.example --well-known /var/lib/mosaic/well-known.json
```

## 12. Upgrades and network settings

- **Upgrading**: replace the binary and restart (`systemctl restart mosaic@node`). Restarting a node briefly removes
  it from paths; splitting absorbs that. Upgrade nodes one at a time.
- **Protocol versions**: nodes refuse links from other protocol versions (`MOSAIC/2` today). A protocol change is
  announced in the changelog and requires the whole network to upgrade.
- **Consensus period** (`MOSAIC_CONSENSUS_PERIOD`, default 300 s) and **epoch length** (`MOSAIC_EPOCH_LEN`, default
  3600 s) must be the **same on every authority, node and client** of a network. Don't change them in production
  unless the whole network does.
- New nodes appear at the next period boundary; removed nodes disappear when their descriptor expires (1 hour).

## 13. Security checklist

- [ ] Authorities run by independent operators, in different networks and jurisdictions.
- [ ] `family` set on every node you operate.
- [ ] Clocks synchronized (NTP) everywhere.
- [ ] Keys 0600, owned by `mosaic`; `serve.key` and `authority.key` backed up encrypted.
- [ ] Metrics endpoints bound to loopback or an internal network.
- [ ] `allow-private` (exits) and `allow-private-hosts` (authorities) off everywhere except test networks.
- [ ] Every node's `public-host` is its public IP address (or a name that resolves to it), reachable from the authorities.
- [ ] No other services on node and service hosts that make outbound connections (especially for `.mosaic`).
- [ ] Services and endpoints pass `mosaic check` (MHS-1).
- [ ] Release binaries verified against `SHA256SUMS`; kept up to date.
