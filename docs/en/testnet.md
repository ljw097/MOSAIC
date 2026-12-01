# Public testnet

**English** · [한국어](../ko/testnet.md)

The public testnet is where MOSAIC is tried on the real internet. Its directory authorities are run by the project
maintainer; its gateways, mixes and exits are run by volunteers. **It is not an anonymity service yet.** Read
[What the testnet does not protect](#what-the-testnet-does-not-protect) before you use it.

Status: **open** from 0.4.10. Both authorities are running; releases up to 0.4.9 don't
know them, so with those `mosaic client` without `--authority` stops with a message saying so.

## Using it

From the release that ships the testnet authorities on, no flags are needed:

```bash
mosaic client                       # joins the public testnet (same as --network testnet)
mosaic init client --dir ~/.config/mosaic && mosaic client --config ~/.config/mosaic/client.toml
```

The client, its start banner and the browser all say **public testnet**. To join another network, give its
authorities with `--authority host:port:key` (repeat); the built-in list is then ignored entirely, never mixed in.
`--network none` turns the built-in list off.

### Testnet authorities

The same specs are built into the binary (`crates/mosaic-cli/src/network.rs`) and listed in the release notes.
Check that all three places agree.

| | Spec (`host:port:pubkey`) |
|---|---|
| 1 | `161.33.152.28:7000:072b2c24d2266d3ea6a3918eb62229b45622526dc69af594611c0fce84487721` |
| 2 | `151.145.68.95:7000:24c7f70a270200309e948eba5dae98cfa8973d321a3ceb6b97988b13954f8c8b` |

Threshold: 1 of 2. Either authority's signed list is enough: each client and node asks one of them (the one that
answered last time) and switches to the other only if it fails, so the network keeps working while one is down and
the two share the load. Nodes register with both. Each release's list is valid for 90 days; after that the client warns you to upgrade (it keeps
working). Testnet authority keys will never be reused for a later production network.

### "Gateway full"

Volunteer gateways limit how many clients they serve (`--max-clients`), because each always-on client costs a
gateway about 55 GB a day. When a gateway is full it tells your client so, and the client shows **Gateway full**
and keeps retrying with growing pauses. More volunteer gateways mean room for more users.

## What the testnet does not protect

1. **One person runs both authorities, and either one alone is trusted.** The operator could put fake nodes into the
   node list. With a 1-of-2 threshold, so could anyone who breaks into **one** authority server or steals one
   authority key. This trades protection for simplicity: two servers, either can be down.
2. **Node operators are volunteers who don't know each other.** Path independence assumes each operator declares
   one `family` honestly and doesn't collude with others. The Sybil limits ([protocol §9a](protocol.md#9a-sybil-resistance))
   raise the cost of one person posing as many; they don't stop it.
3. **The crowd is small.** With few users, cover traffic and mixing still leave correlation easy
   ([limit 14](threat-model.md#known-limits-stated-honestly)).
4. **No independent audit** ([limit 1](threat-model.md#known-limits-stated-honestly)).
5. **Exits see destinations.** Exit operators are volunteers too. HTTPS-only is the default.
6. **Signatures are classical** (Ed25519).
7. **It can break or be reset.** Volunteer nodes can leave without notice; authority keys and the node list can be
   replaced after notice. A botnet can take a small network down.

What the project promises: authorities keep aggregate Prometheus metrics only, no per-request logs. Don't use the
testnet where being identified would put you in danger.

## Running a node

The testnet needs volunteers. A node is a small Linux server; the network's strength comes from many operators who
are independent of each other.

**You need:** a Linux server (x86_64 or aarch64) with a fixed public IPv4 address, 1 vCPU and 1 GB RAM, an accurate
clock (NTP), TCP port 7100 open, and a hosting plan with several TB of monthly transfer. A home connection with a
fixed IP is fine for a mix.

| Role | What it costs you | Notes |
|---|---|---|
| Mix | Bandwidth scales with users; shared by all mixes | The most needed role. Lowest risk |
| Gateway | About 55 GB a day per connected client | Set `--max-clients` to what your plan allows (e.g. 20 TB/month ≈ 10 clients) |
| Exit | Bandwidth, plus abuse complaints | Only at a host that accepts exit traffic. You take legal responsibility for your exit; set up reverse DNS and a page explaining what the host is |

**The quick way: one script.** On a fresh Ubuntu or Debian server (an Oracle Cloud Always Free VM works, ARM or
AMD), [`deploy/node-setup.sh`](../../deploy/node-setup.sh) installs Docker, opens the port in iptables, checks the
clock, builds a local image from the checksum-verified release binary, creates the key and config with your
`family`, and starts the node:

```bash
curl -fsSLO https://raw.githubusercontent.com/ljw097/MOSAIC/main/deploy/node-setup.sh
sudo bash node-setup.sh <family>                     # a mix; the public IP is detected
sudo MAX_CLIENTS=5 bash node-setup.sh <family> gateway
sudo CHECK_ONLY=1 bash node-setup.sh <family>        # ~10 minutes later: is it in the node list?
```

You still open TCP 7100 in your provider's firewall (Oracle: VCN → Security List) and reserve a static public IP.
Oracle's free tier includes 10 TB of outbound transfer a month: plenty for a mix, about 5 clients for a gateway.
Most free tiers don't allow exits.

**Steps (by hand)**

1. Open a [node operator issue](https://github.com/ljw097/MOSAIC/issues/new?template=node-operator.yml) with the role,
   region, hosting provider and the `family` you'll use. Registration is open either way; the issue helps balance
   roles and lets us reach you about upgrades.
2. Install the release binary ([operator guide §3](operator-guide.md#3-install)) and create the config. Without
   `--authority`, it joins the testnet:

   ```bash
   sudo -u mosaic mosaic init node --role mix --dir /var/lib/mosaic --public-host <your-ip>
   ```

3. In `/var/lib/mosaic/node.toml`, set `family` to **one value for every node you run** (for example your GitHub
   name). A gateway also sets `max-clients`.
4. Start it under systemd ([operator guide §6](operator-guide.md#6-run-under-systemd)). New nodes get little traffic
   for their first two weeks; that is intended.
5. Keep it updated. Protocol changes are announced in the changelog and the issue tracker first.

Operators who want it are listed in the README.

## Supporting the testnet

The testnet runs on no budget. What helps most, in order: running a node, hosting credits, then money.
Sponsors and operators get no say over the design (no logging, no backdoors, no preferred nodes) and no priority
access: priority would make supporters a crowd of their own. Paying by card leaves your name with the payment
provider; sponsor only if that is fine for you.
