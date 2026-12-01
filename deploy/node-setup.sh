#!/usr/bin/env bash
# Set up a MOSAIC node (mix, gateway or exit) for the public testnet in Docker on one Linux server, in one go:
# Docker, firewall, clock, a local image from the verified release binary, keys, config and the container.
# Made for small free-tier VMs (Oracle Cloud Always Free ARM or AMD, 1 GB RAM is enough).
#
#   curl -fsSLO https://raw.githubusercontent.com/ljw097/MOSAIC/main/deploy/node-setup.sh
#   sudo bash node-setup.sh <family> [mix|gateway|exit] [public-ip]
#
# <family> is one name for every node you run (for example your GitHub name). Paths never use two nodes of the
# same family, so declaring it honestly is what keeps your nodes from covering a whole path. The public IP is
# detected if you leave it out. A mix is the most needed role and the safest one; start there.
#
# Run it again at any time: it keeps the existing node key, so the node keeps its identity and its uptime history.
#
# Options (environment variables):
#   MOSAIC_VERSION=v0.4.10    release whose Linux binary goes into the image (checked against SHA256SUMS)
#   MOSAIC_DATA=/srv/mosaic-node   data folder (node key and config)
#   MAX_CLIENTS=<n>           gateway only, required: clients served at once. Each always-on client costs about
#                             55 GB a day, so 10 TB a month (Oracle Always Free) is about 5 clients
#   EXIT_OK=1                 exit only, required: you confirm your host allows exit traffic and that you take
#                             the abuse complaints. Most free tiers do NOT allow it; read their terms first
#   AUTHORITY=host:port:key   join another network instead of the public testnet (repeat with spaces)
#   NO_FIREWALL=1             don't touch iptables
#   CHECK_ONLY=1              only ask the authorities whether this node is in the node list yet
#                             (sudo CHECK_ONLY=1 bash node-setup.sh <family>)
#
# What it does NOT do: open the port in your cloud provider's firewall (Oracle: VCN → Security List → ingress TCP
# 7100 from 0.0.0.0/0), or reserve a static public IP (Oracle: Reserved public IP). Do both in the console.
set -euo pipefail

FAMILY="${1:-}"
ROLE="${2:-mix}"
HOST="${3:-}"
VERSION="${MOSAIC_VERSION:-v0.4.10}"
DATA="${MOSAIC_DATA:-/srv/mosaic-node}"
PORT=7100
NAME=mosaic-node
IMAGE="mosaic-local:${VERSION#v}"
UIDGID=65532:65532 # the non-root user of the distroless image

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run it with sudo"

# Ask every authority named in node.toml (or built into the binary) whether the node id is in its node list.
check_listed() {
  local id specs spec h p doc found=0
  id="$(cat "$DATA/node.id" 2>/dev/null || true)"
  [ -n "$id" ] || { echo "no node id in $DATA/node.id"; return 1; }
  specs="$(grep -Eo '[0-9A-Za-z.-]+:[0-9]+:[0-9a-f]{64}' "$DATA/node.toml" | sort -u)"
  for spec in $specs; do
    h="${spec%%:*}"; p="${spec#*:}"; p="${p%%:*}"
    doc="$(timeout 15 bash -c 'exec 3<>/dev/tcp/$0/$1 && printf "{\"op\":\"consensus\"}\n" >&3 && head -n1 <&3' "$h" "$p" 2>/dev/null || true)"
    if [ -z "$doc" ]; then
      echo "authority $h:$p: no answer"
    elif printf '%s' "$doc" | grep -q "$id"; then
      echo "authority $h:$p: listed"; found=1
    else
      echo "authority $h:$p: not listed yet"
    fi
  done
  [ "$found" = 1 ]
}
if [ "${CHECK_ONLY:-}" = 1 ]; then
  DATA="${MOSAIC_DATA:-/srv/mosaic-node}"
  if check_listed; then echo "The node is in the node list."; else
    echo "Not listed yet. The list is rebuilt every few minutes; if this lasts over 15 minutes, check that TCP $PORT"
    echo "is reachable from outside and look at: sudo docker logs $NAME"
    exit 1
  fi
  exit 0
fi
[ -n "$FAMILY" ] || die "usage: sudo bash $0 <family> [mix|gateway|exit] [public-ip]"
printf '%s' "$FAMILY" | grep -Eq '^[A-Za-z0-9._-]{1,64}$' || die "family: letters, digits, . _ - only (at most 64)"
case "$ROLE" in
  mix) ;;
  gateway)
    printf '%s' "${MAX_CLIENTS:-}" | grep -Eq '^[1-9][0-9]*$' ||
      die "a gateway needs MAX_CLIENTS=<n> (about 55 GB a day per client; 10 TB a month ≈ 5)" ;;
  exit)
    [ "${EXIT_OK:-}" = 1 ] ||
      die "an exit needs EXIT_OK=1: your host must allow exit traffic and you take the abuse complaints" ;;
  *) die "role must be mix, gateway or exit" ;;
esac

# ---------------------------------------------------------------------------------------------- docker
if ! command -v docker >/dev/null; then
  command -v apt-get >/dev/null || die "Docker is not installed; install it and run this again"
  say "Installing Docker"
  DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io >/dev/null
  systemctl enable --now docker >/dev/null 2>&1 || true
fi
docker info >/dev/null 2>&1 || die "the Docker daemon is not running (sudo systemctl enable --now docker)"

# ---------------------------------------------------------------------------------------------- public IP
if [ -z "$HOST" ]; then
  HOST="$(curl -4 -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]' || true)"
  [ -n "$HOST" ] || die "could not detect the public IP; give it as the third argument"
  echo "detected public IP $HOST (it must stay the same: reserve it in your provider's console)"
fi

# ---------------------------------------------------------------------------------------------- firewall
if [ "${NO_FIREWALL:-}" != 1 ] && command -v iptables >/dev/null; then
  say "Allowing TCP $PORT in this server's iptables"
  if iptables -C INPUT -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null; then
    echo "already allowed"
  else
    # Oracle's Ubuntu images end INPUT with a REJECT rule; insert before it (at the top is fine too).
    iptables -I INPUT 1 -p tcp --dport "$PORT" -j ACCEPT
  fi
  # Make it permanent, but never save Docker's own rules: Docker recreates them at start, and saved copies point at
  # old container addresses (earlier versions of this script saved them, and outside connections then hung).
  if [ ! -x "$(command -v netfilter-persistent)" ] && command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q iptables-persistent >/dev/null
  fi
  if command -v netfilter-persistent >/dev/null; then
    install -d /etc/iptables
    iptables-save | grep -vE 'DOCKER|docker0|br-[0-9a-f]{12}' >/etc/iptables/rules.v4
    echo "saved to /etc/iptables/rules.v4 (without Docker's rules)"
  else
    echo "warning: could not make the rule permanent; it is lost on reboot"
  fi
fi

# ---------------------------------------------------------------------------------------------- clock
say "Checking the clock (nodes whose clocks are far off drop packets)"
if command -v timedatectl >/dev/null && timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q yes; then
  echo "NTP synchronized"
elif command -v apt-get >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q chrony >/dev/null 2>&1; then
  systemctl enable --now chrony >/dev/null 2>&1 || true
  echo "installed chrony"
else
  echo "warning: make sure this server's clock is synchronized (NTP)"
fi

# ---------------------------------------------------------------------------------------------- image
case "$(uname -m)" in
  x86_64 | amd64) ARCH=x86_64 ;;
  aarch64 | arm64) ARCH=aarch64 ;;
  *) die "unsupported CPU $(uname -m)" ;;
esac
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  say "Building $IMAGE from the $VERSION release binary ($ARCH)"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  tarball="mosaic-$VERSION-$ARCH-unknown-linux-gnu.tar.gz"
  base="https://github.com/ljw097/MOSAIC/releases/download/$VERSION"
  curl -fsSL -o "$work/$tarball" "$base/$tarball"
  curl -fsSL -o "$work/SHA256SUMS" "$base/SHA256SUMS"
  (cd "$work" && sha256sum -c SHA256SUMS --ignore-missing) || die "checksum mismatch for $tarball"
  tar xzf "$work/$tarball" -C "$work"
  bin="$(find "$work" -type f -name mosaic -perm -u+x | head -n1)"
  [ -n "$bin" ] || die "no mosaic binary in $tarball"
  cp "$bin" "$work/mosaic"
  cat >"$work/Dockerfile" <<'EOF'
FROM gcr.io/distroless/cc-debian12:nonroot
COPY mosaic /usr/local/bin/mosaic
WORKDIR /var/lib/mosaic
ENTRYPOINT ["/usr/local/bin/mosaic"]
EOF
  docker build -q -t "$IMAGE" "$work" >/dev/null
  echo "built $IMAGE"
fi

# ---------------------------------------------------------------------------------------------- key + config
say "Data folder $DATA"
install -d -m 0700 "$DATA"
chown "$UIDGID" "$DATA"
cfg="$DATA/node.toml"
auth_args=()
for a in ${AUTHORITY:-}; do auth_args+=(--authority "$a"); done
if [ -f "$DATA/node.key" ]; then
  echo "keeping the existing node key"
  # Keep the identity; rewrite only the config, so a changed role, IP or family takes effect.
  mv "$DATA/node.key" "$DATA/node.key.keep"
fi
rm -f "$cfg"
out="$(docker run --rm -v "$DATA:/var/lib/mosaic" "$IMAGE" \
  init node --role "$ROLE" --dir /var/lib/mosaic --public-host "$HOST" "${auth_args[@]}" 2>&1)" ||
  { [ -f "$DATA/node.key.keep" ] && mv "$DATA/node.key.keep" "$DATA/node.key"; die "mosaic init failed: $out"; }
if [ -f "$DATA/node.key.keep" ]; then
  mv "$DATA/node.key.keep" "$DATA/node.key"
else
  printf '%s\n' "$out" | sed -n 's/.*node id: \([0-9a-f]*\).*/\1/p' | head -n1 >"$DATA/node.id"
fi
printf 'family = "%s"\n' "$FAMILY" >>"$cfg"
[ "$ROLE" = gateway ] && printf 'max-clients = %s\n' "$MAX_CLIENTS" >>"$cfg"
chown "$UIDGID" "$cfg" "$DATA/node.key"
chmod 0600 "$cfg" "$DATA/node.key"
NODE_ID="$(cat "$DATA/node.id" 2>/dev/null || true)"
echo "role $ROLE, family $FAMILY, public host $HOST${NODE_ID:+, node id $NODE_ID}"

# ---------------------------------------------------------------------------------------------- run
say "Starting the container $NAME"
docker rm -f "$NAME" >/dev/null 2>&1 || true
# Host networking, not -p: a published port can reach the process through Docker's proxy with the bridge address
# (172.17.0.1) as the source, and then every peer shares one per-source connection, registration and rate limit.
docker run -d --name "$NAME" --restart unless-stopped \
  --network host -v "$DATA:/var/lib/mosaic" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  "$IMAGE" node --config /var/lib/mosaic/node.toml >/dev/null

up=""
for _ in $(seq 1 20); do
  if docker logs "$NAME" 2>&1 | grep -q "listening on"; then up=1; break; fi
  [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ] || break
  sleep 1
done
if [ -z "$up" ]; then
  docker logs --tail 30 "$NAME" >&2 || true
  die "the node did not start; see the log above"
fi

cat <<EOF

==> Done: a $ROLE node is running
Node id:  ${NODE_ID:-see $DATA/node.id}
Family:   $FAMILY

1. Check from another computer:  nc -vz $HOST $PORT
   If that fails, open TCP $PORT in your cloud provider's firewall (Oracle: VCN → Security List → ingress rule).
   The authorities only admit a node they can connect back to.
2. Tell the project (optional, helps balance roles):
   https://github.com/ljw097/MOSAIC/issues/new?template=node-operator.yml
3. In about 10 minutes, check that the authorities listed it:  sudo CHECK_ONLY=1 bash $0 $FAMILY
4. New nodes get little traffic for their first two weeks; that is intended.

Logs:     sudo docker logs -f $NAME
Update:   sudo MOSAIC_VERSION=<new> bash $0 $FAMILY $ROLE $HOST
Stop:     sudo docker rm -f $NAME
EOF
