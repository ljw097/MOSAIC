#!/usr/bin/env bash
# Set up a MOSAIC directory authority in Docker on one Linux server, in one go:
# firewall, clock, data folder, keys, ASN table, encrypted backup, container, and the spec line to publish.
#
#   curl -fsSLO https://raw.githubusercontent.com/ljw097/MOSAIC/main/deploy/authority-setup.sh
#   sudo bash authority-setup.sh <public-ip-or-dns-name>
#
# Run it again at any time: it keeps existing keys and never creates a second identity.
#
# Options (environment variables):
#   MOSAIC_VERSION=v0.4.10     release whose Linux binary goes into the image (checked against SHA256SUMS)
#   MOSAIC_DATA=/srv/mosaic   data folder (keys, config, node history)
#   ASN_FILE=/path/file.tsv   use this ip2asn table instead of downloading one. Every authority of a network must
#                             use the SAME table: download it once on the first server, copy it to the others.
#   ASN_SHA256=<hex>          refuse an ASN table whose SHA-256 differs (the value the first server printed)
#   NO_FIREWALL=1             don't touch iptables
#   BACKUP_ONLY=1             only write a new encrypted backup (do this again from time to time: node history grows)
#
# What it does NOT do: open the port in your cloud provider's firewall (Oracle: VCN → Security List → ingress TCP
# 7000), or reserve a static public IP. Do both in the provider's console.
set -euo pipefail

HOST="${1:-}"
VERSION="${MOSAIC_VERSION:-v0.4.10}"
DATA="${MOSAIC_DATA:-/srv/mosaic}"
PORT=7000
NAME=mosaic-authority
IMAGE="mosaic-local:${VERSION#v}"
UIDGID=65532:65532 # the non-root user of the distroless image
ASN_URL=https://iptoasn.com/data/ip2asn-combined.tsv.gz

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run it with sudo"
command -v docker >/dev/null || die "Docker is not installed (Ubuntu: sudo apt-get install -y docker.io)"
docker info >/dev/null 2>&1 || die "the Docker daemon is not running (sudo systemctl enable --now docker)"

backup() {
  local out
  out="/root/mosaic-authority-backup-$(date +%Y%m%d-%H%M%S).enc"
  say "Encrypted backup of the authority key, config and node history"
  echo "Choose a passphrase. Without it the backup can't be opened; with it, anyone can sign as this authority."
  (cd "$DATA" && tar czf - authority.key authority.toml $(ls authority.state.json 2>/dev/null)) |
    openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -out "$out"
  chmod 600 "$out"
  echo "Wrote $out"
  echo "Copy it OFF this server now, for example from your computer:  scp <server>:$out ."
  echo "Restore: openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in <file> | tar xzf - -C $DATA"
}

if [ "${BACKUP_ONLY:-}" = 1 ]; then
  [ -f "$DATA/authority.key" ] || die "no authority key in $DATA"
  backup
  exit 0
fi

[ -n "$HOST" ] || die "usage: sudo bash $0 <public-ip-or-dns-name>"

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
say "Checking the clock (descriptors more than 600 s off are refused)"
if command -v timedatectl >/dev/null && timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q yes; then
  echo "NTP synchronized"
elif command -v apt-get >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q chrony >/dev/null && systemctl enable --now chrony >/dev/null 2>&1 || true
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

# ---------------------------------------------------------------------------------------------- data + keys
say "Data folder $DATA"
install -d -m 0700 "$DATA"
chown "$UIDGID" "$DATA"
if [ -f "$DATA/authority.key" ]; then
  echo "keeping the existing authority key"
else
  docker run --rm -v "$DATA:/var/lib/mosaic" "$IMAGE" \
    init authority --dir /var/lib/mosaic --public-host "$HOST"
fi

# ---------------------------------------------------------------------------------------------- ASN table
say "ASN table (one network operator = one independence group)"
tsv="$DATA/ip2asn-combined.tsv"
if [ -n "${ASN_FILE:-}" ]; then
  [ -f "$ASN_FILE" ] || die "ASN_FILE $ASN_FILE not found"
  install -m 0644 "$ASN_FILE" "$tsv.new"
elif [ -f "$tsv" ]; then
  cp "$tsv" "$tsv.new"
  echo "keeping the existing table"
else
  curl -fsSL "$ASN_URL" | gunzip -c >"$tsv.new"
  echo "downloaded $ASN_URL"
fi
sum="$(sha256sum "$tsv.new" | cut -d' ' -f1)"
if [ -n "${ASN_SHA256:-}" ] && [ "$sum" != "$ASN_SHA256" ]; then
  rm -f "$tsv.new"
  die "ASN table SHA-256 is $sum, expected $ASN_SHA256: copy the first server's file with ASN_FILE"
fi
mv "$tsv.new" "$tsv"
chown "$UIDGID" "$tsv"
chmod 0644 "$tsv"
cfg="$DATA/authority.toml"
grep -q '^asn-db' "$cfg" || printf 'asn-db = "/var/lib/mosaic/ip2asn-combined.tsv"\n' >>"$cfg"
grep -q '^max-per-asn' "$cfg" || printf 'max-per-asn = 20\n' >>"$cfg"
chown "$UIDGID" "$cfg"
chmod 0600 "$cfg"
echo "ASN table SHA-256: $sum"

# ---------------------------------------------------------------------------------------------- run
say "Starting the container $NAME"
docker rm -f "$NAME" >/dev/null 2>&1 || true
# Host networking, not -p: a published port can reach the process through Docker's proxy with the bridge address
# (172.17.0.1) as the source, and then every peer shares one per-source connection, registration and rate limit.
docker run -d --name "$NAME" --restart unless-stopped \
  --network host -v "$DATA:/var/lib/mosaic" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  "$IMAGE" authority --config /var/lib/mosaic/authority.toml >/dev/null

spec=""
for _ in $(seq 1 20); do
  spec="$(docker logs "$NAME" 2>&1 | sed -n 's/.*authority spec: //p' | tail -n1)"
  [ -n "$spec" ] && break
  sleep 1
done
if [ -z "$spec" ]; then
  docker logs --tail 30 "$NAME" >&2 || true
  die "the authority did not start; see the log above"
fi

# ---------------------------------------------------------------------------------------------- backup
backup

cat <<EOF

==> Done
Authority spec (public, give this to the project):
    $spec
ASN table SHA-256 (the other authorities must use the same file):
    $sum

Check from another computer:  nc -vz ${spec%%:*} $PORT
If that fails, open TCP $PORT in your cloud provider's firewall (Oracle: VCN → Security List → ingress rule).
Logs:     sudo docker logs -f $NAME
Backup again later (node history grows):  sudo BACKUP_ONLY=1 bash $0
EOF
