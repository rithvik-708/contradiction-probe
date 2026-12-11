#!/usr/bin/env bash
# Build, copy, restart, health-check.
#   HOST=root@203.0.113.10 DOMAIN=probe.example.com ./deploy/deploy.sh
# First-time setup on the VPS (once):
#   useradd --system --no-create-home probe && mkdir -p /opt/probe
#   install the unit: scp deploy/probe.service $HOST:/etc/systemd/system/ && systemctl enable probe
set -euo pipefail
: "${HOST:?set HOST=user@vps}"
: "${DOMAIN:?set DOMAIN=probe.example.com}"
TARGET="${TARGET:-x86_64-unknown-linux-gnu}"

cd "$(dirname "$0")/.."
cargo build --release --target "$TARGET"
BIN="target/$TARGET/release/probe"

scp "$BIN" "$HOST:/opt/probe/probe.new"
ssh "$HOST" 'set -e
  mv /opt/probe/probe.new /opt/probe/probe
  chmod 755 /opt/probe/probe
  systemctl daemon-reload
  systemctl restart probe'

for i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS "https://$DOMAIN/healthz"; then echo; echo "deployed OK"; exit 0; fi
  sleep 3
done
echo "health check failed; check: ssh $HOST journalctl -u probe -n 50" >&2
exit 1
