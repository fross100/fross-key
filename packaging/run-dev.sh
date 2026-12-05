#!/bin/sh
# Start fross-keyd as root and expose it on the tailnet for a manual test.
# Stop with: sudo pkill -x fross-key-daemo ; tailscale serve reset
set -eu

DAEMON=${DAEMON:-/mnt/podaci/Projects/FrossKey/target/release/fross-key-daemon}

TS_NAME=$(tailscale status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
BASE="https://${TS_NAME}"

echo "base url: $BASE"

sudo env FROSS_KEY_BASE_URL="$BASE" "$DAEMON" >/tmp/fross-keyd.log 2>&1 &
sleep 1

tailscale serve --bg 8722
echo
echo "health:  $BASE/healthz"
echo "status:  sudo fross-key status"
echo
echo "approve a request with:  sudo fross-key approve <token>"
