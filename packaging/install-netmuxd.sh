#!/bin/sh
# Install and start netmuxd for FrossKey sideloading. Run as root:
#   sudo sh /mnt/podaci/Projects/FrossKey/packaging/install-netmuxd.sh
set -eu

SRC=/mnt/podaci/Projects/FrossKey/packaging/systemd/netmuxd.service
DST=/etc/systemd/system/netmuxd.service

[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }

if ! command -v netmuxd >/dev/null 2>&1; then
    echo "netmuxd not found; install netmuxd-bin first" >&2
    exit 1
fi

echo "== installing unit"
install -Dm644 "$SRC" "$DST"

echo "== reloading systemd"
systemctl daemon-reload

echo "== disabling usbmuxd (netmuxd replaces it)"
systemctl disable --now usbmuxd 2>/dev/null || true

echo "== enabling netmuxd"
systemctl enable --now netmuxd

sleep 1
echo
echo "== status"
systemctl status netmuxd --no-pager -l | head -15 || true

echo
echo "== socket"
ls -l /var/run/usbmuxd 2>&1 || echo "MISSING /var/run/usbmuxd"

echo
echo "== listener"
ss -ltnp 2>/dev/null | grep 27015 || echo "no listener on 27015"

echo
echo "== devices visible"
command -v idevice_id >/dev/null 2>&1 \
    && idevice_id -l || echo "idevice_id not installed"
