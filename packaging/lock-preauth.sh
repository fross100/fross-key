#!/bin/sh
# FrossKey lock-screen helper.
#
#   1. Omarchy's lock emits "omarchy lock <ts> session-locked=true" into the user
#      journal (it never sets logind's LockedHint) — that creates the pre-approval.
#   2. When the daemon records an approval for the lock service, we wake the
#      monitor and submit a keystroke, because the locker only authenticates when
#      a password is submitted — and an approved pre-approval makes any string
#      succeed. The keystroke is only sent while the session is locked.
set -u

STATE="${XDG_RUNTIME_DIR:-/tmp}/frosskey-locked"
SERVICE="omarchy-lock-password"

wake() {
    command -v hyprctl >/dev/null 2>&1 && hyprctl dispatch dpms on >/dev/null 2>&1
    return 0
}

# Submit anything: PAM consumes the approved pre-approval and ignores the value.
submit() {
    [ -f "$STATE" ] || return 0
    command -v wtype >/dev/null 2>&1 || return 0

    display=$(basename "$(ls "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"/wayland-? 2>/dev/null | head -1)")
    [ -n "$display" ] || return 0

    WAYLAND_DISPLAY="$display" wtype "a" >/dev/null 2>&1
    WAYLAND_DISPLAY="$display" wtype -k Return >/dev/null 2>&1
    return 0
}

preauth() {
    /usr/local/bin/fross-key preauth --service "$SERVICE" --ttl 300 >/dev/null 2>&1
    wake
}

# Lock state + pre-approval creation.
(
    journalctl --user -f --since now -o cat 2>/dev/null |
        while IFS= read -r line; do
            case "$line" in
                *"omarchy lock"*"session-locked=true"*)
                    : >"$STATE"
                    preauth
                    ;;
                *"omarchy lock"*"session-locked=false"*)
                    rm -f "$STATE"
                    ;;
            esac
        done
) &

# Approval -> wake + submit.
exec tail -F /var/log/fross-key/audit.log 2>/dev/null |
    while IFS= read -r line; do
        case "$line" in
            *'"event":"approved"'*"\"service\":\"$SERVICE\""*)
                wake
                submit
                ;;
        esac
    done
