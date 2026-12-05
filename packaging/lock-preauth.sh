#!/bin/sh
# FrossKey lock-screen helper.
#
#   1. Omarchy's lock emits "omarchy lock <ts> session-locked=true" into the user
#      journal (it never sets logind's LockedHint) — that creates the pre-approval.
#   2. When the daemon records an approval for the lock service, the monitor is
#      woken, because an approval is useless if the screen is asleep.
#
# Both events are local and free of polling.
set -u

wake() {
    command -v hyprctl >/dev/null 2>&1 && hyprctl dispatch dpms on >/dev/null 2>&1
    return 0
}

preauth() {
    /usr/local/bin/fross-key preauth --service omarchy-lock-password --ttl 300 \
        >/dev/null 2>&1
    wake
}

# Lock events -> create the pre-approval.
(
    journalctl --user -f --since now -o cat 2>/dev/null |
        while IFS= read -r line; do
            case "$line" in
                *"omarchy lock"*"session-locked=true"*) preauth ;;
            esac
        done
) &

# Approval events -> wake the display so the unlock can be seen.
exec tail -F /var/log/fross-key/audit.log 2>/dev/null |
    while IFS= read -r line; do
        case "$line" in
            *'"event":"approved"'*'"service":"omarchy-lock-password"'*) wake ;;
        esac
    done
