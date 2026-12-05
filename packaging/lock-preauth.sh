#!/bin/sh
# Create a lock-screen pre-authorisation whenever the session locks, so the phone
# can approve before the user reaches the keyboard.
#
# Omarchy's lock is a Quickshell ext-session-lock surface: it does NOT set logind's
# LockedHint (verified: LockedHint stays "no" while locked). It does emit its own
# event through the user journal, which is what we follow here.
#
#   omarchy lock <ts> session-locked=true    lock
#   omarchy lock <ts> session-locked=false   unlock
set -u

preauth() {
    /usr/local/bin/fross-key preauth --service omarchy-lock-password --ttl 300 \
        >/dev/null 2>&1 || true
}

journalctl --user -f --since now -o cat 2>/dev/null |
while IFS= read -r line; do
    case "$line" in
        *"omarchy lock"*"session-locked=true"*) preauth ;;
    esac
done
