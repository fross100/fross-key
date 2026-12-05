#!/bin/sh
# Create a lock-screen pre-authorisation whenever the session locks, so the phone
# can approve before the user reaches the keyboard.
set -u

user_name=${USER:-$(id -un)}
session_id=${XDG_SESSION_ID:-}
if [ -z "$session_id" ]; then
    session_id=$(loginctl list-sessions --no-legend 2>/dev/null |
        awk -v u="$user_name" '$3 == u { print $1; exit }')
fi

last=""
while :; do
    if [ -n "$session_id" ]; then
        state=$(loginctl show-session "$session_id" -p LockedHint --value 2>/dev/null)
    else
        state=$(loginctl show-session self -p LockedHint --value 2>/dev/null)
    fi

    if [ "$state" = "yes" ] && [ "$last" != "yes" ]; then
        /usr/local/bin/fross-key preauth --service omarchy-lock-password --ttl 300 \
            >/dev/null 2>&1 || true
    fi

    last=$state
    sleep 2
done
