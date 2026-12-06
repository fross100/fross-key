# Recovery

Nothing here is installed until M2. When it is, these are the ways back.

## Panic switch (no reboot, no editing, **no sudo**)

```sh
fross-key disable
```

Asks the daemon (running as root) to create `/etc/fross-key/disabled`.
`pam_fross_key.so` then returns `PAM_AUTHINFO_UNAVAIL` immediately, so every PAM stack
falls through to the password — for `sudo` *and* the lock screen.

Re-enable with `fross-key enable`. Both actions are written to the audit log.

Disabling never grants access; it only downgrades to a password prompt, which is why
a normal user may flip it without authenticating first.

## Remove the PAM lines by hand

Keep a root shell open in another TTY (`Ctrl-Alt-F2`) before editing.

`/etc/pam.d/sudo` — delete the first `auth` line:

```
auth  sufficient  pam_fross_key.so
```

`/etc/pam.d/omarchy-lock-password` — delete the first `auth` line, leaving the
`pam_faillock` / `pam_unix` jump numbers untouched.

Verify with `pamtester sudo <user> authenticate` and a fresh `sudo -k; sudo true`.

## If sudo is already broken

1. `Ctrl-Alt-F2`, log in as root (or boot with `init=/bin/bash`).
2. Delete the offending line, or `touch /etc/fross-key/disabled`.
3. Re-test in a **new** shell before closing the root shell.

## If the phone is gone

Passwords still work — the module never blocks the fallback path. Revoke the device
once you have a replacement:

```sh
sudo rm /etc/fross-key/devices.d/<device-id>.pub
```

## If `tailscaled` is down

The daemon falls back to the LAN endpoint (`https://<lan-ip>:8723`), whose certificate
fingerprint is pinned in the iOS app at pairing time. If the LAN IP changed and the
pin does not match, the app refuses to connect — by design. Fix the network or
re-pair.
