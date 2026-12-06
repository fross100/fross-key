# Lock screen

Approving on the phone unlocks the desktop. No password, no keypress.

## Why it isn't just another PAM line

Two properties of Omarchy's locker (`/usr/share/omarchy/shell/plugins/lock/Service.qml`)
ruled out the obvious design:

1. **It never displays PAM message text.** `onPamMessage` only repaints the password
   field, so a `FrossKey: approve at …` prompt is invisible.
2. **PAM is serial.** A blocking module delays `pam_unix` behind it, so password
   users would wait for our timeout every unlock.

And **it never sets logind's `LockedHint`** (verified: the hint stays `no` while
locked), so logind cannot be used as the lock signal.

## The design: pre-authorisation

```
lock  ──journal event──▶  fross-key preauth  ──▶  pending request ("unlock", 300 s)
                                                          │
                                          approve on phone│
                                                          ▼
                                            approved (audit event)
                                                          │
                              ┌───────────────────────────┴───────────────┐
                              ▼                                           ▼
                    wake the monitor                        submit "a⏎" via wtype
                                                                          │
                                              locker runs PAM ────────────┘
                                              module consumes the approval → PAM_SUCCESS
                                              Quickshell releases the ext-session-lock
```

Components:

| Piece | File |
|---|---|
| PAM line | `auth sufficient pam_fross_key.so preauth_only` in `/etc/pam.d/omarchy-lock-password` |
| Watcher | `packaging/lock-preauth.sh` → `fross-key-lock-preauth.service` (user unit) |
| Daemon | `POST /preauth`, `check_preauth` over the unix socket, `preauth_created`/`preauth_consumed` audit |

`preauth_only` means the module **never creates a request and never blocks**: with no
approval waiting it returns `PAM_AUTHINFO_UNAVAIL` immediately, so the password path
is as fast as before.

## Permissions that are easy to get wrong

The locker runs as the desktop user; sudo runs as root. Everything the module touches
must be reachable by both:

```
/run/fross-key            0750 root:fross    (RuntimeDirectory + Group=fross)
/run/fross-key/sock       0660 root:fross
/etc/fross-key/devices.d  0750 root:fross    (chgrp fross!)
```

If `devices.d` is unreadable the module used to conclude "no devices enrolled" and
disable itself silently. It now treats unreadable as "ask the daemon".

## Why a keystroke is injected

The locker only calls `pam_authenticate` from `submitPassword()`, which returns early
on an empty field. Nothing external can make it authenticate. So on approval the
watcher sends `a` + `Enter` with `wtype`, guarded by two conditions:

- the session is locked (state file written from the locker's own event)
- the approval's service is `omarchy-lock-password`

The typed value is irrelevant: the module consumes the approval and returns success
before any password comparison.

## Known limits

- A pre-approval lives 300 s and is single-use.
- If an approval arrives but the keystroke is blocked (compositors may refuse
  virtual-keyboard input while an ext-session-lock is up), the manual fallback is
  typing anything + Enter.
- Omarchy updates may change the plugin's log strings (`session-locked=true`). If the
  lock stops creating pre-approvals, check that first:
  `journalctl --user -g "omarchy lock" -n 5`.
- A custom FrossKey lock plugin would remove the keystroke hack and could show the
  request/QR on the lock surface itself.
