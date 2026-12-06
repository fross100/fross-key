# FrossKey

Phone biometrics as an authentication factor for Linux privilege elevation and
screen unlock. Face ID / Touch ID gates a hardware-bound P-256 key in the Secure
Enclave; the PC verifies a signature over a single-use challenge.

Running on Arch/Omarchy: `sudo` and the lock screen require the phone (or the
password), transport is Tailscale HTTPS, and the app is signed with a **free Apple
ID** — no Mac, no VM (see `docs/M0-FINDINGS.md`).

```
sudo / locker
     │  PAM
     ▼
pam_fross_key.so ──unix socket──▶ fross-keyd ──HTTPS over tailnet──▶ iPhone
                                    │                                  │
                          single-use token, 60 s TTL        Face ID → Secure Enclave
                          atomic transitions                 P-256 signature
                                    │                                  │
                                    └──── verify signature ◀───────────┘
```

## Status

Everything below runs on real hardware and is verified end to end.

| Component | State |
|---|---|
| `fross-keyd` daemon | token store, atomic single-use transitions, HTTP + unix socket, browser approval page, `/next`, audit trail |
| `pam_fross_key.so` | `sufficient` in `/etc/pam.d/sudo` and `omarchy-lock-password`; `qr` and `preauth_only` modes |
| iOS app | Secure Enclave P-256, `.biometryCurrentSet`, polling, short-link and `frosskey://` handling |
| Lock screen | pre-approval created at lock; approval wakes the display and unlocks |
| Panic switch | `fross-key disable` (no sudo needed) |

Tests: **27** (unit + HTTP integration). `cargo clippy -- -D warnings` is clean.

## Daily use

| Way | How |
|---|---|
| **Listening** | FrossKey open → *Listen for requests* → run `sudo`, approve on the phone |
| **QR** | printed in the `sudo` prompt (`qr` PAM arg), or `fross-key qr --cmd "…"` |
| **Shortcut / Back Tap** | one action: `Open URLs` → `https://<daemon>/next` |
| **Short link** | `https://<daemon>/r/<code>` printed by every prompt |
| **Lock screen** | approve sent at lock time; screen wakes and unlocks — `docs/LOCKSCREEN.md` |

One approval covers 10 minutes of `sudo` (`omarchy-sudo-timeout`).

## Turning it off

```sh
fross-key status     # daemon: ok, devices: 1, panic: active
fross-key disable    # sudo and the lock fall back to the password
fross-key enable
```

Disabling only downgrades to a password prompt — it never grants access — so it needs
no sudo. Both actions are audited. Revoking a device entirely is root-only:
`rm /etc/fross-key/devices.d/<id>.pub`.

## CLI

```
fross-key status | pending | log [n] | doctor
fross-key ask --cmd "<text>"        create a request (PAM stand-in)
fross-key qr [--cmd "<text>"]       draw the pending request as a QR
fross-key approve|deny <token|url>  dev approver (needs a dev key)
fross-key preauth [--service S]     create a standing approval (lock screen)
fross-key disable | enable
fross-key dev-key | enroll <hex> [--id]   development / manual enrolment
```

## Layout

```
crates/fross-key-proto    signed message format (canonical, versioned)
crates/fross-key-keys     P-256 keys, SEC1 + raw X||Y parsing
crates/fross-key-daemon   token store, HTTP, unix socket, audit
crates/fross-key-cli      the commands above
crates/pam-fross-key      the PAM module
ios/FrossKey              SwiftUI app
packaging/                systemd units, PAM test service, signing + install scripts
docs/                     protocol, threat model, recovery, lock screen, signing, M0 findings
```

## Build

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
```

## Maintenance

The app is signed with a free Apple ID, so it **expires every 7 days**: start
`usbmuxd`, then Sideloadly → `Apple ID Sideload` → Start (`docs/M0-FINDINGS.md`).
Until it is re-signed the password fallback carries you.

## Known limits

- No push notification: iOS cannot wake a closed app from the LAN. Approve needs the
  app open (polling), a shortcut, a QR scan, or the lock pre-approval. APNs would fix
  this and needs the paid Program; BLE proximity is the free alternative.
- The lock screen unlocks via a synthetic keystroke (`wtype`) because Omarchy's locker
  only authenticates on submit — see `docs/LOCKSCREEN.md`.
- Revoked/expired app → password. There is no state in which FrossKey locks you out.
