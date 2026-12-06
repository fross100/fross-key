# FrossKey

Phone biometrics as an authentication factor for Linux privilege elevation and
screen unlock. Face ID / Touch ID gates a hardware-bound P-256 key in the Secure
Enclave; the PC verifies a signature over a single-use challenge.

See [PLAN.md](PLAN.md) for the full plan, decisions, and milestones, and
[docs/M0-FINDINGS.md](docs/M0-FINDINGS.md) for why iOS signing is deferred.

## Status

**M0, M1, M2 and M3 complete — verified on real hardware.**
The iOS app signs with a Secure Enclave key, the daemon verifies it, and the audit
trail records every decision. Signing works on a free Apple ID with no Mac and no VM
(see `docs/M0-FINDINGS.md`).

```
daemon   token store, atomic single-use transitions, unix socket + HTTP,
         browser approval page, JSON-lines audit trail
proto    canonical signed request line, 8 tests
keys     ECDSA P-256 sign/verify, 3 tests
cli      ask / approve / deny / dev-key / enroll / status / pending / log / doctor
          / disable / enable
pam      working module, verified return codes; installed but only referenced by
         test services (/etc/pam.d/fross-key-test, /etc/pam.d/fross-key-only)
ios      approval UI + Secure Enclave signing, installed on the iPhone and approved
         a real request end to end
```

Tests: 22 (16 unit + 6 HTTP integration).

### PAM return codes verified

| Scenario | Result |
|---|---|
| phone approves | `0` (Success) |
| phone denies | `7` (Authentication failure) |
| no answer within `timeout=2` | `9` in 2.01 s |
| `fross-key disable` | `9` in 0.010 s |
| daemon down | `9` in 0.011 s |

## Daily use

| Way | How |
|---|---|
| **Listening** | FrossKey open → *Listen for requests* → run `sudo`, approve on the phone |
| **Shortcut / Back Tap** | one action: `Open URLs` → `https://<daemon>/next` |
| **Short link** | `https://<daemon>/r/<code>` printed by every prompt |
| **QR** | `fross-key qr` renders the pending request as blocks — scan with the Camera |
| **Lock screen** | approval created at lock time, auto-unlocks on Face ID — see `docs/LOCKSCREEN.md` |

Maintenance: re-sign the app every 7 days with Sideloadly (`docs/M0-FINDINGS.md`),
and keep `usbmuxd` + `usbmuxd-tcp` running for that. Details: `docs/SHORTCUTS.md`.

## Try the M1 flow

```sh
export FROSS_KEY_SOCKET=/tmp/fk/sock
export FROSS_KEY_DEVICES=/tmp/fk/devices.d
export FROSS_KEY_DEV_KEY=/tmp/fk/dev-key.hex
export FROSS_KEY_BASE_URL=http://127.0.0.1:18722
export FROSS_KEY_BIND=127.0.0.1:18722
export FROSS_KEY_DISABLED=/tmp/fk/disabled

cargo run -p fross-key-daemon &
cargo run -p fross-key-cli -- dev-key
cargo run -p fross-key-cli -- ask --cmd "pacman -Syu" &   # prints the approval URL
cargo run -p fross-key-cli -- pending                     # shows the token
cargo run -p fross-key-cli -- approve <token>             # signs as the phone would
```

Expected: `approved by dev in NNN ms`. Replaying the same token returns `409`.

## Layout

```
crates/fross-key-proto    signed message format
crates/fross-key-keys     P-256 device keys
crates/fross-key-daemon   token store, HTTP + unix socket
crates/fross-key-cli      ask / approve / deny / dev-key
crates/pam-fross-key      PAM module (stub)
ios/FrossKey              SwiftUI app (hello-world)
docs/                     protocol, threat model, recovery, M0 findings
```

## Build

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
```

