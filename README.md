# FrossKey

Phone biometrics as an authentication factor for Linux privilege elevation and
screen unlock. Face ID / Touch ID gates a hardware-bound P-256 key in the Secure
Enclave; the PC verifies a signature over a single-use challenge.

See [PLAN.md](PLAN.md) for the full plan, decisions, and milestones.

## Status

Pre-M1 scaffold. Nothing here is installable or safe to wire into PAM yet.

## Layout

```
crates/fross-key-proto    signed message format (implemented, tested)
crates/fross-key-daemon   daemon skeleton
crates/fross-key-cli      CLI skeleton
crates/pam-fross-key      PAM module skeleton (never install yet)
ios/FrossKey              SwiftUI app (hello-world)
docs/                     protocol, threat model, recovery
```

## Build

```sh
cargo test --workspace
cargo build --workspace
```
