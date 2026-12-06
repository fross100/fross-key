# FrossKey — Implementation Plan

Phone biometrics (Face ID / Touch ID / fingerprint) as an authentication factor for
Linux privilege elevation and screen unlock.

Status: **planned** · Scope: v1 · Target machine: `fromarchy` (Arch / Omarchy)

> **Current progress (2026-12-06) — shipped**
>
> | Milestone | State |
> |---|---|
> | M0 logistics | ✅ free Apple ID via Sideloadly under Wine + TCP mux bridge (`docs/M0-FINDINGS.md`) |
> | M1 protocol + daemon | ✅ 27 tests, audit trail, `/next`, short codes |
> | M2 PAM module | ✅ wired into `sudo` + `omarchy-lock-password`, QR and preauth modes |
> | M3 iOS app | ✅ running on the iPhone, Secure Enclave signing verified |
> | M4 packaging | ✅ systemd units (daemon, mux bridge, lock helper), signing + install scripts |
>
> Extras beyond the original plan: browser approval page, short `/r/<code>` links,
> terminal QR, iOS Shortcuts entry point, lock-screen pre-authorisation with
> auto-unlock, panic switch without sudo.
>
> Open, deliberately: APNs push (needs the paid Program) and BLE proximity (the free
> alternative). Both are described in `docs/LOCKSCREEN.md` and the README.


---

## 1. Decisions (locked)

| Topic | Decision | Rationale |
|---|---|---|
| Name | **FrossKey** | Zero collisions in GitHub, npm, PyPI, crates.io, AUR, US trademark class 9/42; `frosskey.*` domains unregistered |
| Desktop language | **Rust** | No GC, ~2–6 MB RSS, sub-ms startup, memory-safe in the auth-decision path |
| Mobile platform | **iOS only** (v1) | Android face unlock is usually Class 2 and cannot gate a hardware key; deferred to v2 |
| Transport | **Tailscale (primary) + LAN fallback** | Real TLS cert via `tailscale serve`, stable MagicDNS name, tailnet ACL as perimeter |
| Authenticator | **Device-bound P-256 in Secure Enclave** | `.biometryCurrentSet`; biometrics never leave the device; no passkeys/WebAuthn |
| Apple account | **Free Apple ID + 7-day re-signing** | Validate the friction before paying $99/yr |
| Sideloading | **AltServer-Linux + netmuxd over LAN** | SideStore's local VPN would contend with Tailscale for iOS's single VPN slot |
| v1 surface | **sudo + screen lock** | Highest value, lowest blast radius; both are plain PAM |

### Explicitly not in v1

Boot/login unlock (needs Wi-Fi pre-login), polkit agent (no `/etc/pam.d/polkit-1` on this
host yet), BLE, Android, passkeys/WebAuthn, screen-share/remote use.

---

## 2. Environment notes (verified on this host)

- Rust **1.100.1**, Arch Linux.
- Tailscale **1.104.7** active, tailnet `tailf2a03a.ts.net`, node `fromarchy`.
  Enrolled: `iphone-11-pro`, `iphone-12`, `ipad-pro-11-gen-1`, `server-flocal`.
  **`CertDomains: None`** → HTTPS must be enabled in the Tailscale admin console.
- `ts.net` is on the Public Suffix List (line 16486) → `tailf2a03a.ts.net` is a
  registrable domain and would be a valid WebAuthn RP ID (not needed in v1).
- PAM services present: `sudo`, `su`, `login`, `system-auth`, `sddm`, `greetd`,
  **`omarchy-lock-password`** (how the Omarchy lock authenticates).
- `/etc/pam.d/sudo` is `auth include system-auth` — **never edit `system-auth`**
  (sshd inherits it; a mistake locks out remote access).
- BlueZ active with `hci0` (BLE possible later). Avahi active (not needed with Tailscale).
- `/dev/kvm` present (AMD `svm`), 62 GB RAM — macOS VM is technically possible but
  rejected: EULA violation on non-Apple hardware, ~1–2 days setup, no Metal for the simulator.

---

## 3. Architecture

```
 sudo / omarchy-lock
        │
        ▼
 pam_fross_key.so            (inside the PAM auth stack)
        │  Unix socket, root-only, bounded timeout
        ▼
 fross-keyd                  (root systemd service)
        │  request id + nonce, 60 s TTL
        ├── 127.0.0.1:8722  ← tailscaled terminates TLS (`tailscale serve`)
        └── <lan-ip>:8723   ← direct TLS, self-signed, pinned at pairing
                    ▲
                    │  GET /req/<token>   (fetch details)
                    │  POST /req/<token>  (signed approval)
              iOS app (Secure Enclave P-256 + Face ID)
```

The prompt printed by PAM carries the base URL, so the phone performs **no discovery** —
it opens whatever host is live. That is what makes the LAN fallback almost free.

### Signed message

Canonical, single line, version-tagged, trivially auditable:

```
FK1|v1|<service>|<user>|<tty>|<host>|sha256(<cmd>)|<nonce>|<issued>|<expires>
```

The daemon verifies an ECDSA P-256 signature over `SHA-256` of that string.

### Request lifecycle

`pending` (60 s TTL) → `approved` | `denied` | `expired`

- Token: 16 random bytes, base32, **single use**.
- Nonce: 32 random bytes generated per request.
- State transition must be atomic (compare-and-swap on the request record).
- A token leaked into shell history is useless without a signature, and the signature is
  bound to user + tty + service + command digest.

---

## 4. Milestones

### M0 — Prove the two risky logistics (2 days, no product code)

1. Enable **MagicDNS + HTTPS** in the Tailscale admin console, then verify
   `tailscale cert fromarchy.tailf2a03a.ts.net`.
2. GitHub Actions `macos-latest` workflow building a hello-world SwiftUI app.
3. Install on the iPhone via **AltServer-Linux + netmuxd over LAN**, then perform one
   7-day re-sign cycle.

**Exit:** hello-world runs on the device and one re-sign cycle is done. If that friction is
unacceptable, buy the $99 account **now**, not after the app exists.

### M1 — Protocol + daemon + fake approver (3–4 days)

- Workspace layout:

```
fross-key/
  crates/fross-key-proto     # signed message format, versioned
  crates/fross-key-daemon    # axum + tokio
  crates/fross-key-cli       # pair / approve / status / disable / doctor
  crates/pam-fross-key       # crate-type = ["cdylib"]
  ios/FrossKey/
  packaging/{systemd,pam.d,aur}/
  docs/{THREAT-MODEL.md,RECOVERY.md,PROTOCOL.md}
```

- Config `/etc/fross-key/config.toml` (0600 root), devices in
  `/etc/fross-key/devices.d/<id>.pub`, socket at `/run/fross-key/sock`.
- Base-URL selection at prompt time: `tailscale serve status` healthy → ts.net URL,
  otherwise LAN URL.
- `fross-key approve <token>` signs with a **dev P-256 key from a file** — no Swift yet.
- Crates: `p256`, `ecdsa`, `sha2`, `rand`, `tokio`, `axum`, `serde`, `zbus` (later),
  `zeroize`, `rustls`/`rcgen` for the LAN listener.

**Exit:** prompt → CLI approval round trip measured. Target < 1.5 s machine time.

### M2 — PAM module (4 days)

Requirements:

- `panic = "abort"`, bounded message sizes, `#![forbid(unsafe_code)]` except a minimal
  `extern "C"` PAM glue module.
- **No network I/O** — Unix socket only, `SO_PEERCRED` uid 0 check.
- Return codes:

| Situation | PAM return |
|---|---|
| Approved | `PAM_SUCCESS` |
| Denied on phone | `PAM_AUTH_ERR` |
| Daemon down / timeout / no devices / disabled | `PAM_AUTHINFO_UNAVAIL` |

Never return `PAM_ABORT` or `PAM_PERM` — those break the fallback chain.

- Default wait 8 s (human must open the link and pass Face ID), configurable 2–30 s.

Rollout order, each gated:

1. `/etc/pam.d/fross-key-test` + `pamtester` (keep a root shell open).
2. `/etc/pam.d/sudo` — add **above** the include:
   ```
   auth  sufficient  pam_fross_key.so
   ```
3. `/etc/pam.d/omarchy-lock-password` — add at the **top**:
   ```
   auth  sufficient  pam_fross_key.so
   ```
   Do not touch the `[success=N …]` jump numbers below it; `sufficient` does not
   participate in jump counting.

- Panic switch: `fross-key disable` → module degrades to `PAM_AUTHINFO_UNAVAIL` immediately.

### M3 — iOS app (5 days)

- SwiftUI, one screen: host, user, command, **Approve / Deny**.
- Key: `SecureEnclave.P256.Signing.PrivateKey` with `.biometryCurrentSet`
  (Face ID only, no passcode fallback, re-enrollment invalidates the key).
  Key reference persisted in the Keychain.
- Handoff: **custom URL scheme** `frosskey://` (universal links need an
  associated-domains entitlement that free provisioning will not provide).
- TLS: default ATS for the ts.net certificate; pinned fingerprint for the LAN fallback.
- Pairing: `fross-key pair` prints a QR with
  `{base_url, pairing token (5 min, single-use), daemon key fingerprint}`.
  The app generates the Secure Enclave key and posts its public key plus a signature
  over the pairing token.

### M4 — Packaging and ops (3 days)

- `fross-keyd.service`: `User=root`, `ProtectSystem=strict`, `ProtectHome=read-only`,
  `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_UNIX AF_INET`,
  `MemoryDenyWriteExecute=yes`, `PrivateTmp=yes`.
- AUR `PKGBUILD`.
- `docs/RECOVERY.md`: how to undo every PAM edit from a TTY.
- `fross-key doctor`: tailscale health, certificate expiry, enrolled devices, socket perms.

---

## 5. Security model

**Threats addressed**

- Stolen/unlocked laptop without the phone → no approval, no privilege.
- Shoulder-surfed password used later → sudo requires a fresh signature.
- Malware attempting silent privilege escalation → approval is out-of-band and shows the command.
- Phishing/replay of an approval → single-use token + nonce + short TTL + binding to
  user/tty/service/command digest.

**Out of scope**

- A compromised root daemon (it can lie to its own UI).
- Physical coercion; a compromised phone OS.
- Network-level attacks: Tailscale provides connectivity and perimeter only —
  **the signature is the sole security boundary.**

**Non-negotiables**

- Biometrics never leave the phone; only a signature crosses the wire.
- `biometryCurrentSet` (iOS) / `setInvalidatedByBiometricEnrollment(true)` (Android later).
- Fail to `AUTHINFO_UNAVAIL`, never to `SUCCESS`, and never break the password path.
- No secrets in logs; hash tokens when logging.

---

## 6. Known limitations (v1)

- Phone must be reachable over Tailscale or the same LAN.
- If `tailscaled` is down, the LAN URL is used and requires the PINNED self-signed cert.
- Free Apple ID → the app expires every 7 days (design must degrade to password).
- No polkit coverage yet; GUI admin prompts still use the existing agent.
- No boot/login unlock; no Android.

---

## 7. Timeline

| Phase | Duration |
|---|---|
| M0 logistics | 2 days |
| M1 protocol + daemon | 3–4 days |
| M2 PAM | 4 days |
| M3 iOS app | 5 days |
| M4 packaging | 3 days |

≈ 4–5 weeks part-time. Highest slip risk: 7-day re-signing friction (M0 exists to expose it)
and iOS URL-scheme/TLS edge cases (test the LAN pinned path early, not last).
