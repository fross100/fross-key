# M0 findings — sideloading FrossKey on Linux

Date: 2026-12-05 / 06
Device: iPhone 11 Pro (iPhone12,3), iOS 27.2.1, UDID `00008030-0002204C1A3B802E`
Host: Arch Linux (Omarchy), Tailscale `fromarchy.tailf2a03a.ts.net`

## Outcome: working, free Apple ID, no Mac, no Windows VM

Sideloadly 0.80 under the Neutron Wine runtime (11.10), talking usbmux over TCP.

## What works, and why

| Piece | Status |
|---|---|
| Tailscale HTTPS cert + `tailscale serve` | working, Let's Encrypt, < 10 ms |
| XcodeGen + GitHub Actions macOS runner → unsigned `.ipa` | working, 35 s |
| Sideloadly under Wine | **working** — no Apple kernel driver needed |
| Device transport | usbmuxd → `socat` TCP bridge on `127.0.0.1:27015` |

The decisive detail: Sideloadly's bundled mux client speaks **usbmux over TCP**
(port 27015), not Apple's `usbaapl64.sys` kernel driver. Wine maps `127.0.0.1` to the
host loopback, so a `socat` bridge from TCP to usbmuxd's unix socket is all it takes:

```
socat TCP-LISTEN:27015,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/var/run/usbmuxd
```

Installed permanently as `usbmuxd-tcp.service` (`packaging/systemd/usbmuxd-tcp.service`).

## Traps that cost time (record these)

1. **`-22406` is not anisette.** Sideloadly rejects app-specific passwords by design
   (`App-specific passwords are not supported.`). Use the **real Apple ID password**
   plus the 2FA code. An app-specific password can still verify against IMAP and be
   rejected by Sideloadly — that contradiction is the tell.
2. **Signing Mode resets to ad-hoc on every restart.** Ad-hoc signing produces
   `0xe8008001 ApplicationVerificationFailed` at install. It must be `Apple ID Sideload`.
   (Same class of bug as the earlier AltServer run, which signed ad-hoc too.)
3. **Remote Anisette is a Patreon-only feature.** Fake2 is the default and fine.
4. **netmuxd cannot see the phone.** The kernel's `apple_mfi_fastcharge` module holds the
   USB interface; usbmuxd detaches that driver, netmuxd does not. Symptom: netmuxd's
   `DeviceList` stays empty while `idevice_id -l` works through usbmuxd.
   (The netmuxd unit and installer were removed from this repo because of this;
   `usbmuxd` + `usbmuxd-tcp.service` is the supported transport.)
5. **`tailscale serve` provisions its certificate lazily** — the first HTTPS request
   blocks ~30 s while ACME runs. Later requests are ~9 ms.

## Dead ends (do not revisit)

| Path | Why it fails |
|---|---|
| AltServer-Linux 0.0.5 | last release 2022, cannot complete Apple's Oct-2026 sign-in (`-22406` / `-80043`) |
| altcli | alpha; end-to-end `sideload` deliberately not implemented |
| Free Apple ID + `rcodesign` | free accounts have no `Certificates, Identifiers & Profiles`; signing is Xcode-only |
| GitHub macOS runner for signing | needs an App Store Connect API key, which is paid-only |
| Sideloadly in Wine expecting USB | not needed — TCP mux works; Apple's driver is irrelevant |

## Reproduce after a reboot

```sh
systemctl is-active usbmuxd usbmuxd-tcp      # both must be active
idevice_id -l                                # device present
# then launch Sideloadly from the prefix, set Signing Mode = Apple ID Sideload
```

## Consequences for the plan

M0 is closed. The `$99` enrolment is **optional** — it would only replace the 7-day
re-sign ritual with a 1-year profile. The signing pipeline in `docs/SIGNING.md` stays
valid for the day that trade becomes worth it.
