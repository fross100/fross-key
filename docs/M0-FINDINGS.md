# M0 findings — free Apple ID sideloading on Linux

Date: 2026-12-05
Device: iPhone 11 Pro (iPhone12,3), iOS 27.2.1, UDID `00008030-0002204C1A3B802E`
Host: Arch Linux, Tailscale `fromarchy.tailf2a03a.ts.net`

## What works

| Piece | Status |
|---|---|
| Tailscale HTTPS cert + `tailscale serve` | working, Let's Encrypt, `< 10 ms` |
| netmuxd over USB | working, socket `/var/run/usbmuxd`, listener `127.0.0.1:27015` |
| Device detection (`idevice_id`, `ideviceinfo`) | working |
| XcodeGen + GitHub Actions macOS runner → unsigned `.ipa` | working, 35 s |
| Apple ID + app-specific password | **valid** (verified against `imap.mail.me.com:993`) |
| Anisette endpoint | working (`https://mac-ani.jkcoxson.com`, `https://ani.stikstore.app`) |

## What fails

`AltServer-Linux v0.0.5` (latest release: **2022-04-17**) cannot authenticate with
Apple's current sign-in service.

Evidence trail:

| Anisette server | Result |
|---|---|
| `armconverter.com/anisette/...` (binary default) | `Incorrect Content-Type` — endpoint now serves HTML |
| `https://ani.stikstore.app` | `-80043` "This action cannot be completed at this time" |
| `https://mac-ani.jkcoxson.com` | `-22406` "Enter the correct password for this Apple Account" |

The `-22406` is **not** a credential problem: the same app-specific password
authenticates successfully via IMAP. The tool is the broken component.

Root cause: Apple changed the GrandSlam sign-in flow in October 2026. Every
free-signing tool (AltStore, AltServer, Sideloadly, SideStore, iloader) broke at
once. AltServer for macOS shipped fixes (1.7.6); the Linux port has had no release
since 2022. `abchiaravalle/altcli` is alpha and its end-to-end `sideload` step is
deliberately not implemented.

## Options from here

1. **Paid Apple Developer account ($99/yr)** — the only route that is both free of
   macOS and automatable: App Store Connect API for certificates/profiles,
   `rcodesign` (apple-codesign) for signing on Linux, `ideviceinstaller` over
   netmuxd for install. Profiles last a year instead of 7 days.
2. **Free account via developer.apple.com portal + `rcodesign`** — no macOS, but
   manual browser steps, 7-day profile expiry, 3-app / device limits. Worth one
   afternoon to see if the free tier still exposes certificate + profile creation.
3. **macOS (VM or hardware) with Xcode** — Xcode handles modern auth and 2FA, and
   automatic signing works with a free personal team. Only Mac-free option that
   uses Apple's own client.

## Consequence for the plan

M0 was designed to expose exactly this before committing to $99. It did.
The `.ipa` build pipeline (CI) and the device transport (netmuxd) are both proven
and unaffected by any of the above — only the signing/install step is blocked.
