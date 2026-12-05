# Signing and installing FrossKey on iOS

## Why a paid account is required

Apple restricts `Certificates, Identifiers & Profiles` to Apple Developer Program
members. A free Apple ID gets a *Personal Team* that only works through Xcode:

| Capability | Free Apple ID | $99/yr Program |
|---|---|---|
| Certificates, Identifiers & Profiles | no | yes |
| App Store Connect / TestFlight | no | yes |
| On-device install | Xcode only | any tool |
| Signing asset lifetime | 7 days | 1 year |

Because there is no macOS in this setup, Xcode signing is not available and third
party signers (AltServer) cannot authenticate with Apple since the October 2026
sign-in change. The Program membership is therefore the unblocking step.

## 1. Enroll

1. <https://developer.apple.com/programs/enroll/> — sign in with the Apple ID that
   will own the app (`mmishbah@icloud.com` in this setup).
2. Choose **Individual** (company enrollment needs a D-U-N-S number).
3. Pay $99. Approval is usually minutes for an individual.
4. Accept the Program License Agreement when it appears in
   <https://developer.apple.com/account>.

## 2. Create the signing assets

All of this is in <https://developer.apple.com/account/resources>.

| Step | Where | Value |
|---|---|---|
| Register the device | Devices → + | UDID `00008030-0002204C1A3B802E` (iPhone 11 Pro) |
| Create the App ID | Identifiers → + → App IDs → App | Bundle ID `net.frosskey.app`, no extra capabilities |
| Create the certificate | Certificates → + → **iOS App Development** | upload `dev/signing/frosskey.certSigningRequest` |
| Download the certificate | after creation | `development.cer` |
| Create the profile | Profiles → + → **iOS App Development** | App ID + certificate + device → download `FrossKey.mobileprovision` |

The CSR and its private key were generated locally:

```
dev/signing/frosskey.key                   ← keep secret, never commit
dev/signing/frosskey.certSigningRequest    ← uploaded to Apple
```

## 3. Convert the certificate to a p12

`rcodesign` needs the certificate and its private key in one PKCS#12 bundle:

```sh
cd dev/signing
openssl x509 -inform DER -in development.cer -out development.pem
openssl pkcs12 -export \
  -inkey frosskey.key \
  -in development.pem \
  -name "FrossKey Development" \
  -out development.p12
```

Pick a password; it is only needed for the next step.

## 4. Sign the IPA

```sh
./packaging/sign-ipa.sh FrossKey-unsigned.ipa
```

The script wraps `rcodesign sign` and then pushes the result to the device over
netmuxd. Environment it expects:

```sh
FROSSKEY_P12=dev/signing/development.p12
FROSSKEY_P12_PASS=<password from step 3>
FROSSKEY_PROFILE=~/Downloads/FrossKey.mobileprovision
```

## 5. Install

```sh
ideviceinstaller -i FrossKey-signed.ipa
```

`ideviceinstaller` is in the AUR (`yay -S ideviceinstaller`). netmuxd already
provides the device transport.

First launch on the phone: **Settings → General → VPN & Device Management →
trust "Apple Development: …"**.

## 6. Later: fully automated via App Store Connect API

With a Program membership, signing assets can be created without the portal:

1. App Store Connect → Users and Access → Integrations → **Team Key** → download
   `AuthKey_XXXX.p8`, note the Key ID and Issuer ID.
2. Use the key to call the developer API for certificates, device registration and
   profiles (or let `rcodesign` / `fastlane match` do it).
3. Sign and install in CI as a release step.

Until then, the manual flow above is enough: profiles last a year on a paid
account, so this is an annual ritual, not a weekly one.
