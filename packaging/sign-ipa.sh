#!/bin/sh
# Sign an unsigned FrossKey .ipa with an Apple Development certificate and install it.
#
# Requires (after Apple Developer Program enrolment, see docs/SIGNING.md):
#   FROSSKEY_P12        path to .p12 containing the development certificate + key
#   FROSSKEY_P12_PASS   password for that .p12
#   FROSSKEY_PROFILE    path to the .mobileprovision
#
# Usage: ./packaging/sign-ipa.sh <unsigned.ipa> [output.ipa]
set -eu

IPA_IN=${1:?usage: sign-ipa.sh <unsigned.ipa> [output.ipa]}
OUT=${2:-${IPA_IN%.ipa}-signed.ipa}
: "${FROSSKEY_P12:?set FROSSKEY_P12 to your .p12}"
: "${FROSSKEY_PROFILE:?set FROSSKEY_PROFILE to your .mobileprovision}"

RCODESIGN=$(command -v rcodesign || echo "$HOME/.cargo/bin/rcodesign")
[ -x "$RCODESIGN" ] || { echo "rcodesign not found (cargo install apple-codesign)" >&2; exit 1; }

OUT_ABS="$(readlink -f "$(dirname "$OUT")")/$(basename "$OUT")"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== unpacking $IPA_IN"
unzip -q "$IPA_IN" -d "$WORK"
APP="$WORK/Payload/FrossKey.app"
[ -d "$APP" ] || { echo "unexpected ipa layout: no Payload/FrossKey.app" >&2; exit 1; }

echo "== embedding provisioning profile"
cp "$FROSSKEY_PROFILE" "$APP/embedded.mobileprovision"

echo "== extracting entitlements from profile"
python3 - "$FROSSKEY_PROFILE" "$WORK/entitlements.plist" <<'PY'
import plistlib, sys

raw = open(sys.argv[1], "rb").read()
start = raw.find(b"<?xml")
end = raw.find(b"</plist>")
if start < 0 or end < 0:
    sys.exit("provisioning profile is not a plist (CMS wrapper not found?)")

profile = plistlib.loads(raw[start : end + len(b"</plist>")])
entitlements = profile.get("Entitlements")
if not entitlements:
    sys.exit("provisioning profile has no Entitlements")

for key in ("application-identifier", "team-identifier", "get-task-allow"):
    print(f"  {key}: {entitlements.get(key)}")

plistlib.dump(entitlements, open(sys.argv[2], "wb"), fmt=plistlib.FMT_XML)
PY

echo "== signing"
"$RCODESIGN" sign \
  --p12-file "$FROSSKEY_P12" \
  --p12-password "${FROSSKEY_P12_PASS:-}" \
  --entitlements-xml-file "$WORK/entitlements.plist" \
  "$APP" "$WORK/signed.app"

echo "== repackaging"
mkdir -p "$WORK/out/Payload"
cp -R "$WORK/signed.app" "$WORK/out/Payload/FrossKey.app"
(cd "$WORK/out" && zip -qry "$OUT_ABS" Payload)
ls -lh "$OUT_ABS"

if command -v ideviceinstaller >/dev/null 2>&1; then
    echo "== installing"
    ideviceinstaller -i "$OUT_ABS"
else
    echo
    echo "ideviceinstaller not found. Install it (yay -S ideviceinstaller) or push manually."
fi
