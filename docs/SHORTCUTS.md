# iOS Shortcuts

Shortcuts can't approve anything — signing lives in the Secure Enclave — but it can
turn "open FrossKey and wait" into **one gesture**, and it can check whether anything
is pending before bothering you.

The daemon exposes one endpoint for exactly this:

```
GET https://<daemon>/next     ->  frosskey://approve?url=…   (or an empty body)
```

`text/plain`, no JSON to parse, newest pending request first.

## Fastest setup: a home-screen icon (no Shortcuts at all)

Open this in **Safari** on the phone, then **Share → Add to Home Screen**:

```
https://fromarchy.tailf2a03a.ts.net/next
```

Tapping that icon redirects straight into FrossKey when something is pending, or shows
"Nothing waiting" otherwise. One tap, no JSON, no shortcut to build.

## Build the shortcut (1 action)

Open **Shortcuts → +** and add:

**Open URLs** with:

```
https://fromarchy.tailf2a03a.ts.net/next
```

Name it **FrossKey**. One action — the daemon answers with a page that bounces into the
app (or says nothing is waiting). Then bind it to Back Tap.

If you prefer the JSON-free text variant for scripting, the same endpoint answers
`text/plain` with the raw `frosskey://` deep link when the request has no HTML `Accept`
header.

## Put it where your hand already is

| Trigger | Where | Notes |
|---|---|---|
| **Back Tap** (recommended) | Settings → Accessibility → Touch → Back Tap → Triple Tap → FrossKey | no icon on screen, works from anywhere |
| **Lock Screen widget** | long-press lock screen → Customize → add Shortcuts widget | one tap, no unlock needed to *start* |
| **Home Screen icon** | Shortcuts → share → Add to Home Screen | simplest |
| **Automation: when Terminal opens** | Shortcuts → Automation → App → Terminal → Run Immediately | pre-arms the app exactly when you're about to `sudo` |
| **Automation: when you join home Wi-Fi** | Automation → Wi-Fi | opens the flow the moment you arrive |

## Limits worth knowing

- The shortcut needs **Tailscale connected**, because it calls the tailnet URL.
- An automation that *opens a URL* still needs the device unlocked; Back Tap and the
  widget are more predictable because you're already looking at the phone.
- It always opens the **oldest** pending request. Approve or deny it and the next
  shortcut run picks up the next one.
- If FrossKey is already open with listening on, you don't need the shortcut at all —
  the request appears by itself.

## Why not "approve from the shortcut"

A shortcut runs in the Shortcuts process. It has no access to your Secure Enclave key
(that is the point), so it cannot sign. The signature must happen inside FrossKey,
behind Face ID. Shortcuts gets you *to* the prompt in one gesture; it cannot replace it.

## Lock screen (pre-auth)

The lock screen cannot show a URL and PAM blocks serially, so it uses a different
model: the approval is created **when the session locks**, before you need it.

- `fross-key preauth --service omarchy-lock-password --ttl 300` creates it
- `packaging/lock-preauth.sh` runs that automatically on every lock (user service)
- `/etc/pam.d/omarchy-lock-password` uses `pam_fross_key.so preauth_only`, which
  never creates a request and never blocks — it only consumes an approval that is
  already waiting, otherwise the password prompt appears instantly

Flow: lock → request exists → approve on the phone whenever → touch the keyboard →
unlocked, no password.
