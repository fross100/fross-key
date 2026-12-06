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

## Approve / Deny from a menu

A Shortcut **cannot** attach buttons to a notification — iOS gives notifications no
custom actions for shortcut output. What it can do is show a modal **menu** while the
shortcut runs, which is the same one-tap decision:

1. **Get Contents of URL**
   - `https://fromarchy.tailf2a03a.ts.net/next.json`
   - Method `GET`
2. **Get Dictionary Value** → key `code` → from `Contents of URL`
3. **If** `Dictionary Value` **has any value**
   - **Choose from Menu** (set the prompt to the `cmd` dictionary value if your iOS
     version allows variables there; otherwise add **Show Alert** first with the
     `cmd` text)
     - **Approve** → **Open URLs** with the `deep_link` dictionary value
       (that opens FrossKey straight on the request; Face ID does the signing)
     - **Deny** → **Get Contents of URL**
       - URL: `https://fromarchy.tailf2a03a.ts.net/req/` + `code` + `/deny`
       - Method: `POST`
   - **Otherwise** → **Show Notification**: `FrossKey: nothing waiting`

`/next.json` returns:

```json
{
  "code": "1b9ec065",
  "url": "https://fromarchy.tailf2a03a.ts.net/r/1b9ec065",
  "deep_link": "frosskey://approve?url=https%3A%2F%2F…",
  "cmd": "pacman -Syu",
  "service": "sudo",
  "user": "fross",
  "host": "fromarchy",
  "expires": 1796494762
}
```

An empty object means nothing is pending.

**Why Deny is faster than Approve:** denying needs no signature — it only marks the
request decided. Approving requires a Secure Enclave signature, so it must happen
inside FrossKey behind Face ID. The shortcut can therefore *deny* on its own, but can
only *hand off* an approval.

A real notification with Approve/Deny buttons needs APNs (paid Program) or the BLE
proximity link; see `docs/LOCKSCREEN.md` for the trade-offs.
