# Threat model

## Addressed

| Threat | Mitigation |
|---|---|
| Laptop stolen, phone left behind | no signature, no privilege |
| Password shoulder-surfed and reused later | sudo needs a fresh signature with a fresh nonce |
| Malware attempting silent privilege escalation | approval is out-of-band and shows the command |
| Replay of a captured approval | single-use token, single-use nonce, 60 s TTL, binding to user/tty/service/command digest |
| Rogue device enrolling itself | pairing token is 5 min, single use, printed locally by root |
| Phone lost or wiped | key is device-bound (`biometryCurrentSet`); it cannot be recovered or cloned |
| `tailscaled` down or tailnet misconfigured | LAN fallback with a pinned certificate |

## Out of scope

- Compromised root daemon: it can display anything it wants.
- Compromised phone OS or jailbreak.
- Physical coercion of the user.
- Apple ID compromise: device-bound keys are not synced, so this does not apply.

## Invariants

1. Biometrics never leave the device; only a signature crosses the wire.
2. The signature is the only security boundary. Tailscale is connectivity and
   perimeter, never proof of identity.
3. Any failure direction is "no privilege": `PAM_AUTHINFO_UNAVAIL`, never `PAM_SUCCESS`.
4. Editing `system-auth` is forbidden — sshd inherits it.
5. Tokens are hashed before logging; no secrets in journald.
