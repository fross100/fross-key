# BLE proximity

Goal: the phone learns about a pending approval **without polling and without the app
being in the foreground** — because iOS wakes a suspended app when a connected
peripheral notifies a characteristic it subscribed to (`bluetooth-central` background
mode).

## Roles

| Side | Role | Why |
|---|---|---|
| PC | GATT **peripheral** | BlueZ can serve GATT while the desktop runs |
| phone | GATT **central** | iOS peripherals cannot advertise reliably in the background |

The phone connects once and subscribes; from then on the PC pushes.

## Service definition

Base UUID `f0e5b1c0-7a1e-4c4d-9b0f-2b7c8a5e0000`, with the last byte selecting:

| UUID | Properties | Content |
|---|---|---|
| `…0001` service | primary | — |
| `…0002` request | **notify** | UTF-8 JSON, one object per pending request |
| `…0003` status | read | `frosskey-ble 1` |

Advertising name `FrossKey`, service UUID included, so the app can filter in
`scanForPeripherals(withServices:)`.

Payload (same fields as `GET /pending`, so both paths decode with one model):

```json
{
  "code": "1b9ec065",
  "cmd": "pacman -Syu",
  "service": "sudo",
  "user": "fross",
  "host": "fromarchy",
  "expires": 1796494762,
  "url": "https://fromarchy.tailf2a03a.ts.net/r/1b9ec065"
}
```

## Flow

```
sudo ──▶ daemon creates request
              │
              ▼
   fross-key-ble polls /pending once a second
              │  new code
              ▼
   notify(request characteristic, payload)
              │
              ▼
   iOS wakes the app (state restoration), posts a local notification
   "pacman -Syu — tap to approve"
              │  tap
              ▼
   FrossKey opens on the request → Face ID → approve over HTTPS
```

BLE only carries the *notification*. The approval itself still goes over Tailscale
HTTPS with the Secure Enclave signature — BLE is a wake-up channel, never a trust
channel. A hostile peripheral can only annoy you with notifications it cannot forge a
signature for.

## Security notes

- No approval data is accepted over BLE. There is no write characteristic.
- The payload is public on the air (anyone in range can read advertisements and, if
  they can connect, notifications). Commands can contain secrets, which is why the
  service is only started when you opt in, and why the audit trail still stores only
  digests.
- Range is roughly a room; that is the "proximity" part.

## Running it

```sh
sudo install -Dm755 target/release/fross-key-ble /usr/local/bin/fross-key-ble
sudo install -Dm644 packaging/systemd/fross-key-ble.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fross-key-ble
journalctl -u fross-key-ble -n 5 --no-pager
```

Expected: `GATT application registered` and `advertising as FrossKey`.

## Pairing the phone

1. Install the app build that includes the BLE client
2. Grant Bluetooth and notification permissions on first launch
3. On the PC: `fross-key ask --cmd test --timeout 60000`
4. The phone should buzz within ~1 s even with the app closed

## Limits

- One central (the phone). More would need per-connection notifiers.
- iOS may throttle background reconnection; the app reconnects on foreground and on
  state restoration.
- If Bluetooth is off on either side, everything falls back to the HTTP paths
  (polling, shortcuts, QR, short link).

## Hardware requirement (learned the hard way)

The reference machine used a **`10d7:b012` Actions ATS2851** adapter, sold as
"CSR8510 A10". It advertises correctly — the right 128-bit UUID, `Connectable: Yes`
in nRF Connect — and **no central can ever connect through it**: four `btmon`
captures contained zero `LE Create Connection` / `LE Connection Complete` events,
including after clearing the phone's cache and retrying with `cancelPeripheralConnection`.

nRF Connect (a third-party iOS app) also spins on Connect, which rules out FrossKey.
The ATS2851 is a widely reported fake-CSR clone with broken pairing and connection
paths on Linux (`btmgmt` even hangs on it, because it advertises HCI features it does
not implement).

Use an adapter known to work as a BLE peripheral: Realtek **RTL8761B** (e.g. TP-Link
UB500) or any Intel/Broadcom built-in controller. Verify before blaming the code:

```sh
bluetoothctl --timeout 10 scan on     # from a second device: is the UUID visible?
# then tap Connect in nRF Connect — it must connect, not spin
```

Classic Bluetooth (audio) can work on the ATS2851 while LE connections fail, so a
headset connecting is not evidence that BLE peripheral mode works.
