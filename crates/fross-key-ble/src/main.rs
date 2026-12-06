//! BLE GATT peripheral for FrossKey.
//!
//! The PC advertises a small service; the phone (central) connects and subscribes to
//! the request characteristic. When the daemon gains a pending request, we notify
//! with a JSON payload, which wakes the app even when it is suspended.
//!
//! Service UUIDs are fixed so the app can hardcode them:
//!
//!   service  f0e5b1c0-7a1e-4c4d-9b0f-2b7c8a5e0001
//!   request  f0e5b1c0-7a1e-4c4d-9b0f-2b7c8a5e0002   (notify, JSON)
//!   status   f0e5b1c0-7a1e-4c4d-9b0f-2b7c8a5e0003   (read, "ok")

use std::time::Duration;

use bluer::Session;
use bluer::adv::Advertisement;
use bluer::gatt::local::{
    Application, Characteristic, CharacteristicNotify, CharacteristicNotifyMethod,
    CharacteristicRead, Service,
};
use futures::FutureExt;
use serde::Serialize;
use tokio::sync::watch;

const SERVICE_UUID: &str = "f0e5b1c0-7a1e-4c4d-9b0f-2b7c8a5e0001";
const REQUEST_UUID: &str = "f0e5b1c0-7a1e-4c4d-9b0f-2b7c8a5e0002";
const STATUS_UUID: &str = "f0e5b1c0-7a1e-4c4d-9b0f-2b7c8a5e0003";

/// What the daemon reports for a pending request (mirrors `GET /pending`).
#[derive(Debug, Clone, Serialize)]
struct Pending {
    code: String,
    cmd: String,
    service: String,
    user: String,
    host: String,
    expires: u64,
    url: String,
}

#[tokio::main]
async fn main() -> bluer::Result<()> {
    let session = Session::new().await?;
    let adapter = session.default_adapter().await?;
    adapter.set_powered(true).await?;
    let address = adapter.address().await?;
    let name = adapter.name().to_string();
    eprintln!("fross-key-ble: adapter {name} ({address})");

    // Latest payload; a new subscriber is sent the current value immediately.
    let (tx, rx) = watch::channel(Vec::<u8>::new());

    let request_rx = rx.clone();
    let app = Application {
        services: vec![Service {
            uuid: SERVICE_UUID.parse().expect("service uuid"),
            primary: true,
            characteristics: vec![
                Characteristic {
                    uuid: REQUEST_UUID.parse().expect("request uuid"),
                    notify: Some(CharacteristicNotify {
                        notify: true,
                        method: CharacteristicNotifyMethod::Fun(Box::new(move |mut notifier| {
                            let mut rx = request_rx.clone();
                            async move {
                                eprintln!("fross-key-ble: subscriber attached");
                                // Send whatever is already pending on subscribe.
                                let current = rx.borrow().clone();
                                if !current.is_empty() {
                                    match notifier.notify(current).await {
                                        Ok(()) => eprintln!("fross-key-ble: sent on subscribe"),
                                        Err(e) => eprintln!("fross-key-ble: notify failed: {e}"),
                                    }
                                }
                                loop {
                                    if rx.changed().await.is_err() {
                                        break;
                                    }
                                    let value = rx.borrow().clone();
                                    if !value.is_empty() {
                                        match notifier.notify(value).await {
                                            Ok(()) => eprintln!("fross-key-ble: notified"),
                                            Err(e) => {
                                                eprintln!("fross-key-ble: notify failed: {e}")
                                            }
                                        }
                                    }
                                }
                            }
                            .boxed()
                        })),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Characteristic {
                    uuid: STATUS_UUID.parse().expect("status uuid"),
                    read: Some(CharacteristicRead {
                        read: true,
                        fun: Box::new(|_| async { Ok(b"frosskey-ble 1".to_vec()) }.boxed()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        ..Default::default()
    };

    let _app_handle = adapter.serve_gatt_application(app).await?;
    eprintln!("fross-key-ble: GATT application registered");

    // BlueZ only marks advertisements connectable while the adapter is discoverable;
    // without this the phone sees us but its connection attempt goes nowhere.
    adapter.set_discoverable_timeout(0).await?;
    adapter.set_discoverable(true).await?;

    // Keep the legacy 31-byte advertisement under the limit: flags plus a 128-bit
    // UUID is 21 bytes, so there is no room for a name. BlueZ silently drops AD
    // fields that do not fit, and a dropped service UUID makes iOS match only its
    // cached copy of the peripheral. The name is not needed: iOS reads the GAP name
    // after connecting, and the app filters by service UUID anyway.
    let advertisement = Advertisement {
        service_uuids: [SERVICE_UUID.parse().expect("service uuid")].into(),
        discoverable: Some(true),
        ..Default::default()
    };
    let _adv_handle = adapter.advertise(advertisement).await?;
    eprintln!("fross-key-ble: advertising (service uuid only, no local name)");

    let watcher = adapter.clone();
    tokio::spawn(async move {
        let mut last: Option<String> = None;
        let mut was_connected = false;
        loop {
            let connected = devices_connected(&watcher).await;
            if connected != was_connected {
                was_connected = connected;
                eprintln!(
                    "fross-key-ble: phone {}",
                    if connected {
                        "connected"
                    } else {
                        "disconnected"
                    }
                );
            }

            match fetch_pending().await {
                Some(pending) if last.as_deref() != Some(pending.code.as_str()) => {
                    last = Some(pending.code.clone());
                    let payload = serde_json::to_vec(&pending).unwrap_or_default();
                    eprintln!(
                        "fross-key-ble: notify code={} cmd={}",
                        pending.code, pending.cmd
                    );
                    let _ = tx.send(payload);
                }
                Some(_) => {}
                None => last = None,
            }
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }
    });

    tokio::signal::ctrl_c().await.ok();
    eprintln!("fross-key-ble: shutting down");
    Ok(())
}

/// True if any known BLE peer currently has an established connection.
async fn devices_connected(adapter: &bluer::Adapter) -> bool {
    let Ok(addresses) = adapter.device_addresses().await else {
        return false;
    };
    for address in addresses {
        if let Ok(device) = adapter.device(address)
            && device.is_connected().await.unwrap_or(false)
        {
            eprintln!("fross-key-ble: connected device {address}");
            return true;
        }
    }
    false
}

/// Minimal GET against the local daemon; the phone never talks to this endpoint.
async fn fetch_pending() -> Option<Pending> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect("127.0.0.1:8722")
        .await
        .ok()?;
    let request = "GET /pending HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await.ok()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.ok()?;
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1)?;

    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let item = value.get("pending")?.as_array()?.first()?.clone();

    Some(Pending {
        code: item.get("code")?.as_str()?.to_string(),
        cmd: item.get("cmd")?.as_str()?.to_string(),
        service: item.get("service")?.as_str()?.to_string(),
        user: item.get("user")?.as_str()?.to_string(),
        host: item.get("host")?.as_str()?.to_string(),
        expires: item.get("expires")?.as_u64()?,
        url: item.get("url")?.as_str()?.to_string(),
    })
}
