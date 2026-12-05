use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use serde_json::json;

use crate::config::Config;
use crate::store::Store;

pub fn serve(cfg: Arc<Config>, store: Arc<Store>) -> std::io::Result<()> {
    let listener = TcpListener::bind(&cfg.bind)?;
    eprintln!("fross-keyd: http on http://{}", cfg.bind);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let cfg = Arc::clone(&cfg);
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            if let Err(e) = handle(stream, &cfg, &store) {
                eprintln!("fross-keyd: http handler error: {e}");
            }
        });
    }
    Ok(())
}

fn handle(mut stream: TcpStream, cfg: &Config, store: &Store) -> std::io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length.min(64 * 1024)];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let (status, payload) = route(&method, &path, &body, cfg, store);
    let json = payload.to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn route(
    method: &str,
    path: &str,
    body: &[u8],
    cfg: &Config,
    store: &Store,
) -> (&'static str, serde_json::Value) {
    match (method, path) {
        ("GET", "/healthz") => ("200 OK", json!({"ok": true, "devices": device_count(cfg)})),
        ("GET", "/pending") => {
            let items: Vec<_> = store
                .tokens()
                .into_iter()
                .filter_map(|t| store.snapshot(&t))
                .filter(|s| s.status == "pending")
                .map(snapshot_json)
                .collect();
            ("200 OK", json!({"pending": items}))
        }
        ("GET", p) if p.starts_with("/req/") => match store.snapshot(&p[5..]) {
            Some(s) => ("200 OK", snapshot_json(s)),
            None => (
                "404 Not Found",
                json!({"error": "unknown or expired token"}),
            ),
        },
        ("POST", p) if p.starts_with("/req/") && p.ends_with("/deny") => {
            let token = &p[5..p.len() - 5];
            if store.deny(token) {
                ("200 OK", json!({"status": "denied"}))
            } else {
                ("409 Conflict", json!({"error": "not pending"}))
            }
        }
        ("POST", p) if p.starts_with("/req/") => approve(&p[5..], body, cfg, store),
        _ => ("404 Not Found", json!({"error": "no such route"})),
    }
}

fn approve(
    token: &str,
    body: &[u8],
    cfg: &Config,
    store: &Store,
) -> (&'static str, serde_json::Value) {
    let Some(snapshot) = store.snapshot(token) else {
        return (
            "404 Not Found",
            json!({"error": "unknown or expired token"}),
        );
    };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) else {
        return ("400 Bad Request", json!({"error": "malformed json"}));
    };
    let Some(sig) = payload.get("signature").and_then(|v| v.as_str()) else {
        return ("400 Bad Request", json!({"error": "missing signature"}));
    };

    // Verify against the canonical line stored at creation time — never re-encode
    // from the parsed request, so canonicalisation cannot drift between sides.
    let devices = match fross_key_keys::load_devices(&cfg.devices) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("fross-keyd: cannot load devices: {e}");
            return (
                "500 Internal Server Error",
                json!({"error": "device store unreadable"}),
            );
        }
    };

    match fross_key_keys::verify_any(&devices, snapshot.signing.as_bytes(), sig) {
        Ok(Some(device_id)) => {
            if store.approve(token, &device_id) {
                (
                    "200 OK",
                    json!({"status": "approved", "device_id": device_id}),
                )
            } else {
                (
                    "409 Conflict",
                    json!({"error": "already decided or expired"}),
                )
            }
        }
        Ok(None) => (
            "403 Forbidden",
            json!({"error": "signature does not match any enrolled device"}),
        ),
        Err(e) => ("400 Bad Request", json!({"error": e.to_string()})),
    }
}

fn snapshot_json(s: crate::store::Snapshot) -> serde_json::Value {
    json!({
        "token": s.token,
        "service": s.service,
        "user": s.user,
        "tty": s.tty,
        "host": s.host,
        "cmd": s.cmd_text,
        "signing_bytes": s.signing,
        "issued": s.issued,
        "expires": s.expires,
        "status": s.status,
    })
}

fn device_count(cfg: &Config) -> usize {
    fross_key_keys::load_devices(&cfg.devices)
        .map(|d| d.len())
        .unwrap_or(0)
}
