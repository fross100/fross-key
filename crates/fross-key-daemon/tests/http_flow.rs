//! End-to-end HTTP surface: request -> signature -> approval, replay rejection,
//! deny, expiry, and content negotiation.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fross_key_daemon::audit::Audit;
use fross_key_daemon::config::Config;
use fross_key_daemon::http;
use fross_key_daemon::store::Store;
use fross_key_proto::Request;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Fixture {
    port: u16,
    store: Arc<Store>,
    key: p256::ecdsa::SigningKey,
    _dir: PathBuf,
}

fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("fk-http-{}-{unique}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let devices = dir.join("devices.d");
    let secret = fross_key_keys::generate_dev_key(&devices).unwrap();
    let key_path = dir.join("dev.key");
    std::fs::write(&key_path, secret).unwrap();
    let key = fross_key_keys::load_dev_signing_key(&key_path).unwrap();

    let cfg = Arc::new(Config {
        socket: dir.join("sock"),
        bind: "127.0.0.1:0".into(),
        devices,
        base_url: "http://127.0.0.1".into(),
        ttl_secs: 60,
        disabled: dir.join("disabled"),
        audit: dir.join("audit.log"),
    });

    let audit = Arc::new(Audit::new(dir.join("audit.log")));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let store = Arc::new(Store::new());

    {
        let cfg = Arc::clone(&cfg);
        let store = Arc::clone(&store);
        thread::spawn(move || {
            let _ = http::serve_on(listener, cfg, store, audit);
        });
    }

    Fixture {
        port,
        store,
        key,
        _dir: dir,
    }
}

fn request(ttl: u64) -> Request {
    Request {
        service: "sudo".into(),
        user: "fross".into(),
        tty: "pts/3".into(),
        host: "fromarchy".into(),
        cmd_digest: [7u8; 32],
        nonce: [9u8; 32],
        issued: now(),
        expires: now() + ttl,
    }
}

fn call(port: u16, method: &str, path: &str, accept: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[test]
fn approve_flow_is_single_use() {
    let f = fixture();
    let (token, signing) = f.store.create(request(60), "pacman -Syu".into()).unwrap();

    let (status, body) = call(
        f.port,
        "GET",
        &format!("/req/{token}"),
        "application/json",
        "",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"signing_bytes\""));
    assert!(body.contains("pacman -Syu"));
    assert!(body.contains("FK1|v1|sudo|fross|pts/3|fromarchy|"));

    let signature = fross_key_keys::sign(&f.key, signing.as_bytes());
    let payload = format!("{{\"signature\":\"{signature}\"}}");
    let (status, body) = call(
        f.port,
        "POST",
        &format!("/req/{token}"),
        "application/json",
        &payload,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"device_id\":\"dev\""));

    // replay
    let (status, _) = call(
        f.port,
        "POST",
        &format!("/req/{token}"),
        "application/json",
        &payload,
    );
    assert_eq!(status, 409);

    let (status, body) = call(
        f.port,
        "GET",
        &format!("/req/{token}"),
        "application/json",
        "",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"status\":\"approved\""));
}

#[test]
fn wrong_signature_is_rejected() {
    let f = fixture();
    let (token, _signing) = f.store.create(request(60), "id".into()).unwrap();
    let signature = fross_key_keys::sign(&f.key, b"a different message");
    let payload = format!("{{\"signature\":\"{signature}\"}}");
    let (status, _) = call(
        f.port,
        "POST",
        &format!("/req/{token}"),
        "application/json",
        &payload,
    );
    assert_eq!(status, 403);

    let (status, _) = call(
        f.port,
        "POST",
        &format!("/req/{token}"),
        "application/json",
        "{\"signature\":\"zzzz\"}",
    );
    assert_eq!(status, 400, "malformed hex must not pass as a signature");
}

#[test]
fn deny_and_unknown_paths() {
    let f = fixture();
    let (token, _) = f.store.create(request(60), "rm -rf /".into()).unwrap();
    let (status, body) = call(
        f.port,
        "POST",
        &format!("/req/{token}/deny"),
        "application/json",
        "{}",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"denied\""));

    let (status, _) = call(f.port, "GET", "/req/deadbeef", "application/json", "");
    assert_eq!(status, 404);

    let (status, _) = call(f.port, "GET", "/nope", "application/json", "");
    assert_eq!(status, 404);
}

#[test]
fn expired_request_cannot_be_approved() {
    let f = fixture();
    let (token, signing) = f.store.create(request(1), "id".into()).unwrap();
    thread::sleep(Duration::from_millis(1200));

    let signature = fross_key_keys::sign(&f.key, signing.as_bytes());
    let payload = format!("{{\"signature\":\"{signature}\"}}");
    let (status, _) = call(
        f.port,
        "POST",
        &format!("/req/{token}"),
        "application/json",
        &payload,
    );
    assert_eq!(status, 404, "expired tokens are gone, not merely undecided");
}

#[test]
fn html_page_offers_deep_link() {
    let f = fixture();
    let (token, _) = f.store.create(request(60), "pacman -Syu".into()).unwrap();

    let (status, body) = call(f.port, "GET", &format!("/req/{token}"), "text/html", "");
    assert_eq!(status, 200);
    assert!(body.contains("frosskey://approve?url="));
    assert!(body.contains("pacman -Syu"));

    // default (no html) must stay JSON for the app
    let (status, body) = call(f.port, "GET", &format!("/req/{token}"), "*/*", "");
    assert_eq!(status, 200);
    assert!(
        body.starts_with('{'),
        "app clients must get JSON, got: {body}"
    );
}

#[test]
fn health_reports_device_count() {
    let f = fixture();
    let (status, body) = call(f.port, "GET", "/healthz", "application/json", "");
    assert_eq!(status, 200);
    assert!(body.contains("\"devices\":1"));
}

#[test]
fn short_code_resolves_to_the_same_request() {
    let f = fixture();
    let (token, signing) = f
        .store
        .create(request(60), "mysql -p secret".into())
        .unwrap();
    let code = f.store.snapshot(&token).unwrap().code;
    assert_eq!(code.len(), 8, "short codes must stay typeable");

    // the short form must serve the same details
    let (status, body) = call(f.port, "GET", &format!("/r/{code}"), "application/json", "");
    assert_eq!(status, 200);
    assert!(body.contains(&token));
    assert!(body.contains(&code));

    // and accept the approval
    let signature = fross_key_keys::sign(&f.key, signing.as_bytes());
    let payload = format!("{{\"signature\":\"{signature}\"}}");
    let (status, _) = call(
        f.port,
        "POST",
        &format!("/r/{code}"),
        "application/json",
        &payload,
    );
    assert_eq!(status, 200);

    // single use still holds across both identifiers
    let (status, _) = call(
        f.port,
        "POST",
        &format!("/req/{token}"),
        "application/json",
        &payload,
    );
    assert_eq!(status, 409);

    // unknown short code
    let (status, _) = call(f.port, "GET", "/r/deadbeef", "application/json", "");
    assert_eq!(status, 404);
}
