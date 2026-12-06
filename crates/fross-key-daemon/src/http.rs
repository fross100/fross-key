use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use serde_json::json;

use crate::audit::Audit;
use crate::config::Config;
use crate::store::Store;

/// (status, content type, body)
type Reply = (&'static str, &'static str, String);

pub fn serve(cfg: Arc<Config>, store: Arc<Store>, audit: Arc<Audit>) -> std::io::Result<()> {
    let listener = TcpListener::bind(&cfg.bind)?;
    serve_on(listener, cfg, store, audit)
}

/// Serve on an already-bound listener. Split out so integration tests can bind
/// port 0 and learn the real port.
pub fn serve_on(
    listener: TcpListener,
    cfg: Arc<Config>,
    store: Arc<Store>,
    audit: Arc<Audit>,
) -> std::io::Result<()> {
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into());
    eprintln!("fross-keyd: http on http://{addr}");
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let cfg = Arc::clone(&cfg);
        let store = Arc::clone(&store);
        let audit = Arc::clone(&audit);
        std::thread::spawn(move || {
            if let Err(e) = handle(stream, &cfg, &store, &audit) {
                eprintln!("fross-keyd: http handler error: {e}");
            }
        });
    }
    Ok(())
}

fn handle(
    mut stream: TcpStream,
    cfg: &Config,
    store: &Store,
    audit: &Audit,
) -> std::io::Result<()> {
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
    let mut wants_html = false;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        } else if lower.starts_with("accept:") && lower.contains("text/html") {
            wants_html = true;
        }
    }
    let mut body = vec![0u8; content_length.min(64 * 1024)];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let (status, content_type, payload) =
        route(&method, &path, wants_html, &body, cfg, store, audit);
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn route(
    method: &str,
    path: &str,
    wants_html: bool,
    body: &[u8],
    cfg: &Config,
    store: &Store,
    audit: &Audit,
) -> Reply {
    // `/r/<code>` is the short form shown in the PAM prompt; `/req/<token>` is the
    // canonical one the app uses. Both resolve to the same request.
    let normalized = match path.strip_prefix("/r/") {
        Some(rest) => format!("/req/{rest}"),
        None => path.to_string(),
    };
    let path = normalized.as_str();

    match (method, path) {
        ("GET", "/healthz") => {
            json_reply("200 OK", json!({"ok": true, "devices": device_count(cfg)}))
        }
        // Structured version for the Shortcuts app: fields it can branch on.
        ("GET", "/next.json") => {
            let next = store
                .tokens()
                .into_iter()
                .filter_map(|token| store.snapshot(&token))
                .find(|snapshot| snapshot.status == "pending");
            match next {
                Some(snapshot) => {
                    let base = cfg.base_url.trim_end_matches('/');
                    let https_url = format!("{base}/r/{}", snapshot.code);
                    json_reply(
                        "200 OK",
                        json!({
                            "code": snapshot.code,
                            "url": https_url,
                            "deep_link": format!(
                                "frosskey://approve?url={}",
                                percent_encode(&https_url)
                            ),
                            "cmd": snapshot.cmd_text,
                            "service": snapshot.service,
                            "user": snapshot.user,
                            "host": snapshot.host,
                            "expires": snapshot.expires,
                        }),
                    )
                }
                None => json_reply("200 OK", json!({})),
            }
        }
        // One-line answer for the iOS Shortcuts app: either a `frosskey://` deep
        // link to the oldest pending request, or an empty body. Deliberately
        // text/plain so the shortcut needs no JSON parsing.
        ("GET", "/next") => {
            let next = store
                .tokens()
                .into_iter()
                .filter_map(|token| store.snapshot(&token))
                .find(|snapshot| snapshot.status == "pending");
            match next {
                Some(snapshot) => {
                    let base = cfg.base_url.trim_end_matches('/');
                    let https_url = format!("{base}/r/{}", snapshot.code);
                    let deep_link =
                        format!("frosskey://approve?url={}", percent_encode(&https_url));
                    if wants_html {
                        // A browser (or a Shortcut opening this URL) lands here; jump
                        // straight into the app, with a button as the fallback because
                        // iOS may refuse an automatic custom-scheme navigation.
                        let body = format!(
                            "<p>Opening FrossKey…</p>
                             <p><a class=\"btn\" href=\"{deep}\">Open FrossKey</a></p>
                             <p class=\"hint\">{cmd}</p>
                             <script>location.href=\"{deep}\";</script>",
                            deep = escape_attr(&deep_link),
                            cmd = escape(&snapshot.cmd_text)
                        );
                        (
                            "200 OK",
                            "text/html; charset=utf-8",
                            page("Approval waiting", &body),
                        )
                    } else {
                        ("200 OK", "text/plain; charset=utf-8", deep_link)
                    }
                }
                None if wants_html => (
                    "200 OK",
                    "text/html; charset=utf-8",
                    page(
                        "Nothing waiting",
                        "<p>No pending FrossKey request.</p>
                         <p class=\"hint\">Run <code>sudo</code> and open this again.</p>",
                    ),
                ),
                None => ("200 OK", "text/plain; charset=utf-8", String::new()),
            }
        }
        ("GET", "/pending") => {
            let items: Vec<_> = store
                .tokens()
                .into_iter()
                .filter_map(|t| store.snapshot(&t))
                .filter(|s| s.status == "pending")
                .map(|s| snapshot_json_with_url(s, cfg))
                .collect();
            json_reply("200 OK", json!({"pending": items}))
        }
        ("GET", p) if p.starts_with("/req/") => match store
            .resolve(&p[5..])
            .and_then(|token| store.snapshot(&token))
        {
            Some(snapshot) if wants_html => (
                "200 OK",
                "text/html; charset=utf-8",
                approval_page(&snapshot, cfg),
            ),
            Some(snapshot) => json_reply("200 OK", snapshot_json_with_url(snapshot, cfg)),
            None if wants_html => (
                "404 Not Found",
                "text/html; charset=utf-8",
                page(
                    "Unknown request",
                    "This approval link has expired or was already used.",
                ),
            ),
            None => json_reply(
                "404 Not Found",
                json!({"error": "unknown or expired token"}),
            ),
        },
        ("POST", p) if p.starts_with("/req/") && p.ends_with("/deny") => {
            let token = &p[5..p.len() - 5];
            let resolved = store.resolve(token);
            if resolved
                .as_deref()
                .and_then(|t| store.snapshot(t))
                .map(|s| s.status == "expired")
                .unwrap_or(true)
            {
                return json_reply(
                    "404 Not Found",
                    json!({"error": "unknown or expired token"}),
                );
            }
            if resolved.as_deref().map(|t| store.deny(t)).unwrap_or(false) {
                if let Some(snapshot) = resolved.as_deref().and_then(|t| store.snapshot(t)) {
                    audit.record(
                        "denied",
                        token,
                        &[("service", &snapshot.service), ("user", &snapshot.user)],
                    );
                }
                json_reply("200 OK", json!({"status": "denied"}))
            } else {
                json_reply("409 Conflict", json!({"error": "not pending"}))
            }
        }
        ("POST", "/preauth") => preauth(body, cfg, store, audit),
        ("POST", p) if p.starts_with("/req/") => approve(&p[5..], body, cfg, store, audit),
        _ => json_reply("404 Not Found", json!({"error": "no such route"})),
    }
}

/// Create an approval that exists before it is needed (lock screen).
fn preauth(body: &[u8], cfg: &Config, store: &Store, audit: &Audit) -> Reply {
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) else {
        return json_reply("400 Bad Request", json!({"error": "malformed json"}));
    };
    let service = payload
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("omarchy-lock-password");
    let user = match payload.get("user").and_then(|v| v.as_str()) {
        Some(u) => u,
        None => return json_reply("400 Bad Request", json!({"error": "missing user"})),
    };
    let ttl = payload
        .get("ttl")
        .and_then(|v| v.as_u64())
        .unwrap_or(300)
        .clamp(30, 900);

    let issued = crate::store::now();
    let mut nonce = [0u8; 32];
    use rand_core::RngCore;
    rand_core::OsRng.fill_bytes(&mut nonce);
    let request = fross_key_proto::Request {
        service: service.to_string(),
        user: user.to_string(),
        tty: "-".into(),
        host: "preauth".into(),
        cmd_digest: [0u8; 32],
        nonce,
        issued,
        expires: issued + ttl,
    };

    match store.create_preauth(request, "unlock".into()) {
        Ok((token, _signing)) => {
            let code = store
                .snapshot(&token)
                .map(|s| s.code)
                .unwrap_or_else(|| token.clone());
            let url = format!("{}/r/{}", cfg.base_url.trim_end_matches('/'), code);
            audit.record(
                "preauth_created",
                &token,
                &[("service", service), ("user", user)],
            );
            json_reply("200 OK", json!({"token": token, "code": code, "url": url}))
        }
        Err(e) => json_reply("400 Bad Request", json!({"error": e.to_string()})),
    }
}

fn approve(id: &str, body: &[u8], cfg: &Config, store: &Store, audit: &Audit) -> Reply {
    let Some(token) = store.resolve(id) else {
        return json_reply(
            "404 Not Found",
            json!({"error": "unknown or expired token"}),
        );
    };
    let token = token.as_str();
    let Some(snapshot) = store.snapshot(token) else {
        return json_reply(
            "404 Not Found",
            json!({"error": "unknown or expired token"}),
        );
    };
    // An expired token is indistinguishable from an unknown one: no oracle that
    // the request ever existed.
    if snapshot.status == "expired" {
        return json_reply(
            "404 Not Found",
            json!({"error": "unknown or expired token"}),
        );
    }
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) else {
        return json_reply("400 Bad Request", json!({"error": "malformed json"}));
    };
    let Some(sig) = payload.get("signature").and_then(|v| v.as_str()) else {
        return json_reply("400 Bad Request", json!({"error": "missing signature"}));
    };

    // Verify against the canonical line stored at creation time — never re-encode
    // from the parsed request, so canonicalisation cannot drift between sides.
    let devices = match fross_key_keys::load_devices(&cfg.devices) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("fross-keyd: cannot load devices: {e}");
            return json_reply(
                "500 Internal Server Error",
                json!({"error": "device store unreadable"}),
            );
        }
    };

    match fross_key_keys::verify_any(&devices, snapshot.signing.as_bytes(), sig) {
        Ok(Some(device_id)) => {
            if store.approve(token, &device_id) {
                audit.record(
                    "approved",
                    token,
                    &[
                        ("service", &snapshot.service),
                        ("user", &snapshot.user),
                        ("device_id", &device_id),
                    ],
                );
                json_reply(
                    "200 OK",
                    json!({"status": "approved", "device_id": device_id}),
                )
            } else {
                json_reply(
                    "409 Conflict",
                    json!({"error": "already decided or expired"}),
                )
            }
        }
        Ok(None) => json_reply(
            "403 Forbidden",
            json!({"error": "signature does not match any enrolled device"}),
        ),
        Err(e) => json_reply("400 Bad Request", json!({"error": e.to_string()})),
    }
}

/// Phone-reachable URL for a request, as a QR would encode it.
fn snapshot_json_with_url(s: crate::store::Snapshot, cfg: &Config) -> serde_json::Value {
    let url = format!("{}/r/{}", cfg.base_url.trim_end_matches('/'), s.code);
    let mut value = snapshot_json(s);
    if let Some(object) = value.as_object_mut() {
        object.insert("url".into(), serde_json::json!(url));
    }
    value
}

fn snapshot_json(s: crate::store::Snapshot) -> serde_json::Value {
    json!({
        "token": s.token,
        "code": s.code,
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

fn json_reply(status: &'static str, value: serde_json::Value) -> Reply {
    (status, "application/json", value.to_string())
}

fn device_count(cfg: &Config) -> usize {
    fross_key_keys::load_devices(&cfg.devices)
        .map(|d| d.len())
        .unwrap_or(0)
}

// ------------------------------------------------------------------ html

fn approval_page(snapshot: &crate::store::Snapshot, cfg: &Config) -> String {
    let base = cfg.base_url.trim_end_matches('/');
    let https_url = format!("{base}/r/{}", snapshot.code);
    let deep_link = format!("frosskey://approve?url={}", percent_encode(&https_url));

    let body = format!(
        "<p class=\"cmd\">{cmd}</p>
         <dl>
           <dt>service</dt><dd>{service}</dd>
           <dt>user</dt><dd>{user}</dd>
           <dt>host</dt><dd>{host}</dd>
           <dt>tty</dt><dd>{tty}</dd>
           <dt>status</dt><dd>{status}</dd>
         </dl>
         <p><a class=\"btn\" href=\"{deep_link}\">Open FrossKey</a></p>
         <p class=\"hint\">If the app is not installed, copy this link into it:<br><code>{https_url}</code></p>
         <p class=\"hint\">Requests expire {expires}.</p>",
        cmd = escape(&snapshot.cmd_text),
        service = escape(&snapshot.service),
        user = escape(&snapshot.user),
        host = escape(&snapshot.host),
        tty = escape(&snapshot.tty),
        status = escape(snapshot.status),
        deep_link = escape_attr(&deep_link),
        https_url = escape(&https_url),
        expires = expires_in(snapshot.expires),
    );
    page(&format!("{} on {}", snapshot.service, snapshot.host), &body)
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>{title}</title>
<style>
:root{{color-scheme:light dark}}
body{{font:16px/1.5 -apple-system,system-ui,sans-serif;max-width:34rem;margin:0 auto;padding:2rem 1.25rem}}
h1{{font-size:1.35rem;margin:0 0 1rem}}
.cmd{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:1.1rem;background:#8883;padding:.75rem;border-radius:.6rem;overflow-wrap:anywhere}}
dl{{display:grid;grid-template-columns:auto 1fr;gap:.25rem .75rem;margin:1rem 0}}
dt{{color:#888}}
dd{{margin:0;font-family:ui-monospace,monospace}}
.btn{{display:inline-block;background:#0a7;color:#fff;text-decoration:none;padding:.75rem 1.25rem;border-radius:.6rem;font-weight:600}}
.hint{{color:#888;font-size:.9rem}}
code{{overflow-wrap:anywhere}}
</style></head><body><h1>{title}</h1>{body}</body></html>",
        title = escape(title),
        body = body
    )
}

fn expires_in(expires: u64) -> String {
    let now = crate::store::now();
    if expires <= now {
        "already".to_string()
    } else {
        format!("in {}s", expires - now)
    }
}

fn escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn escape_attr(input: &str) -> String {
    escape(input)
}

/// Percent-encode everything outside the unreserved set, so the nested URL
/// survives as a query parameter.
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}
