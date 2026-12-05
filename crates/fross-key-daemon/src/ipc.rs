use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fross_key_proto::Request;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::audit::Audit;
use crate::config::Config;
use crate::store::{Outcome, Store, now};

/// What the PAM module (or `fross-key ask`) sends over the unix socket.
#[derive(Deserialize)]
struct Ask {
    service: String,
    user: String,
    #[serde(default)]
    tty: Option<String>,
    #[serde(default)]
    host: Option<String>,
    /// Empty for control actions such as `check_preauth`.
    #[serde(default)]
    cmd: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    /// `check_preauth` asks whether an approved unlock is already waiting.
    #[serde(default)]
    action: Option<String>,
}

pub fn serve(cfg: Arc<Config>, store: Arc<Store>, audit: Arc<Audit>) -> io::Result<()> {
    if let Some(dir) = cfg.socket.parent() {
        fs::create_dir_all(dir)?;
    }
    let _ = fs::remove_file(&cfg.socket);
    let listener = UnixListener::bind(&cfg.socket)?;

    // Root-owned, group-readable only. The PAM module runs as root.
    let _ = fs::set_permissions(
        &cfg.socket,
        std::os::unix::fs::PermissionsExt::from_mode(0o660),
    );
    eprintln!("fross-keyd: ipc on {}", cfg.socket.display());

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let cfg = Arc::clone(&cfg);
        let store = Arc::clone(&store);
        let audit = Arc::clone(&audit);
        std::thread::spawn(move || {
            if let Err(e) = handle(stream, &cfg, &store, &audit) {
                eprintln!("fross-keyd: ipc handler error: {e}");
            }
        });
    }
    Ok(())
}

fn handle(stream: UnixStream, cfg: &Config, store: &Store, audit: &Audit) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    let mut line = String::new();
    reader.read_line(&mut line)?;
    let ask: Ask = match serde_json::from_str(&line) {
        Ok(a) => a,
        Err(_) => {
            writeln!(writer, "{}", json!({"error": "malformed request"}))?;
            return Ok(());
        }
    };

    if ask.action.as_deref() == Some("check_preauth") {
        let taken = store.take_preauth(&ask.service, &ask.user);
        eprintln!(
            "fross-keyd: check_preauth service={} user={} -> {}",
            ask.service,
            ask.user,
            if taken.is_some() { "approved" } else { "none" }
        );
        let approved = taken.is_some();
        if let Some(token) = &taken {
            audit.record(
                "preauth_consumed",
                token,
                &[("service", &ask.service), ("user", &ask.user)],
            );
        }
        writeln!(
            writer,
            "{}",
            json!({"status": if approved { "approved" } else { "none" }})
        )?;
        return writer.flush();
    }

    if cfg.disabled.exists() {
        writeln!(writer, "{}", json!({"error": "disabled"}))?;
        writeln!(writer, "{}", json!({"status": "unavailable"}))?;
        return writer.flush();
    }

    let issued = now();
    let expires = issued + cfg.ttl_secs;
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let digest: [u8; 32] = Sha256::digest(ask.cmd.as_bytes()).into();

    let request = Request {
        service: ask.service,
        user: ask.user,
        tty: ask.tty.unwrap_or_else(|| "-".into()),
        host: ask.host.unwrap_or_else(|| "localhost".into()),
        cmd_digest: digest,
        nonce,
        issued,
        expires,
    };

    let labels = (
        request.service.clone(),
        request.user.clone(),
        request.host.clone(),
        fross_key_keys::to_hex(&digest),
    );

    let (token, _signing) = match store.create(request, ask.cmd.clone()) {
        Ok(v) => v,
        Err(e) => {
            writeln!(writer, "{}", json!({"error": e.to_string()}))?;
            return writer.flush();
        }
    };

    audit.record(
        "request",
        &token,
        &[
            ("service", &labels.0),
            ("user", &labels.1),
            ("host", &labels.2),
            ("cmd_digest", &labels.3),
        ],
    );

    let code = store
        .snapshot(&token)
        .map(|s| s.code)
        .unwrap_or_else(|| token.clone());
    let url = format!("{}/r/{}", cfg.base_url.trim_end_matches('/'), code);
    writeln!(
        writer,
        "{}",
        json!({"token": token, "url": url, "expires": expires})
    )?;
    writer.flush()?;

    let started = Instant::now();
    let timeout = Duration::from_millis(ask.timeout_ms.unwrap_or(8000).clamp(500, 300_000));
    let (status, device_id) = match store.wait(&token, timeout) {
        Outcome::Approved(id) => ("approved", Some(id)),
        Outcome::Denied => ("denied", None),
        Outcome::Expired => ("expired", None),
        Outcome::Timeout => ("timeout", None),
        Outcome::Unknown => ("unknown", None),
    };

    // Decisions are audited where they are taken (http.rs), so a late approval —
    // arriving after this waiter gave up — is still recorded. Only the outcomes
    // that never reach an approver are logged here.
    let elapsed = started.elapsed().as_millis().to_string();
    if matches!(status, "timeout" | "expired" | "unknown") {
        audit.record(
            status,
            &token,
            &[
                ("service", &labels.0),
                ("user", &labels.1),
                ("elapsed_ms", &elapsed),
            ],
        );
    }

    writeln!(
        writer,
        "{}",
        json!({"status": status, "device_id": device_id})
    )?;
    writer.flush()
}
