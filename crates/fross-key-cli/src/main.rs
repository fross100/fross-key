//! FrossKey CLI.
//!
//! `ask` is the stand-in for the PAM module until M2: it speaks the same unix
//! socket protocol, prints the approval URL, and blocks for the answer.
//! `approve` is the stand-in for the iOS app until M3: it signs the canonical
//! request line with a file-backed dev key.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::Value;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("dev-key") => dev_key(&args[1..]),
        Some("ask") => ask(&args[1..]),
        Some("approve") => decide(&args[1..], false),
        Some("deny") => decide(&args[1..], true),
        Some("status") => status(),
        Some("pending") => pending(),
        Some("disable") => panic_switch(true),
        Some("enable") => panic_switch(false),
        Some("enroll") => enroll(&args[1..]),
        Some("preauth") => preauth(&args[1..]),
        Some("qr") => qr(&args[1..]),
        Some("log") => audit_log(&args[1..]),
        Some("doctor") => doctor(),
        Some("--version") | Some("-V") => {
            println!("fross-key {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            usage();
            0
        }
        Some(other) => {
            eprintln!("fross-key: unknown command '{other}'");
            2
        }
    };
    std::process::exit(code);
}

fn usage() {
    println!(
        "fross-key {}\n\n\
         Commands:\n\
         \x20 dev-key                 generate a dev signing key (M1 stand-in for the phone)\n\
         \x20 ask --cmd <text>        request approval (M1 stand-in for PAM)\n\
         \x20 approve <token|url>     sign and approve a pending request\n\
         \x20 deny <token|url>        sign and deny a pending request\n\
         \x20 status                  daemon health and enrolled device count\n\
         \x20 pending                 list pending requests\n\
         \x20 enroll <hex> [--id]    enroll a device public key\n\
         \x20 preauth [--service S]  pre-approve the next unlock of a service\n\
         \x20 qr [--cmd <text>]      draw a QR; with --cmd it creates the request first\n\
         \x20 disable                 panic switch: PAM falls back to password\n\
         \x20 enable                  undo the panic switch\n\
         \x20 log [n]                 recent audit entries (default 20)\n\
         \x20 doctor                  check daemon, tailnet, devices, audit\n\n\
         Env: FROSS_KEY_SOCKET, FROSS_KEY_BASE_URL, FROSS_KEY_DEVICES\n",
        env!("CARGO_PKG_VERSION")
    );
}

// ---------------------------------------------------------------- paths

fn data_dir() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
        .join("fross-key")
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_owned))
        })
        .map(|uid| uid == "0")
        .unwrap_or(false)
}

fn dev_root() -> PathBuf {
    data_dir().join("dev")
}

fn socket_path() -> PathBuf {
    if let Some(explicit) = std::env::var_os("FROSS_KEY_SOCKET") {
        return PathBuf::from(explicit);
    }
    // Prefer the installed system socket; the dev layout is only a fallback for a
    // machine where the daemon was never installed.
    let system = PathBuf::from("/run/fross-key/sock");
    if is_root() || system.exists() {
        system
    } else {
        dev_root().join("sock")
    }
}

fn devices_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("FROSS_KEY_DEVICES") {
        return PathBuf::from(explicit);
    }
    let system = PathBuf::from("/etc/fross-key/devices.d");
    if is_root() || system.exists() {
        system
    } else {
        dev_root().join("devices.d")
    }
}

fn base_url() -> String {
    std::env::var("FROSS_KEY_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8722".into())
}

fn dev_key_path() -> PathBuf {
    std::env::var("FROSS_KEY_DEV_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| dev_root().join("dev-key.hex"))
}

// ---------------------------------------------------------------- commands

fn dev_key(args: &[String]) -> i32 {
    let dir = args.first().map(PathBuf::from).unwrap_or_else(devices_dir);
    match fross_key_keys::generate_dev_key(&dir) {
        Ok(secret) => {
            let path = dev_key_path();
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = std::fs::write(&path, &secret) {
                eprintln!("cannot write {}: {e}", path.display());
                return 1;
            }
            restrict(&path);
            println!("dev key written to {}", path.display());
            println!("public key enrolled in {}/dev.pub", dir.display());
            0
        }
        Err(e) => {
            eprintln!("cannot generate dev key: {e}");
            1
        }
    }
}

/// 0600 without pulling in libc: std has Permissions on unix.
fn restrict(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

fn ask(args: &[String]) -> i32 {
    let mut cmd = None;
    let mut service = "sudo".to_string();
    let mut timeout_ms = 8000u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cmd" | "-c" => {
                cmd = args.get(i + 1).cloned();
                i += 2;
            }
            "--service" | "-s" => {
                if let Some(v) = args.get(i + 1) {
                    service = v.clone();
                }
                i += 2;
            }
            "--timeout" | "-t" => {
                if let Some(v) = args.get(i + 1).and_then(|v| v.parse().ok()) {
                    timeout_ms = v;
                }
                i += 2;
            }
            other => {
                cmd = Some(other.to_string());
                i += 1;
            }
        }
    }
    let Some(cmd) = cmd else {
        eprintln!("usage: fross-key ask --cmd \"<command>\" [--service sudo] [--timeout 8000]");
        return 2;
    };

    let payload = serde_json::json!({
        "service": service,
        "user": std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
        "tty": tty(),
        "host": hostname(),
        "cmd": cmd,
        "timeout_ms": timeout_ms,
    });

    let Ok(mut stream) = UnixStream::connect(socket_path()) else {
        eprintln!("cannot reach fross-keyd at {}", socket_path().display());
        return 1;
    };
    if writeln!(stream, "{payload}").is_err() {
        eprintln!("cannot talk to fross-keyd");
        return 1;
    }

    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        eprintln!("daemon closed the connection");
        return 1;
    }
    let first: Value = serde_json::from_str(&first).unwrap_or(Value::Null);

    if let Some(err) = first.get("error").and_then(Value::as_str) {
        println!("unavailable: {err}");
        return 3;
    }
    let url = first
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    println!("🔐 FrossKey: approve at");
    println!("   {url}");
    println!("   ({cmd})");

    let start = Instant::now();
    let mut second = String::new();
    if reader.read_line(&mut second).unwrap_or(0) == 0 {
        eprintln!("daemon closed the connection");
        return 1;
    }
    let second: Value = serde_json::from_str(&second).unwrap_or(Value::Null);
    let status = second
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let elapsed = start.elapsed();

    match status {
        "approved" => {
            let device = second
                .get("device_id")
                .and_then(Value::as_str)
                .unwrap_or("?");
            println!("approved by {device} in {} ms", elapsed.as_millis());
            0
        }
        other => {
            println!("{other} after {} ms", elapsed.as_millis());
            4
        }
    }
}

fn decide(args: &[String], deny: bool) -> i32 {
    let Some(arg) = args.first() else {
        eprintln!(
            "usage: fross-key {} <token|url>",
            if deny { "deny" } else { "approve" }
        );
        return 2;
    };
    let token = arg.rsplit('/').next().unwrap_or(arg);
    let url = format!("{}/req/{}", base_url().trim_end_matches('/'), token);

    let Ok((status, body)) = http("GET", &url, None) else {
        eprintln!("cannot reach daemon at {url}");
        return 1;
    };
    if status != 200 {
        eprintln!("daemon said {status}: {body}");
        return 1;
    }
    let details: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let signing = details
        .get("signing_bytes")
        .and_then(Value::as_str)
        .unwrap_or("");
    println!(
        "{} {}",
        details
            .get("service")
            .and_then(Value::as_str)
            .unwrap_or("?"),
        details.get("cmd").and_then(Value::as_str).unwrap_or("?")
    );
    println!(
        "  host {} user {} tty {}",
        details.get("host").and_then(Value::as_str).unwrap_or("?"),
        details.get("user").and_then(Value::as_str).unwrap_or("?"),
        details.get("tty").and_then(Value::as_str).unwrap_or("?")
    );

    if deny {
        let endpoint = format!("{url}/deny");
        return match http("POST", &endpoint, Some("{}")) {
            Ok((200, _)) => {
                println!("denied");
                0
            }
            Ok((code, body)) => {
                eprintln!("daemon said {code}: {body}");
                1
            }
            Err(_) => 1,
        };
    }

    let key = match fross_key_keys::load_dev_signing_key(&dev_key_path()) {
        Ok(k) => k,
        Err(_) => {
            eprintln!(
                "no dev key at {} — run: fross-key dev-key",
                dev_key_path().display()
            );
            return 1;
        }
    };
    let signature = fross_key_keys::sign(&key, signing.as_bytes());
    let payload = serde_json::json!({"signature": signature}).to_string();

    match http("POST", &url, Some(&payload)) {
        Ok((200, body)) => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            println!(
                "approved as {}",
                v.get("device_id").and_then(Value::as_str).unwrap_or("dev")
            );
            0
        }
        Ok((code, body)) => {
            eprintln!("daemon said {code}: {body}");
            1
        }
        Err(e) => {
            eprintln!("request failed: {e}");
            1
        }
    }
}

fn status() -> i32 {
    match http(
        "GET",
        &format!("{}/healthz", base_url().trim_end_matches('/')),
        None,
    ) {
        Ok((200, body)) => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            println!(
                "daemon: ok, devices: {}",
                v.get("devices").and_then(Value::as_u64).unwrap_or(0)
            );
            0
        }
        Ok((code, body)) => {
            eprintln!("daemon: {code} {body}");
            1
        }
        Err(e) => {
            eprintln!("daemon unreachable: {e}");
            1
        }
    }
}

fn pending() -> i32 {
    match http(
        "GET",
        &format!("{}/pending", base_url().trim_end_matches('/')),
        None,
    ) {
        Ok((200, body)) => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let items = v
                .get("pending")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if items.is_empty() {
                println!("no pending requests");
            }
            for item in items {
                println!(
                    "{}  {}  {}  ({})",
                    item.get("token").and_then(Value::as_str).unwrap_or("?"),
                    item.get("service").and_then(Value::as_str).unwrap_or("?"),
                    item.get("cmd").and_then(Value::as_str).unwrap_or("?"),
                    item.get("host").and_then(Value::as_str).unwrap_or("?"),
                );
            }
            0
        }
        Ok((code, body)) => {
            eprintln!("{code}: {body}");
            1
        }
        Err(e) => {
            eprintln!("daemon unreachable: {e}");
            1
        }
    }
}

fn enroll(args: &[String]) -> i32 {
    let mut hex = None;
    let mut id = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--id" | "-i" => {
                id = args.get(i + 1).cloned();
                i += 2;
            }
            other => {
                hex = Some(other.to_string());
                i += 1;
            }
        }
    }
    let Some(hex) = hex else {
        eprintln!("usage: fross-key enroll <public-key-hex> [--id name]");
        return 2;
    };

    // Reject anything that is not a valid P-256 point before it reaches disk.
    if let Err(e) = fross_key_keys::parse_public_key(hex.trim()) {
        eprintln!("invalid public key: {e}");
        return 1;
    }

    let id = id.unwrap_or_else(|| "phone".to_string());
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        eprintln!("invalid device id: use letters, digits, '-' or '_'");
        return 2;
    }

    let dir = devices_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create {}: {e}", dir.display());
        return 1;
    }
    let path = dir.join(format!("{id}.pub"));
    if let Err(e) = std::fs::write(&path, format!("{}\n", hex.trim())) {
        eprintln!("cannot write {}: {e}", path.display());
        return 1;
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));

    println!("enrolled '{id}' -> {}", path.display());
    0
}

fn disabled_path() -> PathBuf {
    if let Some(explicit) = std::env::var_os("FROSS_KEY_DISABLED") {
        return PathBuf::from(explicit);
    }
    let system = PathBuf::from("/etc/fross-key");
    if is_root() || system.exists() {
        system
    } else {
        dev_root().join("disabled")
    }
}

fn panic_switch(disable: bool) -> i32 {
    // Any local user may flip this: disabling only falls back to the password.
    let endpoint = if disable { "/disable" } else { "/enable" };
    if let Ok((200, body)) = http(
        "POST",
        &format!("{}{endpoint}", base_url().trim_end_matches('/')),
        Some("{}"),
    ) {
        let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let disabled = value
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(disable);
        if disabled {
            println!("FrossKey disabled: PAM falls back to the password");
            println!("re-enable with: fross-key enable");
        } else {
            println!("FrossKey enabled");
        }
        return 0;
    }

    // Daemon unreachable (or too old): fall back to the file, which needs root.
    let path = disabled_path();
    if disable {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match std::fs::write(&path, b"disabled by fross-key disable\n") {
            Ok(_) => {
                println!("disabled: {} exists", path.display());
                println!("pam_fross_key will return AUTHINFO_UNAVAIL; passwords still work");
                0
            }
            Err(e) => {
                eprintln!("cannot create {}: {e}", path.display());
                1
            }
        }
    } else {
        match std::fs::remove_file(&path) {
            Ok(_) => {
                println!("enabled: removed {}", path.display());
                0
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("already enabled");
                0
            }
            Err(e) => {
                eprintln!("cannot remove {}: {e}", path.display());
                1
            }
        }
    }
}

/// Connect to the daemon, submit a request, and return the reader plus its URL.
fn start_request(
    cmd: &str,
    service: &str,
    timeout_ms: u64,
) -> Option<(BufReader<UnixStream>, String)> {
    let payload = serde_json::json!({
        "service": service,
        "user": std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
        "tty": tty(),
        "host": hostname(),
        "cmd": cmd,
        "timeout_ms": timeout_ms,
    });
    let stream = UnixStream::connect(socket_path()).ok()?;
    let mut writer = stream.try_clone().ok()?;
    writeln!(writer, "{payload}").ok()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let value: Value = serde_json::from_str(&line).ok()?;
    let url = value.get("url")?.as_str()?.to_string();
    Some((reader, url))
}

/// Draw a QR. With `--cmd` it creates the request first, so one command is enough:
/// `fross-key qr --cmd "pacman -Syu"`.
fn qr(args: &[String]) -> i32 {
    let mut cmd = None;
    let mut service = "sudo".to_string();
    let mut timeout_ms = 55000u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cmd" | "-c" => {
                cmd = args.get(i + 1).cloned();
                i += 2;
            }
            "--service" | "-s" => {
                if let Some(v) = args.get(i + 1) {
                    service = v.clone();
                }
                i += 2;
            }
            "--timeout" | "-t" => {
                if let Some(v) = args.get(i + 1).and_then(|v| v.parse().ok()) {
                    timeout_ms = v;
                }
                i += 2;
            }
            other => {
                cmd = Some(other.to_string());
                i += 1;
            }
        }
    }

    if let Some(cmd) = cmd {
        let Some((mut reader, url)) = start_request(&cmd, &service, timeout_ms) else {
            eprintln!("cannot reach fross-keyd at {}", socket_path().display());
            return 1;
        };
        println!("{cmd}");
        println!("{service}");
        println!();
        match render_qr(&url) {
            Some(art) => print!("{art}"),
            None => {
                eprintln!("cannot build QR");
                return 1;
            }
        }
        println!("{url}");
        println!();
        println!("waiting for approval…");

        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            eprintln!("daemon closed the connection");
            return 1;
        }
        let value: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        let status = value
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        println!("{status}");
        return if status == "approved" { 0 } else { 4 };
    }

    let body = match http(
        "GET",
        &format!("{}/pending", base_url().trim_end_matches('/')),
        None,
    ) {
        Ok((200, body)) => body,
        Ok((code, body)) => {
            eprintln!("daemon said {code}: {body}");
            return 1;
        }
        Err(e) => {
            eprintln!("daemon unreachable: {e}");
            return 1;
        }
    };

    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let items = value
        .get("pending")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let Some(item) = items.first() else {
        println!("no pending requests");
        return 0;
    };
    let Some(url) = item.get("url").and_then(Value::as_str) else {
        eprintln!("daemon did not provide a URL");
        return 1;
    };

    println!("{}", item.get("cmd").and_then(Value::as_str).unwrap_or("?"));
    println!(
        "{}",
        item.get("service").and_then(Value::as_str).unwrap_or("?")
    );
    println!();
    match render_qr(url) {
        Some(art) => print!("{art}"),
        None => {
            eprintln!("cannot build QR");
            return 1;
        }
    }
    println!("{url}");
    0
}

/// Two QR modules per character cell using half blocks, with a quiet zone.
fn render_qr(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    let dark =
        |x: usize, y: usize| y < width && x < width && colors[y * width + x] == qrcode::Color::Dark;

    const QUIET: usize = 2;
    let mut out = String::new();
    for _ in 0..QUIET {
        out.push_str(&" ".repeat(width + QUIET * 2));
        out.push('\n');
    }
    let mut y = 0;
    while y < width {
        out.push_str(&" ".repeat(QUIET));
        for x in 0..width {
            let top = dark(x, y);
            let bottom = dark(x, y + 1);
            out.push(match (top, bottom) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                (false, false) => ' ',
            });
        }
        out.push_str(&" ".repeat(QUIET));
        out.push('\n');
        y += 2;
    }
    for _ in 0..QUIET {
        out.push_str(&" ".repeat(width + QUIET * 2));
        out.push('\n');
    }
    Some(out)
}

fn preauth(args: &[String]) -> i32 {
    let mut service = "omarchy-lock-password".to_string();
    let mut ttl = 300u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--service" | "-s" => {
                if let Some(v) = args.get(i + 1) {
                    service = v.clone();
                }
                i += 2;
            }
            "--ttl" | "-t" => {
                if let Some(v) = args.get(i + 1).and_then(|v| v.parse().ok()) {
                    ttl = v;
                }
                i += 2;
            }
            _ => i += 1,
        }
    }

    let payload = serde_json::json!({
        "service": service,
        "user": std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
        "ttl": ttl,
    })
    .to_string();

    match http(
        "POST",
        &format!("{}/preauth", base_url().trim_end_matches('/')),
        Some(&payload),
    ) {
        Ok((200, body)) => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            println!("pre-authorised {} for {}s", service, ttl);
            println!(
                "  {}",
                v.get("url").and_then(Value::as_str).unwrap_or("(no url)")
            );
            0
        }
        Ok((code, body)) => {
            eprintln!("daemon said {code}: {body}");
            1
        }
        Err(e) => {
            eprintln!("daemon unreachable: {e}");
            1
        }
    }
}

fn audit_path() -> PathBuf {
    if let Some(explicit) = std::env::var_os("FROSS_KEY_AUDIT") {
        return PathBuf::from(explicit);
    }
    let system = PathBuf::from("/var/log/fross-key/audit.log");
    if is_root() || system.exists() {
        system
    } else {
        dev_root().join("audit.log")
    }
}

fn audit_log(args: &[String]) -> i32 {
    let limit: usize = args.first().and_then(|v| v.parse().ok()).unwrap_or(20);
    let path = audit_path();
    let Ok(content) = std::fs::read_to_string(&path) else {
        eprintln!("no audit log at {}", path.display());
        return 1;
    };
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        println!("audit log is empty");
        return 0;
    }
    for line in lines.iter().rev().take(limit).rev() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            println!("{line}");
            continue;
        };
        let ts = value
            .get("ts")
            .and_then(Value::as_u64)
            .map(fmt_time)
            .unwrap_or_else(|| "-".into());
        let field = |k: &str| {
            value
                .get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let event = field("event");
        let service = field("service");
        let user = field("user");
        let device = field("device_id");
        let elapsed = field("elapsed_ms");
        let token = field("token");

        let mut extra = String::new();
        if !device.is_empty() {
            extra.push_str(&format!(" device={device}"));
        }
        if !elapsed.is_empty() {
            extra.push_str(&format!(" {elapsed}ms"));
        }
        println!("{ts}  {event:<8} {service:<20} {user:<12} token={token}{extra}");
    }
    0
}

fn doctor() -> i32 {
    let mut problems = 0;
    let check = |ok: bool, label: &str, detail: String, problems: &mut i32| {
        if ok {
            println!("  ok    {label:<10} {detail}");
        } else {
            println!("  warn  {label:<10} {detail}");
            *problems += 1;
        }
    };

    println!("fross-key {}", env!("CARGO_PKG_VERSION"));

    let socket = socket_path();
    check(
        socket.exists(),
        "socket",
        socket.display().to_string(),
        &mut problems,
    );

    match http(
        "GET",
        &format!("{}/healthz", base_url().trim_end_matches('/')),
        None,
    ) {
        Ok((200, body)) => {
            let devices = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("devices").and_then(Value::as_u64))
                .unwrap_or(0);
            check(
                true,
                "daemon",
                format!("healthy, {devices} enrolled"),
                &mut problems,
            );
            check(
                devices > 0,
                "devices",
                format!("{devices} enrolled"),
                &mut problems,
            );
        }
        Ok((code, _)) => check(false, "daemon", format!("returned {code}"), &mut problems),
        Err(_) => check(
            false,
            "daemon",
            format!("unreachable at {}", base_url()),
            &mut problems,
        ),
    }

    let disabled = disabled_path();
    check(
        !disabled.exists(),
        "panic",
        if disabled.exists() {
            "disabled (password only)".into()
        } else {
            "active".into()
        },
        &mut problems,
    );

    match std::process::Command::new("tailscale")
        .args(["status", "--json"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let json: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            let dns = json
                .get("Self")
                .and_then(|s| s.get("DNSName"))
                .and_then(Value::as_str)
                .unwrap_or("?")
                .trim_end_matches('.')
                .to_string();
            check(true, "tailscale", dns, &mut problems);

            let serve = std::process::Command::new("tailscale")
                .args(["serve", "status"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            check(
                serve.contains("https://"),
                "serve",
                if serve.contains("https://") {
                    "configured".into()
                } else {
                    "no serve config (tailscale serve --bg 8722)".into()
                },
                &mut problems,
            );
        }
        _ => check(false, "tailscale", "not available".into(), &mut problems),
    }

    let audit = audit_path();
    check(
        audit.exists(),
        "audit",
        format!("{}", audit.display()),
        &mut problems,
    );

    if problems == 0 {
        println!("all checks passed");
        0
    } else {
        println!("{problems} check(s) need attention");
        1
    }
}

/// Unix seconds to `YYYY-MM-DD HH:MM:SSZ`, no dependencies.
fn fmt_time(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------- helpers

fn tty() -> String {
    // Only a real terminal counts; /dev/null and pipes are recorded as "-".
    let Ok(path) = std::fs::read_link("/proc/self/fd/0") else {
        return "-".into();
    };
    let s = path.to_string_lossy();
    if s.starts_with("/dev/pts/") || s.starts_with("/dev/tty") {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "-".into())
    } else {
        "-".into()
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".into())
}

/// Minimal HTTP/1.1 client for the local daemon. Plain http only; TLS is
/// terminated by `tailscale serve` in front of the daemon.
fn http(method: &str, url: &str, body: Option<&str>) -> std::io::Result<(u16, String)> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "only http:// is supported locally",
        )
    })?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let mut stream = std::net::TcpStream::connect(authority)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;

    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    #[test]
    fn qr_renders_blocks() {
        let art = super::render_qr("https://fromarchy.tailf2a03a.ts.net/r/1b9ec065").unwrap();
        assert!(art.contains('\u{2588}') || art.contains('\u{2580}') || art.contains('\u{2584}'));
        assert!(art.lines().count() > 12, "a URL should produce a dense QR");
    }
}
