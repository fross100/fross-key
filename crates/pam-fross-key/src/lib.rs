//! `pam_fross_key.so` — asks the daemon for a signature from the enrolled phone.
//!
//! Invariants (see docs/THREAT-MODEL.md):
//!
//!   1. No network I/O. Only a root-owned unix socket to `fross-keyd`.
//!   2. Every failure maps to `PAM_AUTHINFO_UNAVAIL`, so the password path stays
//!      available. Only an explicit "denied" maps to `PAM_AUTH_ERR`.
//!   3. Never `PAM_ABORT` / `PAM_PERM` / `PAM_SUCCESS` on error.
//!   4. No panics: the module is linked into `sudo` with `panic = "abort"`.
//!
//! The command being authorised is read from `/proc/self/cmdline`: PAM modules run
//! *inside* the invoking process, so for `sudo pacman -Syu` this sees the sudo
//! argv directly. That binds the approval to the whole invocation, which is
//! stricter than binding to the post-option command.

mod ffi;

use core::ffi::{c_char, c_int, c_void};
use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr::null;
use std::time::Duration;

use ffi::*;

const DEFAULT_SOCKET: &str = "/run/fross-key/sock";
const DEFAULT_DISABLED: &str = "/etc/fross-key/disabled";
const DEFAULT_DEVICES: &str = "/etc/fross-key/devices.d";
const DEFAULT_TIMEOUT_MS: u64 = 8000;

struct Args {
    socket: PathBuf,
    timeout_ms: u64,
    disabled: PathBuf,
    devices: PathBuf,
    /// Lock screens: only accept an existing pre-approval, never create a request
    /// and never block. Keeps password unlock instant.
    preauth_only: bool,
    /// Render the approval URL as a scannable QR next to the link.
    qr: bool,
}

impl Args {
    fn default() -> Self {
        Args {
            socket: PathBuf::from(DEFAULT_SOCKET),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            disabled: PathBuf::from(DEFAULT_DISABLED),
            devices: PathBuf::from(DEFAULT_DEVICES),
            preauth_only: false,
            qr: false,
        }
    }
}

/// # Safety
/// `argv` must be a valid array of `argc` NUL-terminated C strings, as supplied
/// by libpam.
unsafe fn parse_args(argc: c_int, argv: *mut *const c_char) -> Args {
    let mut args = Args::default();
    if argv.is_null() || argc <= 0 {
        return args;
    }
    let slice = unsafe { std::slice::from_raw_parts(argv, argc as usize) };
    for entry in slice {
        if entry.is_null() {
            continue;
        }
        let raw = unsafe { CStr::from_ptr(*entry) };
        let Some(text) = raw.to_str().ok() else {
            continue;
        };
        if let Some(v) = text.strip_prefix("timeout=") {
            if let Ok(secs) = v.parse::<u64>() {
                args.timeout_ms = secs.clamp(1, 60) * 1000;
            }
        } else if let Some(v) = text.strip_prefix("socket=").filter(|v| !v.is_empty()) {
            args.socket = PathBuf::from(v);
        } else if let Some(v) = text.strip_prefix("disabled=").filter(|v| !v.is_empty()) {
            args.disabled = PathBuf::from(v);
        } else if let Some(v) = text.strip_prefix("devices=").filter(|v| !v.is_empty()) {
            args.devices = PathBuf::from(v);
        } else if text == "preauth_only" {
            args.preauth_only = true;
        } else if text == "qr" {
            args.qr = true;
        }
    }
    args
}

/// # Safety
/// `pamh` must be a valid PAM handle.
unsafe fn item_string(pamh: PamHandle, item_type: c_int) -> Option<String> {
    let mut ptr: *const c_void = null();
    let rc = unsafe { pam_get_item(pamh, item_type, &mut ptr) };
    if rc != PAM_SUCCESS || ptr.is_null() {
        return None;
    }
    let c = unsafe { CStr::from_ptr(ptr as *const c_char) };
    c.to_str().ok().map(str::to_owned)
}

/// # Safety
/// `pamh` must be a valid PAM handle.
unsafe fn user(pamh: PamHandle) -> Option<String> {
    let mut ptr: *const c_char = null();
    let rc = unsafe { pam_get_user(pamh, &mut ptr, null()) };
    if rc != PAM_SUCCESS || ptr.is_null() {
        return None;
    }
    let c = unsafe { CStr::from_ptr(ptr) };
    c.to_str().ok().map(str::to_owned)
}

/// Best-effort description of what is being authorised.
fn command_description(service: &str) -> String {
    let raw = std::fs::read("/proc/self/cmdline").unwrap_or_default();
    let parts: Vec<&str> = raw
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .collect();

    let Some(argv0) = parts.first() else {
        return service.to_string();
    };
    let program = argv0.rsplit('/').next().unwrap_or(argv0);

    match program {
        "sudo" | "sudoedit" | "doas" | "pkexec" | "su" => {
            let rest = &parts[1..];
            if rest.is_empty() {
                format!("{service} (interactive)")
            } else {
                rest.join(" ")
            }
        }
        // Screen lock and other services have no meaningful command line.
        _ => format!("{service}: sign in"),
    }
}

/// Two QR modules per character cell using half blocks, with a quiet zone.
/// Same renderer as `fross-key qr`; kept local so the module stays a single file.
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

/// Ask the daemon whether an approved pre-authorisation exists, consuming it.
fn preauth_approved(socket: &std::path::Path, service: &str, user: &str) -> bool {
    let Ok(stream) = UnixStream::connect(socket) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let Ok(mut writer) = stream.try_clone() else {
        return false;
    };
    let payload = serde_json::json!({
        "action": "check_preauth",
        "service": service,
        "user": user,
    });
    if writeln!(writer, "{payload}").is_err() {
        return false;
    }

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(&line)
        .ok()
        .and_then(|v| {
            v.get("status")
                .and_then(|s| s.as_str())
                .map(|s| s == "approved")
        })
        .unwrap_or(false)
}

/// # Safety
/// `pamh` must be a valid PAM handle.
unsafe fn show(pamh: PamHandle, text: &str) {
    let Ok(c_text) = CString::new(text) else {
        return;
    };
    let fmt = c"%s";
    let _ = unsafe {
        pam_prompt(
            pamh,
            PAM_TEXT_INFO,
            null::<*mut c_char>() as *mut *mut c_char,
            fmt.as_ptr(),
            c_text.as_ptr(),
        )
    };
}

/// # Safety
/// Called by libpam with a valid handle. Anything else is a programming error in
/// the caller, not something this module can recover from.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: PamHandle,
    _flags: c_int,
    argc: c_int,
    argv: *mut *const c_char,
) -> c_int {
    let args = unsafe { parse_args(argc, argv) };
    eprintln!("fross-key pam: entered, preauth_only={}", args.preauth_only);

    if args.disabled.exists() {
        return PAM_AUTHINFO_UNAVAIL;
    }

    // With no enrolled device there is nothing to verify against: stay out of the
    // way so password auth still works on a fresh install.
    // Unreadable is not the same as empty: the lock screen runs as the desktop
    // user and may not be able to list /etc/fross-key/devices.d. In that case ask
    // the daemon (which runs as root) instead of silently disabling ourselves.
    let enrolled = match std::fs::read_dir(&args.devices) {
        Ok(dir) => dir
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("pub"))
            .count(),
        Err(_) => 1,
    };
    if enrolled == 0 {
        return PAM_AUTHINFO_UNAVAIL;
    }

    let Some(username) = (unsafe { user(pamh) }) else {
        return PAM_AUTHINFO_UNAVAIL;
    };
    let service = unsafe { item_string(pamh, PAM_SERVICE) }.unwrap_or_else(|| "unknown".into());
    let tty = unsafe { item_string(pamh, PAM_TTY) }.unwrap_or_else(|| "-".into());
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".into());

    // A pre-authorisation (created when the screen locked) makes the unlock
    // instant: no request, no waiting, no invisible prompt.
    if preauth_approved(&args.socket, &service, &username) {
        return PAM_SUCCESS;
    }
    if args.preauth_only {
        // No approval waiting: let the password through immediately.
        return PAM_AUTHINFO_UNAVAIL;
    }

    let cmd = command_description(&service);
    let payload = serde_json::json!({
        "service": service,
        "user": username,
        "tty": tty,
        "host": host,
        "cmd": cmd,
        "timeout_ms": args.timeout_ms,
    });

    let Ok(stream) = UnixStream::connect(&args.socket) else {
        return PAM_AUTHINFO_UNAVAIL;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(args.timeout_ms + 2000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));

    let Ok(mut writer) = stream.try_clone() else {
        return PAM_AUTHINFO_UNAVAIL;
    };
    if writeln!(writer, "{payload}").is_err() {
        return PAM_AUTHINFO_UNAVAIL;
    }

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return PAM_AUTHINFO_UNAVAIL;
    }

    let first: serde_json::Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(_) => return PAM_AUTHINFO_UNAVAIL,
    };

    if first.get("error").is_some() {
        return PAM_AUTHINFO_UNAVAIL;
    }
    if let Some(url) = first.get("url").and_then(|v| v.as_str()) {
        let mut message = format!("FrossKey: approve at {url}");
        if args.qr {
            if let Some(art) = render_qr(url) {
                message.push('\n');
                message.push_str(&art);
            }
        }
        unsafe { show(pamh, &message) };
    }

    line.clear();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return PAM_AUTHINFO_UNAVAIL;
    }
    let second: serde_json::Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(_) => return PAM_AUTHINFO_UNAVAIL,
    };

    match second.get("status").and_then(|v| v.as_str()) {
        Some("approved") => PAM_SUCCESS,
        Some("denied") => PAM_AUTH_ERR,
        _ => PAM_AUTHINFO_UNAVAIL,
    }
}

/// Credential management is a no-op: the factor is verified per authentication.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _pamh: PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

/// Account management is left to the rest of the stack.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_acct_mgmt(
    _pamh: PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

#[cfg(test)]
mod tests {
    #[test]
    fn qr_renderer_produces_blocks() {
        let art = super::render_qr("https://fromarchy.tailf2a03a.ts.net/r/1b9ec065").unwrap();
        assert!(art.contains('\u{2588}') || art.contains('\u{2580}') || art.contains('\u{2584}'));
        assert!(art.lines().count() > 12);
    }
}
