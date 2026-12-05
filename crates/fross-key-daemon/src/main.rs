//! FrossKey daemon (skeleton).
//!
//! M1 scope:
//!   - hold pending requests keyed by single-use token (60 s TTL)
//!   - `GET  /req/<token>`  -> request details for the phone
//!   - `POST /req/<token>`  -> signed approval, verified against enrolled devices
//!   - unix socket for `pam_fross_key` (root only, SO_PEERCRED checked)
//!
//! This skeleton binds only 127.0.0.1 and answers `/healthz`, which is enough to
//! prove the `tailscale serve` path end to end before any crypto lands.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

const BIND: &str = "127.0.0.1:8722";

fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind(BIND)?;
    eprintln!("fross-keyd (skeleton) listening on http://{BIND}");

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request_line = String::new();
        let _ = reader.read_line(&mut request_line);
        let path = request_line.split_whitespace().nth(1).unwrap_or("/");

        // Drain headers so the connection closes cleanly.
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
        }

        let (status, body) = match path {
            "/healthz" => ("200 OK", "ok\n"),
            _ => ("404 Not Found", "not implemented\n"),
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }
    Ok(())
}
