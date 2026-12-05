//! FrossKey CLI (skeleton).
//!
//! Planned subcommands:
//!   pair     print a QR with {base_url, pairing token, daemon fingerprint}
//!   approve  dev approver: sign a pending request with a file-backed P-256 key
//!   status   show daemon health, enrolled devices, base URL in use
//!   doctor   tailscale health, cert expiry, socket permissions
//!   disable  panic switch: make pam_fross_key return AUTHINFO_UNAVAIL immediately

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") => println!("fross-key {}", env!("CARGO_PKG_VERSION")),
        Some("help") | Some("--help") | Some("-h") | None => usage(),
        Some(other) => {
            eprintln!("fross-key: '{other}' is not implemented yet (see PLAN.md M1)");
            std::process::exit(2);
        }
    }
}

fn usage() {
    println!(
        "fross-key {}\n\n\
         Usage: fross-key <command>\n\n\
         Commands:\n\
         \x20 pair      print pairing QR + token\n\
         \x20 approve   dev approver for M1 latency testing\n\
         \x20 status    daemon, devices, base URL\n\
         \x20 doctor    environment and certificate checks\n\
         \x20 disable   panic switch (password fallback only)\n",
        env!("CARGO_PKG_VERSION")
    );
}
