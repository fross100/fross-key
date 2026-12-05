//! FrossKey daemon.
//!
//! Listens on two surfaces:
//!   1. a unix socket for the PAM module (root only, never network I/O in-process)
//!   2. plain HTTP on 127.0.0.1, fronted by `tailscale serve` (or by the LAN
//!      listener once M2 adds it)
//!
//! The security boundary is the device signature over a single-use token and
//! nonce. The network only carries the request.

mod config;
mod http;
mod ipc;
mod store;

use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn main() {
    let cfg = Arc::new(config::Config::from_env());
    let store = Arc::new(store::Store::new());

    {
        let cfg = Arc::clone(&cfg);
        let store = Arc::clone(&store);
        thread::spawn(move || {
            if let Err(e) = http::serve(cfg, store) {
                eprintln!("fross-keyd: http server failed: {e}");
            }
        });
    }

    {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(60));
                store.sweep();
            }
        });
    }

    if let Err(e) = ipc::serve(Arc::clone(&cfg), store) {
        eprintln!("fross-keyd: ipc server failed: {e}");
        std::process::exit(1);
    }
}
