//! FrossKey daemon.
//!
//! Listens on two surfaces:
//!   1. a unix socket for the PAM module (root only, never network I/O in-process)
//!   2. plain HTTP on 127.0.0.1, fronted by `tailscale serve`
//!
//! The security boundary is the device signature over a single-use token and
//! nonce. The network only carries the request.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use fross_key_daemon::audit::Audit;
use fross_key_daemon::config::Config;
use fross_key_daemon::store::Store;
use fross_key_daemon::{http, ipc};

fn main() {
    let cfg = Arc::new(Config::from_env());
    let store = Arc::new(Store::new());
    let audit = Arc::new(Audit::new(cfg.audit.clone()));

    {
        let cfg = Arc::clone(&cfg);
        let store = Arc::clone(&store);
        let audit = Arc::clone(&audit);
        thread::spawn(move || {
            if let Err(e) = http::serve(cfg, store, audit) {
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

    if let Err(e) = ipc::serve(Arc::clone(&cfg), store, audit) {
        eprintln!("fross-keyd: ipc server failed: {e}");
        std::process::exit(1);
    }
}
