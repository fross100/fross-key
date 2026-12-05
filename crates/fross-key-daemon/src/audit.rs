//! Append-only audit trail.
//!
//! Command *text* is never logged — only its digest — because commands can carry
//! secrets on the command line (`mysql -p…`, `curl -H 'Authorization: …'`).
//! Tokens are logged as a truncated SHA-256 so log lines cannot be replayed.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

pub struct Audit {
    path: PathBuf,
}

impl Audit {
    pub fn new(path: PathBuf) -> Self {
        Audit { path }
    }

    /// `token_blake` is a convenience so callers do not have to import sha2.
    pub fn token_fingerprint(token: &str) -> String {
        let digest = Sha256::digest(token.as_bytes());
        fross_key_keys::to_hex(&digest)[..16].to_string()
    }

    pub fn record(&self, event: &str, token: &str, fields: &[(&str, &str)]) {
        let mut object = serde_json::Map::new();
        object.insert("ts".into(), serde_json::json!(crate::store::now()));
        object.insert("event".into(), serde_json::json!(event));
        object.insert(
            "token".into(),
            serde_json::json!(Self::token_fingerprint(token)),
        );
        for (k, v) in fields {
            object.insert((*k).into(), serde_json::json!(v));
        }

        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let line = serde_json::Value::Object(object).to_string();
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}
