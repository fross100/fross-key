use std::collections::HashMap;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fross_key_proto::{ProtoError, Request};
use rand_core::{OsRng, RngCore};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Pending,
    Approved,
    Denied,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub token: String,
    /// Short, typeable alias for the same request (`/r/<code>`).
    pub code: String,
    /// True for an approval created in advance (lock screen), consumable once.
    pub preauth: bool,
    pub service: String,
    pub user: String,
    pub tty: String,
    pub host: String,
    pub cmd_text: String,
    pub signing: String,
    pub issued: u64,
    pub expires: u64,
    pub status: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Approved(String),
    Denied,
    Expired,
    Timeout,
    Unknown,
}

struct Record {
    snapshot: Snapshot,
    state: State,
    device_id: Option<String>,
    /// Pre-authorisations are one-shot: consumed by the first unlock that asks.
    consumed: bool,
}

pub struct Store {
    inner: Mutex<HashMap<String, Record>>,
    cv: Condvar,
}

impl Store {
    pub fn new() -> Self {
        Store {
            inner: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
        }
    }

    /// Create a pending request and return `(token, canonical_signing_line)`.
    pub fn create(&self, req: Request, cmd_text: String) -> Result<(String, String), ProtoError> {
        self.create_inner(req, cmd_text, false)
    }

    /// Same, but marked as a pre-authorisation for a service (see `take_preauth`).
    pub fn create_preauth(
        &self,
        req: Request,
        cmd_text: String,
    ) -> Result<(String, String), ProtoError> {
        self.create_inner(req, cmd_text, true)
    }

    fn create_inner(
        &self,
        req: Request,
        cmd_text: String,
        preauth: bool,
    ) -> Result<(String, String), ProtoError> {
        let signing = req.encode()?;
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        let token = fross_key_keys::to_hex(&bytes);

        let mut map = self.inner.lock().unwrap();
        let code = Self::unique_code(&map);
        let snapshot = Snapshot {
            token: token.clone(),
            code,
            preauth,
            service: req.service,
            user: req.user,
            tty: req.tty,
            host: req.host,
            cmd_text,
            signing,
            issued: req.issued,
            expires: req.expires,
            status: "pending",
        };

        map.insert(
            token.clone(),
            Record {
                snapshot: snapshot.clone(),
                state: State::Pending,
                device_id: None,
                consumed: false,
            },
        );
        Ok((token, snapshot.signing))
    }

    /// Four random bytes, 8 hex characters — short enough to type, wide enough
    /// that guessing within a 60 s window is impractical. Collisions are retried.
    fn unique_code(map: &HashMap<String, Record>) -> String {
        for _ in 0..8 {
            let mut bytes = [0u8; 4];
            OsRng.fill_bytes(&mut bytes);
            let code = fross_key_keys::to_hex(&bytes);
            if !map.values().any(|r| r.snapshot.code == code) {
                return code;
            }
        }
        // Fall back to the full token width rather than looping forever.
        let mut bytes = [0u8; 8];
        OsRng.fill_bytes(&mut bytes);
        fross_key_keys::to_hex(&bytes)
    }

    /// Accept either the full token or the short code, returning the token.
    pub fn resolve(&self, id: &str) -> Option<String> {
        let map = self.inner.lock().unwrap();
        if let Some(record) = map.get(id) {
            return Some(record.snapshot.token.clone());
        }
        map.values()
            .find(|r| r.snapshot.code == id)
            .map(|r| r.snapshot.token.clone())
    }

    pub fn snapshot(&self, token: &str) -> Option<Snapshot> {
        let map = self.inner.lock().unwrap();
        let token = map
            .get(token)
            .map(|r| r.snapshot.token.clone())
            .or_else(|| {
                map.values()
                    .find(|r| r.snapshot.code == token)
                    .map(|r| r.snapshot.token.clone())
            })?;
        map.get(&token).map(|r| {
            let mut s = r.snapshot.clone();
            s.status = match r.state {
                State::Pending if now() >= s.expires => "expired",
                State::Pending => "pending",
                State::Approved => "approved",
                State::Denied => "denied",
            };
            s
        })
    }

    /// Transition pending -> approved. Returns false if not pending, expired,
    /// already decided, or unknown. This is the single-use guarantee.
    pub fn approve(&self, token: &str, device_id: &str) -> bool {
        let mut map = self.inner.lock().unwrap();
        let Some(record) = map.get_mut(token) else {
            return false;
        };
        if record.state != State::Pending || now() >= record.snapshot.expires {
            return false;
        }
        record.state = State::Approved;
        record.snapshot.status = "approved";
        record.device_id = Some(device_id.to_string());
        drop(map);
        self.cv.notify_all();
        true
    }

    pub fn deny(&self, token: &str) -> bool {
        let mut map = self.inner.lock().unwrap();
        let Some(record) = map.get_mut(token) else {
            return false;
        };
        if record.state != State::Pending {
            return false;
        }
        record.state = State::Denied;
        record.snapshot.status = "denied";
        drop(map);
        self.cv.notify_all();
        true
    }

    /// Block until the request is decided, expires, or `timeout` elapses.
    pub fn wait(&self, token: &str, timeout: Duration) -> Outcome {
        let deadline = std::time::Instant::now() + timeout;
        let mut map = self.inner.lock().unwrap();

        loop {
            let Some(record) = map.get(token) else {
                return Outcome::Unknown;
            };

            match record.state {
                State::Approved => {
                    return Outcome::Approved(record.device_id.clone().unwrap_or_default());
                }
                State::Denied => return Outcome::Denied,
                State::Pending => {
                    if now() >= record.snapshot.expires {
                        return Outcome::Expired;
                    }
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        return Outcome::Timeout;
                    }
                    let cap = left.min(Duration::from_millis(200));
                    let (guard, _) = self.cv.wait_timeout(map, cap).unwrap();
                    map = guard;
                }
            }
        }
    }

    /// Consume an approved pre-authorisation for `service` + `user`.
    /// Single use: the first caller wins, later ones get `false`.
    pub fn take_preauth(&self, service: &str, user: &str) -> Option<String> {
        let mut map = self.inner.lock().unwrap();
        let now = now();
        for record in map.values_mut() {
            if record.snapshot.preauth
                && !record.consumed
                && record.state == State::Approved
                && now < record.snapshot.expires
                && record.snapshot.service == service
                && record.snapshot.user == user
            {
                record.consumed = true;
                record.snapshot.status = "consumed";
                return Some(record.snapshot.token.clone());
            }
        }
        None
    }

    pub fn tokens(&self) -> Vec<String> {
        let map = self.inner.lock().unwrap();
        let mut v: Vec<String> = map.keys().cloned().collect();
        v.sort();
        v
    }

    /// Drop decided or long-expired records.
    pub fn sweep(&self) {
        let cutoff = now().saturating_sub(300);
        let mut map = self.inner.lock().unwrap();
        map.retain(|_, r| r.state == State::Pending || r.snapshot.expires > cutoff);
    }
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(expires: u64) -> Request {
        Request {
            service: "sudo".into(),
            user: "fross".into(),
            tty: "pts/3".into(),
            host: "fromarchy".into(),
            cmd_digest: [7u8; 32],
            nonce: [9u8; 32],
            issued: now(),
            expires,
        }
    }

    #[test]
    fn approve_is_single_use() {
        let store = Store::new();
        let (token, signing) = store.create(req(now() + 60), "pacman -Syu".into()).unwrap();
        assert!(signing.starts_with("FK1|v1|sudo|fross|pts/3|fromarchy|"));

        assert!(store.approve(&token, "dev"));
        assert!(!store.approve(&token, "dev"), "second approval must fail");
        assert_eq!(
            store.wait(&token, Duration::ZERO),
            Outcome::Approved("dev".into())
        );
    }

    #[test]
    fn deny_wins_over_approve() {
        let store = Store::new();
        let (token, _) = store.create(req(now() + 60), "rm -rf /".into()).unwrap();
        assert!(store.deny(&token));
        assert!(!store.approve(&token, "dev"));
    }

    #[test]
    fn expired_request_cannot_be_approved() {
        let store = Store::new();
        let (token, _) = store.create(req(now() + 1), "id".into()).unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        assert!(!store.approve(&token, "dev"));
        assert_eq!(
            store.wait(&token, Duration::from_millis(10)),
            Outcome::Expired
        );
        assert_eq!(store.snapshot(&token).unwrap().status, "expired");
    }

    #[test]
    fn wait_times_out_while_pending() {
        let store = Store::new();
        let (token, _) = store.create(req(now() + 60), "id".into()).unwrap();
        assert_eq!(
            store.wait(&token, Duration::from_millis(150)),
            Outcome::Timeout
        );
    }

    #[test]
    fn preauth_is_single_use_and_service_bound() {
        let store = Store::new();
        let mut r = req(now() + 60);
        r.service = "omarchy-lock-password".into();
        let (token, _) = store.create_preauth(r, "unlock".into()).unwrap();

        // not approved yet
        assert!(
            store
                .take_preauth("omarchy-lock-password", "fross")
                .is_none()
        );
        // wrong service must not match
        assert!(store.approve(&token, "dev"));
        assert!(store.take_preauth("sudo", "fross").is_none());

        assert!(
            store
                .take_preauth("omarchy-lock-password", "fross")
                .is_some()
        );
        assert!(
            store
                .take_preauth("omarchy-lock-password", "fross")
                .is_none(),
            "a preauth is consumed once"
        );
    }

    #[test]
    fn unknown_token() {
        let store = Store::new();
        assert_eq!(store.wait("nope", Duration::ZERO), Outcome::Unknown);
        assert!(!store.approve("nope", "dev"));
    }
}
