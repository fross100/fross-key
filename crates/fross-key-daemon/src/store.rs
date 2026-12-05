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
        let signing = req.encode()?;
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        let token = fross_key_keys::to_hex(&bytes);

        let snapshot = Snapshot {
            token: token.clone(),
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

        let mut map = self.inner.lock().unwrap();
        map.insert(
            token.clone(),
            Record {
                snapshot: snapshot.clone(),
                state: State::Pending,
                device_id: None,
            },
        );
        Ok((token, snapshot.signing))
    }

    pub fn snapshot(&self, token: &str) -> Option<Snapshot> {
        let map = self.inner.lock().unwrap();
        map.get(token).map(|r| {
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
    fn unknown_token() {
        let store = Store::new();
        assert_eq!(store.wait("nope", Duration::ZERO), Outcome::Unknown);
        assert!(!store.approve("nope", "dev"));
    }
}
