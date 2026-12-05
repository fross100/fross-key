use std::path::PathBuf;

/// Runtime configuration, all overridable by environment for development.
pub struct Config {
    pub socket: PathBuf,
    pub bind: String,
    pub devices: PathBuf,
    pub base_url: String,
    pub ttl_secs: u64,
    pub disabled: PathBuf,
    pub audit: PathBuf,
}

impl Config {
    pub fn from_env() -> Self {
        let data = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|_| PathBuf::from("/etc"));

        Config {
            socket: env_path("FROSS_KEY_SOCKET", "/run/fross-key/sock"),
            bind: std::env::var("FROSS_KEY_BIND").unwrap_or_else(|_| "127.0.0.1:8722".into()),
            devices: env_path("FROSS_KEY_DEVICES", "/etc/fross-key/devices.d"),
            base_url: std::env::var("FROSS_KEY_BASE_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8722".into()),
            ttl_secs: std::env::var("FROSS_KEY_TTL")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(60),
            disabled: env_path("FROSS_KEY_DISABLED", "/etc/fross-key/disabled"),
            audit: env_path("FROSS_KEY_AUDIT", "/var/log/fross-key/audit.log"),
        }
        .with_dev_defaults(&data)
    }

    /// When running unprivileged, keep state out of /etc and /run.
    fn with_dev_defaults(mut self, data: &std::path::Path) -> Self {
        if libc_uid_is_root() {
            return self;
        }
        if std::env::var_os("FROSS_KEY_SOCKET").is_none() {
            self.socket = data.join("fross-key/dev/sock");
        }
        if std::env::var_os("FROSS_KEY_DEVICES").is_none() {
            self.devices = data.join("fross-key/dev/devices.d");
        }
        if std::env::var_os("FROSS_KEY_DISABLED").is_none() {
            self.disabled = data.join("fross-key/dev/disabled");
        }
        if std::env::var_os("FROSS_KEY_AUDIT").is_none() {
            self.audit = data.join("fross-key/dev/audit.log");
        }
        self
    }
}

fn env_path(key: &str, default: &str) -> PathBuf {
    std::env::var(key)
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(default))
}

fn libc_uid_is_root() -> bool {
    // No libc dependency: /proc self uid is authoritative on Linux.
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
