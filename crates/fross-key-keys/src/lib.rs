//! ECDSA P-256 key handling shared by the daemon (verify) and the dev approver (sign).
//!
//! Design notes:
//!
//! - P-256, not Ed25519: the iOS Secure Enclave only issues P-256 keys.
//! - Signatures are the fixed 64-byte `r || s` form, hex encoded on the wire.
//! - Public keys are stored as uncompressed SEC1 points (65 bytes, `04 || X || Y`),
//!   hex encoded, one file per device in `devices.d/<id>.pub`.
//! - The dev key is a raw 32-byte scalar in a 0600 file. It exists only to unblock
//!   M1 latency testing; the real key lives in the Secure Enclave and never leaves it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand_core::OsRng;

pub const DEV_DEVICE_ID: &str = "dev";

#[derive(Debug)]
pub enum KeyError {
    Io(io::Error),
    BadHex,
    BadPoint,
    BadSignature,
    BadKeyLength,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            KeyError::Io(_) => "key file i/o error",
            KeyError::BadHex => "malformed hex in key or signature",
            KeyError::BadPoint => "public key is not a valid P-256 point",
            KeyError::BadSignature => "signature is not a valid P-256 signature",
            KeyError::BadKeyLength => "secret key must be 32 bytes",
        };
        f.write_str(s)
    }
}

impl std::error::Error for KeyError {}

impl From<io::Error> for KeyError {
    fn from(e: io::Error) -> Self {
        KeyError::Io(e)
    }
}

/// Hex encode bytes (lowercase).
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Hex decode, rejecting uppercase and odd lengths so the wire format stays canonical.
pub fn from_hex(s: &str) -> Result<Vec<u8>, KeyError> {
    if !s.len().is_multiple_of(2) {
        return Err(KeyError::BadHex);
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in b.chunks(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, KeyError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(KeyError::BadHex),
    }
}

/// Generate a dev keypair and write `devices.d/dev.pub`. Returns the secret scalar hex.
pub fn generate_dev_key(devices_dir: &Path) -> Result<String, KeyError> {
    let signing = SigningKey::random(&mut OsRng);
    let secret_hex = to_hex(signing.to_bytes().as_ref());
    let public_hex = to_hex(signing.verifying_key().to_encoded_point(false).as_bytes());

    fs::create_dir_all(devices_dir)?;
    fs::write(
        devices_dir.join(format!("{DEV_DEVICE_ID}.pub")),
        &public_hex,
    )?;

    Ok(secret_hex)
}

/// Load the dev signing key from a file written by `generate_dev_key`.
pub fn load_dev_signing_key(path: &Path) -> Result<SigningKey, KeyError> {
    let hex = fs::read_to_string(path)?;
    let bytes = from_hex(hex.trim())?;
    if bytes.len() != 32 {
        return Err(KeyError::BadKeyLength);
    }
    SigningKey::from_slice(&bytes).map_err(|_| KeyError::BadKeyLength)
}

/// Load every enrolled device's public key from `devices.d/*.pub`.
pub fn load_devices(dir: &Path) -> Result<Vec<(String, VerifyingKey)>, KeyError> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(KeyError::Io(e)),
    };
    for entry in entries {
        let entry = entry?;
        let path: PathBuf = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("pub") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let hex = fs::read_to_string(&path)?;
        let key = parse_public_key(hex.trim())?;
        out.push((id.to_string(), key));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Parse a P-256 public key from hex.
///
/// Accepts both the 65-byte uncompressed SEC1 form (`04 || X || Y`) and the
/// 64-byte raw `X || Y` form that CryptoKit's `rawRepresentation` produces on
/// the Secure Enclave. The prefix is added rather than requiring callers to know
/// which encoding their platform emits.
pub fn parse_public_key(hex: &str) -> Result<VerifyingKey, KeyError> {
    let mut bytes = from_hex(hex)?;
    if bytes.len() == 64 {
        bytes.insert(0, 0x04);
    }
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| KeyError::BadPoint)
}

/// Sign a message with the dev key; returns hex `r || s`.
pub fn sign(key: &SigningKey, msg: &[u8]) -> String {
    let sig: Signature = key.sign(msg);
    to_hex(&sig.to_bytes())
}

/// Verify a hex signature over `msg` with any enrolled key.
/// Returns the id of the device whose key matched.
pub fn verify_any(
    devices: &[(String, VerifyingKey)],
    msg: &[u8],
    sig_hex: &str,
) -> Result<Option<String>, KeyError> {
    let raw = from_hex(sig_hex)?;
    let sig = Signature::from_slice(&raw).map_err(|_| KeyError::BadSignature)?;
    for (id, key) in devices {
        if key.verify(msg, &sig).is_ok() {
            return Ok(Some(id.clone()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_raw_xy_without_sec1_prefix() {
        // CryptoKit/Secure Enclave emit 64-byte X||Y; other platforms emit 65
        // bytes with the 0x04 uncompressed prefix. Both must enrol the same key.
        let dir = std::env::temp_dir().join(format!("fk-xy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let secret = generate_dev_key(&dir).unwrap();
        let key_path = dir.join("dev.key");
        fs::write(&key_path, &secret).unwrap();
        let key = load_dev_signing_key(&key_path).unwrap();

        let uncompressed = key.verifying_key().to_encoded_point(false);
        let with_prefix = to_hex(uncompressed.as_bytes());
        let raw_xy = &with_prefix[2..];
        assert_eq!(with_prefix.len(), 130);
        assert_eq!(raw_xy.len(), 128);

        let a = parse_public_key(&with_prefix).unwrap();
        let b = parse_public_key(raw_xy).unwrap();
        assert_eq!(a, b);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hex_roundtrip() {
        let bytes = [0u8, 1, 15, 16, 255];
        assert_eq!(from_hex(&to_hex(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn rejects_uppercase_hex() {
        assert!(from_hex("AB").is_err());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let dir = std::env::temp_dir().join(format!("fk-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let secret = generate_dev_key(&dir).unwrap();
        let key_path = dir.join("dev.key");
        fs::write(&key_path, &secret).unwrap();

        let key = load_dev_signing_key(&key_path).unwrap();
        let devices = load_devices(&dir).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].0, DEV_DEVICE_ID);

        let msg = b"FK1|v1|sudo|fross|pts/3|host|00|01|2|3";
        let sig = sign(&key, msg);
        assert_eq!(
            verify_any(&devices, msg, &sig).unwrap().as_deref(),
            Some("dev")
        );

        // tampering must fail
        assert_eq!(verify_any(&devices, b"different", &sig).unwrap(), None);
        // malformed signature must error, not pass
        assert!(verify_any(&devices, msg, "zz").is_err());
        assert!(verify_any(&devices, msg, "00").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
