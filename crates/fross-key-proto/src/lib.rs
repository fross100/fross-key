//! FrossKey wire format.
//!
//! A request is encoded as a single pipe-delimited line, version tagged, so that
//! it is trivial to audit by eye and trivial to re-implement on any platform:
//!
//! ```text
//! FK1|v1|<service>|<user>|<tty>|<host>|<cmd_sha256>|<nonce>|<issued>|<expires>
//! ```
//!
//! `cmd_sha256` and `nonce` are lowercase hex (64 characters each). `issued` and
//! `expires` are unix seconds. The device signs `SHA-256` of the encoded bytes.
//!
//! Fields must not contain `|`, `\n`, or `\r`; anything that cannot be encoded is
//! rejected rather than escaped, because silent escaping is how canonicalisation
//! bugs get introduced in authentication protocols.

use core::fmt;

/// Wire magic. Bumping this is a breaking change for every implementer.
pub const MAGIC: &str = "FK1";

/// Format version carried in the second field.
pub const VERSION: u32 = 1;

/// Separator between fields.
const SEP: char = '|';

/// Longest accepted service/user/tty/host field, in bytes.
pub const MAX_TEXT: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoError {
    BadMagic,
    BadVersion,
    BadFieldCount,
    FieldTooLong,
    ForbiddenChar,
    BadHex,
    EmptyField,
    BadExpiry,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ProtoError::BadMagic => "unexpected wire magic",
            ProtoError::BadVersion => "unsupported protocol version",
            ProtoError::BadFieldCount => "unexpected field count",
            ProtoError::FieldTooLong => "field exceeds maximum length",
            ProtoError::ForbiddenChar => "field contains a forbidden character",
            ProtoError::BadHex => "malformed hex field",
            ProtoError::EmptyField => "required field is empty",
            ProtoError::BadExpiry => "expires must be greater than issued",
        };
        f.write_str(s)
    }
}

impl std::error::Error for ProtoError {}

/// An authentication request as presented by the PAM module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub service: String,
    pub user: String,
    pub tty: String,
    pub host: String,
    pub cmd_digest: [u8; 32],
    pub nonce: [u8; 32],
    pub issued: u64,
    pub expires: u64,
}

impl Request {
    /// Canonical bytes that the device signs and the daemon verifies.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(self.encode()?.into_bytes())
    }

    /// Encode to the canonical single-line form.
    pub fn encode(&self) -> Result<String, ProtoError> {
        for field in [&self.service, &self.user, &self.tty, &self.host] {
            validate_text(field)?;
        }
        if self.expires <= self.issued {
            return Err(ProtoError::BadExpiry);
        }

        let mut out = String::with_capacity(200);
        out.push_str(MAGIC);
        out.push(SEP);
        out.push('v');
        out.push_str(&VERSION.to_string());
        for field in [&self.service, &self.user, &self.tty, &self.host] {
            out.push(SEP);
            out.push_str(field);
        }
        out.push(SEP);
        push_hex(&mut out, &self.cmd_digest);
        out.push(SEP);
        push_hex(&mut out, &self.nonce);
        out.push(SEP);
        out.push_str(&self.issued.to_string());
        out.push(SEP);
        out.push_str(&self.expires.to_string());
        Ok(out)
    }

    /// Decode the canonical form, rejecting anything ambiguous.
    pub fn decode(input: &str) -> Result<Self, ProtoError> {
        let parts: Vec<&str> = input.split(SEP).collect();
        if parts.len() != 10 {
            return Err(ProtoError::BadFieldCount);
        }
        if parts[0] != MAGIC {
            return Err(ProtoError::BadMagic);
        }
        let version = parts[1]
            .strip_prefix('v')
            .ok_or(ProtoError::BadVersion)
            .and_then(|v| v.parse::<u32>().map_err(|_| ProtoError::BadVersion))?;
        if version != VERSION {
            return Err(ProtoError::BadVersion);
        }

        let service = parts[2].to_owned();
        let user = parts[3].to_owned();
        let tty = parts[4].to_owned();
        let host = parts[5].to_owned();
        for field in [&service, &user, &tty, &host] {
            validate_text(field)?;
        }

        let cmd_digest = parse_hex32(parts[6])?;
        let nonce = parse_hex32(parts[7])?;
        let issued = parts[8]
            .parse::<u64>()
            .map_err(|_| ProtoError::EmptyField)?;
        let expires = parts[9]
            .parse::<u64>()
            .map_err(|_| ProtoError::EmptyField)?;

        if expires <= issued {
            return Err(ProtoError::BadExpiry);
        }

        Ok(Request {
            service,
            user,
            tty,
            host,
            cmd_digest,
            nonce,
            issued,
            expires,
        })
    }

    /// True when `now` (unix seconds) is past the request deadline.
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires
    }
}

fn validate_text(field: &str) -> Result<(), ProtoError> {
    if field.is_empty() {
        return Err(ProtoError::EmptyField);
    }
    if field.len() > MAX_TEXT {
        return Err(ProtoError::FieldTooLong);
    }
    if field.contains(['|', '\n', '\r', '\0']) {
        return Err(ProtoError::ForbiddenChar);
    }
    Ok(())
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn parse_hex32(input: &str) -> Result<[u8; 32], ProtoError> {
    if input.len() != 64 {
        return Err(ProtoError::BadHex);
    }
    let mut out = [0u8; 32];
    let bytes = input.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(bytes[i * 2])?;
        let lo = hex_val(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, ProtoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(ProtoError::BadHex),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Request {
        Request {
            service: "sudo".into(),
            user: "fross".into(),
            tty: "pts/3".into(),
            host: "fromarchy".into(),
            cmd_digest: [0xab; 32],
            nonce: [0x01; 32],
            issued: 1_767_000_000,
            expires: 1_767_000_060,
        }
    }

    #[test]
    fn roundtrip_is_stable() {
        let req = sample();
        let encoded = req.encode().unwrap();
        assert!(encoded.starts_with("FK1|v1|sudo|fross|pts/3|fromarchy|"));
        assert_eq!(Request::decode(&encoded).unwrap(), req);
    }

    #[test]
    fn signing_bytes_match_encoding() {
        let req = sample();
        assert_eq!(
            req.signing_bytes().unwrap(),
            req.encode().unwrap().into_bytes()
        );
    }

    #[test]
    fn rejects_injected_separator() {
        let mut req = sample();
        req.user = "fross|sudo".into();
        assert_eq!(req.encode().unwrap_err(), ProtoError::ForbiddenChar);
    }

    #[test]
    fn rejects_uppercase_hex() {
        let mut line = sample().encode().unwrap();
        // uppercase the command digest
        let idx = line.find("|ababab").unwrap() + 1;
        line.replace_range(idx..idx + 3, "ABA");
        assert_eq!(Request::decode(&line).unwrap_err(), ProtoError::BadHex);
    }

    #[test]
    fn rejects_wrong_field_count() {
        assert_eq!(
            Request::decode("FK1|v1|sudo|fross").unwrap_err(),
            ProtoError::BadFieldCount
        );
    }

    #[test]
    fn rejects_wrong_version() {
        let line = sample().encode().unwrap().replace("|v1|", "|v2|");
        assert_eq!(Request::decode(&line).unwrap_err(), ProtoError::BadVersion);
    }

    #[test]
    fn rejects_instant_expiry() {
        let mut req = sample();
        req.expires = req.issued;
        assert_eq!(req.encode().unwrap_err(), ProtoError::BadExpiry);
    }

    #[test]
    fn expiry_check() {
        let req = sample();
        assert!(!req.is_expired(req.issued));
        assert!(!req.is_expired(req.expires - 1));
        assert!(req.is_expired(req.expires));
    }
}
