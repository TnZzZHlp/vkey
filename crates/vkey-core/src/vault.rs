use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha1 = Hmac<Sha1>;

/// Bitwarden cipher item types (1 = Login, 2 = SecureNote, 3 = Card, 4 = Identity, 5 = SshKey).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultItemKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
}

impl VaultItemKind {
    pub fn from_cipher_type(t: u8) -> Option<Self> {
        match t {
            1 => Some(Self::Login),
            2 => Some(Self::SecureNote),
            3 => Some(Self::Card),
            4 => Some(Self::Identity),
            5 => Some(Self::SshKey),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "登录凭据",
            Self::SecureNote => "安全笔记",
            Self::Card => "银行卡",
            Self::Identity => "身份信息",
            Self::SshKey => "SSH 密钥",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolder {
    pub id: String,
    pub name: String,
}

/// Decrypted Bitwarden vault item across all 5 cipher types.
/// Sensitive fields are wiped on drop when the vault locks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItem {
    pub id: String,
    #[zeroize(skip)]
    pub kind: VaultItemKind,
    pub name: String,
    pub folder_id: Option<String>,
    pub favorite: bool,
    pub revision_date: Option<String>,
    pub notes: Option<String>,

    // Login (type == 1)
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub uris: Vec<String>,

    // Card (type == 3)
    pub cardholder_name: Option<String>,
    pub card_brand: Option<String>,
    pub card_number: Option<String>,
    pub card_exp_month: Option<String>,
    pub card_exp_year: Option<String>,
    pub card_code: Option<String>,

    // Identity (type == 4)
    pub identity_full_name: Option<String>,
    pub identity_email: Option<String>,
    pub identity_phone: Option<String>,
    pub identity_company: Option<String>,

    // SSH Key (type == 5) — private key itself is held exclusively in `SshKeyEntry` inside daemon
    pub ssh_algorithm: Option<String>,
    pub ssh_fingerprint: Option<String>,
    pub ssh_public_key: Option<String>,
}

impl VaultItem {
    pub fn subtitle(&self) -> String {
        match self.kind {
            VaultItemKind::Login => self
                .username
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| self.uris.first().cloned())
                .unwrap_or_else(|| "登录凭据".to_string()),
            VaultItemKind::SecureNote => "安全笔记".to_string(),
            VaultItemKind::Card => {
                let last4 = self
                    .card_number
                    .as_deref()
                    .filter(|n| n.len() >= 4)
                    .map(|n| &n[n.len() - 4..])
                    .unwrap_or("••••");
                let brand = self.card_brand.as_deref().unwrap_or("银行卡");
                format!("尾号 {last4} · {brand}")
            }
            VaultItemKind::Identity => self
                .identity_email
                .clone()
                .or_else(|| self.identity_full_name.clone())
                .unwrap_or_else(|| "身份信息".to_string()),
            VaultItemKind::SshKey => self
                .ssh_fingerprint
                .clone()
                .unwrap_or_else(|| "SSH 密钥".to_string()),
        }
    }

    pub fn avatar_initials(&self) -> String {
        let mut chars = self
            .name
            .trim()
            .chars()
            .filter(|c| c.is_alphanumeric());
        let first = chars.next().unwrap_or('V');
        let second = chars.next();
        match second {
            Some(s) if first.is_ascii() && s.is_ascii() => {
                format!("{}{}", first.to_ascii_uppercase(), s.to_ascii_uppercase())
            }
            _ => first.to_uppercase().to_string(),
        }
    }

    pub fn has_totp(&self) -> bool {
        self.totp_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }
}

/// Computes an RFC 6238 SHA-1 TOTP code (`"123 456"`, remaining seconds in 30s period)
/// from either a raw Base32 secret or an `otpauth://totp/...` URI.
pub fn compute_totp_now(secret_or_uri: &str) -> Option<(String, u64)> {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    compute_totp_at(secret_or_uri, unix_secs)
}

pub fn compute_totp_at(secret_or_uri: &str, unix_secs: u64) -> Option<(String, u64)> {
    let trimmed = secret_or_uri.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut period = 30u64;
    let mut digits = 6u32;
    let secret_b32 = if let Some(rest) = trimmed.strip_prefix("otpauth://") {
        let query = rest.split_once('?')?.1;
        let mut sec = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k.to_ascii_lowercase().as_str() {
                    "secret" => sec = Some(v),
                    "period" => {
                        if let Ok(p) = v.parse::<u64>() {
                            if p > 0 {
                                period = p;
                            }
                        }
                    }
                    "digits" => {
                        if let Ok(d) = v.parse::<u32>() {
                            if (6..=8).contains(&d) {
                                digits = d;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        sec?
    } else {
        trimmed
    };

    let key = decode_base32(secret_b32)?;
    if key.is_empty() {
        return None;
    }

    let counter = unix_secs / period;
    let remaining = period - (unix_secs % period);
    let mut mac = HmacSha1::new_from_slice(&key).ok()?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0x0f) as usize;
    let bin = ((u32::from(hash[offset]) & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let modulo = 10u32.pow(digits);
    let code = bin % modulo;
    let formatted = if digits == 6 {
        format!("{:03} {:03}", code / 1000, code % 1000)
    } else {
        format!("{code:0width$}", width = digits as usize)
    };
    Some((formatted, remaining))
}

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_totp_vector_matches() {
        // RFC 6238 SHA-1 test secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        // At t = 59s, 8-digit TOTP is 94287082 -> 6-digit is 287082 ("287 082"), remaining = 1s.
        let (code, rem) = compute_totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(code, "287 082");
        assert_eq!(rem, 1);

        let (uri_code, _) = compute_totp_at(
            "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6",
            59,
        )
        .unwrap();
        assert_eq!(uri_code, "287 082");
    }
}
