use hmac::{Hmac, Mac};
use rand::Rng;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::collections::HashSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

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

    pub fn to_cipher_type(self) -> u8 {
        match self {
            Self::Login => 1,
            Self::SecureNote => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::SshKey => 5,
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub last_used_date: Option<String>,
}

impl fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("last_used_date", &self.last_used_date)
            .finish()
    }
}

/// Decrypted Bitwarden vault item across all 5 cipher types.
/// Sensitive fields are wiped on drop when the vault locks.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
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
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,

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

impl fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItem")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("folder_id", &self.folder_id)
            .field("favorite", &self.favorite)
            .field("revision_date", &self.revision_date)
            .field("has_password", &self.password.is_some())
            .field("has_totp", &self.totp_secret.is_some())
            .field("uri_count", &self.uris.len())
            .field("password_history_len", &self.password_history.len())
            .finish_non_exhaustive()
    }
}

/// Non-secret vault item metadata returned by `ListVault` so the UI never holds bulk plaintext secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemSummary {
    pub id: String,
    pub kind: VaultItemKind,
    pub name: String,
    pub subtitle: String,
    pub avatar_initials: String,
    pub folder_id: Option<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub ssh_algorithm: Option<String>,
    pub ssh_fingerprint: Option<String>,
    pub ssh_public_key: Option<String>,
    pub revision_date: Option<String>,
}

impl VaultItem {
    pub fn summary(&self) -> VaultItemSummary {
        VaultItemSummary {
            id: self.id.clone(),
            kind: self.kind,
            name: self.name.clone(),
            subtitle: self.subtitle(),
            avatar_initials: self.avatar_initials(),
            folder_id: self.folder_id.clone(),
            favorite: self.favorite,
            has_totp: self.has_totp(),
            ssh_algorithm: self.ssh_algorithm.clone(),
            ssh_fingerprint: self.ssh_fingerprint.clone(),
            ssh_public_key: self.ssh_public_key.clone(),
            revision_date: self.revision_date.clone(),
        }
    }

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
    let mut alg = "SHA1";
    let secret_b32 = if let Some(rest) = trimmed.strip_prefix("otpauth://") {
        // Strictly require `otpauth://totp/...` (reject `hotp` and unknown types).
        let rest_lower = rest.to_ascii_lowercase();
        if !rest_lower.starts_with("totp/") {
            return None;
        }
        let query = rest.split_once('?')?.1;
        let mut sec = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k.to_ascii_lowercase().as_str() {
                    "secret" => sec = Some(v),
                    "period" => {
                        if let Ok(p) = v.parse::<u64>()
                            && p > 0
                        {
                            period = p;
                        }
                    }
                    "digits" => {
                        if let Ok(d) = v.parse::<u32>()
                            && (6..=8).contains(&d)
                        {
                            digits = d;
                        }
                    }
                    "algorithm" => {
                        alg = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => "SHA1",
                            "SHA256" => "SHA256",
                            "SHA512" => "SHA512",
                            _ => return None,
                        };
                    }
                    _ => {}
                }
            }
        }
        sec?
    } else {
        trimmed
    };

    let key = Zeroizing::new(decode_base32(secret_b32)?);
    if key.is_empty() {
        return None;
    }

    let counter = unix_secs / period;
    let remaining = period - (unix_secs % period);
    let msg = counter.to_be_bytes();
    let hash_bytes: Zeroizing<Vec<u8>> = match alg {
        "SHA1" => {
            let mut mac = HmacSha1::new_from_slice(&key).ok()?;
            mac.update(&msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        "SHA256" => {
            let mut mac = HmacSha256::new_from_slice(&key).ok()?;
            mac.update(&msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        "SHA512" => {
            let mut mac = HmacSha512::new_from_slice(&key).ok()?;
            mac.update(&msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        _ => return None,
    };
    let offset = (*hash_bytes.last()? & 0x0f) as usize;
    if offset + 4 > hash_bytes.len() {
        return None;
    }
    let bin = ((u32::from(hash_bytes[offset]) & 0x7f) << 24)
        | (u32::from(hash_bytes[offset + 1]) << 16)
        | (u32::from(hash_bytes[offset + 2]) << 8)
        | u32::from(hash_bytes[offset + 3]);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl PasswordStrength {
    pub fn label(self) -> &'static str {
        match self {
            Self::Weak => "低复杂度",
            Self::Fair => "中复杂度",
            Self::Strong => "高复杂度",
            Self::VeryStrong => "极高复杂度",
        }
    }

    pub fn badge_text(self, char_len: usize) -> String {
        format!("{} · {} 位", self.label(), char_len)
    }
}

/// Evaluates password character complexity based on length, character classes, and unique diversity.
pub fn evaluate_password_strength(pw: &str) -> PasswordStrength {
    let len = pw.chars().count();
    let unique: HashSet<char> = pw.chars().collect();
    let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_symbol = pw
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace());
    let classes = usize::from(has_lower)
        + usize::from(has_upper)
        + usize::from(has_digit)
        + usize::from(has_symbol);

    // Penalize heavily repeated strings (e.g. "aaaaaaaaaaaaA1!")
    if unique.len() <= 4 || (len >= 8 && unique.len() * 2 < len) {
        return PasswordStrength::Weak;
    }

    if len >= 14 && classes >= 3 && unique.len() >= 10 {
        PasswordStrength::VeryStrong
    } else if (len >= 10 && classes >= 3) || (len >= 14 && classes >= 2) {
        PasswordStrength::Strong
    } else if len >= 8 && classes >= 2 {
        PasswordStrength::Fair
    } else {
        PasswordStrength::Weak
    }
}

/// Generates a cryptographically secure random password using `OsRng` with unbiased sampling
/// and zeroized intermediate buffer.
pub fn generate_strong_password(length: usize) -> Zeroizing<String> {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"!@#$%^&*-_=+?";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?";

    let target_len = length.max(12);
    let min_unique = target_len.min(10);
    let mut rng = rand::rngs::OsRng;
    loop {
        let mut bytes = Zeroizing::new(Vec::with_capacity(target_len));
        bytes.push(UPPER[rng.gen_range(0..UPPER.len())]);
        bytes.push(LOWER[rng.gen_range(0..LOWER.len())]);
        bytes.push(DIGIT[rng.gen_range(0..DIGIT.len())]);
        bytes.push(SYMBOL[rng.gen_range(0..SYMBOL.len())]);
        while bytes.len() < target_len {
            bytes.push(ALL[rng.gen_range(0..ALL.len())]);
        }
        let unique_count: HashSet<u8> = bytes.iter().copied().collect();
        if unique_count.len() < min_unique {
            continue;
        }
        bytes.shuffle(&mut rng);
        let s = String::from_utf8(std::mem::take(&mut *bytes)).expect("ASCII password bytes");
        return Zeroizing::new(s);
    }
}

/// Formats an ISO-8601 timestamp (e.g. `2026-12-18T14:32:05.123Z`) into a clean display string
/// (`2026-12-18 14:32 UTC`). Safely handles arbitrary UTF-8 without panicking.
pub fn format_revision_date(iso: &str) -> String {
    let trimmed = iso.trim();
    let Some((date_part, time_part)) = trimmed.split_once('T') else {
        return trimmed.to_string();
    };
    if date_part.len() != 10 || !date_part.is_ascii() {
        return trimmed.to_string();
    }
    let Some(hhmm) = time_part.get(..5) else {
        return trimmed.to_string();
    };
    if !hhmm.is_ascii() || hhmm.as_bytes()[2] != b':' {
        return trimmed.to_string();
    }
    if time_part.ends_with('Z') || time_part.ends_with('z') {
        format!("{date_part} {hhmm} UTC")
    } else if let Some(pos) = time_part.rfind(['+', '-'])
        && pos >= 5
    {
        format!("{date_part} {hhmm} UTC{}", &time_part[pos..])
    } else {
        format!("{date_part} {hhmm}")
    }
}

/// Formats the current UTC wall-clock time as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) for Bitwarden timestamps.
pub fn current_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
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
            "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6&algorithm=SHA1",
            59,
        )
        .unwrap();
        assert_eq!(uri_code, "287 082");

        // Reject HOTP URIs
        assert!(compute_totp_at("otpauth://hotp/Example:alice?secret=GEZDGNBVGY3TQOJQ", 59).is_none());

        // RFC 6238 SHA-256 test secret "12345678901234567890123456789012" at t=59 -> 8-digit 46119246
        let (sha256_code, _) = compute_totp_at(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&digits=8&algorithm=SHA256",
            59,
        )
        .unwrap();
        assert_eq!(sha256_code, "46119246");
    }

    #[test]
    fn password_strength_generator_and_date_formatting() {
        assert_eq!(evaluate_password_strength("12345"), PasswordStrength::Weak);
        assert_eq!(evaluate_password_strength("abcd1234"), PasswordStrength::Fair);
        assert_eq!(evaluate_password_strength("Abcd1234!x"), PasswordStrength::Strong);
        assert_eq!(
            evaluate_password_strength("K9#mP2$vL8!qR4xW@n"),
            PasswordStrength::VeryStrong
        );
        assert_eq!(
            PasswordStrength::VeryStrong.badge_text(18),
            "极高复杂度 · 18 位"
        );
        // Repeated pattern must not be rated strong
        assert_eq!(
            evaluate_password_strength("aaaaaaaaaaaaA1!"),
            PasswordStrength::Weak
        );
        // Non-ASCII boundary in time part must not panic
        assert_eq!(format_revision_date("2026-12-18T你好世界"), "2026-12-18T你好世界");
        // Redacted debug never leaks password
        let dbg_entry = format!(
            "{:?}",
            PasswordHistoryEntry {
                password: "TOP_SECRET_PASSWORD".into(),
                last_used_date: None,
            }
        );
        assert!(!dbg_entry.contains("TOP_SECRET_PASSWORD"));

        let generated = generate_strong_password(18);
        assert_eq!(generated.chars().count(), 18);
        assert_eq!(evaluate_password_strength(&generated), PasswordStrength::VeryStrong);

        assert_eq!(
            format_revision_date("2026-12-18T14:32:05.123Z"),
            "2026-12-18 14:32 UTC"
        );
        assert_eq!(
            format_revision_date("2026-12-18T14:32:00+08:00"),
            "2026-12-18 14:32 UTC+08:00"
        );
        assert_eq!(format_revision_date("2026-12-30"), "2026-12-30");
    }
}
