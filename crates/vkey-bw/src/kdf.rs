use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use hkdf::Hkdf;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use vkey_core::UserSymmetricKey;
use zeroize::Zeroizing;

/// Upper bounds on server-supplied KDF parameters to prevent CPU/memory DoS.
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const MAX_ARGON2_ITERATIONS: u32 = 64;
pub const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
pub const MAX_ARGON2_PARALLELISM: u32 = 64;

#[derive(Debug, Error)]
pub enum KdfError {
    #[error("unsupported KDF type: {0}")]
    UnsupportedType(u8),
    #[error("KDF parameter out of safe bounds: {0}")]
    InvalidParameters(String),
    #[error("invalid Argon2id parameters: {0}")]
    InvalidArgon2(String),
    #[error("HKDF expand failed")]
    HkdfExpand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfType {
    Pbkdf2Sha256 = 0,
    Argon2id = 1,
}

impl TryFrom<u8> for KdfType {
    type Error = KdfError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pbkdf2Sha256),
            1 => Ok(Self::Argon2id),
            other => Err(KdfError::UnsupportedType(other)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfConfig {
    pub kdf: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
}

/// Derives the 32-byte Bitwarden Master Key from password + email using PBKDF2-SHA256 or Argon2id.
/// Argon2id scratch memory is dropped immediately upon returning so RSS returns to baseline.
pub fn derive_master_key(
    password: &str,
    email: &str,
    cfg: &KdfConfig,
) -> Result<Zeroizing<[u8; 32]>, KdfError> {
    let salt_email = email.trim().to_lowercase();
    let kdf_type = KdfType::try_from(cfg.kdf)?;
    let mut master_key = Zeroizing::new([0u8; 32]);

    match kdf_type {
        KdfType::Pbkdf2Sha256 => {
            if cfg.kdf_iterations == 0 || cfg.kdf_iterations > MAX_PBKDF2_ITERATIONS {
                return Err(KdfError::InvalidParameters(format!(
                    "PBKDF2 iterations {} out of bounds (1..={MAX_PBKDF2_ITERATIONS})",
                    cfg.kdf_iterations
                )));
            }
            pbkdf2::<Hmac<Sha256>>(
                password.as_bytes(),
                salt_email.as_bytes(),
                cfg.kdf_iterations,
                &mut *master_key,
            )
            .map_err(|_| KdfError::HkdfExpand)?;
        }
        KdfType::Argon2id => {
            let t_cost = cfg.kdf_iterations;
            let memory_mib = cfg.kdf_memory.unwrap_or(64);
            let p_cost = cfg.kdf_parallelism.unwrap_or(4);
            if t_cost == 0 || t_cost > MAX_ARGON2_ITERATIONS {
                return Err(KdfError::InvalidParameters(format!(
                    "Argon2id iterations {t_cost} out of bounds (1..={MAX_ARGON2_ITERATIONS})"
                )));
            }
            if memory_mib == 0 || memory_mib > MAX_ARGON2_MEMORY_MIB {
                return Err(KdfError::InvalidParameters(format!(
                    "Argon2id memory {memory_mib} MiB out of bounds (1..={MAX_ARGON2_MEMORY_MIB})"
                )));
            }
            if p_cost == 0 || p_cost > MAX_ARGON2_PARALLELISM {
                return Err(KdfError::InvalidParameters(format!(
                    "Argon2id parallelism {p_cost} out of bounds (1..={MAX_ARGON2_PARALLELISM})"
                )));
            }
            // Bitwarden spec: Argon2id uses SHA-256(email_lower) as salt; kdfMemory is in MiB.
            let salt_hash = Sha256::digest(salt_email.as_bytes());
            let m_cost_kib = memory_mib
                .checked_mul(1024)
                .ok_or_else(|| KdfError::InvalidParameters("Argon2id memory overflow".into()))?;
            let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
                .map_err(|e| KdfError::InvalidArgon2(e.to_string()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(password.as_bytes(), &salt_hash, &mut *master_key)
                .map_err(|e| KdfError::InvalidArgon2(e.to_string()))?;
        }
    }

    Ok(master_key)
}

/// Derives the base64-encoded Master Password Hash sent to `/identity/connect/token`.
/// Bitwarden spec: PBKDF2-HMAC-SHA256(key = master_key, salt = password, iterations = 1).
pub fn derive_master_password_hash(master_key: &[u8; 32], password: &str) -> Zeroizing<String> {
    let mut hash = Zeroizing::new([0u8; 32]);
    let _ = pbkdf2::<Hmac<Sha256>>(master_key, password.as_bytes(), 1, &mut *hash);
    Zeroizing::new(B64.encode(&*hash))
}

/// Stretches the 32-byte Master Key into a 64-byte symmetric key (enc + mac) using HKDF-Expand (SHA-256).
pub fn stretch_master_key(master_key: &[u8; 32]) -> Result<UserSymmetricKey, KdfError> {
    let hk = Hkdf::<Sha256>::from_prk(master_key).map_err(|_| KdfError::HkdfExpand)?;
    let mut stretched = Zeroizing::new([0u8; 64]);
    hk.expand(b"enc", &mut stretched[..32])
        .map_err(|_| KdfError::HkdfExpand)?;
    hk.expand(b"mac", &mut stretched[32..64])
        .map_err(|_| KdfError::HkdfExpand)?;
    UserSymmetricKey::from_bytes(&*stretched).ok_or(KdfError::HkdfExpand)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_and_stretch_deterministic() {
        let cfg = KdfConfig {
            kdf: 0,
            kdf_iterations: 1000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk1 = derive_master_key("correct horse battery staple", "User@Example.com", &cfg).unwrap();
        let mk2 = derive_master_key("correct horse battery staple", " user@example.com ", &cfg).unwrap();
        assert_eq!(*mk1, *mk2);

        let hash = derive_master_password_hash(&mk1, "correct horse battery staple");
        assert!(!hash.is_empty());

        let stretched = stretch_master_key(&mk1).unwrap();
        assert_ne!(stretched.enc_key(), stretched.mac_key());
    }

    #[test]
    fn argon2id_derives_32_byte_key() {
        let cfg = KdfConfig {
            kdf: 1,
            kdf_iterations: 1,
            kdf_memory: Some(8), // 8 MiB for fast unit test
            kdf_parallelism: Some(1),
        };
        let mk = derive_master_key("my-secret-pw", "alice@example.com", &cfg).unwrap();
        assert_ne!(*mk, [0u8; 32]);
    }
}
