use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use vkey_core::UserSymmetricKey;
use zeroize::Zeroizing;

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid Bitwarden cipher string format")]
    InvalidFormat,
    #[error("unsupported cipher type: {0} (expected type 2: AesCbc256_HmacSha256_B64)")]
    UnsupportedCipherType(u8),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid IV length: expected 16, got {0}")]
    InvalidIvLength(usize),
    #[error("HMAC verification failed")]
    MacMismatch,
    #[error("AES-CBC decryption or PKCS7 unpadding failed")]
    DecryptFailed,
    #[error("decrypted bytes are not valid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

/// Parsed Bitwarden EncString (Type 2: `2.<iv>|<ct>|<mac>`).
#[derive(Debug, Clone)]
pub struct EncString {
    pub enc_type: u8,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub mac: Vec<u8>,
}

impl EncString {
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let (type_str, rest) = s.split_once('.').ok_or(CryptoError::InvalidFormat)?;
        let enc_type: u8 = type_str.parse().map_err(|_| CryptoError::InvalidFormat)?;
        if enc_type != 2 {
            return Err(CryptoError::UnsupportedCipherType(enc_type));
        }
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 3 {
            return Err(CryptoError::InvalidFormat);
        }
        let iv = B64.decode(parts[0])?;
        let ciphertext = B64.decode(parts[1])?;
        let mac = B64.decode(parts[2])?;
        if iv.len() != 16 {
            return Err(CryptoError::InvalidIvLength(iv.len()));
        }
        Ok(Self {
            enc_type,
            iv,
            ciphertext,
            mac,
        })
    }
}

/// Verifies HMAC-SHA256 in constant time and decrypts AES-256-CBC ciphertext into a `Zeroizing<Vec<u8>>`.
pub fn decrypt_enc_string(
    enc_str: &str,
    key: &UserSymmetricKey,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let parsed = EncString::parse(enc_str)?;

    let mut mac = HmacSha256::new_from_slice(key.mac_key()).map_err(|_| CryptoError::MacMismatch)?;
    mac.update(&parsed.iv);
    mac.update(&parsed.ciphertext);
    let computed = mac.finalize().into_bytes();

    if computed.as_slice().ct_eq(&parsed.mac).unwrap_u8() != 1 {
        return Err(CryptoError::MacMismatch);
    }

    let mut buf = Zeroizing::new(parsed.ciphertext);
    let iv_arr: [u8; 16] = parsed
        .iv
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidIvLength(parsed.iv.len()))?;

    let plaintext_slice = Aes256CbcDec::new(key.enc_key().into(), &iv_arr.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::DecryptFailed)?;

    let plain_len = plaintext_slice.len();
    buf.truncate(plain_len);
    Ok(buf)
}

pub fn decrypt_string(
    enc_str: &str,
    key: &UserSymmetricKey,
) -> Result<Zeroizing<String>, CryptoError> {
    let mut bytes = decrypt_enc_string(enc_str, key)?;
    let raw = std::mem::take(&mut *bytes);
    match String::from_utf8(raw) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(err) => {
            // Ensure invalid UTF-8 bytes are still zeroized before returning the error.
            let _wipe = Zeroizing::new(err.into_bytes());
            Err(CryptoError::DecryptFailed)
        }
    }
}

/// Encrypts plaintext bytes into a Type-2 Bitwarden EncString (`2.<iv>|<ct>|<mac>`)
/// using a fresh OS-CSPRNG 16-byte IV, AES-256-CBC with PKCS7 padding, and HMAC-SHA256.
pub fn encrypt_enc_string(plaintext: &[u8], key: &UserSymmetricKey) -> String {
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    encrypt_with_iv(plaintext, key, iv)
}

/// Encrypts a UTF-8 string into a Type-2 Bitwarden EncString.
pub fn encrypt_string(plaintext: &str, key: &UserSymmetricKey) -> String {
    encrypt_enc_string(plaintext.as_bytes(), key)
}

fn encrypt_with_iv(plaintext: &[u8], key: &UserSymmetricKey, iv: [u8; 16]) -> String {
    let mut buf = Zeroizing::new(vec![0u8; plaintext.len() + 16]);
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let ct = Aes256CbcEnc::new(key.enc_key().into(), &iv.into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .expect("padding fits");

    let mut mac = HmacSha256::new_from_slice(key.mac_key()).expect("hmac key");
    mac.update(&iv);
    mac.update(ct);
    let tag = mac.finalize().into_bytes();

    format!("2.{}|{}|{}", B64.encode(iv), B64.encode(ct), B64.encode(tag))
}

/// Helper for unit tests to produce valid Type-2 Bitwarden EncStrings with a deterministic IV.
pub fn encrypt_for_test(plaintext: &[u8], key: &UserSymmetricKey, iv: [u8; 16]) -> String {
    encrypt_with_iv(plaintext, key, iv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_tamper_detection() {
        let key = UserSymmetricKey::from_bytes(&[0x42u8; 64]).unwrap();
        let iv = [0x11u8; 16];
        let enc = encrypt_for_test(b"ssh-ed25519 private key material", &key, iv);

        let dec = decrypt_string(&enc, &key).unwrap();
        assert_eq!(dec.as_str(), "ssh-ed25519 private key material");

        // Tamper MAC
        let mut tampered = enc.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            decrypt_string(&tampered, &key),
            Err(CryptoError::MacMismatch) | Err(CryptoError::Base64(_))
        ));
    }
}
