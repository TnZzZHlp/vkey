use crate::crypto::{CryptoError, decrypt_enc_string, decrypt_string};
use crate::kdf::{
    KdfConfig, KdfError, derive_master_key, derive_master_password_hash, stretch_master_key,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;
use vkey_core::{SshKeyEntry, UserSymmetricKey, VaultFolder, VaultItem, VaultItemKind};
use zeroize::Zeroizing;

/// Bitwarden cipher item type for SSH Keys (`type == 5`).
pub const CIPHER_TYPE_SSH_KEY: u8 = 5;

#[derive(Debug, Error)]
pub enum BitwardenError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("KDF error: {0}")]
    Kdf(#[from] KdfError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("server returned error ({status}): {message}")]
    Server { status: u16, message: String },
    #[error("invalid decrypted user key length (expected 64 bytes)")]
    InvalidUserKeyLength,
    #[error("two-factor authentication required (providers: {providers:?})")]
    TwoFactorRequired { providers: Vec<String> },
    #[error("invalid server URL: {0}")]
    InvalidUrl(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoints {
    pub identity_base: String,
    pub api_base: String,
}

fn is_allowed_transport_url(url: &Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => match url.host_str() {
            Some(host) if host.eq_ignore_ascii_case("localhost") => true,
            Some(host) => {
                let unbracketed = host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(host);
                unbracketed
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            }
            None => false,
        },
        _ => false,
    }
}

impl ServerEndpoints {
    /// Resolves official Bitwarden cloud endpoints or self-hosted Vaultwarden/Bitwarden URLs.
    /// Parses the URL and strictly rejects non-loopback plaintext `http://` or non-HTTP(S) schemes.
    pub fn from_server_url(raw: &str) -> Result<Self, BitwardenError> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(BitwardenError::InvalidUrl(raw.to_string()));
        }
        let parsed = Url::parse(trimmed)
            .map_err(|e| BitwardenError::InvalidUrl(format!("服务器地址格式无效 ({e}): {raw}")))?;
        if !is_allowed_transport_url(&parsed) {
            return Err(BitwardenError::InvalidUrl(format!(
                "仅允许 https://（或本机 localhost/127.0.0.1/[::1]）服务器地址: {raw}"
            )));
        }
        let lower = trimmed.to_lowercase();
        if lower == "https://vault.bitwarden.com" || lower == "https://bitwarden.com" {
            return Ok(Self {
                identity_base: "https://identity.bitwarden.com".to_string(),
                api_base: "https://api.bitwarden.com".to_string(),
            });
        }
        if lower == "https://vault.bitwarden.eu" || lower == "https://bitwarden.eu" {
            return Ok(Self {
                identity_base: "https://identity.bitwarden.eu".to_string(),
                api_base: "https://api.bitwarden.eu".to_string(),
            });
        }
        Ok(Self {
            identity_base: format!("{trimmed}/identity"),
            api_base: format!("{trimmed}/api"),
        })
    }
}

#[derive(Debug, Deserialize)]
struct TokenSuccessResponse {
    access_token: String,
    #[serde(rename = "Key")]
    key: String,
}

#[derive(Debug, Deserialize)]
struct TokenErrorModel {
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenErrorResponse {
    error: Option<String>,
    error_description: Option<String>,
    message: Option<String>,
    #[serde(rename = "errorModel")]
    error_model: Option<TokenErrorModel>,
    #[serde(rename = "TwoFactorProviders")]
    two_factor_providers: Option<Vec<serde_json::Value>>,
}

impl TokenErrorResponse {
    fn best_message(&self) -> Option<String> {
        let candidates = [
            self.error_description.as_deref(),
            self.message.as_deref(),
            self.error_model
                .as_ref()
                .and_then(|m| m.message.as_deref()),
            self.error.as_deref(),
        ];
        candidates
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(str::to_string)
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub folders: Vec<RawFolder>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub ciphers: Vec<RawCipher>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawFolder {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCipher {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub favorite: bool,
    pub revision_date: Option<String>,
    /// Optional per-item encrypted symmetric key (Bitwarden individual cipher key).
    pub key: Option<String>,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub deleted_date: Option<String>,
    pub login: Option<RawLogin>,
    pub card: Option<RawCard>,
    pub identity: Option<RawIdentity>,
    pub ssh_key: Option<RawSshKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub uris: Vec<RawLoginUri>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLoginUri {
    pub uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCard {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawIdentity {
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub company: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSshKey {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

pub struct LoginOutcome {
    pub access_token: Zeroizing<String>,
    pub user_key: UserSymmetricKey,
}

pub struct BitwardenClient {
    http: Client,
    endpoints: ServerEndpoints,
}

impl BitwardenClient {
    pub fn new(server_url: &str) -> Result<Self, BitwardenError> {
        let endpoints = ServerEndpoints::from_server_url(server_url)?;
        // Bitwarden / Vaultwarden hides `type == 5` (SSH Key) ciphers from `/api/sync` unless
        // the client advertises a modern `Bitwarden-Client-Name` and `Bitwarden-Client-Version`.
        let mut headers = HeaderMap::new();
        headers.insert("Bitwarden-Client-Name", HeaderValue::from_static("desktop"));
        headers.insert(
            "Bitwarden-Client-Version",
            HeaderValue::from_static("2025.12.0"),
        );
        let http = Client::builder()
            .user_agent("Bitwarden_Desktop/2025.12.0 (Windows; vkey/0.1.0)")
            .default_headers(headers)
            .redirect(redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    attempt.error("too many redirects")
                } else if !is_allowed_transport_url(attempt.url()) {
                    attempt.error("redirect blocked: insecure non-HTTPS transport")
                } else if attempt
                    .previous()
                    .iter()
                    .any(|prev| prev.scheme() == "https")
                    && attempt.url().scheme() != "https"
                {
                    attempt.error("redirect blocked: HTTPS downgrade prohibited")
                } else {
                    attempt.follow()
                }
            }))
            .build()?;
        Ok(Self { http, endpoints })
    }

    pub async fn prelogin(&self, email: &str) -> Result<KdfConfig, BitwardenError> {
        let url = format!("{}/accounts/prelogin", self.endpoints.identity_base);
        let resp = self
            .http
            .post(&url)
            .json(&serde_json::json!({ "email": email.trim() }))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message,
            });
        }
        let body = resp.text().await?;
        serde_json::from_str::<KdfConfig>(&body).map_err(|e| BitwardenError::Server {
            status: status.as_u16(),
            message: format!("解析 prelogin 响应失败: {e}"),
        })
    }

    /// Performs prelogin KDF derivation (offloaded to `spawn_blocking` to avoid stalling
    /// the daemon's single-threaded Tokio event loop), `/identity/connect/token` authentication,
    /// and decrypts the protected 64-byte user symmetric key.
    pub async fn login(
        &self,
        email: &str,
        master_password: &str,
        device_id: &str,
        totp_code: Option<&str>,
    ) -> Result<LoginOutcome, BitwardenError> {
        let kdf_cfg = self.prelogin(email).await?;
        let pw_owned = Zeroizing::new(master_password.to_string());
        let email_owned = email.to_string();

        let (password_hash, stretched_key) = tokio::task::spawn_blocking(move || {
            let master_key = derive_master_key(&pw_owned, &email_owned, &kdf_cfg)?;
            let password_hash = derive_master_password_hash(&master_key, &pw_owned);
            let stretched_key = stretch_master_key(&master_key)?;
            Ok::<_, KdfError>((password_hash, stretched_key))
        })
        .await
        .map_err(|e| BitwardenError::Kdf(KdfError::InvalidParameters(e.to_string())))??;

        let url = format!("{}/connect/token", self.endpoints.identity_base);
        let auth_email_hdr = B64_URL.encode(email.trim().to_lowercase().as_bytes());
        let device_type = if cfg!(windows) { "6" } else { "8" };
        let mut form: Vec<(&str, Zeroizing<String>)> = vec![
            ("grant_type", Zeroizing::new("password".to_string())),
            ("username", Zeroizing::new(email.trim().to_string())),
            ("password", password_hash),
            ("scope", Zeroizing::new("api offline_access".to_string())),
            ("client_id", Zeroizing::new("desktop".to_string())),
            ("deviceType", Zeroizing::new(device_type.to_string())),
            ("deviceIdentifier", Zeroizing::new(device_id.to_string())),
            ("deviceName", Zeroizing::new("vkey".to_string())),
        ];

        if let Some(code) = totp_code.map(str::trim).filter(|c| !c.is_empty()) {
            form.push(("twoFactorToken", Zeroizing::new(code.to_string())));
            form.push(("twoFactorProvider", Zeroizing::new("0".to_string())));
            form.push(("twoFactorRemember", Zeroizing::new("0".to_string())));
        }

        let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self
            .http
            .post(&url)
            .header("Auth-Email", auth_email_hdr)
            .form(&form_refs)
            .send()
            .await?;
        drop(form_refs);
        drop(form);

        let status = resp.status();
        let body = Zeroizing::new(resp.text().await?);

        if !status.is_success() {
            if let Ok(err_resp) = serde_json::from_str::<TokenErrorResponse>(&body) {
                if let Some(providers) = err_resp
                    .two_factor_providers
                    .as_ref()
                    .filter(|p| !p.is_empty())
                {
                    let list = providers
                        .iter()
                        .map(|v| match v {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                        .collect();
                    return Err(BitwardenError::TwoFactorRequired { providers: list });
                }
                return Err(BitwardenError::Server {
                    status: status.as_u16(),
                    message: err_resp
                        .best_message()
                        .unwrap_or_else(|| body.to_string()),
                });
            }
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message: body.to_string(),
            });
        }

        let token_resp: TokenSuccessResponse =
            serde_json::from_str(&body).map_err(|e| BitwardenError::Server {
                status: status.as_u16(),
                message: format!("invalid token response JSON: {e}"),
            })?;

        let raw_user_key = decrypt_enc_string(&token_resp.key, &stretched_key)?;
        let user_key = UserSymmetricKey::from_bytes(&raw_user_key)
            .ok_or(BitwardenError::InvalidUserKeyLength)?;

        Ok(LoginOutcome {
            access_token: Zeroizing::new(token_resp.access_token),
            user_key,
        })
    }

    /// Calls `GET /api/sync` and returns non-deleted personal ciphers (all 5 types) and folders
    /// still in encrypted form for safe local ciphertext caching.
    pub async fn fetch_encrypted_vault(
        &self,
        access_token: &str,
    ) -> Result<SyncResponse, BitwardenError> {
        let url = format!("{}/sync", self.endpoints.api_base);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(access_token)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message,
            });
        }

        let body = resp.text().await?;
        let mut sync_data: SyncResponse =
            serde_json::from_str(&body).map_err(|e| BitwardenError::Server {
                status: status.as_u16(),
                message: format!("解析 /api/sync 响应失败: {e}"),
            })?;
        sync_data
            .ciphers
            .retain(|c| c.deleted_date.is_none() && c.organization_id.is_none());
        Ok(sync_data)
    }

    /// Calls `GET /api/sync` and returns ONLY the encrypted `type == 5` non-deleted SSH Key ciphers.
    pub async fn fetch_encrypted_ssh_ciphers(
        &self,
        access_token: &str,
    ) -> Result<SyncResponse, BitwardenError> {
        let mut sync_data = self.fetch_encrypted_vault(access_token).await?;
        sync_data
            .ciphers
            .retain(|c| c.cipher_type == CIPHER_TYPE_SSH_KEY);
        Ok(sync_data)
    }

    /// Calls `GET /api/sync` and filters strictly for non-deleted `type == 5` (SSH Key) ciphers.
    pub async fn sync_ssh_keys(
        &self,
        access_token: &str,
        user_key: &UserSymmetricKey,
    ) -> Result<Vec<SshKeyEntry>, BitwardenError> {
        let sync_data = self.fetch_encrypted_ssh_ciphers(access_token).await?;
        Ok(extract_ssh_keys(sync_data, user_key))
    }
}

fn dec_opt(enc: Option<&str>, key: &UserSymmetricKey) -> Option<String> {
    enc.and_then(|s| decrypt_string(s, key).ok())
        .map(|z| z.to_string())
        .filter(|s| !s.is_empty())
}

/// Decrypts folders, all 5 Bitwarden cipher types (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey`),
/// and builds `SshKeyEntry` instances for `type == 5` ciphers to serve via the SSH Agent.
pub fn extract_vault_data(
    sync_data: SyncResponse,
    user_key: &UserSymmetricKey,
) -> (Vec<VaultFolder>, Vec<VaultItem>, Vec<SshKeyEntry>) {
    let folders: Vec<VaultFolder> = sync_data
        .folders
        .into_iter()
        .filter_map(|f| {
            let name = dec_opt(f.name.as_deref(), user_key)?;
            Some(VaultFolder { id: f.id, name })
        })
        .collect();

    let mut items = Vec::new();
    let mut ssh_keys = Vec::new();

    for cipher in sync_data.ciphers {
        if cipher.deleted_date.is_some() || cipher.organization_id.is_some() {
            continue;
        }
        let Some(kind) = VaultItemKind::from_cipher_type(cipher.cipher_type) else {
            continue;
        };

        let item_key_owned = match cipher.key.as_deref() {
            Some(enc_item_key) if !enc_item_key.trim().is_empty() => {
                match decrypt_enc_string(enc_item_key, user_key)
                    .ok()
                    .and_then(|raw| UserSymmetricKey::from_bytes(&raw))
                {
                    Some(k) => Some(k),
                    None => {
                        warn!(cipher_id = %cipher.id, "failed to unwrap per-item cipher key");
                        continue;
                    }
                }
            }
            _ => None,
        };
        let eff_key = item_key_owned.as_ref().unwrap_or(user_key);

        let name = dec_opt(cipher.name.as_deref(), eff_key).unwrap_or_else(|| cipher.id.clone());
        let notes = dec_opt(cipher.notes.as_deref(), eff_key);

        let mut item = VaultItem {
            id: cipher.id.clone(),
            kind,
            name: name.clone(),
            folder_id: cipher.folder_id.clone(),
            favorite: cipher.favorite,
            revision_date: cipher.revision_date.clone(),
            notes,
            username: None,
            password: None,
            totp_secret: None,
            uris: Vec::new(),
            cardholder_name: None,
            card_brand: None,
            card_number: None,
            card_exp_month: None,
            card_exp_year: None,
            card_code: None,
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: None,
            ssh_fingerprint: None,
            ssh_public_key: None,
        };

        match kind {
            VaultItemKind::Login => {
                if let Some(login) = cipher.login {
                    item.username = dec_opt(login.username.as_deref(), eff_key);
                    item.password = dec_opt(login.password.as_deref(), eff_key);
                    item.totp_secret = dec_opt(login.totp.as_deref(), eff_key);
                    item.uris = login
                        .uris
                        .into_iter()
                        .filter_map(|u| dec_opt(u.uri.as_deref(), eff_key))
                        .collect();
                }
                items.push(item);
            }
            VaultItemKind::SecureNote => {
                items.push(item);
            }
            VaultItemKind::Card => {
                if let Some(card) = cipher.card {
                    item.cardholder_name = dec_opt(card.cardholder_name.as_deref(), eff_key);
                    item.card_brand = dec_opt(card.brand.as_deref(), eff_key);
                    item.card_number = dec_opt(card.number.as_deref(), eff_key);
                    item.card_exp_month = dec_opt(card.exp_month.as_deref(), eff_key);
                    item.card_exp_year = dec_opt(card.exp_year.as_deref(), eff_key);
                    item.card_code = dec_opt(card.code.as_deref(), eff_key);
                }
                items.push(item);
            }
            VaultItemKind::Identity => {
                if let Some(ident) = cipher.identity {
                    let first = dec_opt(ident.first_name.as_deref(), eff_key).unwrap_or_default();
                    let last = dec_opt(ident.last_name.as_deref(), eff_key).unwrap_or_default();
                    let full = format!("{first} {last}").trim().to_string();
                    item.identity_full_name = (!full.is_empty()).then_some(full);
                    item.identity_email = dec_opt(ident.email.as_deref(), eff_key);
                    item.identity_phone = dec_opt(ident.phone.as_deref(), eff_key);
                    item.identity_company = dec_opt(ident.company.as_deref(), eff_key);
                }
                items.push(item);
            }
            VaultItemKind::SshKey => {
                let Some(ssh_key) = cipher.ssh_key else {
                    continue;
                };
                let Some(enc_priv) = ssh_key.private_key else {
                    continue;
                };
                let private_pem = match decrypt_string(&enc_priv, eff_key) {
                    Ok(pem) => pem,
                    Err(err) => {
                        warn!(cipher_id = %cipher.id, %err, "failed to decrypt SSH private key");
                        continue;
                    }
                };
                let pub_key = dec_opt(ssh_key.public_key.as_deref(), eff_key);
                let fingerprint = dec_opt(ssh_key.key_fingerprint.as_deref(), eff_key);
                match SshKeyEntry::from_pem(
                    cipher.id.clone(),
                    name,
                    private_pem,
                    pub_key,
                    fingerprint,
                ) {
                    Ok(entry) => {
                        item.ssh_algorithm = Some(entry.algorithm.clone());
                        item.ssh_fingerprint = Some(entry.fingerprint.clone());
                        item.ssh_public_key = Some(entry.public_key_openssh.clone());
                        ssh_keys.push(entry);
                        items.push(item);
                    }
                    Err(err) => {
                        warn!(cipher_id = %cipher.id, %err, "failed to parse decrypted OpenSSH private key");
                    }
                }
            }
        }
    }

    (folders, items, ssh_keys)
}

/// Pure function that filters `type == 5` non-deleted ciphers and decrypts SSH key entries.
pub fn extract_ssh_keys(sync_data: SyncResponse, user_key: &UserSymmetricKey) -> Vec<SshKeyEntry> {
    extract_vault_data(sync_data, user_key).2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encrypt_for_test;

    #[test]
    fn resolves_official_and_self_hosted_urls() {
        let com = ServerEndpoints::from_server_url("https://vault.bitwarden.com/").unwrap();
        assert_eq!(com.identity_base, "https://identity.bitwarden.com");
        assert_eq!(com.api_base, "https://api.bitwarden.com");

        let vw = ServerEndpoints::from_server_url("https://bw.internal.local/").unwrap();
        assert_eq!(vw.identity_base, "https://bw.internal.local/identity");
        assert_eq!(vw.api_base, "https://bw.internal.local/api");
    }

    #[test]
    fn filters_only_type_5_non_deleted_ssh_keys() {
        let key = UserSymmetricKey::from_bytes(&[0x55u8; 64]).unwrap();
        let ed_priv = ssh_key::PrivateKey::random(
            &mut rand_core_compat::DeterministicRng(1),
            ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        let pem = ed_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();

        let enc_name = encrypt_for_test(b"Work Ed25519", &key, [1u8; 16]);
        let enc_priv = encrypt_for_test(pem.as_bytes(), &key, [2u8; 16]);

        let sync = SyncResponse {
            folders: vec![],
            ciphers: vec![
                RawCipher {
                    id: "login-1".into(),
                    cipher_type: 1,
                    organization_id: None,
                    folder_id: None,
                    favorite: false,
                    revision_date: None,
                    key: None,
                    name: Some(encrypt_for_test(b"GitHub", &key, [9u8; 16])),
                    notes: None,
                    deleted_date: None,
                    login: Some(RawLogin {
                        username: Some(encrypt_for_test(b"alice@example.com", &key, [8u8; 16])),
                        password: Some(encrypt_for_test(b"s3cr3t", &key, [7u8; 16])),
                        totp: None,
                        uris: vec![],
                    }),
                    card: None,
                    identity: None,
                    ssh_key: None,
                },
                RawCipher {
                    id: "ssh-deleted".into(),
                    cipher_type: 5,
                    organization_id: None,
                    folder_id: None,
                    favorite: false,
                    revision_date: None,
                    key: None,
                    name: Some(enc_name.clone()),
                    notes: None,
                    deleted_date: Some("2026-01-01T00:00:00Z".into()),
                    login: None,
                    card: None,
                    identity: None,
                    ssh_key: Some(RawSshKey {
                        private_key: Some(enc_priv.clone()),
                        public_key: None,
                        key_fingerprint: None,
                    }),
                },
                RawCipher {
                    id: "ssh-live".into(),
                    cipher_type: 5,
                    organization_id: None,
                    folder_id: None,
                    favorite: true,
                    revision_date: None,
                    key: None,
                    name: Some(enc_name),
                    notes: None,
                    deleted_date: None,
                    login: None,
                    card: None,
                    identity: None,
                    ssh_key: Some(RawSshKey {
                        private_key: Some(enc_priv),
                        public_key: None,
                        key_fingerprint: None,
                    }),
                },
            ],
        };

        let (_folders, items, entries) = extract_vault_data(sync, &key);
        assert_eq!(items.len(), 2); // Login + Live SSH key (deleted excluded)
        assert_eq!(entries.len(), 1); // SSH Agent receives only type==5
        assert_eq!(entries[0].id, "ssh-live");
        assert_eq!(entries[0].name, "Work Ed25519");
        assert_eq!(entries[0].algorithm, "ssh-ed25519");

        // Verify per-item cipher.key unwrapping
        let item_key = UserSymmetricKey::from_bytes(&[0x77u8; 64]).unwrap();
        let enc_item_key = encrypt_for_test(&*item_key.to_bytes(), &key, [3u8; 16]);
        let item_enc_name = encrypt_for_test(b"Item-Keyed Ed25519", &item_key, [4u8; 16]);
        let item_enc_priv = encrypt_for_test(pem.as_bytes(), &item_key, [5u8; 16]);
        let item_sync = SyncResponse {
            folders: vec![],
            ciphers: vec![RawCipher {
                id: "ssh-item-keyed".into(),
                cipher_type: 5,
                organization_id: None,
                folder_id: None,
                favorite: false,
                revision_date: None,
                key: Some(enc_item_key),
                name: Some(item_enc_name),
                notes: None,
                deleted_date: None,
                login: None,
                card: None,
                identity: None,
                ssh_key: Some(RawSshKey {
                    private_key: Some(item_enc_priv),
                    public_key: None,
                    key_fingerprint: None,
                }),
            }],
        };
        let item_entries = extract_ssh_keys(item_sync, &key);
        assert_eq!(item_entries.len(), 1);
        assert_eq!(item_entries[0].name, "Item-Keyed Ed25519");
    }

    mod rand_core_compat {
        use ssh_key::rand_core::{CryptoRng, Error, RngCore};
        pub struct DeterministicRng(pub u64);
        impl RngCore for DeterministicRng {
            fn next_u32(&mut self) -> u32 {
                self.next_u64() as u32
            }
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                self.0
            }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                for chunk in dest.chunks_mut(8) {
                    let v = self.next_u64().to_le_bytes();
                    chunk.copy_from_slice(&v[..chunk.len()]);
                }
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
                self.fill_bytes(dest);
                Ok(())
            }
        }
        impl CryptoRng for DeterministicRng {}
    }
}
